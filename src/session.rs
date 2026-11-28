//! Session management: `FxHashMap` (join_code -> slab index) + `Slab<Session>`.
//!
//! Each worker owns exactly one [`SessionTable`] with zero cross-thread sharing.
//! All data-path operations are O(1). NAT traversal is handled dynamically by
//! learning peer endpoints from incoming UDP datagrams, with an 8-bit generation
//! tag preventing ABA collisions when slab indices are reused.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use rand::Rng;
use rustc_hash::FxHashMap;
use slab::Slab;

use crate::protocol;

// ---------------------------------------------------------------------------
// PeerAddr (IPv4 + IPv6 + None)
// ---------------------------------------------------------------------------

/// A peer UDP endpoint (IPv4, IPv6, or not yet learned).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PeerAddr {
    /// Endpoint has not been learned from a UDP packet yet.
    #[default]
    None,
    /// IPv4 endpoint.
    V4 { ip: [u8; 4], port: u16 },
    /// IPv6 endpoint (also used for dual-stack IPv4-mapped IPv6 sockets).
    V6 {
        ip: [u8; 16],
        port: u16,
        flowinfo: u32,
        scope_id: u32,
    },
}

impl PeerAddr {
    /// Returns `true` if no peer address has been learned yet.
    #[inline]
    pub const fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// Convert a standard [`SocketAddr`] into a [`PeerAddr`].
    #[inline]
    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => Self::V4 {
                ip: v4.ip().octets(),
                port: v4.port(),
            },
            SocketAddr::V6(v6) => Self::V6 {
                ip: v6.ip().octets(),
                port: v6.port(),
                flowinfo: v6.flowinfo(),
                scope_id: v6.scope_id(),
            },
        }
    }

    /// Convert back to a [`SocketAddr`], returning `None` for [`PeerAddr::None`].
    #[inline]
    pub fn to_socket_addr(self) -> Option<SocketAddr> {
        match self {
            Self::None => None,
            Self::V4 { ip, port } => Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(ip),
                port,
            ))),
            Self::V6 {
                ip,
                port,
                flowinfo,
                scope_id,
            } => Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(ip),
                port,
                flowinfo,
                scope_id,
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// Session types & errors
// ---------------------------------------------------------------------------

/// Lifecycle state of a relay session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Only Peer A created the session; awaiting Peer B to join.
    WaitingForJoiner,
    /// Both peers have joined; data is being relayed.
    Active,
}

/// Errors returned by [`SessionTable`] control operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// Worker has reached `max_sessions`.
    CapacityExceeded,
    /// Generated join code collided with an existing pending session.
    JoinCodeCollision,
    /// No pending session exists for the supplied join code.
    JoinCodeNotFound,
    /// Session was already joined.
    AlreadyActive,
}

impl SessionError {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CapacityExceeded => "worker session capacity exceeded",
            Self::JoinCodeCollision => "join code collision",
            Self::JoinCodeNotFound => "join code not found",
            Self::AlreadyActive => "session already active",
        }
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for SessionError {}

/// A single relay session between two peers.
#[derive(Debug, Clone)]
pub struct Session {
    pub peer_a: PeerAddr,
    pub peer_b: PeerAddr,
    pub join_code: u64,
    /// Milliseconds elapsed since worker start at last activity.
    pub last_activity_ms: u64,
    pub state: SessionState,
    /// 8-bit generation tag matching bits `[24..32)` of both peers' tokens.
    pub generation: u8,
}

/// Outcome of a data-plane session lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupResult {
    /// Active session found; relay payload to `peer_addr`.
    Relay { peer_addr: PeerAddr },
    /// Session exists but Peer B has not joined yet.
    Pending,
    /// No matching session (missing slab key or generation mismatch).
    NotFound,
}

// ---------------------------------------------------------------------------
// Session Table
// ---------------------------------------------------------------------------

/// Per-worker session store with O(1) lookup, capacity enforcement, ABA
/// generation checks, and O(batch) incremental timeout sweeping.
pub struct SessionTable {
    worker_id: u8,
    max_sessions: usize,
    /// Maps join code -> slab key for pending sessions.
    join_map: FxHashMap<u64, usize>,
    /// Pool of sessions; slab indices are stable across insert/remove.
    sessions: Slab<Session>,
    /// Per-slot generation counters to guarantee newly reused slots never
    /// immediately share a generation tag with the previous occupant.
    slot_generations: Vec<u8>,
    /// Upper bound (exclusive) of slab keys that may currently be occupied.
    high_water_mark: usize,
    /// Next slab index to inspect in [`sweep_batch`](Self::sweep_batch).
    sweep_cursor: usize,
    /// Milliseconds before an active session is reaped.
    active_timeout_ms: u64,
    /// Milliseconds before a pending session is reaped.
    pending_timeout_ms: u64,
}

impl SessionTable {
    pub fn new(
        worker_id: u8,
        max_sessions: usize,
        active_timeout_secs: u32,
        pending_timeout_secs: u32,
    ) -> Self {
        let clamped_max = max_sessions.min(protocol::MAX_SESSIONS_PER_WORKER);
        let initial_cap = clamped_max.min(1024);
        Self {
            worker_id,
            max_sessions: clamped_max,
            join_map: FxHashMap::with_capacity_and_hasher(initial_cap / 4, Default::default()),
            sessions: Slab::with_capacity(initial_cap),
            slot_generations: Vec::with_capacity(initial_cap),
            high_water_mark: 0,
            sweep_cursor: 0,
            active_timeout_ms: (active_timeout_secs as u64) * 1000,
            pending_timeout_ms: (pending_timeout_secs as u64) * 1000,
        }
    }

    // ----- Create / Join / Remove -----

    /// Create a new pending session. Returns Peer A's 32-bit session token.
    pub fn create(&mut self, join_code: u64, now_ms: u64) -> Result<u32, SessionError> {
        if self.sessions.len() >= self.max_sessions {
            return Err(SessionError::CapacityExceeded);
        }
        if self.join_map.contains_key(&join_code) {
            return Err(SessionError::JoinCodeCollision);
        }

        let entry = self.sessions.vacant_entry();
        let slab_key = entry.key();
        debug_assert!(slab_key < self.max_sessions);

        // Compute generation tag: random on first use of a slot, strictly
        // incremented on reuse so stale tokens for the same slab index fail.
        let generation = if slab_key < self.slot_generations.len() {
            let next = self.slot_generations[slab_key].wrapping_add(1);
            self.slot_generations[slab_key] = next;
            next
        } else {
            let mut rng = rand::thread_rng();
            while self.slot_generations.len() <= slab_key {
                self.slot_generations.push(rng.gen());
            }
            self.slot_generations[slab_key]
        };

        let token = protocol::make_token(self.worker_id, false, slab_key as u32, generation);

        entry.insert(Session {
            peer_a: PeerAddr::None,
            peer_b: PeerAddr::None,
            join_code,
            last_activity_ms: now_ms,
            state: SessionState::WaitingForJoiner,
            generation,
        });

        self.join_map.insert(join_code, slab_key);
        if slab_key + 1 > self.high_water_mark {
            self.high_water_mark = slab_key + 1;
        }

        Ok(token)
    }

    /// Join a pending session by join code. Returns Peer B's 32-bit session token.
    pub fn join(&mut self, join_code: u64, now_ms: u64) -> Result<u32, SessionError> {
        let slab_key = *self
            .join_map
            .get(&join_code)
            .ok_or(SessionError::JoinCodeNotFound)?;

        let session = self
            .sessions
            .get_mut(slab_key)
            .ok_or(SessionError::JoinCodeNotFound)?;

        if session.state != SessionState::WaitingForJoiner {
            return Err(SessionError::AlreadyActive);
        }

        let token_b =
            protocol::make_token(self.worker_id, true, slab_key as u32, session.generation);

        session.peer_b = PeerAddr::None;
        session.state = SessionState::Active;
        session.last_activity_ms = now_ms;

        self.join_map.remove(&join_code);

        Ok(token_b)
    }

    /// Look up a session by slab key + generation, dynamically learn the sender's
    /// NAT address, refresh activity, and return the peer address to relay to.
    #[inline]
    pub fn learn_and_relay(
        &mut self,
        slab_key: usize,
        generation: u8,
        is_peer_b: bool,
        sender: PeerAddr,
        now_ms: u64,
    ) -> LookupResult {
        let Some(session) = self.sessions.get_mut(slab_key) else {
            return LookupResult::NotFound;
        };
        if session.generation != generation {
            return LookupResult::NotFound;
        }

        match session.state {
            SessionState::WaitingForJoiner => {
                // Allow Peer A to pre-learn its NAT address while waiting for Peer B.
                if !is_peer_b {
                    if session.peer_a != sender {
                        session.peer_a = sender;
                    }
                    session.last_activity_ms = now_ms;
                }
                LookupResult::Pending
            }
            SessionState::Active => {
                session.last_activity_ms = now_ms;
                let peer_addr = if is_peer_b {
                    if session.peer_b != sender {
                        session.peer_b = sender;
                    }
                    session.peer_a
                } else {
                    if session.peer_a != sender {
                        session.peer_a = sender;
                    }
                    session.peer_b
                };

                LookupResult::Relay { peer_addr }
            }
        }
    }

    /// Process a keep-alive heartbeat: validates generation, learns NAT address,
    /// and refreshes `last_activity_ms` without triggering a relay.
    ///
    /// Returns `true` if the heartbeat matched a valid session/peer.
    #[inline]
    pub fn heartbeat(
        &mut self,
        slab_key: usize,
        generation: u8,
        is_peer_b: bool,
        sender: PeerAddr,
        now_ms: u64,
    ) -> bool {
        let Some(session) = self.sessions.get_mut(slab_key) else {
            return false;
        };
        if session.generation != generation {
            return false;
        }

        match session.state {
            SessionState::WaitingForJoiner => {
                if is_peer_b {
                    return false;
                }
                if session.peer_a != sender {
                    session.peer_a = sender;
                }
                session.last_activity_ms = now_ms;
                true
            }
            SessionState::Active => {
                session.last_activity_ms = now_ms;
                if is_peer_b {
                    if session.peer_b != sender {
                        session.peer_b = sender;
                    }
                } else if session.peer_a != sender {
                    session.peer_a = sender;
                }
                true
            }
        }
    }

    /// Remove a session only if both `slab_key` and `generation` match.
    /// Returns `true` if a session was removed.
    pub fn remove_checked(&mut self, slab_key: usize, generation: u8) -> bool {
        match self.sessions.get(slab_key) {
            Some(s) if s.generation == generation => self.remove_unchecked(slab_key),
            _ => false,
        }
    }

    /// Remove a session by full 32-bit token (verifies worker ID and generation).
    /// Returns `true` if a matching session was removed.
    pub fn remove_by_token(&mut self, token: u32) -> bool {
        if protocol::token_worker_id(token) != self.worker_id {
            return false;
        }
        let slab_key = protocol::token_session_index(token);
        let generation = protocol::token_generation(token);
        self.remove_checked(slab_key, generation)
    }

    fn remove_unchecked(&mut self, slab_key: usize) -> bool {
        if let Some(session) = self.sessions.try_remove(slab_key) {
            if session.state == SessionState::WaitingForJoiner {
                self.join_map.remove(&session.join_code);
            }
            self.shrink_high_water_mark();
            true
        } else {
            false
        }
    }

    #[inline]
    fn shrink_high_water_mark(&mut self) {
        while self.high_water_mark > 0 && !self.sessions.contains(self.high_water_mark - 1) {
            self.high_water_mark -= 1;
        }
        if self.sweep_cursor >= self.high_water_mark {
            self.sweep_cursor = 0;
        }
    }

    // ----- Timeout sweep -----

    /// Incrementally inspect up to `max_slots` slab slots starting at `sweep_cursor`,
    /// reaping expired pending and active sessions in strictly O(`max_slots`) time.
    ///
    /// Returns the number of sessions reaped.
    pub fn sweep_batch(&mut self, max_slots: usize, now_ms: u64) -> u32 {
        if self.sessions.is_empty() || self.high_water_mark == 0 || max_slots == 0 {
            self.sweep_cursor = 0;
            return 0;
        }

        let limit = max_slots.min(self.high_water_mark);
        let mut reaped = 0u32;
        let mut checked = 0usize;

        while checked < limit && self.high_water_mark > 0 {
            if self.sweep_cursor >= self.high_water_mark {
                self.sweep_cursor = 0;
            }
            let key = self.sweep_cursor;
            self.sweep_cursor += 1;
            checked += 1;

            let expired = match self.sessions.get(key) {
                Some(session) => {
                    let timeout_ms = match session.state {
                        SessionState::Active => self.active_timeout_ms,
                        SessionState::WaitingForJoiner => self.pending_timeout_ms,
                    };
                    now_ms.saturating_sub(session.last_activity_ms) >= timeout_ms
                }
                None => false,
            };

            if expired && self.remove_unchecked(key) {
                reaped += 1;
            }
        }

        if self.sweep_cursor >= self.high_water_mark {
            self.sweep_cursor = 0;
        }

        reaped
    }

    // ----- Accessors -----

    /// Number of currently active (two-peer) sessions.
    #[inline]
    pub fn active_count(&self) -> u32 {
        self.sessions.len().saturating_sub(self.join_map.len()) as u32
    }

    /// Number of currently pending (waiting-for-joiner) sessions.
    #[inline]
    pub fn pending_count(&self) -> u32 {
        self.join_map.len() as u32
    }

    /// Total number of sessions (active + pending).
    #[inline]
    pub fn total_count(&self) -> usize {
        self.sessions.len()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(port: u16) -> PeerAddr {
        PeerAddr::V4 {
            ip: [127, 0, 0, 1],
            port,
        }
    }

    #[test]
    fn create_and_join_with_prelearning() {
        let mut table = SessionTable::new(0, 128, 30, 60);
        let token_a = table.create(42, 0).unwrap();
        assert_eq!(table.total_count(), 1);
        assert_eq!(table.pending_count(), 1);
        assert_eq!(table.active_count(), 0);

        let slab_index = protocol::token_session_index(token_a);
        let gen = protocol::token_generation(token_a);

        // Peer A sends while pending -> Pending, but Peer A's addr is pre-learned!
        assert_eq!(
            table.learn_and_relay(slab_index, gen, false, v4(1000), 1),
            LookupResult::Pending
        );

        // Join
        let token_b = table.join(42, 2).expect("join failed");
        assert_eq!(
            protocol::token_worker_id(token_a),
            protocol::token_worker_id(token_b)
        );
        assert_eq!(
            protocol::token_generation(token_a),
            protocol::token_generation(token_b)
        );
        assert!(!protocol::token_is_peer_b(token_a));
        assert!(protocol::token_is_peer_b(token_b));
        assert_eq!(table.pending_count(), 0);
        assert_eq!(table.active_count(), 1);

        // Peer B immediately gets Peer A's pre-learned address (1000)!
        assert_eq!(
            table.learn_and_relay(slab_index, gen, true, v4(2000), 3),
            LookupResult::Relay {
                peer_addr: v4(1000)
            }
        );

        // Peer A rebinds NAT to 1001 and relays to Peer B (2000)
        assert_eq!(
            table.learn_and_relay(slab_index, gen, false, v4(1001), 4),
            LookupResult::Relay {
                peer_addr: v4(2000)
            }
        );

        // Peer B now sees Peer A's new NAT address (1001)
        assert_eq!(
            table.learn_and_relay(slab_index, gen, true, v4(2000), 5),
            LookupResult::Relay {
                peer_addr: v4(1001)
            }
        );
    }

    #[test]
    fn generation_prevents_aba_hijack() {
        let mut table = SessionTable::new(2, 128, 30, 60);
        let old_token_a = table.create(100, 0).unwrap();
        let old_slab = protocol::token_session_index(old_token_a);
        let old_gen = protocol::token_generation(old_token_a);
        assert!(table.remove_by_token(old_token_a));

        // Reallocate same slab slot for a brand new session
        let new_token_a = table.create(101, 1).unwrap();
        let new_slab = protocol::token_session_index(new_token_a);
        let new_gen = protocol::token_generation(new_token_a);
        assert_eq!(old_slab, new_slab);
        assert_ne!(old_gen, new_gen);

        table.join(101, 1).unwrap();

        // Stale packet using old token must be rejected
        assert_eq!(
            table.learn_and_relay(old_slab, old_gen, false, v4(9999), 2),
            LookupResult::NotFound
        );
        // Stale heartbeat using old token must be rejected
        assert!(!table.heartbeat(old_slab, old_gen, false, v4(9999), 2));
        // Stale delete using old token must NOT remove the new session!
        assert!(!table.remove_by_token(old_token_a));
        assert_eq!(table.total_count(), 1);

        // New token works normally
        assert_eq!(
            table.learn_and_relay(new_slab, new_gen, false, v4(1234), 2),
            LookupResult::Relay {
                peer_addr: PeerAddr::None
            }
        );
    }

    #[test]
    fn enforces_max_sessions_capacity() {
        let mut table = SessionTable::new(0, 3, 30, 60);
        let t0 = table.create(1, 0).unwrap();
        let _t1 = table.create(2, 0).unwrap();
        let _t2 = table.create(3, 0).unwrap();
        assert_eq!(table.create(4, 0), Err(SessionError::CapacityExceeded));

        // Duplicate join code fails too once space exists
        assert!(table.remove_by_token(t0));
        assert_eq!(table.create(2, 0), Err(SessionError::JoinCodeCollision));
        assert!(table.create(4, 0).is_ok());
    }

    #[test]
    fn sweep_reaps_expired_pending_and_active_sessions() {
        let mut table = SessionTable::new(0, 128, 10, 5);
        // Create 5 sessions: 0..3 stay pending (timeout=5), 3..5 become active (timeout=10)
        for i in 0..5u64 {
            table.create(i + 1, 0).unwrap();
        }
        let _tb3 = table.join(4, 0).unwrap();
        let tb4 = table.join(5, 0).unwrap();
        assert_eq!(table.pending_count(), 3);
        assert_eq!(table.active_count(), 2);

        // Heartbeat session 5 at t=4000ms so it stays alive past t=10000ms (until t=14000ms)
        assert!(table.heartbeat(
            protocol::token_session_index(tb4),
            protocol::token_generation(tb4),
            true,
            v4(5000),
            4_000
        ));

        // At t=5000ms: pending sessions (1,2,3) expire; active sessions (4,5) remain
        let reaped =
            table.sweep_batch(2, 5_000) + table.sweep_batch(2, 5_000) + table.sweep_batch(2, 5_000);
        assert_eq!(reaped, 3);
        assert_eq!(table.pending_count(), 0);
        assert_eq!(table.active_count(), 2);

        // At t=11000ms: session 4 (last_activity=0) expires; session 5 (last_activity=4000) survives
        let reaped = table.sweep_batch(10, 11_000);
        assert_eq!(reaped, 1);
        assert_eq!(table.active_count(), 1);

        // At t=14000ms: session 5 expires
        let reaped = table.sweep_batch(10, 14_000);
        assert_eq!(reaped, 1);
        assert_eq!(table.total_count(), 0);
    }

    #[test]
    fn peer_addr_v4_and_v6_roundtrip() {
        let sa4: SocketAddr = "192.168.1.42:12345".parse().unwrap();
        assert_eq!(PeerAddr::from_socket_addr(sa4).to_socket_addr(), Some(sa4));

        let sa6: SocketAddr = "[2001:db8::1]:54321".parse().unwrap();
        assert_eq!(PeerAddr::from_socket_addr(sa6).to_socket_addr(), Some(sa6));

        assert!(PeerAddr::None.is_none());
        assert_eq!(PeerAddr::None.to_socket_addr(), None);
    }

    #[test]
    fn remove_by_token_checks_worker_id() {
        let mut table = SessionTable::new(1, 128, 30, 60);
        let token = table.create(77, 0).unwrap();
        // Flip worker id to 2
        let wrong_worker_token = (token & !protocol::WORKER_MASK) | 2;
        assert!(!table.remove_by_token(wrong_worker_token));
        assert_eq!(table.total_count(), 1);
        assert!(table.remove_by_token(token));
        assert_eq!(table.total_count(), 0);
    }
}
