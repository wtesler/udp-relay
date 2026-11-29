//! Multi-peer session management: `FxHashMap` (join_code -> slab index) + `Slab<Session>`.
//!
//! Each worker owns exactly one [`SessionTable`] with zero cross-thread sharing.
//! Every session supports between `2` and [`MAX_PEERS_PER_SESSION`] (32) concurrent
//! peers, indexed by a 32-bit `occupied_mask` / `learned_mask` pair for branchless
//! O(1) membership checks and zero-allocation bitmask fan-out.
//!
//! Hot metadata and the first two peer slots sit at the start of [`Session`] so
//! 2-peer sessions touch the same minimal cache lines with zero heap indirection.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use rand::Rng;
use rustc_hash::FxHashMap;
use slab::Slab;

use crate::protocol::{self, GEN_MASK, MAX_PEERS_PER_SESSION, MIN_PEERS_PER_SESSION};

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
// Session types, errors, and lookup results
// ---------------------------------------------------------------------------

/// Errors returned by [`SessionTable`] control operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// Worker has reached `max_sessions`.
    CapacityExceeded,
    /// Requested `max_peers` is outside `2..=32`.
    InvalidMaxPeers,
    /// Generated join code collided with an existing session.
    JoinCodeCollision,
    /// No session exists for the supplied join code.
    JoinCodeNotFound,
    /// Session already has `max_peers` joined peers.
    SessionFull,
}

impl SessionError {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CapacityExceeded => "worker session capacity exceeded",
            Self::InvalidMaxPeers => "max_peers must be between 2 and 32",
            Self::JoinCodeCollision => "join code collision",
            Self::JoinCodeNotFound => "join code not found",
            Self::SessionFull => "session is full",
        }
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for SessionError {}

/// Snapshot of a session's metadata returned by [`SessionTable::info_by_token`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionInfo {
    pub worker_id: u8,
    pub peer_count: u8,
    pub max_peers: u8,
    pub active: bool,
}

/// Result of joining a session via [`SessionTable::join`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinResult {
    pub token: u32,
    pub peer_id: u8,
    pub peer_count: u8,
    pub max_peers: u8,
}

/// Result of removing a single peer via [`SessionTable::disconnect_peer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectOutcome {
    /// Peer was removed; other peers remain in the session.
    PeerLeft,
    /// Last peer left; the entire session was closed and freed.
    SessionClosed,
    /// Session not found, generation mismatch, or peer was not a member.
    NotFound,
}

/// Outcome of a zero-allocation data-plane session lookup.
#[derive(Debug)]
pub enum LookupResult<'a> {
    /// Active session with at least one other peer whose NAT address is known.
    /// Every set bit `i` in `target_mask` is a valid destination index into `peers`.
    Relay {
        target_mask: u32,
        peers: &'a [PeerAddr; MAX_PEERS_PER_SESSION],
    },
    /// Valid member sent a packet, but no other peer has a learned address yet.
    NoTargets,
    /// Missing slab entry, generation mismatch, or `peer_id` is not joined.
    NotFound,
}

/// Result of an incremental timeout sweep batch.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SweepOutcome {
    /// Number of entire sessions deleted because all of their peers timed out.
    pub sessions_expired: u32,
    /// Number of individual peers evicted due to inactivity timeout.
    pub peers_expired: u32,
}

/// A multi-peer relay session supporting up to 32 concurrent peers.
///
/// Field ordering keeps all hot data-path metadata and `peers[0..2]` at the
/// front of the struct so 2-peer sessions stay within the first 2 cache lines.
#[derive(Debug, Clone)]
pub struct Session {
    /// Bitmask of joined peer slots (`bit i == 1` iff peer `i` is currently a member).
    pub occupied_mask: u32,
    /// Bitmask of peer slots with a learned (non-`None`) UDP endpoint.
    pub learned_mask: u32,
    /// 5-bit generation tag (`0..32`) matching bits `[27..32)` of all peer tokens.
    pub generation: u8,
    /// Maximum number of peers allowed in this session (`2..=32`).
    pub max_peers: u8,
    /// Rolling cursor for picking the next vacant peer slot on join (reduces immediate slot reuse).
    next_peer_cursor: u8,
    /// Learned UDP endpoints indexed directly by `peer_id` (`0..32`).
    pub peers: [PeerAddr; MAX_PEERS_PER_SESSION],
    /// Per-peer last activity timestamps (ms since worker start), enabling
    /// independent eviction of silent/crashed peers without killing active rooms.
    pub peer_last_activity_ms: [u64; MAX_PEERS_PER_SESSION],
    /// Cold field: join code used by control-plane `join` and cleanup on `remove`.
    pub join_code: u64,
}

impl Session {
    /// Number of peers currently joined in this session.
    #[inline]
    pub const fn peer_count(&self) -> u8 {
        self.occupied_mask.count_ones() as u8
    }

    /// A session is active when at least 2 peers have joined.
    #[inline]
    pub const fn is_active(&self) -> bool {
        self.occupied_mask.count_ones() >= 2
    }
}

// ---------------------------------------------------------------------------
// Session Table
// ---------------------------------------------------------------------------

/// Per-worker session store with O(1) lookup, bitmask N-peer fan-out, capacity
/// enforcement, ABA generation checks, and O(batch) incremental timeout sweeping.
pub struct SessionTable {
    worker_id: u8,
    max_sessions: usize,
    /// Maps join code -> slab key for all live sessions (pending and active).
    join_map: FxHashMap<u64, usize>,
    /// Pool of sessions; slab indices are stable across insert/remove.
    sessions: Slab<Session>,
    /// Count of sessions currently having >= 2 joined peers.
    active_sessions: u32,
    /// Per-slot generation counters to guarantee newly reused slots never
    /// immediately share a generation tag with the previous occupant.
    slot_generations: Vec<u8>,
    /// Upper bound (exclusive) of slab keys that may currently be occupied.
    high_water_mark: usize,
    /// Next slab index to inspect in [`sweep_batch`](Self::sweep_batch).
    sweep_cursor: usize,
    /// Milliseconds before an active session (>= 2 peers) is reaped.
    active_timeout_ms: u64,
    /// Milliseconds before a pending session (< 2 peers) is reaped.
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
            join_map: FxHashMap::with_capacity_and_hasher(initial_cap, Default::default()),
            sessions: Slab::with_capacity(initial_cap),
            active_sessions: 0,
            slot_generations: Vec::with_capacity(initial_cap),
            high_water_mark: 0,
            sweep_cursor: 0,
            active_timeout_ms: (active_timeout_secs as u64) * 1000,
            pending_timeout_ms: (pending_timeout_secs as u64) * 1000,
        }
    }

    // ----- Create / Join / Info / Remove -----

    /// Create a new session with capacity `max_peers` (`2..=32`).
    ///
    /// Creator is assigned `peer_id = 0`. Returns Peer 0's 32-bit session token.
    pub fn create(
        &mut self,
        join_code: u64,
        max_peers: u8,
        now_ms: u64,
    ) -> Result<u32, SessionError> {
        if (max_peers as usize) < MIN_PEERS_PER_SESSION
            || (max_peers as usize) > MAX_PEERS_PER_SESSION
        {
            return Err(SessionError::InvalidMaxPeers);
        }
        if self.sessions.len() >= self.max_sessions {
            return Err(SessionError::CapacityExceeded);
        }
        if self.join_map.contains_key(&join_code) {
            return Err(SessionError::JoinCodeCollision);
        }

        let entry = self.sessions.vacant_entry();
        let slab_key = entry.key();
        debug_assert!(slab_key < self.max_sessions);

        // Compute 5-bit generation tag: random on first use of a slot, strictly
        // incremented (mod 32) on reuse so stale tokens for the same slab slot fail.
        let generation = if slab_key < self.slot_generations.len() {
            let next = self.slot_generations[slab_key].wrapping_add(1) & GEN_MASK;
            self.slot_generations[slab_key] = next;
            next
        } else {
            let mut rng = rand::thread_rng();
            while self.slot_generations.len() <= slab_key {
                self.slot_generations.push(rng.gen::<u8>() & GEN_MASK);
            }
            self.slot_generations[slab_key]
        };

        let token = protocol::make_token(self.worker_id, 0, slab_key as u32, generation);

        let mut peer_last_activity_ms = [0u64; MAX_PEERS_PER_SESSION];
        peer_last_activity_ms[0] = now_ms;

        entry.insert(Session {
            occupied_mask: 1u32, // peer 0 occupied
            learned_mask: 0,
            generation,
            max_peers,
            next_peer_cursor: 1,
            peers: [PeerAddr::None; MAX_PEERS_PER_SESSION],
            peer_last_activity_ms,
            join_code,
        });

        self.join_map.insert(join_code, slab_key);
        if slab_key + 1 > self.high_water_mark {
            self.high_water_mark = slab_key + 1;
        }

        Ok(token)
    }

    /// Join an existing session by join code.
    ///
    /// Allocates the next vacant peer slot (`0..max_peers`) and returns a [`JoinResult`].
    /// Sessions remain joinable while `peer_count < max_peers`.
    pub fn join(&mut self, join_code: u64, now_ms: u64) -> Result<JoinResult, SessionError> {
        let slab_key = *self
            .join_map
            .get(&join_code)
            .ok_or(SessionError::JoinCodeNotFound)?;

        let session = self
            .sessions
            .get_mut(slab_key)
            .ok_or(SessionError::JoinCodeNotFound)?;

        let prev_count = session.peer_count();
        if prev_count >= session.max_peers {
            return Err(SessionError::SessionFull);
        }

        // Find first free peer slot in `0..max_peers` starting at `next_peer_cursor`.
        let max_p = session.max_peers;
        let start = session.next_peer_cursor % max_p;
        let mut chosen: Option<u8> = None;
        for offset in 0..max_p {
            let candidate = (start + offset) % max_p;
            if (session.occupied_mask & (1u32 << candidate)) == 0 {
                chosen = Some(candidate);
                break;
            }
        }
        let peer_id = chosen.ok_or(SessionError::SessionFull)?;

        session.occupied_mask |= 1u32 << peer_id;
        session.learned_mask &= !(1u32 << peer_id);
        session.peers[peer_id as usize] = PeerAddr::None;
        session.peer_last_activity_ms[peer_id as usize] = now_ms;
        session.next_peer_cursor = (peer_id + 1) % max_p;

        if prev_count == 1 {
            self.active_sessions += 1;
        }

        let token = protocol::make_token(
            self.worker_id,
            peer_id,
            slab_key as u32,
            session.generation,
        );

        Ok(JoinResult {
            token,
            peer_id,
            peer_count: prev_count + 1,
            max_peers: max_p,
        })
    }

    /// Look up live metadata for a session token (validates worker ID and generation).
    pub fn info_by_token(&self, token: u32) -> Option<SessionInfo> {
        if protocol::token_worker_id(token) != self.worker_id {
            return None;
        }
        let slab_key = protocol::token_session_index(token);
        let generation = protocol::token_generation(token);
        let session = self.sessions.get(slab_key)?;
        if session.generation != generation {
            return None;
        }
        Some(SessionInfo {
            worker_id: self.worker_id,
            peer_count: session.peer_count(),
            max_peers: session.max_peers,
            active: session.is_active(),
        })
    }

    /// Look up a session by `(slab_key, generation, peer_id)`, dynamically learn
    /// the sender's NAT endpoint, refresh activity, and return a zero-copy slice
    /// + target bitmask of all other learned peers.
    #[inline]
    pub fn learn_and_relay(
        &mut self,
        slab_key: usize,
        generation: u8,
        peer_id: u8,
        sender: PeerAddr,
        now_ms: u64,
    ) -> LookupResult<'_> {
        let Some(session) = self.sessions.get_mut(slab_key) else {
            return LookupResult::NotFound;
        };
        let sender_bit = 1u32 << peer_id;
        if session.generation != generation || (session.occupied_mask & sender_bit) == 0 {
            return LookupResult::NotFound;
        }

        session.peer_last_activity_ms[peer_id as usize] = now_ms;

        let slot = &mut session.peers[peer_id as usize];
        if *slot != sender {
            *slot = sender;
            if !sender.is_none() {
                session.learned_mask |= sender_bit;
            }
        }

        let target_mask = session.learned_mask & !sender_bit;
        if target_mask == 0 {
            LookupResult::NoTargets
        } else {
            LookupResult::Relay {
                target_mask,
                peers: &session.peers,
            }
        }
    }

    /// Process a keep-alive heartbeat: validates generation and membership,
    /// learns/updates the peer's NAT endpoint, and refreshes that peer's activity timestamp.
    #[inline]
    pub fn heartbeat(
        &mut self,
        slab_key: usize,
        generation: u8,
        peer_id: u8,
        sender: PeerAddr,
        now_ms: u64,
    ) -> bool {
        let Some(session) = self.sessions.get_mut(slab_key) else {
            return false;
        };
        let sender_bit = 1u32 << peer_id;
        if session.generation != generation || (session.occupied_mask & sender_bit) == 0 {
            return false;
        }

        session.peer_last_activity_ms[peer_id as usize] = now_ms;
        let slot = &mut session.peers[peer_id as usize];
        if *slot != sender {
            *slot = sender;
            if !sender.is_none() {
                session.learned_mask |= sender_bit;
            }
        }
        true
    }

    /// Remove a single peer from its session.
    ///
    /// If the removed peer was the last remaining member, the entire session is
    /// destroyed and [`DisconnectOutcome::SessionClosed`] is returned.
    pub fn disconnect_peer(
        &mut self,
        slab_key: usize,
        generation: u8,
        peer_id: u8,
    ) -> DisconnectOutcome {
        let peer_bit = 1u32 << peer_id;
        let (close_session, dropped_from_active) = {
            let Some(session) = self.sessions.get_mut(slab_key) else {
                return DisconnectOutcome::NotFound;
            };
            if session.generation != generation || (session.occupied_mask & peer_bit) == 0 {
                return DisconnectOutcome::NotFound;
            }

            let prev_count = session.peer_count();
            session.occupied_mask &= !peer_bit;
            session.learned_mask &= !peer_bit;
            session.peers[peer_id as usize] = PeerAddr::None;

            (session.occupied_mask == 0, prev_count == 2)
        };

        if dropped_from_active {
            self.active_sessions = self.active_sessions.saturating_sub(1);
        }

        if close_session {
            self.remove_unchecked(slab_key);
            DisconnectOutcome::SessionClosed
        } else {
            DisconnectOutcome::PeerLeft
        }
    }

    /// Remove a single peer identified by full 32-bit token.
    pub fn disconnect_peer_by_token(&mut self, token: u32) -> DisconnectOutcome {
        if protocol::token_worker_id(token) != self.worker_id {
            return DisconnectOutcome::NotFound;
        }
        self.disconnect_peer(
            protocol::token_session_index(token),
            protocol::token_generation(token),
            protocol::token_peer_id(token),
        )
    }

    /// Destroy an entire session by any valid member token (verifies worker ID and generation).
    /// Returns `true` if a matching session was removed.
    pub fn remove_by_token(&mut self, token: u32) -> bool {
        if protocol::token_worker_id(token) != self.worker_id {
            return false;
        }
        let slab_key = protocol::token_session_index(token);
        let generation = protocol::token_generation(token);
        match self.sessions.get(slab_key) {
            Some(s) if s.generation == generation => self.remove_unchecked(slab_key),
            _ => false,
        }
    }

    fn remove_unchecked(&mut self, slab_key: usize) -> bool {
        if let Some(session) = self.sessions.try_remove(slab_key) {
            if session.is_active() {
                self.active_sessions = self.active_sessions.saturating_sub(1);
            }
            self.join_map.remove(&session.join_code);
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
    /// evicting individual timed-out peers and deleting any session whose last peer
    /// expires, in strictly O(`max_slots`) time.
    pub fn sweep_batch(&mut self, max_slots: usize, now_ms: u64) -> SweepOutcome {
        let mut outcome = SweepOutcome::default();
        if self.sessions.is_empty() || self.high_water_mark == 0 || max_slots == 0 {
            self.sweep_cursor = 0;
            return outcome;
        }

        let limit = max_slots.min(self.high_water_mark);
        let mut checked = 0usize;

        while checked < limit && self.high_water_mark > 0 {
            if self.sweep_cursor >= self.high_water_mark {
                self.sweep_cursor = 0;
            }
            let key = self.sweep_cursor;
            self.sweep_cursor += 1;
            checked += 1;

            let transition = if let Some(session) = self.sessions.get_mut(key) {
                let was_active = session.is_active();
                let timeout_ms = if was_active {
                    self.active_timeout_ms
                } else {
                    self.pending_timeout_ms
                };

                let mut mask = session.occupied_mask;
                let mut evicted = 0u32;
                while mask != 0 {
                    let pid = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    if now_ms.saturating_sub(session.peer_last_activity_ms[pid]) >= timeout_ms {
                        let bit = 1u32 << pid;
                        session.occupied_mask &= !bit;
                        session.learned_mask &= !bit;
                        session.peers[pid] = PeerAddr::None;
                        evicted += 1;
                    }
                }

                if evicted > 0 {
                    let now_active = session.is_active();
                    let now_empty = session.occupied_mask == 0;
                    Some((evicted, was_active && !now_active, now_empty))
                } else {
                    None
                }
            } else {
                None
            };

            if let Some((evicted, lost_active, now_empty)) = transition {
                outcome.peers_expired += evicted;
                if lost_active {
                    self.active_sessions = self.active_sessions.saturating_sub(1);
                }
                if now_empty && self.remove_unchecked(key) {
                    outcome.sessions_expired += 1;
                }
            }
        }

        if self.sweep_cursor >= self.high_water_mark {
            self.sweep_cursor = 0;
        }

        outcome
    }

    // ----- Accessors -----

    /// Number of currently active sessions (`>= 2` peers).
    #[inline]
    pub fn active_count(&self) -> u32 {
        self.active_sessions
    }

    /// Number of currently pending sessions (`< 2` peers).
    #[inline]
    pub fn pending_count(&self) -> u32 {
        (self.sessions.len() as u32).saturating_sub(self.active_sessions)
    }

    /// Total number of live sessions (active + pending).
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
    fn multi_peer_fanout_up_to_32_peers() {
        let mut table = SessionTable::new(0, 128, 30, 60);
        let t0 = table.create(42, 32, 0).unwrap();
        assert_eq!(table.total_count(), 1);
        assert_eq!(table.pending_count(), 1);
        assert_eq!(table.active_count(), 0);

        let slab_key = protocol::token_session_index(t0);
        let gen = protocol::token_generation(t0);

        // Peer 0 pre-learns NAT while alone -> NoTargets
        assert!(matches!(
            table.learn_and_relay(slab_key, gen, 0, v4(1000), 1),
            LookupResult::NoTargets
        ));

        // Join 31 more peers (total = 32)
        let mut tokens = vec![t0];
        for i in 1..32u8 {
            let res = table.join(42, 10).expect("join should succeed");
            assert_eq!(res.peer_id, i);
            assert_eq!(res.peer_count, i + 1);
            assert_eq!(res.max_peers, 32);
            tokens.push(res.token);
            assert!(table.heartbeat(slab_key, gen, i, v4(1000 + i as u16), 11));
        }

        // 33rd peer must be rejected with SessionFull
        assert_eq!(table.join(42, 12), Err(SessionError::SessionFull));
        assert_eq!(table.active_count(), 1);
        assert_eq!(table.pending_count(), 0);

        // Peer 7 relays -> target_mask must have ALL 31 other bits set!
        match table.learn_and_relay(slab_key, gen, 7, v4(1007), 20) {
            LookupResult::Relay { target_mask, peers } => {
                assert_eq!(target_mask, u32::MAX & !(1u32 << 7));
                assert_eq!(target_mask.count_ones(), 31);
                assert_eq!(peers[0], v4(1000));
                assert_eq!(peers[31], v4(1031));
            }
            other => panic!("expected Relay, got {other:?}"),
        }

        // Peer 7 disconnects -> 31 peers remain, slot 7 can be reused on next join
        assert_eq!(
            table.disconnect_peer(slab_key, gen, 7),
            DisconnectOutcome::PeerLeft
        );
        // Packets from disconnected Peer 7 must be rejected!
        assert!(matches!(
            table.learn_and_relay(slab_key, gen, 7, v4(1007), 21),
            LookupResult::NotFound
        ));
        // A new joiner fills the freed slot 7
        let rejoin = table.join(42, 22).unwrap();
        assert_eq!(rejoin.peer_id, 7);
        assert_eq!(rejoin.peer_count, 32);
    }

    #[test]
    fn disconnect_transitions_active_to_pending_then_closes() {
        let mut table = SessionTable::new(1, 128, 30, 60);
        let t0 = table.create(77, 4, 0).unwrap();
        let j1 = table.join(77, 1).unwrap();
        let j2 = table.join(77, 2).unwrap();
        assert_eq!(table.active_count(), 1);
        assert_eq!(table.pending_count(), 0);

        // 3 -> 2 peers: still active
        assert_eq!(
            table.disconnect_peer_by_token(j2.token),
            DisconnectOutcome::PeerLeft
        );
        assert_eq!(table.active_count(), 1);

        // 2 -> 1 peer: drops to pending
        assert_eq!(
            table.disconnect_peer_by_token(j1.token),
            DisconnectOutcome::PeerLeft
        );
        assert_eq!(table.active_count(), 0);
        assert_eq!(table.pending_count(), 1);

        // 1 -> 0 peers: session closed and removed
        assert_eq!(
            table.disconnect_peer_by_token(t0),
            DisconnectOutcome::SessionClosed
        );
        assert_eq!(table.total_count(), 0);
        assert_eq!(table.active_count(), 0);
        assert_eq!(table.pending_count(), 0);
    }

    #[test]
    fn rejects_invalid_max_peers_and_non_member_peer_ids() {
        let mut table = SessionTable::new(0, 128, 30, 60);
        assert_eq!(table.create(1, 0, 0), Err(SessionError::InvalidMaxPeers));
        assert_eq!(table.create(1, 1, 0), Err(SessionError::InvalidMaxPeers));
        assert_eq!(table.create(1, 33, 0), Err(SessionError::InvalidMaxPeers));

        let t0 = table.create(10, 4, 0).unwrap();
        let slab = protocol::token_session_index(t0);
        let gen = protocol::token_generation(t0);

        // Peer 2 has not joined yet -> rejected on Data, Heartbeat, and Disconnect
        assert!(matches!(
            table.learn_and_relay(slab, gen, 2, v4(2000), 1),
            LookupResult::NotFound
        ));
        assert!(!table.heartbeat(slab, gen, 2, v4(2000), 1));
        assert_eq!(
            table.disconnect_peer(slab, gen, 2),
            DisconnectOutcome::NotFound
        );
    }

    #[test]
    fn generation_prevents_aba_hijack() {
        let mut table = SessionTable::new(2, 128, 30, 60);
        let old_token = table.create(100, 4, 0).unwrap();
        let old_slab = protocol::token_session_index(old_token);
        let old_gen = protocol::token_generation(old_token);
        assert!(table.remove_by_token(old_token));

        let new_token = table.create(101, 4, 1).unwrap();
        let new_slab = protocol::token_session_index(new_token);
        let new_gen = protocol::token_generation(new_token);
        assert_eq!(old_slab, new_slab);
        assert_ne!(old_gen, new_gen);

        table.join(101, 1).unwrap();

        assert!(matches!(
            table.learn_and_relay(old_slab, old_gen, 0, v4(9999), 2),
            LookupResult::NotFound
        ));
        assert!(!table.heartbeat(old_slab, old_gen, 0, v4(9999), 2));
        assert_eq!(
            table.disconnect_peer(old_slab, old_gen, 0),
            DisconnectOutcome::NotFound
        );
        assert!(!table.remove_by_token(old_token));
        assert_eq!(table.total_count(), 1);
    }

    #[test]
    fn enforces_max_sessions_capacity() {
        let mut table = SessionTable::new(0, 3, 30, 60);
        let t0 = table.create(1, 2, 0).unwrap();
        let _t1 = table.create(2, 2, 0).unwrap();
        let _t2 = table.create(3, 2, 0).unwrap();
        assert_eq!(table.create(4, 2, 0), Err(SessionError::CapacityExceeded));

        assert!(table.remove_by_token(t0));
        assert_eq!(table.create(2, 2, 0), Err(SessionError::JoinCodeCollision));
        assert!(table.create(4, 2, 0).is_ok());
    }

    #[test]
    fn sweep_evicts_individual_peers_and_deletes_empty_sessions() {
        let mut table = SessionTable::new(0, 128, 10, 5);
        // Sessions 1..=3 stay pending (timeout=5s); session 4 has 2 peers; session 5 has 3 peers.
        for i in 0..5u64 {
            table.create(i + 1, 4, 0).unwrap();
        }
        let _j4 = table.join(4, 0).unwrap();
        let j5_1 = table.join(5, 0).unwrap();
        let j5_2 = table.join(5, 0).unwrap();
        assert_eq!(table.pending_count(), 3);
        assert_eq!(table.active_count(), 2);

        let slab5 = protocol::token_session_index(j5_1.token);
        let gen5 = protocol::token_generation(j5_1.token);

        // Keep peers 1 & 2 of session 5 alive at t=4000ms, while peer 0 of session 5 stays silent!
        assert!(table.heartbeat(slab5, gen5, j5_1.peer_id, v4(5001), 4_000));
        assert!(table.heartbeat(slab5, gen5, j5_2.peer_id, v4(5002), 4_000));

        // At t=5000ms: pending sessions (1,2,3) expire completely; active sessions (4,5) remain.
        let mut s_exp = 0;
        let mut p_exp = 0;
        for _ in 0..3 {
            let out = table.sweep_batch(2, 5_000);
            s_exp += out.sessions_expired;
            p_exp += out.peers_expired;
        }
        assert_eq!(s_exp, 3);
        assert_eq!(p_exp, 3);
        assert_eq!(table.pending_count(), 0);
        assert_eq!(table.active_count(), 2);

        // At t=11000ms:
        // - Session 4 (both peers silent since t=0) -> both peers evicted, session deleted!
        // - Session 5 -> silent peer 0 evicted, peers 1 & 2 survive (session STILL active with 2 peers!)
        let out = table.sweep_batch(10, 11_000);
        assert_eq!(out.sessions_expired, 1);
        assert_eq!(out.peers_expired, 3); // 2 from session 4 + 1 from session 5
        assert_eq!(table.active_count(), 1);
        assert_eq!(table.pending_count(), 0);
        assert_eq!(table.total_count(), 1);
        assert_eq!(table.info_by_token(j5_1.token).unwrap().peer_count, 2);

        // Keep only peer 1 of session 5 alive at t=13000ms; peer 2 goes silent.
        assert!(table.heartbeat(slab5, gen5, j5_1.peer_id, v4(5001), 13_000));

        // At t=14000ms: peer 2 evicted -> session 5 drops from active (2) to pending (1)!
        let out = table.sweep_batch(10, 14_000);
        assert_eq!(out.sessions_expired, 0);
        assert_eq!(out.peers_expired, 1);
        assert_eq!(table.active_count(), 0);
        assert_eq!(table.pending_count(), 1);
        assert_eq!(table.info_by_token(j5_1.token).unwrap().peer_count, 1);

        // At t=18000ms (5s pending_timeout since t=13000ms): last peer times out -> session deleted!
        let out = table.sweep_batch(10, 18_000);
        assert_eq!(out.sessions_expired, 1);
        assert_eq!(out.peers_expired, 1);
        assert_eq!(table.total_count(), 0);
        assert_eq!(table.active_count(), 0);
        assert_eq!(table.pending_count(), 0);
        assert!(table.info_by_token(j5_1.token).is_none());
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
        let token = table.create(77, 4, 0).unwrap();
        let wrong_worker_token = (token & !protocol::WORKER_MASK) | 2;
        assert!(!table.remove_by_token(wrong_worker_token));
        assert_eq!(table.total_count(), 1);
        assert!(table.remove_by_token(token));
        assert_eq!(table.total_count(), 0);
    }
}
