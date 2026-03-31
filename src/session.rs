/// Session management: FxHashMap (join_code → slab index) + Slab<Session>.
///
/// Each worker owns exactly one `SessionTable`. No cross-thread access.
/// All operations are O(1) amortised.
/// NAT traversal is handled dynamically by learning addresses from data datagram headers.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use rustc_hash::FxHashMap;
use slab::Slab;

use crate::protocol;

// ---------------------------------------------------------------------------
// Compact IPv4 address (6 bytes)
// ---------------------------------------------------------------------------

/// A tightly packed IPv4 address + port suitable for use as a hash-map key.
///
/// `std::net::SocketAddr` is 28 bytes (to accommodate IPv6). For an IPv4-only
/// relay this wastes cache space. `CompactAddr` is just 6 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CompactAddr {
    pub(crate) ip: [u8; 4],
    pub(crate) port: u16,
}

impl CompactAddr {
    #[cfg(test)]
    #[inline]
    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => Self {
                ip: v4.ip().octets(),
                port: v4.port(),
            },
            SocketAddr::V6(v6) => {
                // Try to extract mapped IPv4
                if let Some(v4) = v6.ip().to_ipv4_mapped() {
                    Self {
                        ip: v4.octets(),
                        port: v6.port(),
                    }
                } else {
                    // Fallback – hash the last 4 bytes of the IPv6 addr; not ideal
                    let octets = v6.ip().octets();
                    Self {
                        ip: [octets[12], octets[13], octets[14], octets[15]],
                        port: v6.port(),
                    }
                }
            }
        }
    }

    #[inline]
    pub fn to_socket_addr(self) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(self.ip[0], self.ip[1], self.ip[2], self.ip[3]),
            self.port,
        ))
    }

    pub const ZERO: Self = Self {
        ip: [0; 4],
        port: 0,
    };
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Only the creator has connected; awaiting the joiner.
    WaitingForJoiner,
    /// Both peers are connected; data is being relayed.
    Active,
}

/// A single relay session between two peers.
#[derive(Debug, Clone)]
pub struct Session {
    pub peer_a: CompactAddr,
    pub peer_b: CompactAddr,
    pub _token: u32,
    pub join_code: u32,
    pub state: SessionState,
    /// Seconds elapsed since the server-start epoch at last activity.
    pub last_activity: u32,
}

// ---------------------------------------------------------------------------
// Session Table
// ---------------------------------------------------------------------------

pub struct SessionTable {
    worker_id: u8,
    /// Maps join code → slab key for pending sessions.
    join_map: FxHashMap<u32, usize>,
    /// Pool of sessions; indices are stable across insert/remove.
    sessions: Slab<Session>,
    /// Sweep cursor – where the next timeout scan starts.
    sweep_cursor: usize,
    /// Main-loop iteration counter for scheduling sweeps.
    iteration: u64,
    /// Seconds before an active session is reaped.
    active_timeout: u32,
    /// Seconds before a pending session is reaped.
    pending_timeout: u32,
}

/// Outcome of a session lookup.
pub enum LookupResult {
    /// We found the session and here is the peer's address to relay to.
    Relay {
        peer_addr: CompactAddr,
        slab_key: usize,
    },
    /// The session exists but is still waiting for the second peer.
    Pending,
    /// No session found for this address.
    NotFound,
}

impl SessionTable {
    pub fn new(worker_id: u8, capacity: usize, active_timeout: u32, pending_timeout: u32) -> Self {
        Self {
            worker_id,
            join_map: FxHashMap::with_capacity_and_hasher(capacity / 4, Default::default()),
            sessions: Slab::with_capacity(capacity),
            sweep_cursor: 0,
            iteration: 0,
            active_timeout,
            pending_timeout,
        }
    }

    // ----- Create / Join / Remove -----

    /// Create a new pending session. Returns `(token, join_code)`.
    pub fn create(&mut self, join_code: u32, now: u32) -> u32 {
        let entry = self.sessions.vacant_entry();
        let slab_key = entry.key();
        let token = protocol::make_token(self.worker_id, false, slab_key as u32);

        entry.insert(Session {
            peer_a: CompactAddr::ZERO,
            peer_b: CompactAddr::ZERO,
            _token: token,
            join_code,
            state: SessionState::WaitingForJoiner,
            last_activity: now,
        });

        self.join_map.insert(join_code, slab_key);

        token
    }

    /// Join a pending session by join code. Returns `Ok(token)` or `Err(reason)`.
    pub fn join(&mut self, join_code: u32, now: u32) -> Result<u32, &'static str> {
        let slab_key = *self.join_map.get(&join_code).ok_or("join code not found")?;

        let session = self
            .sessions
            .get_mut(slab_key)
            .ok_or("session slab entry missing")?;

        if session.state != SessionState::WaitingForJoiner {
            return Err("session already active");
        }

        // Generate peer B's token
        let token_b = protocol::make_token(self.worker_id, true, slab_key as u32);

        session.peer_b = CompactAddr::ZERO;
        session.state = SessionState::Active;
        session.last_activity = now;

        self.join_map.remove(&join_code);

        Ok(token_b)
    }

    /// Lookup session by index, dynamically learn its source address, and return where to route it
    #[inline]
    pub fn learn_and_relay(&mut self, slab_key: usize, is_peer_b: bool, sender: CompactAddr, now: u32) -> LookupResult {
        let session = match self.sessions.get_mut(slab_key) {
            Some(s) => s,
            None => return LookupResult::NotFound,
        };

        match session.state {
            SessionState::WaitingForJoiner => LookupResult::Pending,
            SessionState::Active => {
                session.last_activity = now;
                
                let peer_addr = if is_peer_b {
                    // Update B's address if it changed (NAT learning)
                    if session.peer_b != sender {
                        session.peer_b = sender;
                    }
                    session.peer_a
                } else {
                    // Update A's address if it changed (NAT learning)
                    if session.peer_a != sender {
                        session.peer_a = sender;
                    }
                    session.peer_b
                };
                
                LookupResult::Relay {
                    peer_addr,
                    slab_key,
                }
            }
        }
    }

    /// Touch a session's last-activity timestamp.
    #[inline]
    pub fn touch(&mut self, slab_key: usize, now: u32) {
        if let Some(session) = self.sessions.get_mut(slab_key) {
            session.last_activity = now;
        }
    }

    /// Remove a session by slab key.
    pub fn remove(&mut self, slab_key: usize) {
        if let Some(session) = self.sessions.try_remove(slab_key) {
            if session.state == SessionState::WaitingForJoiner {
                self.join_map.remove(&session.join_code);
            }
        }
    }

    /// Remove a session by token.
    pub fn remove_by_token(&mut self, token: u32) {
        let slab_key = (token >> 7) as usize;
        self.remove(slab_key);
    }

    // ----- Timeout sweep -----

    /// Amortised sweep: check a small batch of sessions for expiry.
    /// Call this every N main-loop iterations.
    ///
    /// Returns the number of sessions reaped.
    pub fn maybe_sweep(&mut self, force: bool, now: u32) -> u32 {
        self.iteration += 1;
        if !force && self.iteration % 1024 != 0 {
            return 0;
        }

        let scan_count = 64.min(self.sessions.len());
        let mut reaped = 0u32;
        let mut keys_to_remove = [0usize; 64];
        let mut remove_count = 0usize;

        // Iterate a window of the slab starting from sweep_cursor.
        let mut scanned = 0;
        let start = self.sweep_cursor;

        for (key, session) in self.sessions.iter().skip(start) {
            if scanned >= scan_count {
                self.sweep_cursor = key + 1;
                break;
            }
            scanned += 1;

            let timeout = match session.state {
                SessionState::Active => self.active_timeout,
                SessionState::WaitingForJoiner => self.pending_timeout,
            };

            let elapsed = now.wrapping_sub(session.last_activity);
            if elapsed >= timeout {
                if remove_count < keys_to_remove.len() {
                    keys_to_remove[remove_count] = key;
                    remove_count += 1;
                }
            }
        }

        // If we didn't scan anything from `start`, wrap around.
        if scanned == 0 {
            self.sweep_cursor = 0;
        }

        for i in 0..remove_count {
            self.remove(keys_to_remove[i]);
            reaped += 1;
        }

        reaped
    }

    // ----- Accessors -----

    #[cfg(test)]
    pub fn pending_count(&self) -> usize {
        self.join_map.len()
    }

    #[cfg(test)]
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

    fn addr(port: u16) -> CompactAddr {
        CompactAddr {
            ip: [127, 0, 0, 1],
            port,
        }
    }

    #[test]
    fn create_and_join() {
        let mut table = SessionTable::new(0, 128, 30, 60);
        let token_a = table.create(42, 0);
        assert_eq!(table.total_count(), 1);
        assert_eq!(table.pending_count(), 1);

        let slab_index = (token_a >> 7) as usize;

        // Lookup before join → Pending
        match table.learn_and_relay(slab_index, false, addr(1000), 1) {
            LookupResult::Pending => {}
            _ => panic!("expected Pending"),
        }

        // Join
        let token_b = table.join(42, 0).expect("join failed");
        assert_eq!(token_a & 0x3F, token_b & 0x3F); // Same worker
        assert_ne!(token_a & 0x40, token_b & 0x40); // Different peer bit
        assert_ne!(token_a, token_b);
        assert_eq!(table.pending_count(), 0);

        // Lookup from peer_a → relay to peer_b
        match table.learn_and_relay((token_a >> 7) as usize, false, addr(1001), 2) {
            LookupResult::Relay { peer_addr, .. } => {
                assert_eq!(peer_addr, CompactAddr::ZERO);
            }
            _ => panic!("expected Relay"),
        }

        // Lookup from peer_b → relay to peer_a (which should've learned 1001)
        match table.learn_and_relay((token_b >> 7) as usize, true, addr(2001), 3) {
            LookupResult::Relay { peer_addr, .. } => {
                assert_eq!(peer_addr, addr(1001));
            }
            _ => panic!("expected Relay"),
        }
    }

    #[test]
    fn remove_session() {
        let mut table = SessionTable::new(1, 128, 30, 60);
        let token_a = table.create(99, 0);
        table.join(99, 0).unwrap();
        assert_eq!(table.total_count(), 1);

        table.remove_by_token(token_a);
        assert_eq!(table.total_count(), 0);

        match table.learn_and_relay((token_a >> 7) as usize, false, addr(1000), 1) {
            LookupResult::NotFound => {}
            _ => panic!("expected NotFound after remove"),
        }
    }

    #[test]
    fn join_nonexistent() {
        let mut table = SessionTable::new(0, 128, 30, 60);
        assert!(table.join(999, 0).is_err());
    }

    #[test]
    fn compact_addr_roundtrip() {
        let sa: SocketAddr = "192.168.1.42:12345".parse().unwrap();
        let ca = CompactAddr::from_socket_addr(sa);
        let back = ca.to_socket_addr();
        assert_eq!(sa, back);
    }
}
