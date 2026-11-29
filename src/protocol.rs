//! Wire protocol for the UDP relay.
//!
//! Every data-plane packet carries a 5-byte header:
//!
//! ```text
//!  Byte 0       : PacketType (1 byte)
//!  Bytes 1..5   : Session Token (4 bytes, little-endian u32)
//!  Bytes 5..    : Payload
//! ```
//!
//! The 32-bit session token encodes worker routing, peer slot (`0..32`),
//! session slab index, and a 5-bit anti-ABA generation tag:
//!
//! ```text
//!  bits [0..6)   : worker_id   (6 bits  — up to 64 workers; read by cBPF)
//!  bits [6..11)  : peer_id     (5 bits  — up to 32 peers per session: 0..31)
//!  bits [11..27) : slab_index  (16 bits — up to 65,536 sessions per worker)
//!  bits [27..32) : generation  (5 bits  — 32-cycle anti-ABA tag)
//! ```

/// Size of the relay header prepended to every data-plane packet.
pub const HEADER_SIZE: usize = 5;

/// Number of bits reserved for the worker ID inside a token.
pub const WORKER_BITS: u32 = 6;
/// Maximum number of workers supported by the token encoding.
pub const MAX_WORKERS: usize = 1 << WORKER_BITS; // 64
/// Bitmask for extracting the worker ID from a token.
pub const WORKER_MASK: u32 = (1 << WORKER_BITS) - 1; // 0x3F

/// Bit offset of the peer ID field.
pub const PEER_SHIFT: u32 = WORKER_BITS; // 6
/// Number of bits reserved for the peer ID inside a token.
pub const PEER_BITS: u32 = 5;
/// Minimum peers permitted when configuring a session's `max_peers`.
pub const MIN_PEERS_PER_SESSION: usize = 2;
/// Maximum number of concurrent peers in a single session (`0..32`).
pub const MAX_PEERS_PER_SESSION: usize = 1 << PEER_BITS; // 32
/// Bitmask for the unshifted peer ID.
pub const PEER_MASK: u32 = (1 << PEER_BITS) - 1; // 0x1F

/// Bit offset of the slab index field.
pub const SLAB_SHIFT: u32 = PEER_SHIFT + PEER_BITS; // 11
/// Number of bits reserved for the slab index.
pub const SLAB_BITS: u32 = 16;
/// Maximum number of concurrent sessions per worker supported by the token format.
pub const MAX_SESSIONS_PER_WORKER: usize = 1 << SLAB_BITS; // 65,536
/// Bitmask for the unshifted slab index.
pub const SLAB_MASK: u32 = (1 << SLAB_BITS) - 1; // 0xFFFF

/// Bit offset of the 5-bit generation tag.
pub const GEN_SHIFT: u32 = SLAB_SHIFT + SLAB_BITS; // 27
/// Number of bits reserved for the generation tag.
pub const GEN_BITS: u32 = 5;
/// Bitmask for the unshifted generation tag (`0..32`).
pub const GEN_MASK: u8 = ((1u32 << GEN_BITS) - 1) as u8; // 0x1F

// ---------------------------------------------------------------------------
// Packet types
// ---------------------------------------------------------------------------

/// Data-plane packet discriminator (wire byte 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    /// Normal data relay: strips the 5-byte header and fans out payload to all other peers.
    Data = 0x01,
    /// Keep-alive heartbeat: learns NAT address and refreshes timeout without relaying.
    Heartbeat = 0x02,
    /// Graceful peer disconnect: removes the sending peer (and closes the session if empty).
    Disconnect = 0x03,
}

impl PacketType {
    #[inline]
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::Data),
            0x02 => Some(Self::Heartbeat),
            0x03 => Some(Self::Disconnect),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Decoded header
// ---------------------------------------------------------------------------

/// Decoded 5-byte relay packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader {
    pub packet_type: PacketType,
    pub token: u32,
}

impl PacketHeader {
    /// Worker ID encoded in bits `[0..6)` of the token.
    #[inline]
    pub fn worker_id(&self) -> u8 {
        token_worker_id(self.token)
    }

    /// Peer ID (`0..32`) encoded in bits `[6..11)` of the token.
    #[inline]
    pub fn peer_id(&self) -> u8 {
        token_peer_id(self.token)
    }

    /// Session slab index encoded in bits `[11..27)` of the token.
    #[inline]
    pub fn session_index(&self) -> usize {
        token_session_index(self.token)
    }

    /// Generation tag (`0..32`) encoded in bits `[27..32)` of the token.
    #[inline]
    pub fn generation(&self) -> u8 {
        token_generation(self.token)
    }
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

/// Build a 32-bit session token from worker ID, peer ID (`0..32`), slab index,
/// and 5-bit generation tag (`0..32`).
#[inline]
pub fn make_token(worker_id: u8, peer_id: u8, slab_index: u32, generation: u8) -> u32 {
    debug_assert!((worker_id as u32) <= WORKER_MASK, "worker_id out of range");
    debug_assert!((peer_id as u32) <= PEER_MASK, "peer_id out of range");
    debug_assert!(slab_index <= SLAB_MASK, "slab_index out of range");
    (((generation & GEN_MASK) as u32) << GEN_SHIFT)
        | ((slab_index & SLAB_MASK) << SLAB_SHIFT)
        | (((peer_id as u32) & PEER_MASK) << PEER_SHIFT)
        | ((worker_id as u32) & WORKER_MASK)
}

/// Extract the owning worker ID (`0..64`) from a token.
#[inline]
pub const fn token_worker_id(token: u32) -> u8 {
    (token & WORKER_MASK) as u8
}

/// Extract the peer slot ID (`0..32`) from a token.
#[inline]
pub const fn token_peer_id(token: u32) -> u8 {
    ((token >> PEER_SHIFT) & PEER_MASK) as u8
}

/// Extract the slab index (`0..65536`) from a token.
#[inline]
pub const fn token_session_index(token: u32) -> usize {
    ((token >> SLAB_SHIFT) & SLAB_MASK) as usize
}

/// Extract the 5-bit generation tag (`0..32`) from a token.
#[inline]
pub const fn token_generation(token: u32) -> u8 {
    ((token >> GEN_SHIFT) as u8) & GEN_MASK
}

/// Parse a hex-encoded token string (with optional `0x`/`0X` prefix).
pub fn parse_token(s: &str) -> Option<u32> {
    let trimmed = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if trimmed.is_empty() || trimmed.len() > 8 {
        return None;
    }
    u32::from_str_radix(trimmed, 16).ok()
}

/// Format a token as a zero-padded lowercase hex string (`0x........`).
#[inline]
pub fn format_token(token: u32) -> String {
    format!("{token:#010x}")
}

// ---------------------------------------------------------------------------
// Join code helpers (O(1) worker routing + 58 random bits)
// ---------------------------------------------------------------------------

/// Build a 64-bit join code with 58 random bits in `[6..64)` and `worker_id` in `[0..6)`.
///
/// Encoding the owning worker ID directly into the join code allows the control
/// plane to route `POST /sessions/<join_code>/join` in O(1) to the exact worker
/// without broadcasting or storing per-session state on the control plane.
#[inline]
pub fn make_join_code(worker_id: u8, random_u64: u64) -> u64 {
    debug_assert!((worker_id as u32) <= WORKER_MASK, "worker_id out of range");
    let upper = random_u64 & !(WORKER_MASK as u64);
    let upper = if upper == 0 { 1u64 << WORKER_BITS } else { upper };
    upper | ((worker_id as u64) & (WORKER_MASK as u64))
}

/// Extract the owning worker ID from a join code.
#[inline]
pub const fn join_code_worker_id(join_code: u64) -> u8 {
    (join_code & (WORKER_MASK as u64)) as u8
}

/// Format a join code as a 16-character lowercase hex string.
#[inline]
pub fn format_join_code(join_code: u64) -> String {
    format!("{join_code:016x}")
}

/// Parse a hex-encoded join code string (1..=16 hex digits, optional `0x` prefix).
pub fn parse_join_code(s: &str) -> Option<u64> {
    let trimmed = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if trimmed.is_empty() || trimmed.len() > 16 {
        return None;
    }
    u64::from_str_radix(trimmed, 16).ok()
}

// ---------------------------------------------------------------------------
// Encode / Decode
// ---------------------------------------------------------------------------

/// Decode the 5-byte header at the front of `data`.
///
/// Returns `None` if the slice is shorter than [`HEADER_SIZE`] or the packet
/// type byte is unknown.
#[inline]
pub fn decode(data: &[u8]) -> Option<PacketHeader> {
    if data.len() < HEADER_SIZE {
        return None;
    }
    let packet_type = PacketType::from_byte(data[0])?;
    let token = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
    Some(PacketHeader { packet_type, token })
}

/// Write the 5-byte header into the start of `buf`.
///
/// # Panics
///
/// Panics if `buf.len() < HEADER_SIZE`.
#[inline]
pub fn encode(buf: &mut [u8], header: &PacketHeader) {
    assert!(buf.len() >= HEADER_SIZE, "buffer too small for relay header");
    buf[0] = header.packet_type as u8;
    buf[1..5].copy_from_slice(&header.token.to_le_bytes());
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_header() {
        let hdr = PacketHeader {
            packet_type: PacketType::Data,
            token: make_token(7, 29, 12_345, 0x1B),
        };

        let mut buf = [0u8; HEADER_SIZE];
        encode(&mut buf, &hdr);

        let decoded = decode(&buf).expect("decode failed");
        assert_eq!(decoded, hdr);
        assert_eq!(decoded.packet_type, PacketType::Data);
        assert_eq!(decoded.worker_id(), 7);
        assert_eq!(decoded.peer_id(), 29);
        assert_eq!(decoded.session_index(), 12_345);
        assert_eq!(decoded.generation(), 0x1B);
    }

    #[test]
    fn token_boundary_values() {
        let max_slab = SLAB_MASK;
        let token_max = make_token(63, 31, max_slab, GEN_MASK);
        assert_eq!(token_worker_id(token_max), 63);
        assert_eq!(token_peer_id(token_max), 31);
        assert_eq!(token_session_index(token_max), max_slab as usize);
        assert_eq!(token_generation(token_max), GEN_MASK);

        let token_min = make_token(0, 0, 0, 0);
        assert_eq!(token_worker_id(token_min), 0);
        assert_eq!(token_peer_id(token_min), 0);
        assert_eq!(token_session_index(token_min), 0);
        assert_eq!(token_generation(token_min), 0);
    }

    #[test]
    fn token_format_and_parse() {
        let t = make_token(3, 15, 42, 0x1E);
        let s = format_token(t);
        assert!(s.starts_with("0x"));
        assert_eq!(s.len(), 10);
        assert_eq!(parse_token(&s), Some(t));
        assert_eq!(parse_token(&s[2..]), Some(t));
        assert_eq!(parse_token(&format!("0X{}", &s[2..].to_uppercase())), Some(t));
        assert_eq!(parse_token(""), None);
        assert_eq!(parse_token("0x"), None);
        assert_eq!(parse_token("0x123456789"), None);
        assert_eq!(parse_token("zzzz"), None);
    }

    #[test]
    fn join_code_roundtrip() {
        let jc = make_join_code(17, 0xDEAD_BEEF_CAFE_BABE);
        assert_eq!(join_code_worker_id(jc), 17);
        let s = format_join_code(jc);
        assert_eq!(s.len(), 16);
        assert_eq!(parse_join_code(&s), Some(jc));

        let jc_zero = make_join_code(5, 0);
        assert_eq!(join_code_worker_id(jc_zero), 5);
        assert_ne!(jc_zero >> WORKER_BITS, 0);

        assert_eq!(parse_join_code(""), None);
        assert_eq!(parse_join_code("0x"), None);
        assert_eq!(parse_join_code("nothex"), None);
    }

    #[test]
    fn decode_too_short() {
        assert!(decode(&[]).is_none());
        assert!(decode(&[0x01, 0x00, 0x00, 0x00]).is_none());
    }

    #[test]
    fn decode_bad_type() {
        assert!(decode(&[0x00, 0, 0, 0, 0]).is_none());
        assert!(decode(&[0x04, 0, 0, 0, 0]).is_none());
        assert!(decode(&[0xFF, 0, 0, 0, 0]).is_none());
    }

    #[test]
    fn all_packet_types() {
        for (byte, expected) in [
            (0x01, PacketType::Data),
            (0x02, PacketType::Heartbeat),
            (0x03, PacketType::Disconnect),
        ] {
            let mut buf = [0u8; 5];
            buf[0] = byte;
            let h = decode(&buf).unwrap();
            assert_eq!(h.packet_type, expected);
        }
    }
}
