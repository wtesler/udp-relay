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
//! The 32-bit session token encodes routing, peer identity, slab index, and an
//! 8-bit generation tag for ABA / stale-packet protection:
//!
//! ```text
//!  bits [0..6)   : worker_id   (6 bits  — up to 64 workers)
//!  bit  [6]      : peer_id     (1 bit   — 0 for peer A, 1 for peer B)
//!  bits [7..24)  : slab_index  (17 bits — up to 131,072 sessions per worker)
//!  bits [24..32) : generation  (8 bits  — random/monotonic anti-ABA tag)
//! ```

/// Size of the relay header prepended to every data-plane packet.
pub const HEADER_SIZE: usize = 5;

/// Number of bits reserved for the worker ID inside a token.
pub const WORKER_BITS: u32 = 6;
/// Maximum number of workers supported by the token encoding.
pub const MAX_WORKERS: usize = 1 << WORKER_BITS; // 64
/// Bitmask for extracting the worker ID from a token.
pub const WORKER_MASK: u32 = (1 << WORKER_BITS) - 1; // 0x3F

/// Bit position for the peer_id flag (`1 << 6`).
pub const PEER_BIT: u32 = 1 << WORKER_BITS;

/// Bit offset of the slab index field.
pub const SLAB_SHIFT: u32 = WORKER_BITS + 1; // 7
/// Number of bits reserved for the slab index.
pub const SLAB_BITS: u32 = 17;
/// Maximum number of concurrent sessions per worker supported by the token format.
pub const MAX_SESSIONS_PER_WORKER: usize = 1 << SLAB_BITS; // 131,072
/// Bitmask for the unshifted slab index.
pub const SLAB_MASK: u32 = (1 << SLAB_BITS) - 1; // 0x1FFFF

/// Bit offset of the 8-bit generation tag.
pub const GEN_SHIFT: u32 = SLAB_SHIFT + SLAB_BITS; // 24

// ---------------------------------------------------------------------------
// Packet types
// ---------------------------------------------------------------------------

/// Data-plane packet discriminator (wire byte 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    /// Normal data relay: strips the 5-byte header and forwards payload to peer.
    Data = 0x01,
    /// Keep-alive heartbeat: learns NAT address and refreshes timeout without relaying.
    Heartbeat = 0x02,
    /// Graceful disconnect: terminates the session on its owning worker.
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

    /// Whether this token belongs to the joining peer (Peer B).
    #[inline]
    pub fn is_peer_b(&self) -> bool {
        token_is_peer_b(self.token)
    }

    /// Session slab index encoded in bits `[7..24)` of the token.
    #[inline]
    pub fn session_index(&self) -> usize {
        token_session_index(self.token)
    }

    /// Generation tag encoded in bits `[24..32)` of the token.
    #[inline]
    pub fn generation(&self) -> u8 {
        token_generation(self.token)
    }
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

/// Build a 32-bit session token from worker ID, peer flag, slab index, and generation tag.
#[inline]
pub fn make_token(worker_id: u8, is_peer_b: bool, slab_index: u32, generation: u8) -> u32 {
    debug_assert!((worker_id as u32) <= WORKER_MASK, "worker_id out of range");
    debug_assert!(slab_index <= SLAB_MASK, "slab_index out of range");
    let peer_bit = if is_peer_b { PEER_BIT } else { 0 };
    ((generation as u32) << GEN_SHIFT)
        | ((slab_index & SLAB_MASK) << SLAB_SHIFT)
        | peer_bit
        | ((worker_id as u32) & WORKER_MASK)
}

/// Extract the owning worker ID from a token.
#[inline]
pub const fn token_worker_id(token: u32) -> u8 {
    (token & WORKER_MASK) as u8
}

/// Return `true` if `token` belongs to Peer B (the joining peer).
#[inline]
pub const fn token_is_peer_b(token: u32) -> bool {
    (token & PEER_BIT) != 0
}

/// Extract the slab index from a token.
#[inline]
pub const fn token_session_index(token: u32) -> usize {
    ((token >> SLAB_SHIFT) & SLAB_MASK) as usize
}

/// Extract the 8-bit generation tag from a token.
#[inline]
pub const fn token_generation(token: u32) -> u8 {
    (token >> GEN_SHIFT) as u8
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
    // Avoid zero upper bits so join codes always look substantial.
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
            token: make_token(7, true, 12_345, 0xAB),
        };

        let mut buf = [0u8; HEADER_SIZE];
        encode(&mut buf, &hdr);

        let decoded = decode(&buf).expect("decode failed");
        assert_eq!(decoded, hdr);
        assert_eq!(decoded.packet_type, PacketType::Data);
        assert_eq!(decoded.worker_id(), 7);
        assert!(decoded.is_peer_b());
        assert_eq!(decoded.session_index(), 12_345);
        assert_eq!(decoded.generation(), 0xAB);
    }

    #[test]
    fn token_boundary_values() {
        let max_slab = SLAB_MASK;
        let token_a = make_token(63, false, max_slab, 0xFF);
        assert_eq!(token_worker_id(token_a), 63);
        assert!(!token_is_peer_b(token_a));
        assert_eq!(token_session_index(token_a), max_slab as usize);
        assert_eq!(token_generation(token_a), 0xFF);

        let token_b = make_token(0, true, 0, 0);
        assert_eq!(token_worker_id(token_b), 0);
        assert!(token_is_peer_b(token_b));
        assert_eq!(token_session_index(token_b), 0);
        assert_eq!(token_generation(token_b), 0);
    }

    #[test]
    fn token_format_and_parse() {
        let t = make_token(3, true, 42, 0x5E);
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

        // Zero random input still produces non-zero upper bits and preserves worker_id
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
