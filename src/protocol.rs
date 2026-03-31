/// Wire protocol for the UDP relay.
///
/// Every data-plane packet carries a 5-byte header:
///
/// ```text
///  Byte 0       : PacketType (1 byte)
///  Bytes 1..5   : Session Token (4 bytes, little-endian u32)
///  Bytes 5..    : Payload
/// ```
///
/// The token encodes both the owning worker and the session slab index:
///
/// ```text
///  bits [0..6)   : worker_id   (supports up to 64 cores)
///  bit  [6]      : peer_id     (0 for peer A, 1 for peer B)
///  bits [7..32)  : slab_index  (supports ~33M sessions per worker)
/// ```

/// Size of the relay header prepended to every data-plane packet.
pub const HEADER_SIZE: usize = 5;

/// Number of bits reserved for the worker ID inside a token.
const WORKER_BITS: u32 = 6;
/// Bitmask for extracting the worker ID from a token.
const WORKER_MASK: u32 = (1 << WORKER_BITS) - 1; // 0x3F

/// Bit position for the peer_id flag (1 << 6).
const PEER_BIT: u32 = 1 << WORKER_BITS;
/// Shift to extract the slab index (6 bits worker + 1 bit peer_id).
const SLAB_SHIFT: u32 = WORKER_BITS + 1;

// ---------------------------------------------------------------------------
// Packet types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    /// Normal data relay.
    Data = 0x01,
    /// Keep-alive heartbeat (no payload).
    Heartbeat = 0x02,
    /// Graceful disconnect.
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

#[derive(Debug, Clone, Copy)]
pub struct PacketHeader {
    pub packet_type: PacketType,
    pub token: u32,
}

impl PacketHeader {
    /// Worker ID encoded in the lower bits of the token.
    #[inline]
    pub fn worker_id(&self) -> u8 {
        (self.token & WORKER_MASK) as u8
    }

    /// Whether this token belongs to the joining peer (Peer B).
    #[inline]
    pub fn is_peer_b(&self) -> bool {
        (self.token & PEER_BIT) != 0
    }

    /// Session slab index encoded in the upper bits of the token.
    #[inline]
    pub fn session_index(&self) -> u32 {
        self.token >> SLAB_SHIFT
    }
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

/// Build a 32-bit token from a worker ID and a slab index.
#[inline]
pub fn make_token(worker_id: u8, is_peer_b: bool, slab_index: u32) -> u32 {
    debug_assert!((worker_id as u32) <= WORKER_MASK, "worker_id too large");
    let peer_bit = if is_peer_b { PEER_BIT } else { 0 };
    (slab_index << SLAB_SHIFT) | peer_bit | (worker_id as u32)
}

// ---------------------------------------------------------------------------
// Encode / Decode
// ---------------------------------------------------------------------------

/// Decode the 5-byte header at the front of `data`.
///
/// Returns `None` if the slice is too short or the type byte is unknown.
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
/// Panics (debug) if `buf.len() < HEADER_SIZE`.
#[cfg(test)]
#[inline]
pub fn encode(buf: &mut [u8], header: &PacketHeader) {
    debug_assert!(buf.len() >= HEADER_SIZE);
    buf[0] = header.packet_type as u8;
    let bytes = header.token.to_le_bytes();
    buf[1] = bytes[0];
    buf[2] = bytes[1];
    buf[3] = bytes[2];
    buf[4] = bytes[3];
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
            token: make_token(7, true, 12345),
        };

        let mut buf = [0u8; HEADER_SIZE];
        encode(&mut buf, &hdr);

        let decoded = decode(&buf).expect("decode failed");
        assert_eq!(decoded.packet_type, PacketType::Data);
        assert_eq!(decoded.worker_id(), 7);
        assert_eq!(decoded.is_peer_b(), true);
        assert_eq!(decoded.session_index(), 12345);
    }

    #[test]
    fn token_encoding() {
        let token_a = make_token(63, false, 0x01FF_FFFF);
        assert_eq!(token_a & WORKER_MASK, 63);
        assert_eq!((token_a & PEER_BIT) != 0, false);
        assert_eq!(token_a >> SLAB_SHIFT, 0x01FF_FFFF);

        let token_b = make_token(0, true, 5);
        assert_eq!(token_b & WORKER_MASK, 0);
        assert_eq!((token_b & PEER_BIT) != 0, true);
        assert_eq!(token_b >> SLAB_SHIFT, 5);
    }

    #[test]
    fn decode_too_short() {
        assert!(decode(&[0x01, 0x00, 0x00]).is_none());
    }

    #[test]
    fn decode_bad_type() {
        assert!(decode(&[0xFF, 0, 0, 0, 0]).is_none());
    }

    #[test]
    fn all_packet_types() {
        for (byte, expected) in [(0x01, PacketType::Data), (0x02, PacketType::Heartbeat), (0x03, PacketType::Disconnect)] {
            let mut buf = [0u8; 5];
            buf[0] = byte;
            let h = decode(&buf).unwrap();
            assert_eq!(h.packet_type, expected);
        }
    }
}
