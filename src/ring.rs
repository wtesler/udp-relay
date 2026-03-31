/// Lock-free SPSC (single-producer, single-consumer) ring buffer for
/// forwarding packets between workers.
///
/// Each worker-pair has one ring per direction (worker A → worker B and
/// worker B → worker A). The producer (sending worker) writes to `head`;
/// the consumer (receiving worker) reads from `tail`.
///
/// Cache-line padding prevents false sharing between producer and consumer.

use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicU64, Ordering};

use crossbeam_utils::CachePadded;

use crate::io::MAX_PACKET_SIZE;
use crate::session::CompactAddr;

/// Number of entries in each ring. Must be a power of two.
pub const RING_CAPACITY: usize = 4096;
const RING_MASK: u64 = (RING_CAPACITY as u64) - 1;

/// A single entry in the ring buffer.
#[repr(C)]
struct RingEntry {
    /// Source address of the packet being forwarded.
    addr: CompactAddr,
    /// Length of the payload in `data`.
    len: u16,
    /// Payload buffer.
    data: [u8; MAX_PACKET_SIZE],
}

impl Default for RingEntry {
    fn default() -> Self {
        Self {
            addr: CompactAddr::ZERO,
            len: 0,
            data: [0u8; MAX_PACKET_SIZE],
        }
    }
}

/// The ring buffer itself.
pub struct SpscRing {
    /// Ring entries (heap-allocated, fixed size), wrapped in UnsafeCell for
    /// interior mutability (producer writes while consumer reads disjoint entries).
    buf: Box<[UnsafeCell<RingEntry>]>,
    /// Write cursor (only the producer writes this).
    head: CachePadded<AtomicU64>,
    /// Read cursor (only the consumer writes this).
    tail: CachePadded<AtomicU64>,
}

// SAFETY: SpscRing is designed for exactly one producer thread and one consumer
// thread. The AtomicU64 head/tail provide the necessary synchronization.
unsafe impl Send for SpscRing {}
unsafe impl Sync for SpscRing {}

impl SpscRing {
    /// Create a new ring buffer with `RING_CAPACITY` entries.
    pub fn new() -> Self {
        let mut entries: Vec<UnsafeCell<RingEntry>> = Vec::with_capacity(RING_CAPACITY);
        for _ in 0..RING_CAPACITY {
            entries.push(UnsafeCell::new(RingEntry::default()));
        }

        Self {
            buf: entries.into_boxed_slice(),
            head: CachePadded::new(AtomicU64::new(0)),
            tail: CachePadded::new(AtomicU64::new(0)),
        }
    }

    /// Try to push a packet into the ring.
    ///
    /// Returns `false` if the ring is full (packet is dropped).
    /// Called by the **producer** (forwarding worker).
    #[inline]
    pub fn try_push(&self, addr: CompactAddr, data: &[u8]) -> bool {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);

        // Full?
        if head.wrapping_sub(tail) >= RING_CAPACITY as u64 {
            return false;
        }

        let idx = (head & RING_MASK) as usize;

        // SAFETY: We are the sole producer; no one else writes to buf[idx]
        // between our head load and store. UnsafeCell permits interior mutation.
        let entry = unsafe { &mut *self.buf[idx].get() };
        let len = data.len().min(MAX_PACKET_SIZE);
        entry.addr = addr;
        entry.len = len as u16;
        entry.data[..len].copy_from_slice(&data[..len]);

        // Publish the entry by advancing head.
        self.head.store(head.wrapping_add(1), Ordering::Release);
        true
    }

    /// Try to pop a packet from the ring.
    ///
    /// Returns `Some((addr, &[u8]))` or `None` if the ring is empty.
    /// Called by the **consumer** (owning worker).
    #[inline]
    pub fn try_pop(&self) -> Option<(CompactAddr, &[u8])> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);

        // Empty?
        if tail == head {
            return None;
        }

        let idx = (tail & RING_MASK) as usize;
        // SAFETY: We are the sole consumer; the producer only touches entries
        // at or beyond `head`, which is > tail.
        let entry = unsafe { &*self.buf[idx].get() };
        let len = entry.len as usize;

        let result = (entry.addr, &entry.data[..len]);

        // Advance tail to free this slot.
        self.tail.store(tail.wrapping_add(1), Ordering::Release);

        Some(result)
    }

    /// Number of entries currently in the ring.
    #[cfg(test)]
    #[inline]
    pub fn len(&self) -> u64 {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Relaxed);
        head.wrapping_sub(tail)
    }

    #[cfg(test)]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---------------------------------------------------------------------------
// Ring mesh: NxN ring buffers for N workers
// ---------------------------------------------------------------------------

/// A mesh of SPSC rings connecting all worker pairs.
///
/// `rings[src][dst]` is the ring from worker `src` to worker `dst`.
/// Worker `i` **pushes** into `rings[i][j]` and **pops** from `rings[j][i]`.
pub struct RingMesh {
    /// Flat array of rings, indexed as [src * worker_count + dst].
    rings: Vec<SpscRing>,
    worker_count: usize,
}

impl RingMesh {
    pub fn new(worker_count: usize) -> Self {
        let mut rings = Vec::with_capacity(worker_count * worker_count);
        for _ in 0..(worker_count * worker_count) {
            rings.push(SpscRing::new());
        }
        Self {
            rings,
            worker_count,
        }
    }

    /// Get the ring for forwarding from worker `src` to worker `dst`.
    #[inline]
    pub fn get(&self, src: usize, dst: usize) -> &SpscRing {
        &self.rings[src * self.worker_count + dst]
    }

    pub fn worker_count(&self) -> usize {
        self.worker_count
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_pop_single() {
        let ring = SpscRing::new();
        let addr = CompactAddr::ZERO;
        let data = b"hello world";

        assert!(ring.is_empty());
        assert!(ring.try_push(addr, data));
        assert_eq!(ring.len(), 1);

        let (a, d) = ring.try_pop().expect("should have one entry");
        assert_eq!(a, addr);
        assert_eq!(d, data);
        assert!(ring.is_empty());
    }

    #[test]
    fn push_pop_full() {
        let ring = SpscRing::new();
        let addr = CompactAddr::ZERO;
        let data = [42u8; 100];

        // Fill the ring
        for _ in 0..RING_CAPACITY {
            assert!(ring.try_push(addr, &data));
        }

        // Should be full now
        assert!(!ring.try_push(addr, &data));

        // Pop one and push again
        ring.try_pop().unwrap();
        assert!(ring.try_push(addr, &data));
    }

    #[test]
    fn empty_pop() {
        let ring = SpscRing::new();
        assert!(ring.try_pop().is_none());
    }

    #[test]
    fn ring_mesh_indexing() {
        let mesh = RingMesh::new(4);
        let addr = CompactAddr::ZERO;
        let data = b"test";

        // Push from worker 0 to worker 3
        assert!(mesh.get(0, 3).try_push(addr, data));

        // Pop from worker 3's perspective (reading ring from 0)
        let (_, d) = mesh.get(0, 3).try_pop().unwrap();
        assert_eq!(d, data);

        // Ring from worker 1 to worker 3 should be empty
        assert!(mesh.get(1, 3).try_pop().is_none());
    }
}
