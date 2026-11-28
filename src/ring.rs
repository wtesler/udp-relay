//! Lock-free, wait-free SPSC (Single-Producer, Single-Consumer) ring buffer
//! for forwarding packets between workers.
//!
//! Each directed worker pair `(src -> dst, src != dst)` owns a dedicated
//! [`SpscProducer`] / [`SpscConsumer`] channel backed by a fixed-size ring.
//!
//! # Soundness & Performance
//!
//! - **Compile-time SPSC enforcement**: [`SpscProducer`] and [`SpscConsumer`] are
//!   `Send` + `!Sync` and require `&mut self`, preventing accidental MPSC/MPMC use.
//! - **Zero-copy safe consumption**: [`SpscConsumer::try_pop_with`] invokes a
//!   closure on the slot's `&[u8]` slice and only publishes the updated `tail`
//!   (with `Ordering::Release`) *after* the closure finishes, eliminating any
//!   possibility of the producer overwriting an in-use slot.
//! - **Cached remote cursors**: Producer caches `tail` and consumer caches `head`
//!   locally, avoiding cross-core atomic cache-line reads on the common path.
//! - **No wasted diagonal rings**: [`build_ring_mesh`] allocates only `N * (N - 1)`
//!   off-diagonal rings (0 rings when `N == 1`).

use std::cell::{Cell, UnsafeCell};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crossbeam_utils::CachePadded;

use crate::io::MAX_PACKET_SIZE;
use crate::session::PeerAddr;

/// Default number of entries in each SPSC ring. Must be a power of two.
pub const RING_CAPACITY: usize = 4096;

/// A single slot in the ring buffer.
#[repr(C)]
struct RingEntry {
    addr: PeerAddr,
    len: u16,
    data: [u8; MAX_PACKET_SIZE],
}

impl Default for RingEntry {
    fn default() -> Self {
        Self {
            addr: PeerAddr::None,
            len: 0,
            data: [0u8; MAX_PACKET_SIZE],
        }
    }
}

struct SpscRingInner {
    buf: Box<[UnsafeCell<RingEntry>]>,
    capacity: u64,
    mask: u64,
    /// Write cursor (only the producer stores to this).
    head: CachePadded<AtomicU64>,
    /// Read cursor (only the consumer stores to this).
    tail: CachePadded<AtomicU64>,
}

// SAFETY: Access to `buf` is strictly partitioned by `head` and `tail` between
// the unique `SpscProducer` and unique `SpscConsumer`, synchronized via
// Release/Acquire atomic operations on `head` and `tail`.
unsafe impl Send for SpscRingInner {}
unsafe impl Sync for SpscRingInner {}

/// Sending half of an SPSC packet ring. `Send`, `!Sync`.
pub struct SpscProducer {
    inner: Arc<SpscRingInner>,
    local_head: u64,
    cached_tail: u64,
    _not_sync: PhantomData<Cell<()>>,
}

// SAFETY: Owned by a single producer thread at a time.
unsafe impl Send for SpscProducer {}

/// Receiving half of an SPSC packet ring. `Send`, `!Sync`.
pub struct SpscConsumer {
    inner: Arc<SpscRingInner>,
    local_tail: u64,
    cached_head: u64,
    _not_sync: PhantomData<Cell<()>>,
}

// SAFETY: Owned by a single consumer thread at a time.
unsafe impl Send for SpscConsumer {}

/// Create a new SPSC ring pair with the default [`RING_CAPACITY`].
pub fn spsc_channel() -> (SpscProducer, SpscConsumer) {
    spsc_channel_with_capacity(RING_CAPACITY)
}

/// Create a new SPSC ring pair with a custom power-of-two capacity.
///
/// # Panics
///
/// Panics if `capacity == 0` or `capacity` is not a power of two.
pub fn spsc_channel_with_capacity(capacity: usize) -> (SpscProducer, SpscConsumer) {
    assert!(
        capacity > 0 && capacity.is_power_of_two(),
        "ring capacity must be a non-zero power of two, got {capacity}"
    );

    let mut entries = Vec::with_capacity(capacity);
    for _ in 0..capacity {
        entries.push(UnsafeCell::new(RingEntry::default()));
    }

    let inner = Arc::new(SpscRingInner {
        buf: entries.into_boxed_slice(),
        capacity: capacity as u64,
        mask: (capacity as u64) - 1,
        head: CachePadded::new(AtomicU64::new(0)),
        tail: CachePadded::new(AtomicU64::new(0)),
    });

    let producer = SpscProducer {
        inner: Arc::clone(&inner),
        local_head: 0,
        cached_tail: 0,
        _not_sync: PhantomData,
    };

    let consumer = SpscConsumer {
        inner,
        local_tail: 0,
        cached_head: 0,
        _not_sync: PhantomData,
    };

    (producer, consumer)
}

impl SpscProducer {
    /// Try to enqueue a packet. Returns `false` if the ring is full or if
    /// `data.len() > MAX_PACKET_SIZE`.
    #[inline]
    pub fn try_push(&mut self, addr: PeerAddr, data: &[u8]) -> bool {
        if data.len() > MAX_PACKET_SIZE {
            return false;
        }

        // Fast path: check cached consumer tail before hitting shared cache line.
        if self.local_head.wrapping_sub(self.cached_tail) >= self.inner.capacity {
            self.cached_tail = self.inner.tail.load(Ordering::Acquire);
            if self.local_head.wrapping_sub(self.cached_tail) >= self.inner.capacity {
                return false;
            }
        }

        let idx = (self.local_head & self.inner.mask) as usize;
        // SAFETY: We are the sole producer, and `local_head - tail < capacity`
        // guarantees the consumer is not accessing `buf[idx]`.
        let entry = unsafe { &mut *self.inner.buf[idx].get() };
        entry.addr = addr;
        entry.len = data.len() as u16;
        entry.data[..data.len()].copy_from_slice(data);

        let next_head = self.local_head.wrapping_add(1);
        self.local_head = next_head;
        self.inner.head.store(next_head, Ordering::Release);
        true
    }
}

/// Ensures `tail` is published after the consumer closure finishes (even if it unwinds).
struct TailReleaseGuard<'a> {
    tail_atomic: &'a AtomicU64,
    next_tail: u64,
}

impl Drop for TailReleaseGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.tail_atomic.store(self.next_tail, Ordering::Release);
    }
}

impl SpscConsumer {
    /// Try to consume the next packet, passing `(addr, payload)` to `f`.
    ///
    /// The slot is only released back to the producer *after* `f` returns,
    /// guaranteeing zero data races with zero extra copies.
    #[inline]
    pub fn try_pop_with<F, R>(&mut self, f: F) -> Option<R>
    where
        F: FnOnce(PeerAddr, &[u8]) -> R,
    {
        if self.local_tail == self.cached_head {
            self.cached_head = self.inner.head.load(Ordering::Acquire);
            if self.local_tail == self.cached_head {
                return None;
            }
        }

        let idx = (self.local_tail & self.inner.mask) as usize;
        let next_tail = self.local_tail.wrapping_add(1);
        self.local_tail = next_tail;

        // Guard is declared BEFORE the borrow of `entry` so Rust drops the
        // reference before publishing `next_tail` in `TailReleaseGuard::drop`.
        let _guard = TailReleaseGuard {
            tail_atomic: &self.inner.tail,
            next_tail,
        };

        // SAFETY: `local_tail != head` (with Acquire load) guarantees the
        // producer has finished writing `buf[idx]` and will not overwrite it
        // until `_guard` publishes `next_tail`.
        let entry = unsafe { &*self.inner.buf[idx].get() };
        let len = entry.len as usize;
        Some(f(entry.addr, &entry.data[..len]))
    }

    /// Returns `true` if there are currently no unread packets in the ring.
    ///
    /// Loads the atomic head with `Ordering::Acquire` so callers can safely
    /// use this in a sleep/wakeup check.
    #[inline]
    pub fn is_empty(&self) -> bool {
        if self.local_tail != self.cached_head {
            return false;
        }
        self.inner.head.load(Ordering::Acquire) == self.local_tail
    }

    /// Approximate number of unread entries currently in the ring.
    #[inline]
    pub fn len(&self) -> u64 {
        let head = self.inner.head.load(Ordering::Acquire);
        head.wrapping_sub(self.local_tail)
    }
}

// ---------------------------------------------------------------------------
// Per-worker ring mesh endpoints
// ---------------------------------------------------------------------------

/// All cross-worker SPSC ring endpoints owned by a single worker thread.
pub struct WorkerRings {
    /// Outgoing producers indexed by `dst_worker_id`. `outgoing[self_id]` is `None`.
    pub outgoing: Vec<Option<SpscProducer>>,
    /// Incoming consumers from all other workers (`N - 1` entries, or empty when
    /// kernel BPF steering is active / single-worker mode).
    pub incoming: Vec<SpscConsumer>,
    worker_count: usize,
}

impl WorkerRings {
    /// Create an empty ring bundle (0 bytes of ring buffers) for single-worker
    /// mode or when `SO_ATTACH_REUSEPORT_CBPF` steers packets directly in the kernel.
    pub fn empty(worker_count: usize) -> Self {
        Self {
            outgoing: Vec::new(),
            incoming: Vec::new(),
            worker_count,
        }
    }

    /// Total number of workers in the server.
    #[inline]
    pub fn worker_count(&self) -> usize {
        self.worker_count
    }

    /// Returns `true` if this worker has any incoming SPSC rings allocated.
    #[inline]
    pub fn has_rings(&self) -> bool {
        !self.incoming.is_empty()
    }

    /// Returns `true` if any incoming ring has unread packets.
    #[inline]
    pub fn has_incoming(&self) -> bool {
        self.incoming.iter().any(|c| !c.is_empty())
    }
}

/// Choose a safe power-of-two per-ring capacity that keeps total SPSC fallback
/// mesh memory bounded (~100–260 MiB) even at high worker counts.
pub fn default_ring_capacity(worker_count: usize) -> usize {
    match worker_count {
        0..=4 => 4096,
        5..=8 => 1024,
        9..=16 => 256,
        17..=32 => 64,
        _ => 32,
    }
}

/// Build an all-to-all off-diagonal SPSC ring mesh using [`default_ring_capacity`].
pub fn build_ring_mesh(worker_count: usize) -> Vec<WorkerRings> {
    build_ring_mesh_with_capacity(worker_count, default_ring_capacity(worker_count))
}

/// Build an all-to-all off-diagonal SPSC ring mesh for `worker_count` workers
/// with an explicit power-of-two `capacity` per ring.
///
/// Allocates `worker_count * (worker_count - 1)` rings (0 rings for 1 worker)
/// and returns one [`WorkerRings`] bundle per worker.
pub fn build_ring_mesh_with_capacity(worker_count: usize, capacity: usize) -> Vec<WorkerRings> {
    if worker_count <= 1 {
        return (0..worker_count)
            .map(|_| WorkerRings::empty(worker_count))
            .collect();
    }

    let mut outgoing_all: Vec<Vec<Option<SpscProducer>>> = (0..worker_count)
        .map(|_| (0..worker_count).map(|_| None).collect())
        .collect();
    let mut incoming_all: Vec<Vec<SpscConsumer>> = (0..worker_count)
        .map(|_| Vec::with_capacity(worker_count.saturating_sub(1)))
        .collect();

    for (src, outgoing_row) in outgoing_all.iter_mut().enumerate() {
        for (dst, incoming_list) in incoming_all.iter_mut().enumerate() {
            if src == dst {
                continue;
            }
            let (prod, cons) = spsc_channel_with_capacity(capacity);
            outgoing_row[dst] = Some(prod);
            incoming_list.push(cons);
        }
    }

    outgoing_all
        .into_iter()
        .zip(incoming_all)
        .map(|(outgoing, incoming)| WorkerRings {
            outgoing,
            incoming,
            worker_count,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_addr(port: u16) -> PeerAddr {
        PeerAddr::V4 {
            ip: [10, 0, 0, 1],
            port,
        }
    }

    #[test]
    fn push_pop_single() {
        let (mut tx, mut rx) = spsc_channel_with_capacity(8);
        let addr = test_addr(1234);
        let data = b"hello world";

        assert!(rx.is_empty());
        assert!(tx.try_push(addr, data));
        assert!(!rx.is_empty());
        assert_eq!(rx.len(), 1);

        let got = rx.try_pop_with(|a, d| (a, d.to_vec())).unwrap();
        assert_eq!(got.0, addr);
        assert_eq!(got.1, data);
        assert!(rx.is_empty());
        assert!(rx.try_pop_with(|_, _| ()).is_none());
    }

    #[test]
    fn push_pop_full_and_wraparound() {
        let cap = 16;
        let (mut tx, mut rx) = spsc_channel_with_capacity(cap);
        let data = [42u8; 64];

        for i in 0..cap {
            assert!(tx.try_push(test_addr(i as u16), &data));
        }
        assert!(!tx.try_push(test_addr(99), &data));

        // Pop half, push half (wraps past capacity multiple times)
        for round in 0..10u16 {
            for j in 0..(cap / 2) {
                let port = rx.try_pop_with(|a, d| {
                    assert_eq!(d, &data);
                    match a {
                        PeerAddr::V4 { port, .. } => port,
                        _ => panic!("expected v4"),
                    }
                });
                assert!(port.is_some());
                assert!(tx.try_push(test_addr(1000 + round * 10 + j as u16), &data));
            }
        }
    }

    #[test]
    fn rejects_oversized_packet() {
        let (mut tx, rx) = spsc_channel_with_capacity(4);
        let huge = vec![0u8; MAX_PACKET_SIZE + 1];
        assert!(!tx.try_push(test_addr(1), &huge));
        assert!(rx.is_empty());
    }

    #[test]
    fn mesh_allocates_only_off_diagonal() {
        let mesh1 = build_ring_mesh(1);
        assert_eq!(mesh1.len(), 1);
        assert!(!mesh1[0].has_rings());
        assert!(mesh1[0].outgoing.is_empty());

        assert_eq!(default_ring_capacity(4), 4096);
        assert_eq!(default_ring_capacity(16), 256);
        assert_eq!(default_ring_capacity(64), 32);

        let mut mesh = build_ring_mesh_with_capacity(4, 16);
        assert_eq!(mesh.len(), 4);
        for (i, w) in mesh.iter().enumerate() {
            assert_eq!(w.incoming.len(), 3);
            assert!(w.outgoing[i].is_none());
        }

        // Push from worker 0 -> worker 3
        assert!(mesh[0].outgoing[3]
            .as_mut()
            .unwrap()
            .try_push(test_addr(3000), b"cross-worker"));

        assert!(mesh[3].has_incoming());
        let mut received = Vec::new();
        for c in &mut mesh[3].incoming {
            while let Some((a, d)) = c.try_pop_with(|a, d| (a, d.to_vec())) {
                received.push((a, d));
            }
        }
        assert_eq!(received, vec![(test_addr(3000), b"cross-worker".to_vec())]);
        assert!(!mesh[3].has_incoming());
    }

    #[test]
    fn concurrent_spsc_stress() {
        const COUNT: u32 = 200_000;
        let (mut tx, mut rx) = spsc_channel_with_capacity(1024);

        let producer = std::thread::spawn(move || {
            for seq in 0..COUNT {
                let bytes = seq.to_le_bytes();
                let addr = test_addr((seq % 60000) as u16);
                while !tx.try_push(addr, &bytes) {
                    std::hint::spin_loop();
                }
            }
        });

        let consumer = std::thread::spawn(move || {
            let mut expected = 0u32;
            while expected < COUNT {
                if let Some((addr, got)) = rx.try_pop_with(|a, d| {
                    assert_eq!(d.len(), 4);
                    (a, u32::from_le_bytes([d[0], d[1], d[2], d[3]]))
                }) {
                    assert_eq!(got, expected);
                    assert_eq!(addr, test_addr((expected % 60000) as u16));
                    expected += 1;
                } else {
                    std::hint::spin_loop();
                }
            }
        });

        producer.join().unwrap();
        consumer.join().unwrap();
    }
}
