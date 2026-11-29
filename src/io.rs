//! Raw Linux UDP I/O via `recvmmsg` / `sendmmsg`, `SO_REUSEPORT` sockets,
//! and `eventfd` + `poll` idle wakeup.
//!
//! All I/O buffers are heap-allocated once per worker at startup and pinned in
//! place for the lifetime of the worker — zero heap allocations and minimal
//! stack usage on the hot path.

use std::io;
use std::mem::{self, MaybeUninit};
use std::net::SocketAddr;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};

use socket2::{Domain, Protocol, Socket, Type};

use crate::protocol;
use crate::session::PeerAddr;

/// Maximum size of a single UDP datagram handled by the relay (bytes).
///
/// Covers standard 1500-byte Ethernet MTU, tunnel/VPN payloads, and typical
/// game/media datagrams with headroom while keeping ring memory compact.
pub const MAX_PACKET_SIZE: usize = 2048;

/// Default `SO_BUSY_POLL` kernel polling budget (microseconds) when `--busy-poll` is enabled.
const BUSY_POLL_US: libc::c_int = 50;

// Classic BPF instruction opcodes (from <linux/bpf_common.h> & <linux/filter.h>).
const BPF_LD: u16 = 0x00;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_B: u16 = 0x10;
const BPF_ABS: u16 = 0x20;
const BPF_LEN: u16 = 0x80;
const BPF_AND: u16 = 0x50;
const BPF_JGE: u16 = 0x30;
const BPF_K: u16 = 0x00;
const BPF_A: u16 = 0x10;

// ---------------------------------------------------------------------------
// Socket creation & kernel BPF steering
// ---------------------------------------------------------------------------

/// Create a `SO_REUSEPORT` UDP socket bound to `addr`.
///
/// Returns `(OwnedFd, actual_local_addr)`. Using `actual_local_addr` allows
/// port `0` (ephemeral port) to be bound once and shared across all workers.
pub fn create_socket(
    addr: SocketAddr,
    recv_buf: usize,
    send_buf: usize,
    busy_poll: bool,
) -> io::Result<(OwnedFd, SocketAddr)> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };

    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

    // Allow multiple workers to bind the exact same UDP port.
    socket.set_reuse_port(true)?;
    socket.set_reuse_address(true)?;

    // Keep the socket blocking so `sendmmsg` delivers reliably; `recvmmsg`
    // uses `MSG_DONTWAIT` explicitly for non-blocking batch polling.
    socket.set_nonblocking(false)?;

    // Best-effort kernel SO_BUSY_POLL when busy-polling is explicitly requested.
    if busy_poll {
        let val = BUSY_POLL_US;
        let ret = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BUSY_POLL,
                (&val as *const libc::c_int).cast::<libc::c_void>(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if ret != 0 {
            log::debug!(
                "SO_BUSY_POLL not enabled (non-fatal): {}",
                io::Error::last_os_error()
            );
        }
    }

    // Request larger kernel socket buffers (kernel may clamp to rmem_max/wmem_max).
    if let Err(e) = socket.set_recv_buffer_size(recv_buf) {
        log::warn!("failed to set SO_RCVBUF to {}: {}", recv_buf, e);
    }
    if let Err(e) = socket.set_send_buffer_size(send_buf) {
        log::warn!("failed to set SO_SNDBUF to {}: {}", send_buf, e);
    }

    if let Ok(actual_recv) = socket.recv_buffer_size() {
        if actual_recv < recv_buf {
            log::warn!(
                "kernel clamped SO_RCVBUF: requested {} bytes, got {} bytes (raise net.core.rmem_max)",
                recv_buf,
                actual_recv
            );
        }
    }
    if let Ok(actual_send) = socket.send_buffer_size() {
        if actual_send < send_buf {
            log::warn!(
                "kernel clamped SO_SNDBUF: requested {} bytes, got {} bytes (raise net.core.wmem_max)",
                send_buf,
                actual_send
            );
        }
    }

    socket.bind(&addr.into())?;

    let local_addr = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "non-IP socket address"))?;

    let owned_fd: OwnedFd = socket.into();
    Ok((owned_fd, local_addr))
}

/// Attach a classic BPF program (`SO_ATTACH_REUSEPORT_CBPF`) to a `SO_REUSEPORT`
/// socket group so the Linux kernel steers each incoming UDP datagram directly
/// to the socket belonging to `worker_id = token & 0x3F`.
///
/// Must be called after binding the sockets in worker order `0..worker_count`
/// (Linux indexes `reuseport` groups in bind order). Linux's `reuseport_select_sock`
/// pulls the 8-byte UDP header before running the filter for both IPv4 and IPv6,
/// so `skb->data` starts at UDP payload byte 0 (`PacketType`) and `skb[1]` is
/// the least-significant byte of the little-endian 32-bit session token.
pub fn attach_reuseport_cbpf(fd: RawFd, worker_count: usize) -> io::Result<()> {
    if worker_count <= 1 {
        return Ok(());
    }

    let min_payload_len = protocol::HEADER_SIZE as u32; // 5 bytes
    let token_lsb_offset = 1u32; // byte 1 of UDP payload = low byte of LE u32 token

    let mut filter = [
        // [0] A = skb->len (UDP payload length; kernel already pulled the 8-byte UDP header)
        libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_LEN,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // [1] if A >= 5 -> [2]; else -> [6] (worker 0 drops malformed short packet)
        libc::sock_filter {
            code: BPF_JMP | BPF_JGE | BPF_K,
            jt: 0,
            jf: 4,
            k: min_payload_len,
        },
        // [2] A = udp_payload[1] (token & 0xFF)
        libc::sock_filter {
            code: BPF_LD | BPF_B | BPF_ABS,
            jt: 0,
            jf: 0,
            k: token_lsb_offset,
        },
        // [3] A = A & 0x3F (worker_id)
        libc::sock_filter {
            code: BPF_ALU | BPF_AND | BPF_K,
            jt: 0,
            jf: 0,
            k: protocol::WORKER_MASK,
        },
        // [4] if A >= worker_count -> [6] (worker 0 drops invalid worker_id); else -> [5]
        libc::sock_filter {
            code: BPF_JMP | BPF_JGE | BPF_K,
            jt: 1,
            jf: 0,
            k: worker_count as u32,
        },
        // [5] return A (select reuseport socket `worker_id`)
        libc::sock_filter {
            code: BPF_RET | BPF_A,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // [6] return 0 (fallback to worker 0)
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];

    let prog = libc::sock_fprog {
        len: filter.len() as libc::c_ushort,
        filter: filter.as_mut_ptr(),
    };

    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_REUSEPORT_CBPF,
            (&prog as *const libc::sock_fprog).cast::<libc::c_void>(),
            mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };

    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Worker wakeup (eventfd + poll)
// ---------------------------------------------------------------------------

/// Lightweight per-worker wakeup primitive backed by a Linux `eventfd`.
///
/// Allows an idle worker to park in `poll([sock_fd, wake_fd])` with 0% CPU
/// usage while waking immediately on UDP packets, control commands, cross-worker
/// ring pushes, or shutdown signals.
pub struct WorkerWakeup {
    fd: OwnedFd,
    sleeping: AtomicBool,
}

impl WorkerWakeup {
    /// Create a new non-blocking `eventfd`.
    pub fn new() -> io::Result<Self> {
        let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a valid freshly-created file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self {
            fd,
            sleeping: AtomicBool::new(false),
        })
    }

    /// Raw file descriptor for inclusion in `poll()`.
    #[inline]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Mark whether this worker is about to enter `poll()`.
    #[inline]
    pub fn set_sleeping(&self, sleeping: bool) {
        self.sleeping.store(
            sleeping,
            if sleeping {
                Ordering::SeqCst
            } else {
                Ordering::Relaxed
            },
        );
    }

    /// Unconditionally signal the `eventfd` (used by control plane and shutdown).
    #[inline]
    pub fn wake(&self) {
        let val: u64 = 1;
        unsafe {
            let _ = libc::write(
                self.fd.as_raw_fd(),
                (&val as *const u64).cast::<libc::c_void>(),
                mem::size_of::<u64>(),
            );
        }
    }

    /// Signal the `eventfd` only if the worker is currently marked as sleeping.
    ///
    /// Callers must issue an `atomic::fence(Ordering::SeqCst)` after publishing
    /// work and before calling this method to prevent missed wakeups.
    #[inline]
    pub fn wake_if_sleeping(&self) {
        if self.sleeping.load(Ordering::Relaxed) {
            self.wake();
        }
    }

    /// Drain any pending counter value from the `eventfd`.
    #[inline]
    pub fn drain(&self) {
        let mut val: u64 = 0;
        unsafe {
            let _ = libc::read(
                self.fd.as_raw_fd(),
                (&mut val as *mut u64).cast::<libc::c_void>(),
                mem::size_of::<u64>(),
            );
        }
    }
}

/// Block until either `sock_fd` is readable, `wakeup` is signaled, or
/// `timeout_ms` elapses.
pub fn poll_for_work(sock_fd: RawFd, wakeup: &WorkerWakeup, timeout_ms: i32) {
    let mut fds = [
        libc::pollfd {
            fd: sock_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wakeup.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    let ret = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
    if ret > 0 && (fds[1].revents & libc::POLLIN) != 0 {
        wakeup.drain();
    }
}

// ---------------------------------------------------------------------------
// Receive batch (heap-pinned, dynamic batch_size)
// ---------------------------------------------------------------------------

/// A single datagram received via [`recv_batch`].
pub struct RecvPacket<'a> {
    pub addr: PeerAddr,
    pub data: &'a [u8],
    /// `true` if the kernel set `MSG_TRUNC` (datagram exceeded `MAX_PACKET_SIZE`).
    pub truncated: bool,
}

/// Pre-allocated, heap-pinned state for batched `recvmmsg` receives.
///
/// Heap-pinning ensures the self-referential `iovec`/`mmsghdr` pointers remain
/// valid regardless of where the `Pin<Box<RecvState>>` handle is moved.
pub struct RecvState {
    batch_size: usize,
    last_received: usize,
    bufs: Box<[[u8; MAX_PACKET_SIZE]]>,
    iovecs: Box<[libc::iovec]>,
    addrs: Box<[MaybeUninit<libc::sockaddr_storage>]>,
    hdrs: Box<[libc::mmsghdr]>,
    _pin: std::marker::PhantomPinned,
}

impl RecvState {
    /// Allocate and initialize a new pinned `RecvState` for up to `batch_size` datagrams.
    pub fn new(batch_size: usize) -> Pin<Box<Self>> {
        assert!(batch_size > 0, "batch_size must be > 0");

        let bufs = vec![[0u8; MAX_PACKET_SIZE]; batch_size].into_boxed_slice();
        let iovecs: Box<[libc::iovec]> = (0..batch_size)
            .map(|_| unsafe { mem::zeroed() })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let addrs: Box<[MaybeUninit<libc::sockaddr_storage>]> = (0..batch_size)
            .map(|_| MaybeUninit::uninit())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let hdrs: Box<[libc::mmsghdr]> = (0..batch_size)
            .map(|_| unsafe { mem::zeroed() })
            .collect::<Vec<_>>()
            .into_boxed_slice();

        let mut boxed = Box::pin(Self {
            batch_size,
            last_received: 0,
            bufs,
            iovecs,
            addrs,
            hdrs,
            _pin: std::marker::PhantomPinned,
        });

        // Wire up internal pointers once the heap allocations are in place.
        // SAFETY: We do not move out of `boxed`; we only initialize fields.
        let this = unsafe { boxed.as_mut().get_unchecked_mut() };
        for i in 0..batch_size {
            this.iovecs[i].iov_base = this.bufs[i].as_mut_ptr().cast::<libc::c_void>();
            this.iovecs[i].iov_len = MAX_PACKET_SIZE;

            this.hdrs[i].msg_hdr.msg_name = this.addrs[i].as_mut_ptr().cast::<libc::c_void>();
            this.hdrs[i].msg_hdr.msg_namelen =
                mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            this.hdrs[i].msg_hdr.msg_iov = &mut this.iovecs[i];
            this.hdrs[i].msg_hdr.msg_iovlen = 1;
        }

        boxed
    }

    /// Inspect datagram `i` from the most recent [`recv_batch`] call.
    ///
    /// # Panics
    ///
    /// Panics if `i >= last_received`.
    #[inline]
    pub fn get_packet(&self, i: usize) -> RecvPacket<'_> {
        debug_assert!(i < self.last_received);
        let msg_flags = self.hdrs[i].msg_hdr.msg_flags;
        let truncated = (msg_flags & libc::MSG_TRUNC) != 0;
        let len = (self.hdrs[i].msg_len as usize).min(MAX_PACKET_SIZE);
        let data = &self.bufs[i][..len];

        // SAFETY: The kernel populated `addrs[i]` for slots `0..last_received`.
        let storage = unsafe { self.addrs[i].assume_init_ref() };
        let addr = sockaddr_storage_to_peer_addr(storage);

        RecvPacket {
            addr,
            data,
            truncated,
        }
    }
}

/// Receive up to `state.batch_size` datagrams in one non-blocking `recvmmsg` syscall.
///
/// Returns `Ok(0)` on `EAGAIN`/`EWOULDBLOCK`/`EINTR`.
pub fn recv_batch(fd: RawFd, mut state: Pin<&mut RecvState>) -> io::Result<usize> {
    // SAFETY: We never move `RecvState` or reallocate its boxed slices.
    let this = unsafe { state.as_mut().get_unchecked_mut() };

    // Only reset the headers that the previous `recvmmsg` call actually overwrote.
    for i in 0..this.last_received {
        this.hdrs[i].msg_hdr.msg_namelen =
            mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        this.hdrs[i].msg_hdr.msg_flags = 0;
        this.iovecs[i].iov_len = MAX_PACKET_SIZE;
    }

    let ret = unsafe {
        libc::recvmmsg(
            fd,
            this.hdrs.as_mut_ptr(),
            this.batch_size as libc::c_uint,
            libc::MSG_DONTWAIT,
            std::ptr::null_mut::<libc::timespec>(),
        )
    };

    if ret < 0 {
        this.last_received = 0;
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock
            || err.kind() == io::ErrorKind::Interrupted
            || err.kind() == io::ErrorKind::TimedOut
        {
            return Ok(0);
        }
        return Err(err);
    }

    let count = ret as usize;
    this.last_received = count;
    Ok(count)
}

// ---------------------------------------------------------------------------
// Send batch (heap-pinned, dynamic batch_size, resilient flushing)
// ---------------------------------------------------------------------------

/// Summary of a [`send_batch`] flush operation.
#[derive(Debug, Default, Clone, Copy)]
pub struct SendBatchOutcome {
    /// Number of datagrams successfully handed to the kernel.
    pub sent: usize,
    /// Number of datagrams that could not be sent (errors or `EAGAIN`).
    pub errors: usize,
    /// Number of `sendmmsg` syscalls issued.
    pub syscalls: u64,
}

/// Pre-allocated, heap-pinned state for batched `sendmmsg` transmissions.
pub struct SendState {
    batch_size: usize,
    bufs: Box<[[u8; MAX_PACKET_SIZE]]>,
    iovecs: Box<[libc::iovec]>,
    addrs: Box<[libc::sockaddr_storage]>,
    hdrs: Box<[libc::mmsghdr]>,
    /// Number of datagrams currently queued for the next flush.
    pending: usize,
    _pin: std::marker::PhantomPinned,
}

impl SendState {
    /// Allocate and initialize a new pinned `SendState` for up to `batch_size` datagrams.
    pub fn new(batch_size: usize) -> Pin<Box<Self>> {
        assert!(batch_size > 0, "batch_size must be > 0");

        let bufs = vec![[0u8; MAX_PACKET_SIZE]; batch_size].into_boxed_slice();
        let iovecs: Box<[libc::iovec]> = (0..batch_size)
            .map(|_| unsafe { mem::zeroed() })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let addrs: Box<[libc::sockaddr_storage]> = (0..batch_size)
            .map(|_| unsafe { mem::zeroed() })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let hdrs: Box<[libc::mmsghdr]> = (0..batch_size)
            .map(|_| unsafe { mem::zeroed() })
            .collect::<Vec<_>>()
            .into_boxed_slice();

        let mut boxed = Box::pin(Self {
            batch_size,
            bufs,
            iovecs,
            addrs,
            hdrs,
            pending: 0,
            _pin: std::marker::PhantomPinned,
        });

        let this = unsafe { boxed.as_mut().get_unchecked_mut() };
        for i in 0..batch_size {
            this.iovecs[i].iov_base = this.bufs[i].as_mut_ptr().cast::<libc::c_void>();
            this.hdrs[i].msg_hdr.msg_name =
                (&mut this.addrs[i] as *mut libc::sockaddr_storage).cast::<libc::c_void>();
            this.hdrs[i].msg_hdr.msg_iov = &mut this.iovecs[i];
            this.hdrs[i].msg_hdr.msg_iovlen = 1;
        }

        boxed
    }

    /// Number of datagrams queued in the current batch.
    #[inline]
    pub fn pending(&self) -> usize {
        self.pending
    }

    /// Queue a datagram by copying `payload` into this batch's internal buffer.
    ///
    /// Use this when `payload` will not stay alive until [`send_batch`] (for
    /// example, slices borrowed inside `SpscConsumer::try_pop_with`).
    /// Returns `true` if the batch is now full and must be flushed.
    #[inline]
    pub fn queue(mut self: Pin<&mut Self>, dest: PeerAddr, payload: &[u8]) -> bool {
        let this = unsafe { self.as_mut().get_unchecked_mut() };
        debug_assert!(this.pending < this.batch_size, "send batch overflow");

        let idx = this.pending;
        let len = payload.len().min(MAX_PACKET_SIZE);
        this.bufs[idx][..len].copy_from_slice(&payload[..len]);
        this.iovecs[idx].iov_base = this.bufs[idx].as_mut_ptr().cast::<libc::c_void>();
        this.iovecs[idx].iov_len = len;

        // Write sockaddr directly into `this.addrs[idx]` without intermediate copies.
        let slen = write_peer_addr_to_storage(dest, &mut this.addrs[idx]);
        this.hdrs[idx].msg_hdr.msg_namelen = slen;

        this.pending += 1;
        this.pending >= this.batch_size
    }

    /// Queue a datagram with **zero payload copy**, pointing `iov_base` directly
    /// at `payload` (e.g., inside `RecvState::bufs`).
    ///
    /// Returns `true` if the batch is now full and must be flushed.
    ///
    /// # Safety
    ///
    /// The memory backing `payload` must remain valid and unmodified until
    /// [`send_batch`] (or [`reset`](Self::reset)) is called on this `SendState`.
    #[inline]
    pub unsafe fn queue_zero_copy(
        mut self: Pin<&mut Self>,
        dest: PeerAddr,
        payload: &[u8],
    ) -> bool {
        let this = self.as_mut().get_unchecked_mut();
        debug_assert!(this.pending < this.batch_size, "send batch overflow");

        let idx = this.pending;
        let len = payload.len().min(MAX_PACKET_SIZE);
        this.iovecs[idx].iov_base = payload.as_ptr().cast_mut().cast::<libc::c_void>();
        this.iovecs[idx].iov_len = len;

        let slen = write_peer_addr_to_storage(dest, &mut this.addrs[idx]);
        this.hdrs[idx].msg_hdr.msg_namelen = slen;

        this.pending += 1;
        this.pending >= this.batch_size
    }

    /// Clear pending counter.
    #[inline]
    pub fn reset(mut self: Pin<&mut Self>) {
        let this = unsafe { self.as_mut().get_unchecked_mut() };
        this.pending = 0;
    }
}

/// Flush all queued datagrams via `sendmmsg`.
///
/// Handles `EINTR` retries, partial sends, and per-packet errors (such as
/// `ENETUNREACH` or `EINVAL` for one bad destination) without dropping other
/// peers' packets in the batch, and **always** resets `state.pending` to 0.
pub fn send_batch(fd: RawFd, mut state: Pin<&mut SendState>) -> SendBatchOutcome {
    let this = unsafe { state.as_mut().get_unchecked_mut() };
    let total = this.pending;
    if total == 0 {
        return SendBatchOutcome::default();
    }

    let mut outcome = SendBatchOutcome::default();
    let mut offset = 0usize;

    while offset < total {
        let remaining = (total - offset) as libc::c_uint;
        let ret = unsafe { libc::sendmmsg(fd, this.hdrs[offset..].as_mut_ptr(), remaining, 0) };
        outcome.syscalls += 1;

        if ret > 0 {
            let n = ret as usize;
            outcome.sent += n;
            offset += n;
        } else if ret == 0 {
            // Shouldn't happen on a blocking socket with remaining > 0; avoid spinning.
            outcome.errors += total - offset;
            break;
        } else {
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::Interrupted => {
                    // Retry remaining packets immediately.
                    continue;
                }
                io::ErrorKind::WouldBlock => {
                    // Socket send buffer temporarily full; drop remainder.
                    outcome.errors += total - offset;
                    break;
                }
                _ => {
                    // Skip the single offending datagram (e.g. ENETUNREACH / EINVAL)
                    // so healthy peers later in the same batch still receive traffic.
                    log::debug!("sendmmsg error on packet {}: {}", offset, err);
                    outcome.errors += 1;
                    offset += 1;
                }
            }
        }
    }

    // Always reset so the next queue() can never overflow the batch array.
    this.pending = 0;
    outcome
}

// ---------------------------------------------------------------------------
// Direct sockaddr conversion helpers
// ---------------------------------------------------------------------------

#[inline]
fn sockaddr_storage_to_peer_addr(storage: &libc::sockaddr_storage) -> PeerAddr {
    if storage.ss_family == libc::AF_INET as libc::sa_family_t {
        // SAFETY: `ss_family == AF_INET` guarantees a valid `sockaddr_in`.
        let sin = unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
        PeerAddr::V4 {
            ip: sin.sin_addr.s_addr.to_ne_bytes(),
            port: u16::from_be(sin.sin_port),
        }
    } else if storage.ss_family == libc::AF_INET6 as libc::sa_family_t {
        // SAFETY: `ss_family == AF_INET6` guarantees a valid `sockaddr_in6`.
        let sin6 =
            unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
        PeerAddr::V6 {
            ip: sin6.sin6_addr.s6_addr,
            port: u16::from_be(sin6.sin6_port),
            flowinfo: sin6.sin6_flowinfo,
            scope_id: sin6.sin6_scope_id,
        }
    } else {
        PeerAddr::None
    }
}

#[inline]
fn write_peer_addr_to_storage(
    addr: PeerAddr,
    storage: &mut libc::sockaddr_storage,
) -> libc::socklen_t {
    match addr {
        PeerAddr::V4 { ip, port } => {
            // SAFETY: `sockaddr_storage` has sufficient size and alignment for `sockaddr_in`.
            let sin = unsafe {
                &mut *(storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>()
            };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = port.to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(ip);
            sin.sin_zero = [0; 8];
            mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        PeerAddr::V6 {
            ip,
            port,
            flowinfo,
            scope_id,
        } => {
            // SAFETY: `sockaddr_storage` has sufficient size and alignment for `sockaddr_in6`.
            let sin6 = unsafe {
                &mut *(storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = port.to_be();
            sin6.sin6_flowinfo = flowinfo;
            sin6.sin6_addr.s6_addr = ip;
            sin6.sin6_scope_id = scope_id;
            mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
        PeerAddr::None => 0,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_roundtrip_v4_and_v6() {
        let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };

        let v4 = PeerAddr::V4 {
            ip: [203, 0, 113, 7],
            port: 45678,
        };
        let len4 = write_peer_addr_to_storage(v4, &mut storage);
        assert_eq!(len4 as usize, mem::size_of::<libc::sockaddr_in>());
        assert_eq!(sockaddr_storage_to_peer_addr(&storage), v4);

        let v6 = PeerAddr::V6 {
            ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            port: 54321,
            flowinfo: 0x1234,
            scope_id: 2,
        };
        let len6 = write_peer_addr_to_storage(v6, &mut storage);
        assert_eq!(len6 as usize, mem::size_of::<libc::sockaddr_in6>());
        assert_eq!(sockaddr_storage_to_peer_addr(&storage), v6);
    }

    #[test]
    fn recv_and_send_batch_loopback() {
        let (sock_a, addr_a) =
            create_socket("127.0.0.1:0".parse().unwrap(), 65536, 65536, false).unwrap();
        let (sock_b, addr_b) =
            create_socket("127.0.0.1:0".parse().unwrap(), 65536, 65536, false).unwrap();

        let mut send = SendState::new(4);
        let mut recv = RecvState::new(4);

        let zc_payload = b"pkt-2-zero-copy";
        assert!(!send.as_mut().queue(PeerAddr::from_socket_addr(addr_b), b"pkt-1"));
        unsafe {
            assert!(!send
                .as_mut()
                .queue_zero_copy(PeerAddr::from_socket_addr(addr_b), zc_payload));
        }
        assert_eq!(send.pending(), 2);

        let outcome = send_batch(sock_a.as_raw_fd(), send.as_mut());
        assert_eq!(outcome.sent, 2);
        assert_eq!(outcome.errors, 0);
        assert_eq!(send.pending(), 0);

        // Poll until sock_b receives both
        let wakeup = WorkerWakeup::new().unwrap();
        poll_for_work(sock_b.as_raw_fd(), &wakeup, 200);

        let n = recv_batch(sock_b.as_raw_fd(), recv.as_mut()).unwrap();
        assert_eq!(n, 2);
        let p0 = recv.get_packet(0);
        assert!(!p0.truncated);
        assert_eq!(p0.addr, PeerAddr::from_socket_addr(addr_a));
        assert_eq!(p0.data, b"pkt-1");

        let p1 = recv.get_packet(1);
        assert!(!p1.truncated);
        assert_eq!(p1.data, zc_payload);
    }

    #[test]
    fn send_batch_resets_even_on_invalid_dest() {
        let (sock_a, _addr_a) =
            create_socket("127.0.0.1:0".parse().unwrap(), 65536, 65536, false).unwrap();
        let (_sock_b, addr_b) =
            create_socket("127.0.0.1:0".parse().unwrap(), 65536, 65536, false).unwrap();

        let mut send = SendState::new(4);
        // Queue an invalid address followed by a valid address
        send.as_mut().queue(PeerAddr::None, b"bad");
        send.as_mut()
            .queue(PeerAddr::from_socket_addr(addr_b), b"good");

        let outcome = send_batch(sock_a.as_raw_fd(), send.as_mut());
        assert_eq!(send.pending(), 0);
        assert_eq!(outcome.errors, 1);
        assert_eq!(outcome.sent, 1);
    }

    #[test]
    fn wakeup_fd_unblocks_poll() {
        let (sock, _) =
            create_socket("127.0.0.1:0".parse().unwrap(), 65536, 65536, false).unwrap();
        let wakeup = std::sync::Arc::new(WorkerWakeup::new().unwrap());
        let w2 = std::sync::Arc::clone(&wakeup);

        let t = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(15));
            w2.wake();
        });

        let start = std::time::Instant::now();
        poll_for_work(sock.as_raw_fd(), &wakeup, 2000);
        assert!(start.elapsed() < std::time::Duration::from_millis(500));
        t.join().unwrap();
    }

    #[test]
    fn reuseport_cbpf_steers_v4_and_v6_to_exact_worker() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let bind_addr: SocketAddr = bind.parse().unwrap();
            let (s0, bound_addr) = create_socket(bind_addr, 65536, 65536, false).unwrap();
            let (s1, _) = create_socket(bound_addr, 65536, 65536, false).unwrap();
            let (s2, _) = create_socket(bound_addr, 65536, 65536, false).unwrap();
            let (s3, _) = create_socket(bound_addr, 65536, 65536, false).unwrap();

            attach_reuseport_cbpf(s0.as_raw_fd(), 4)
                .expect("SO_ATTACH_REUSEPORT_CBPF should succeed on Linux");

            let sockets = [&s0, &s1, &s2, &s3];
            let client = std::net::UdpSocket::bind(bind_addr).unwrap();
            let mut recv = RecvState::new(4);

            // Send one packet targeting each worker (testing multiple peer_ids across 0..32)
            for target_worker in 0..4u8 {
                for peer_id in [0u8, 1, 15, 31] {
                    let token = protocol::make_token(target_worker, peer_id, 42, 0x1B);
                    let mut pkt = [0u8; 9];
                    protocol::encode(
                        &mut pkt,
                        &protocol::PacketHeader {
                            packet_type: protocol::PacketType::Data,
                            token,
                        },
                    );
                    pkt[5..9].copy_from_slice(b"ping");
                    client.send_to(&pkt, bound_addr).unwrap();

                    // Must arrive on the EXACT target worker's socket!
                    let wakeup = WorkerWakeup::new().unwrap();
                    poll_for_work(sockets[target_worker as usize].as_raw_fd(), &wakeup, 200);
                    let n = recv_batch(sockets[target_worker as usize].as_raw_fd(), recv.as_mut())
                        .unwrap();
                    assert_eq!(
                        n, 1,
                        "packet for worker {target_worker} on {bind} did not land on socket {target_worker}"
                    );
                    assert_eq!(&recv.get_packet(0).data[5..], b"ping");
                }
            }
        }
    }
}
