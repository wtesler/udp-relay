/// Raw UDP I/O via `recvmmsg` / `sendmmsg` and socket creation with SO_REUSEPORT.
///
/// All buffers are pre-allocated at worker start and reused for the lifetime of
/// the process. Zero heap allocations on the hot path.

use std::io;
use std::mem::{self, MaybeUninit};
use std::net::SocketAddr;
use std::os::unix::io::{AsRawFd, RawFd};

use socket2::{Domain, Protocol, Socket, Type};

use crate::session::CompactAddr;

/// Maximum datagrams per recvmmsg / sendmmsg call.
pub const BATCH_SIZE: usize = 64;

/// Maximum size of a single UDP datagram we handle.
pub const MAX_PACKET_SIZE: usize = 1500;

// ---------------------------------------------------------------------------
// Socket creation
// ---------------------------------------------------------------------------

/// Create a UDP socket bound to `addr` with performance-oriented options.
pub fn create_socket(
    addr: SocketAddr,
    recv_buf: usize,
    send_buf: usize,
) -> io::Result<RawFd> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };

    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

    // Allow multiple sockets to bind to the same port.
    socket.set_reuse_port(true)?;
    socket.set_reuse_address(true)?;

    // Blocking socket with a short recvmmsg timeout. sendmmsg stays blocking
    // so relayed packets are never silently dropped.
    socket.set_nonblocking(false)?;

    // Enlarge kernel buffers.
    socket.set_recv_buffer_size(recv_buf)?;
    socket.set_send_buffer_size(send_buf)?;

    socket.bind(&addr.into())?;

    // Leak the socket so the RawFd stays valid for the lifetime of the process.
    let fd = socket.as_raw_fd();
    std::mem::forget(socket);

    Ok(fd)
}

// ---------------------------------------------------------------------------
// Receive batch
// ---------------------------------------------------------------------------

/// Pre-allocated state for batched receives. Created once per worker.
pub struct RecvState {
    pub bufs: [[u8; MAX_PACKET_SIZE]; BATCH_SIZE],
    iovecs: [libc::iovec; BATCH_SIZE],
    addrs: [MaybeUninit<libc::sockaddr_storage>; BATCH_SIZE],
    hdrs: [libc::mmsghdr; BATCH_SIZE],
}

impl RecvState {
    pub fn new() -> Self {
        unsafe {
            Self {
                bufs: [[0u8; MAX_PACKET_SIZE]; BATCH_SIZE],
                iovecs: mem::zeroed(),
                addrs: MaybeUninit::uninit().assume_init(),
                hdrs: mem::zeroed(),
            }
        }
    }

    /// Wire up internal pointers. **Must** be called once after the struct
    /// is at its final memory location (i.e., not moved again).
    pub fn init(&mut self) {
        self.init_pointers();
    }

    /// Wire up iovec/msghdr pointers into our pre-allocated buffers.
    fn init_pointers(&mut self) {
        for i in 0..BATCH_SIZE {
            self.iovecs[i].iov_base = self.bufs[i].as_mut_ptr() as *mut libc::c_void;
            self.iovecs[i].iov_len = MAX_PACKET_SIZE;

            self.hdrs[i].msg_hdr.msg_name =
                self.addrs[i].as_mut_ptr() as *mut libc::c_void;
            self.hdrs[i].msg_hdr.msg_namelen =
                mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            self.hdrs[i].msg_hdr.msg_iov = &mut self.iovecs[i];
            self.hdrs[i].msg_hdr.msg_iovlen = 1;
        }
    }

    /// Get the source address and payload slice for packet `i`.
    ///
    /// # Safety
    ///
    /// `i` must be less than the count returned by `recv_batch`.
    #[inline]
    pub fn get_packet(&self, i: usize) -> (CompactAddr, &[u8]) {
        let len = self.hdrs[i].msg_len as usize;
        let data = &self.bufs[i][..len];

        // Decode sockaddr_storage → CompactAddr
        let storage = unsafe { self.addrs[i].assume_init_ref() };
        let addr = sockaddr_storage_to_compact(storage);

        (addr, data)
    }

    /// Get the source `SocketAddr` for packet `i`.
    #[inline]
    pub fn get_source_addr(&self, i: usize) -> SocketAddr {
        let storage = unsafe { self.addrs[i].assume_init_ref() };
        sockaddr_storage_to_socketaddr(storage)
    }
}

/// Receive up to `BATCH_SIZE` datagrams in one syscall.
///
/// Returns the number of datagrams received, or an error.
/// On timeout or `EAGAIN`/`EWOULDBLOCK` returns `Ok(0)`.
pub fn recv_batch(fd: RawFd, state: &mut RecvState) -> io::Result<usize> {
    // Re-init name lengths (recvmmsg overwrites them).
    for i in 0..BATCH_SIZE {
        state.hdrs[i].msg_hdr.msg_namelen =
            mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        state.iovecs[i].iov_len = MAX_PACKET_SIZE;
    }

    // Use MSG_DONTWAIT so recvmmsg returns immediately if no packets are
    // available, allowing the worker loop to drain commands each iteration.
    let ret = unsafe {
        libc::recvmmsg(
            fd,
            state.hdrs.as_mut_ptr(),
            BATCH_SIZE as libc::c_uint,
            libc::MSG_DONTWAIT,
            std::ptr::null_mut::<libc::timespec>(),
        )
    };

    if ret < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock
            || err.kind() == io::ErrorKind::Interrupted
            || err.kind() == io::ErrorKind::TimedOut
        {
            return Ok(0);
        }
        return Err(err);
    }

    Ok(ret as usize)
}

// ---------------------------------------------------------------------------
// Send batch
// ---------------------------------------------------------------------------

/// Pre-allocated state for batched sends. Created once per worker.
pub struct SendState {
    bufs: [[u8; MAX_PACKET_SIZE]; BATCH_SIZE],
    lens: [usize; BATCH_SIZE],
    iovecs: [libc::iovec; BATCH_SIZE],
    addrs: [libc::sockaddr_storage; BATCH_SIZE],
    addr_lens: [libc::socklen_t; BATCH_SIZE],
    hdrs: [libc::mmsghdr; BATCH_SIZE],
    /// Number of datagrams queued for the next `sendmmsg`.
    pub pending: usize,
}

impl SendState {
    pub fn new() -> Self {
        unsafe {
            Self {
                bufs: [[0u8; MAX_PACKET_SIZE]; BATCH_SIZE],
                lens: [0; BATCH_SIZE],
                iovecs: mem::zeroed(),
                addrs: mem::zeroed(),
                addr_lens: [0; BATCH_SIZE],
                hdrs: mem::zeroed(),
                pending: 0,
            }
        }
    }

    /// Wire up internal pointers. **Must** be called once after the struct
    /// is at its final memory location (i.e., not moved again).
    pub fn init(&mut self) {
        self.init_pointers();
    }

    fn init_pointers(&mut self) {
        for i in 0..BATCH_SIZE {
            self.iovecs[i].iov_base = self.bufs[i].as_mut_ptr() as *mut libc::c_void;
            // iov_len is set per-packet in queue_send

            self.hdrs[i].msg_hdr.msg_name =
                &mut self.addrs[i] as *mut libc::sockaddr_storage as *mut libc::c_void;
            // msg_namelen is set per-packet in queue_send
            self.hdrs[i].msg_hdr.msg_iov = &mut self.iovecs[i];
            self.hdrs[i].msg_hdr.msg_iovlen = 1;
        }
    }

    /// Queue a datagram for sending. Returns `true` if the batch is now full
    /// and should be flushed.
    #[inline]
    pub fn queue(&mut self, dest: CompactAddr, payload: &[u8]) -> bool {
        let idx = self.pending;
        debug_assert!(idx < BATCH_SIZE);

        let len = payload.len().min(MAX_PACKET_SIZE);
        self.bufs[idx][..len].copy_from_slice(&payload[..len]);
        self.iovecs[idx].iov_len = len;
        self.lens[idx] = len;

        // Encode destination as sockaddr_in.
        let sa = dest.to_socket_addr();
        let (storage, slen) = socketaddr_to_storage(&sa);
        self.addrs[idx] = storage;
        self.addr_lens[idx] = slen;
        self.hdrs[idx].msg_hdr.msg_namelen = slen;

        self.pending += 1;
        self.pending >= BATCH_SIZE
    }

    /// Reset pending count after a successful flush.
    #[inline]
    pub fn reset(&mut self) {
        self.pending = 0;
    }
}

/// Send all pending datagrams via `sendmmsg`.
pub fn send_batch(fd: RawFd, state: &mut SendState) -> io::Result<usize> {
    if state.pending == 0 {
        return Ok(0);
    }

    let ret = unsafe {
        libc::sendmmsg(
            fd,
            state.hdrs.as_mut_ptr(),
            state.pending as libc::c_uint,
            0,
        )
    };

    let sent = if ret < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
            0
        } else {
            return Err(err);
        }
    } else {
        ret as usize
    };

    state.reset();
    Ok(sent)
}

// ---------------------------------------------------------------------------
// Address conversion helpers
// ---------------------------------------------------------------------------

fn sockaddr_storage_to_compact(storage: &libc::sockaddr_storage) -> CompactAddr {
    if storage.ss_family == libc::AF_INET as libc::sa_family_t {
        let sin: &libc::sockaddr_in =
            unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
        let ip = sin.sin_addr.s_addr.to_ne_bytes();
        let port = u16::from_be(sin.sin_port);
        CompactAddr { ip, port }
    } else {
        // IPv6 — extract the last 4 octets. For ::ffff:x.x.x.x (mapped IPv4)
        // this correctly recovers the IPv4 address. For native IPv6 this is
        // lossy, but the relay is IPv4-only by design.
        let sin6: &libc::sockaddr_in6 =
            unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in6) };
        let octets = sin6.sin6_addr.s6_addr;
        let port = u16::from_be(sin6.sin6_port);
        CompactAddr {
            ip: [octets[12], octets[13], octets[14], octets[15]],
            port,
        }
    }
}

fn sockaddr_storage_to_socketaddr(storage: &libc::sockaddr_storage) -> SocketAddr {
    sockaddr_storage_to_compact(storage).to_socket_addr()
}

fn socketaddr_to_storage(addr: &SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin: &mut libc::sockaddr_in =
                unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            (storage, mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        SocketAddr::V6(v6) => {
            let sin6: &mut libc::sockaddr_in6 =
                unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_addr.s6_addr = v6.ip().octets();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_scope_id = v6.scope_id();
            (storage, mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}
