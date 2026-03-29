# High-Performance UDP Relay Server

A lock-free, thread-per-core UDP relay server in Rust targeting millions of packets per second (PPS). Supports thousands of concurrent 2-person sessions with zero allocations on the hot path.

## Architecture Overview

```mermaid
graph TB
    subgraph "Network"
        C1[Client A] -->|UDP| K[Linux Kernel<br>SO_REUSEPORT]
        C2[Client B] -->|UDP| K
        C3[Client C] -->|UDP| K
        C4[Client D] -->|UDP| K
    end

    subgraph "Application Process"
        K -->|"4-tuple hash"| W0[Worker 0<br>Core 0]
        K -->|"4-tuple hash"| W1[Worker 1<br>Core 1]
        K -->|"4-tuple hash"| WN[Worker N<br>Core N]
        
        W0 --- ST0["Session Table 0<br>(FxHashMap)"]
        W1 --- ST1["Session Table 1<br>(FxHashMap)"]
        WN --- STN["Session Table N<br>(FxHashMap)"]
    end

    style K fill:#4a9eff,color:#fff
    style W0 fill:#2d8659,color:#fff
    style W1 fill:#2d8659,color:#fff
    style WN fill:#2d8659,color:#fff
    style ST0 fill:#d4a017,color:#000
    style ST1 fill:#d4a017,color:#000
    style STN fill:#d4a017,color:#000
```

### Core Design Principles

| Principle | Implementation |
|:---|:---|
| **Thread-per-core** | One OS thread pinned to each CPU core via `core_affinity` |
| **No shared state** | Each worker owns its session table — zero cross-thread communication |
| **Batched syscalls** | `recvmmsg` / `sendmmsg` to amortize kernel transitions (batch of 64) |
| **Zero allocations** | All buffers pre-allocated at startup; no heap allocs on the hot path |
| **Lock-free** | No mutexes, no atomics on the data path — single-owner model |
| **SO_REUSEPORT** | Kernel distributes packets across workers by 4-tuple hash |

---

## User Review Required

> [!IMPORTANT]
> **Linux-only design.** This server relies on `recvmmsg`, `sendmmsg`, `SO_REUSEPORT`, and CPU affinity — all Linux-specific. Windows/macOS are not supported. Is this acceptable?

> [!IMPORTANT]
> **Session affinity constraint.** Because `SO_REUSEPORT` hashes by 4-tuple and sessions are not shared across threads, both peers in a session MUST land on the same worker. The protocol achieves this by having both clients send to the same server address (same destination IP:port), and the kernel hashes `(client_ip, client_port, server_ip, server_port)`. Since each client has a *different* source address, they will likely land on *different* workers. **This requires a cross-worker mechanism.** I propose two options:
>
> **Option A — Forwarding ring (recommended):** Each worker has a lock-free SPSC channel to every other worker. When a packet arrives for a session owned by another worker, it is forwarded via the ring buffer. The owning worker then sends the relayed packet. This adds one memcpy but keeps the session table lock-free.
>
> **Option B — Shared session table with sharded locks:** Use a `DashMap`-style sharded table. Simpler code, but adds contention on the hot path.
>
> **Option C — Session-token routing:** Embed the owning worker ID in the session token. When a packet arrives, the receiving worker checks the token, and if it belongs to another worker, forwards it via the ring. This is a hybrid of A with smarter routing.
>
> Which approach do you prefer? I recommend **Option C** as it combines the best of both worlds.

> [!WARNING]
> **Control plane design.** The plan below uses a simple HTTP REST API for session creation/joining (separate from the UDP data plane). If you'd prefer the control plane to also be UDP-based (e.g., a special command byte prefix), let me know.

---

## Wire Protocol

### Packet Format (Data Plane)

Every UDP packet through the relay carries a minimal 5-byte header:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Type (1B)    |           Session Token (4B)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Token cont.  |             Payload (variable)                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Size | Description |
|:---|:---|:---|
| `Type` | 1 byte | `0x01` = Data, `0x02` = Heartbeat, `0x03` = Disconnect |
| `Session Token` | 4 bytes | Opaque token encoding session ID + owner worker ID |
| `Payload` | 0–1195 bytes | Application data (keeps total under 1200 MTU-safe) |

**Total overhead: 5 bytes.** The session token is structured as:

```
Session Token (32 bits):
┌──────────────────────────┬───────────┐
│  Session Index (26 bits) │ Worker (6)│
└──────────────────────────┴───────────┘
```

- **Worker ID** (6 bits): supports up to 64 cores
- **Session Index** (26 bits): supports ~67M sessions per worker

### Control Plane (HTTP REST)

| Endpoint | Method | Description |
|:---|:---|:---|
| `POST /sessions` | Create | Returns `{ session_id, creator_token, join_code }` |
| `POST /sessions/{join_code}/join` | Join | Returns `{ session_id, joiner_token }` |
| `DELETE /sessions/{session_id}` | Destroy | Tears down session |
| `GET /health` | Health | Returns worker stats |

---

## Session Management

### Hybrid Approach: FxHashMap + Slab

```mermaid
graph LR
    subgraph "Per-Worker Session Table"
        PKT["Incoming Packet<br>(SocketAddr)"] --> HM["FxHashMap<br>SocketAddr → SlabIndex"]
        HM --> SLAB["Slab&lt;Session&gt;<br>Pre-allocated Array"]
        SLAB --> S1["Session 0<br>peer_a, peer_b, token..."]
        SLAB --> S2["Session 1<br>peer_a, peer_b, token..."]
        SLAB --> S3["Session 2<br>peer_a, peer_b, token..."]
    end

    style HM fill:#e06c75,color:#fff
    style SLAB fill:#61afef,color:#fff
```

Each worker maintains:

1. **`FxHashMap<SocketAddr, u32>`** — Maps a client's `SocketAddr` to a slab index. Used on every incoming packet to find the session. `FxHashMap` is ideal because `SocketAddr` keys are small and the hash is extremely fast (non-cryptographic).

2. **`Slab<Session>`** — A pre-allocated, contiguous array of `Session` structs. The slab index provides O(1) lookup, excellent cache locality, and zero allocation after initial setup. The slab manages a freelist internally for O(1) insert/remove.

3. **`FxHashMap<JoinCode, u32>`** — Secondary map for pending sessions awaiting a joiner. Removed once both peers are connected.

```rust
/// 64 bytes — fits in a single cache line
#[repr(C)]
struct Session {
    peer_a_addr: SocketAddr,    // 28 bytes (SocketAddrV6 worst case)
    peer_b_addr: SocketAddr,    // 28 bytes
    token: u32,                 // 4 bytes
    last_activity: u32,         // 4 bytes (seconds since server start, wrapping)
    // Pad to 64 bytes if needed
}
```

> [!TIP]
> We use a compact `SocketAddr` representation (6 bytes for IPv4: 4 IP + 2 port) instead of the standard library's 28-byte `SocketAddrV6` to improve cache density. This is covered in the implementation.

### Session Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Created: POST /sessions
    Created --> WaitingForJoiner: Creator token issued
    WaitingForJoiner --> Active: POST /sessions/{code}/join
    Active --> Active: Data packets relayed
    Active --> TimedOut: No activity for 30s
    Active --> Closed: Disconnect packet
    TimedOut --> [*]: Session purged
    Closed --> [*]: Session purged
    WaitingForJoiner --> TimedOut: No join within 60s
```

---

## Proposed Changes

### Project Structure

```
udp-relay/
├── Cargo.toml
├── src/
│   ├── main.rs              # CLI parsing, worker spawning
│   ├── config.rs             # Configuration (port, batch size, timeouts)
│   ├── worker.rs             # Core worker loop (recv → route → send)
│   ├── session.rs            # Session struct, slab, FxHashMap tables
│   ├── protocol.rs           # Wire format encode/decode
│   ├── io.rs                 # recvmmsg/sendmmsg wrappers, socket setup
│   ├── control.rs            # HTTP control plane (session create/join)
│   ├── ring.rs               # Lock-free SPSC ring buffers for cross-worker forwarding
│   ├── metrics.rs            # Per-worker counters (packets/sec, sessions, drops)
│   └── timer.rs              # Lightweight session timeout sweeper
```

---

### Dependencies

#### [NEW] [Cargo.toml](file:///w:/RustProjects/udp-relay/Cargo.toml)

```toml
[dependencies]
rustc-hash = "2"          # FxHashMap — fastest non-crypto hash
slab = "0.4"              # O(1) insert/remove pre-allocated pool
socket2 = "0.5"           # SO_REUSEPORT, socket options
libc = "0.2"              # recvmmsg, sendmmsg, mmsghdr
core_affinity = "0.8"     # Pin threads to CPU cores
tiny_http = "0.12"        # Lightweight HTTP for control plane
serde = { version = "1", features = ["derive"] }
serde_json = "1"          # JSON for control plane API
rand = "0.8"              # Join code generation
log = "0.4"
env_logger = "0.11"
```

> [!NOTE]
> No async runtime (tokio, etc.). The data plane is fully synchronous — raw `std::thread` with blocking `recvmmsg`/`sendmmsg`. This eliminates async overhead and gives us full control over the event loop.

---

### Core Components

#### [NEW] [main.rs](file:///w:/RustProjects/udp-relay/src/main.rs)

- Parse CLI args (bind address, port, worker count override)
- Detect CPU count via `core_affinity::get_core_ids()`
- Create SPSC ring buffers between all worker pairs
- Spawn one `std::thread` per core
- Pin each thread to its core via `core_affinity::set_for_current()`
- Each thread creates its own `SO_REUSEPORT` socket bound to the same address
- Spawn a separate thread for the HTTP control plane
- Block on signal (SIGTERM/SIGINT) for graceful shutdown

---

#### [NEW] [io.rs](file:///w:/RustProjects/udp-relay/src/io.rs)

Low-level I/O wrappers around the Linux syscalls. This is the most performance-critical code.

**Key design decisions:**
- Pre-allocate all `mmsghdr`, `iovec`, and buffer arrays at worker startup
- Use `MaybeUninit` where safe to avoid zeroing memory
- Batch size of **64** (matches Linux `UDP_GRO_CNT_MAX` and is a good balance)

```rust
pub const BATCH_SIZE: usize = 64;
pub const MAX_PACKET_SIZE: usize = 1500;

/// Pre-allocated receive state — created once per worker, reused forever
pub struct RecvState {
    bufs: [[u8; MAX_PACKET_SIZE]; BATCH_SIZE],
    iovecs: [libc::iovec; BATCH_SIZE],
    addrs: [libc::sockaddr_storage; BATCH_SIZE],
    hdrs: [libc::mmsghdr; BATCH_SIZE],
}

/// Pre-allocated send state
pub struct SendState {
    iovecs: [libc::iovec; BATCH_SIZE],
    addrs: [libc::sockaddr_storage; BATCH_SIZE],
    hdrs: [libc::mmsghdr; BATCH_SIZE],
    pending: usize,  // number of packets queued for next sendmmsg
}
```

Functions:
- `create_socket(addr, reuse_port) → RawFd` — creates UDP socket with `SO_REUSEPORT`, large `SO_RCVBUF`/`SO_SNDBUF` (8MB), non-blocking mode
- `recv_batch(fd, state) → usize` — calls `recvmmsg`, returns number of packets received
- `send_batch(fd, state)` — calls `sendmmsg` for all pending packets, resets pending count
- `queue_send(state, dest_addr, data)` — copies payload into next send slot, increments pending
- `flush_if_full(fd, state)` — calls `send_batch` if pending == BATCH_SIZE

---

#### [NEW] [worker.rs](file:///w:/RustProjects/udp-relay/src/worker.rs)

The main event loop. This is intentionally simple — the hot path is:

```
recvmmsg → for each packet { lookup session → queue_send to peer } → sendmmsg
```

```rust
pub fn worker_loop(worker_id: u8, socket_fd: RawFd, /* ring channels */) {
    let mut recv = RecvState::new();
    let mut send = SendState::new();
    let mut sessions = SessionTable::new(worker_id);

    loop {
        // 1. Drain cross-worker ring buffer (forwarded packets)
        drain_ring_buffer(&mut send, &ring_rx);

        // 2. Receive batch from kernel
        let count = recv_batch(socket_fd, &mut recv);

        // 3. Process each packet
        for i in 0..count {
            let (addr, data) = recv.get_packet(i);

            // Parse 5-byte header
            let header = match protocol::decode(data) {
                Some(h) => h,
                None => continue,  // drop malformed
            };

            // Check if this packet belongs to our worker
            let owner = header.token_worker_id();
            if owner != worker_id {
                // Forward to correct worker via ring buffer
                ring_tx[owner].push(addr, data);
                continue;
            }

            // Lookup session
            let session = match sessions.lookup(addr) {
                Some(s) => s,
                None => continue,  // drop unknown
            };

            // Determine peer and queue relay
            let peer_addr = session.peer_of(addr);
            queue_send(&mut send, peer_addr, &data[5..]); // strip header, relay payload

            // Update activity timestamp
            session.touch();
        }

        // 4. Flush send buffer
        send_batch(socket_fd, &mut send);

        // 5. Periodic: sweep expired sessions (every ~1000 iterations)
        sessions.maybe_sweep();
    }
}
```

> [!NOTE]
> The loop is **blocking** on `recvmmsg`. When there's no traffic, the thread sleeps in the kernel — zero CPU usage. Under load, it processes up to 64 packets per syscall.

---

#### [NEW] [session.rs](file:///w:/RustProjects/udp-relay/src/session.rs)

```rust
use rustc_hash::FxHashMap;
use slab::Slab;

pub struct SessionTable {
    worker_id: u8,
    /// Maps client SocketAddr → slab index
    addr_to_session: FxHashMap<CompactAddr, u32>,
    /// Maps join code → slab index (pending sessions only)
    joincode_to_session: FxHashMap<u32, u32>,
    /// Pre-allocated session pool
    sessions: Slab<Session>,
    /// Monotonic counter for sweep scheduling
    iteration: u64,
}

/// Compact IPv4 address: 6 bytes (4 IP + 2 port)
#[repr(C, packed)]
#[derive(Clone, Copy, Hash, Eq, PartialEq)]
pub struct CompactAddr {
    ip: [u8; 4],
    port: u16,
}

#[repr(C)]
pub struct Session {
    peer_a: CompactAddr,
    peer_b: CompactAddr,
    token: u32,
    join_code: u32,
    last_activity: u32,
    state: SessionState,
}

pub enum SessionState {
    WaitingForJoiner,
    Active,
}
```

Methods:
- `create(peer_a_addr) → (token, join_code)` — Allocates from slab, inserts into both maps
- `join(join_code, peer_b_addr) → token` — Completes the session, adds peer_b to addr map
- `lookup(addr) → Option<&mut Session>` — Hot path: FxHashMap lookup → slab index → &Session
- `remove(token)` — Removes from slab + both maps
- `maybe_sweep()` — Every N iterations, scan slab for expired sessions (ring-buffer style scan, not full iteration)

---

#### [NEW] [protocol.rs](file:///w:/RustProjects/udp-relay/src/protocol.rs)

Zero-copy packet parsing. All operations work on `&[u8]` slices — no allocations.

```rust
pub const HEADER_SIZE: usize = 5;

#[derive(Clone, Copy)]
pub struct PacketHeader {
    pub packet_type: PacketType,
    pub token: u32,
}

#[repr(u8)]
pub enum PacketType {
    Data = 0x01,
    Heartbeat = 0x02,
    Disconnect = 0x03,
}

impl PacketHeader {
    /// Extract worker ID from token (lower 6 bits)
    pub fn token_worker_id(&self) -> u8 {
        (self.token & 0x3F) as u8
    }

    /// Extract session index from token (upper 26 bits)
    pub fn session_index(&self) -> u32 {
        self.token >> 6
    }
}

/// Decode header from raw bytes. Returns None if too short or invalid type.
pub fn decode(data: &[u8]) -> Option<PacketHeader> { ... }

/// Encode header into the first 5 bytes of a buffer.
pub fn encode(buf: &mut [u8], header: &PacketHeader) { ... }
```

---

#### [NEW] [ring.rs](file:///w:/RustProjects/udp-relay/src/ring.rs)

Lock-free SPSC (Single-Producer, Single-Consumer) ring buffer for cross-worker packet forwarding.

```rust
/// Fixed-capacity ring buffer. One per worker-pair direction.
/// Capacity is a power of 2 for fast modular arithmetic.
pub struct SpscRing {
    buf: Box<[RingEntry; RING_CAPACITY]>,
    head: CachePadded<AtomicU64>,  // written by producer
    tail: CachePadded<AtomicU64>,  // written by consumer
}

struct RingEntry {
    addr: CompactAddr,
    len: u16,
    data: [u8; MAX_PACKET_SIZE],
}
```

> [!NOTE]
> The ring buffer uses cache-line padding (`CachePadded`) to prevent false sharing between the producer's `head` and consumer's `tail`. This is the **only** cross-thread synchronization in the entire system, and it's lock-free.

---

#### [NEW] [control.rs](file:///w:/RustProjects/udp-relay/src/control.rs)

HTTP control plane running on a dedicated thread. Uses `tiny_http` for minimal overhead.

**Cross-thread communication for session creation:**
- The control plane cannot directly write to a worker's session table (that would require locking).
- Instead, it picks a worker (round-robin or least-loaded) and sends a session-creation command through a dedicated **command ring buffer** (MPSC: control plane → worker).
- The worker processes the command on its next loop iteration and creates the session locally.

```rust
/// Commands sent from control plane to workers
pub enum WorkerCommand {
    CreateSession { peer_a_addr: CompactAddr, join_code: u32, response_tx: oneshot::Sender<u32> },
    JoinSession { join_code: u32, peer_b_addr: CompactAddr, response_tx: oneshot::Sender<Result<u32, Error>> },
    DestroySession { token: u32 },
}
```

---

#### [NEW] [config.rs](file:///w:/RustProjects/udp-relay/src/config.rs)

```rust
pub struct Config {
    pub bind_addr: SocketAddr,      // default: 0.0.0.0:7878
    pub control_addr: SocketAddr,   // default: 0.0.0.0:8080
    pub worker_count: usize,        // default: num_cpus
    pub batch_size: usize,          // default: 64
    pub session_timeout_secs: u32,  // default: 30
    pub pending_timeout_secs: u32,  // default: 60
    pub max_sessions_per_worker: usize, // default: 65536
    pub recv_buf_size: usize,       // default: 8MB
    pub send_buf_size: usize,       // default: 8MB
}
```

---

#### [NEW] [metrics.rs](file:///w:/RustProjects/udp-relay/src/metrics.rs)

Per-worker counters (no atomics needed since single-threaded access):

```rust
pub struct WorkerMetrics {
    pub packets_received: u64,
    pub packets_relayed: u64,
    pub packets_dropped: u64,
    pub packets_forwarded: u64,    // cross-worker forwards
    pub sessions_active: u32,
    pub sessions_created: u64,
    pub sessions_expired: u64,
    pub recv_batches: u64,         // number of recvmmsg calls
    pub send_batches: u64,         // number of sendmmsg calls
}
```

The health endpoint aggregates these by reading each worker's metrics (which are published to a shared `AtomicU64` array periodically, or read via the ring buffer).

---

#### [NEW] [timer.rs](file:///w:/RustProjects/udp-relay/src/timer.rs)

Lightweight session expiry without a separate timer thread:

- Each worker maintains a `sweep_cursor` into the slab
- Every N iterations of the main loop (~1000), it checks a small batch of sessions (~64) for expiry
- Amortizes the cost of timeout checking across many packet-processing iterations
- Uses a coarse timestamp (seconds since server start, stored as `u32`)

---

## Open Questions

> [!IMPORTANT]
> **1. Cross-worker forwarding strategy.** As discussed above, `SO_REUSEPORT` will route the two peers of a session to potentially different workers. Do you agree with Option C (token-embedded worker routing + SPSC ring forwarding)? Or would you prefer a different approach?

> [!IMPORTANT]
> **2. IPv4-only or dual-stack?** IPv4-only simplifies the `CompactAddr` to 6 bytes (excellent cache density). Dual-stack IPv6 support would require 18 bytes per address. Which do you need?

> [!IMPORTANT]
> **3. Control plane.** Is the HTTP REST API acceptable, or do you want a pure UDP-based control plane (embed create/join commands in the same UDP stream)?

> [!IMPORTANT]
> **4. Security.** The current design has no encryption or authentication beyond the session token. The token is a simple 4-byte integer — it prevents accidental collision but is not cryptographically secure. For a production system, should we add HMAC verification or a larger token? This adds latency to the hot path.

> [!IMPORTANT]
> **5. Target environment.** This is Linux-only. Can you confirm the deployment target is Linux?

---

## Verification Plan

### Automated Tests

1. **Unit tests:**
   - `protocol.rs`: round-trip encode/decode, malformed packet handling
   - `session.rs`: create/join/lookup/remove/sweep lifecycle
   - `ring.rs`: SPSC correctness, full ring behavior
   - `io.rs`: socket creation with `SO_REUSEPORT` (requires Linux)

2. **Integration tests:**
   ```bash
   cargo test
   ```

3. **Load test script** (using `nping`, `hping3`, or a custom Rust UDP blaster):
   ```bash
   # Create a session via control plane
   curl -X POST http://localhost:8080/sessions

   # Blast UDP packets from two "clients"
   # Measure PPS, latency, packet loss
   ```

4. **Benchmark binary** (`benches/relay_bench.rs`):
   - Measures single-worker throughput: packets/sec with varying session counts
   - Measures session lookup latency via `criterion`

### Manual Verification

- Deploy on a multi-core Linux box
- Use `perf stat` to measure IPC, cache misses, syscall rates
- Use `perf top` to identify hot spots
- Monitor `/proc/net/udp` for socket buffer overflows
- Verify packet relay correctness with a simple echo client pair
