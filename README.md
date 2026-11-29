# UDP Relay Server

A high-performance, lock-free, thread-per-core UDP relay server written in Rust, engineered for ultra-low-latency peer-to-peer packet forwarding with dynamic NAT traversal.

## Architecture & Key Features

- **Thread-per-Core Data Plane:** Spawns dedicated OS worker threads optionally pinned via `core_affinity` (reserving core 0 for the control plane when `>= 2` cores are available, with automatic fallback on single-core hosts).
- **Kernel cBPF Packet Steering (`SO_ATTACH_REUSEPORT_CBPF`):** Attaches a 7-instruction classic BPF filter to the `SO_REUSEPORT` socket group so the Linux kernel reads `worker_id = token & 0x3F` from byte 1 of each UDP payload and delivers every datagram directly to its owning worker — achieving **0% cross-worker ring hops** and **0 bytes of ring memory** at any core count (up to 64 workers, IPv4 & IPv6).
- **Lock-Free SPSC Fallback Mesh:** If kernel cBPF steering is unavailable or disabled (`--no-bpf-steering`), automatically falls back to an off-diagonal mesh of wait-free, cache-padded SPSC ring buffers (`N * (N - 1)` rings) with cached producer/consumer cursors and auto-scaled bounded memory.
- **Zero-Copy Batched Linux Kernel I/O:** Uses heap-pinned `recvmmsg` / `sendmmsg` state with **zero-copy local forwarding** (`sendmmsg` `iovec` pointers reference `recvmmsg` buffers directly without a user-space payload `memcpy`), `MSG_TRUNC` detection, and resilient per-packet error recovery on `sendmmsg`.
- **Adaptive Idle Strategy:** Busy-spins during active bursts for minimum latency, then parks cleanly in `poll([sock_fd, eventfd])` with ~0% idle CPU usage and instantaneous `eventfd` wakeup for UDP packets, control commands, cross-worker ring traffic, and shutdown signals. Pure `--busy-poll` mode is also available for dedicated bare-metal deployments.
- **N-Peer Room Support (2–32 Peers per Session):** Each session supports up to **32 concurrent peers** (`max_peers` configurable per session via `POST /sessions`), using 32-bit `occupied_mask` / `learned_mask` bitmasks for O(1) membership validation and zero-copy 1-to-(N-1) broadcast fan-out in a single `sendmmsg` batch.
- **Anti-ABA Generation-Tagged Tokens:** Session tokens embed a 5-bit generation tag verified on every packet (`Data`, `Heartbeat`, `Disconnect`) and control-plane operation, preventing stale packets or reused slab indices from hijacking new sessions.
- **O(1) Control Plane & Observability:** Decoupled HTTP/JSON API with unpredictable 64-bit worker-routed join codes (zero broadcast), optional Bearer API key authentication, JSON and Prometheus metrics (`/metrics`, `/metrics/prometheus`), and graceful `SIGINT`/`SIGTERM` shutdown.

## Build Requirements

- **Rust:** Stable Rust (Edition 2021)
- **OS:** Linux (`recvmmsg`, `sendmmsg`, `SO_REUSEPORT`, `eventfd`)

### Local Build

For optimal performance on the host CPU:

```bash
RUSTFLAGS="-C target-cpu=native" cargo build --release
```

### Docker Build

```bash
docker build -t udp-relay .
```

> [!TIP]
> The default Docker build targets `x86-64-v4` (ideal for GCP C3 / modern cloud CPUs). Override for older hardware with `--build-arg TARGET_CPU=x86-64-v3` or `--build-arg TARGET_CPU=generic`.

## Configuration

All options can be configured via CLI flags or environment variables (CLI flags override environment variables; `--flag value` and `--flag=value` are both supported).

```bash
./target/release/udp-relay 0.0.0.0:7878 --control 0.0.0.0:8080 --workers 4
```

| Flag | Env Var | Default | Description |
|------|---------|---------|-------------|
| `[bind_addr]` / `--bind` | `RELAY_BIND_ADDR` | `0.0.0.0:7878` | UDP data-plane socket address (IPv4 or IPv6, e.g. `[::]:7878`). |
| `--control` | `RELAY_CONTROL_ADDR` / `PORT` | `0.0.0.0:8080` | HTTP control-plane listen address. |
| `--workers` | `RELAY_WORKERS` | `max(1, cores - 1)` | Number of data-plane workers (`1..=64`). |
| `--batch-size` | `RELAY_BATCH_SIZE` | `64` | Max datagrams per `recvmmsg` / `sendmmsg` call (`1..=1024`). |
| `--timeout` | `RELAY_TIMEOUT` | `30` | Per-peer inactivity timeout (seconds) in active rooms before a silent peer is evicted (deleting the room when the last peer expires). |
| `--pending-timeout` | `RELAY_PENDING_TIMEOUT` | `60` | Solo/pending session inactivity timeout in seconds before the session is reaped. |
| `--max-sessions` | `RELAY_MAX_SESSIONS` | `65536` | Hard cap on concurrent sessions per worker (`1..=65536`). |
| `--recv-buf` | `RELAY_RECV_BUF` | `8MiB` | Requested `SO_RCVBUF` size (supports `K`/`M`/`G`/`KiB`/`MiB`/`GiB`). |
| `--send-buf` | `RELAY_SEND_BUF` | `8MiB` | Requested `SO_SNDBUF` size (supports `K`/`M`/`G`/`KiB`/`MiB`/`GiB`). |
| `--idle-spin-us` | `RELAY_IDLE_SPIN_US` | `100` | Microseconds to busy-spin while idle before parking in `poll()`. |
| `--busy-poll` | `RELAY_BUSY_POLL` | `false` | Continuously busy-spin workers (and best-effort `SO_BUSY_POLL`) for lowest tail latency. |
| `--no-pin` | `RELAY_PIN_CORES` | pinned (`true`) | Disable CPU core affinity pinning. |
| `--no-bpf-steering` | `RELAY_BPF_STEERING` | enabled (`true`) | Disable kernel `SO_ATTACH_REUSEPORT_CBPF` steering and route via SPSC rings. |
| `--ring-capacity` | `RELAY_RING_CAPACITY` | *(auto)* | Power-of-two slot capacity per SPSC fallback ring (when BPF steering is off). |
| `--api-key` | `RELAY_API_KEY` | *(disabled)* | Require `Authorization: Bearer <key>` on `/sessions*` and `/metrics*`. |

### Linux Kernel Tuning (Production)

To prevent the kernel from clamping socket buffers (the server logs a warning on startup if clamped), configure the host sysctls (`deployService.sh` applies and persists these automatically on GCP):

```bash
sudo sysctl -w net.core.rmem_max=16777216 \
               net.core.wmem_max=16777216 \
               net.core.rmem_default=8388608 \
               net.core.wmem_default=8388608 \
               net.core.netdev_max_backlog=16384
```

## Control-Plane HTTP API

When `--api-key` / `RELAY_API_KEY` is configured, all endpoints except `GET /health` require `Authorization: Bearer <key>` (returns `401 Unauthorized` otherwise).

### `GET /health`
Always unauthenticated for load-balancer health probes.
- **Status:** `200 OK`
- **Response:**
  ```json
  { "status": "ok", "workers": 4, "uptime_secs": 120, "version": "0.1.0", "bpf_steering": true, "max_peers_per_session": 32 }
  ```

### `POST /sessions`
Creates a new session (Peer 0) and returns a session token and a random 64-bit hex join code.
- **Optional Request Body:** `{ "max_peers": 8 }` (`2..=32`, defaults to `32`)
- **Status:** `201 Created` (`400 Bad Request` for invalid `max_peers`, `503 Service Unavailable` if all workers are at `--max-sessions`)
- **Response:**
  ```json
  { "session_token": "0x58000000", "join_code": "8f3c91a4b2e07100", "worker_id": 0, "peer_id": 0, "max_peers": 32 }
  ```

### `POST /sessions/<join_code>/join`
Joins an existing session and allocates the next available `peer_id` (`0..max_peers`). Routed in O(1) to the owning worker via the join code. Remains joinable whenever `peer_count < max_peers`.
- **Status:** `200 OK` (`400 Bad Request` for malformed code, `404 Not Found` if unknown/expired, `409 Conflict` if the session is full)
- **Response:**
  ```json
  { "session_token": "0x58000040", "peer_id": 1, "peer_count": 2, "max_peers": 32 }
  ```

### `GET /sessions/<token>`
Returns live room status for any valid session token.
- **Status:** `200 OK` or `404 Not Found`
- **Response:**
  ```json
  { "worker_id": 0, "peer_count": 4, "max_peers": 32, "active": true }
  ```

### `DELETE /sessions/<token>/peer`
Removes only the single peer encoded in `<token>` (closing the session if it was the last remaining peer).
- **Status:** `204 No Content` (empty body), `400 Bad Request`, or `404 Not Found`

### `DELETE /sessions/<token>`
Immediately destroys the entire session (all peers) on its owning worker (validating worker ID and generation tag).
- **Status:** `204 No Content` (empty body), `400 Bad Request`, or `404 Not Found`

### `GET /metrics` & `GET /metrics/prometheus`
Queries live, exact per-worker and aggregated counters with zero data-path atomic overhead.
- `GET /metrics` returns JSON (`AggregateMetrics` with per-worker breakdown).
- `GET /metrics/prometheus` or `GET /metrics?format=prometheus` returns Prometheus text exposition format (`0.0.4`).

## Data-Plane Protocol

Every UDP packet sent to the relay must begin with a **5-byte header** (maximum total datagram size: **2048 bytes**; larger datagrams are dropped on `MSG_TRUNC`):

```text
 Byte 0       : PacketType (1 byte)
 Bytes 1..5   : Session Token (4 bytes, little-endian u32)
 Bytes 5..    : Payload (stripped header is NOT included when relayed to peer)
```

### Packet Types

| Byte | Type | Behavior |
|------|------|----------|
| `0x01` | **Data** | Learns/updates sender's NAT endpoint, refreshes timeout, strips the 5-byte header, and fans out the payload to every other learned peer in the session (`1` peer in 2-peer mode, up to `31` peers in a 32-peer room). |
| `0x02` | **Heartbeat** | Learns/updates sender's NAT endpoint and refreshes timeout without forwarding anything to other peers. |
| `0x03` | **Disconnect** | Routed to the owning worker, validates generation & membership, removes the sending peer from the session, and destroys the session if no peers remain. |

### 32-bit Session Token Layout

```text
 bits [0..6)   : worker_id   (6 bits  — up to 64 workers; read by cBPF)
 bits [6..11)  : peer_id     (5 bits  — up to 32 peers per session: 0..31)
 bits [11..27) : slab_index  (16 bits — up to 65,536 sessions/worker)
 bits [27..32) : generation  (5 bits  — 32-cycle anti-ABA tag)
```

### NAT Traversal & Rebinding

Peers do not register IP/port pairs on the control plane. Sending a `Heartbeat` (`0x02`) or `Data` (`0x01`) packet teaches the relay each peer's observed source address. If a client's NAT mapping changes mid-session, the next packet automatically updates the endpoint.

## Deployment (GCP)

1. **Build & Push Image:** `./deployImage.sh`
2. **Provision Firewall & Update VM:** `./deployService.sh`
3. **Or run both:** `./deploy.sh`

## Testing

### Unit & Integration Tests

```bash
cargo test
```

### Performance & Latency Benchmarks

Run the dedicated performance suite in release mode to print RTT percentiles (min, avg, p50, p95, p99, max, jitter), burst throughput (packets/sec & MiB/sec), and server-side batching/ring-forwarding stats:

```bash
cargo test --release --test performance -- --nocapture
```

Customize sample sizes with `PERF_PINGS` and `PERF_BURST`:

```bash
PERF_PINGS=2000 PERF_BURST=20000 cargo test --release --test performance -- --nocapture
```

### Validate Against a Remote Deployment

```bash
RELAY_DATA_ADDR="[IP]:7878" RELAY_CONTROL_ADDR="[IP]:8080" \
  cargo test --release --test performance perf_ping_pong_multi_worker -- --nocapture
```

## License

This project is licensed under the MIT License.
