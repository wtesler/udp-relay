# UDP Relay Server

A high-performance, lock-free, thread-per-core UDP relay server written in Rust, optimized for extremely low-latency packet forwarding between peers.

The server is designed for modern hardware, utilizing a thread-per-core architecture to eliminate lock contention on the data path and leveraging batched Linux kernel I/O for maximum throughput.

## Features & Architecture

- **Thread-per-core Design:** One OS thread is spawned per CPU core and pinned permanently using `core_affinity`, ensuring zero thread-preemption latency.
- **Data Plane Parallelism:** Each worker thread owns a dedicated `SO_REUSEPORT` socket, allowing the kernel to load-balance incoming hardware queues across all available cores.
- **Lock-free Routing Mesh:** Sessions are strictly owned by specific workers. Packets arriving on a worker for a session it doesn't own are forwarded via an internal, wait-free SPSC (Single Producer, Single Consumer) ring buffer mesh, maintaining a zero-lock architecture.
- **Batched Kernel I/O:** Minimizes syscall overhead by using `recvmmsg` and `sendmmsg` to fetch and send up to 64 packets in a single operation.
- **Decoupled Control Plane:** An HTTP server runs on a dedicated, pinned core to handle session lifecycle management (create, join, disconnect) without impacting data-plane performance.

## Build Requirements

- **Rust:** (Edition 2021, Nightly recommended for SIMD optimizations)
- **Linux:** Specifically requires `recvmmsg` and `sendmmsg` socket APIs.

### Local Build
For optimal performance, build with LTO and native CPU targeting:

```bash
RUSTFLAGS="-C target-cpu=native" cargo build --release
```

### Docker Build
The project includes a multi-stage `Dockerfile` optimized for high-performance deployments:

```bash
docker build -t udp-relay .
```
> [!TIP]
> The default Docker build targets `x86-64-v4` for maximum performance on modern cloud instances (e.g., GCP C3 machines).

## Configuration

The server can be configured via command-line arguments or environment variables.

```bash
# Example: Start with 4 workers and a specific control port
./target/release/udp-relay 0.0.0.0:7878 --control 0.0.0.0:8080 --workers 4
```

### Options

| Flag | Env Var | Default | Description |
|-----------|---------|---------|-------------|
| `[bind_addr]` | - | `0.0.0.0:7878` | UDP data-plane socket address. |
| `--control` | `PORT` | `0.0.0.0:8080`| HTTP control-plane address. |
| `--workers` | - | (Auto) | Number of worker threads (default: CPU cores - 1). |
| `--timeout` | - | `30` | Seconds of inactivity before an active session is reaped. |
| `--max-sessions`| - | `65536` | Maximum sessions permitted per worker. |
| `--recv-buf` | - | `8MiB` | UDP socket receive buffer size (`SO_RCVBUF`). |
| `--send-buf` | - | `8MiB` | UDP socket send buffer size (`SO_SNDBUF`). |

## Control-Plane API

Management of peer sessions is handled via a lightweight HTTP/JSON API.

### `GET /health`
Returns the status of the server and worker count.
```json
{ "status": "ok", "workers": 4 }
```

### `POST /sessions`
Creates a new session and returns a join code for the peer.
- **Status:** `201 Created`
- **Response:** `{ "session_token": "0x...", "join_code": "123", "worker_id": 0 }`

### `POST /sessions/<join_code>/join`
Allows a peer to join an existing session.
- **Status:** `200 OK`
- **Response:** `{ "session_token": "0x..." }`

### `DELETE /sessions/<token>`
Destroys a session.
- **Status:** `204 No Content`

## Data-Plane Protocol

Communication occurs over UDP. Every packet must include a **5-byte header** for routing.

```text
 Byte 0       : PacketType (1 byte)
 Bytes 1..5   : Session Token (4 bytes, little-endian u32)
 Bytes 5..    : Payload
```

### Packet Types
- `0x01` : **Data** — Relays payload to the peer.
- `0x02` : **Heartbeat** — Keeps the session alive (payload is optional).
- `0x03` : **Disconnect** — Gracefully drops the session.

### Session Token Bit-Packing
The 4-byte token is bit-packed for O(1) routing:
- `bits [0..6)` : **Worker ID** (routes packet to correctly pinned thread).
- `bits [6..32)`: **Slab Index** (instant session lookup within worker).

## Deployment

### Google Cloud (GCP)
The project includes automated scripts for deploying to GCP:

1. **Deploy Image:** Builds and pushes the Docker image to GCR.
   ```bash
   ./deployImage.sh
   ```
2. **Deploy Service:** Provisions firewall rules and updates/creates a VM instance.
   ```bash
   ./deployService.sh
   ```

## Testing

### Integration Tests
Tests include a localized environment and support for remote validation.

**Local:**
```bash
cargo test --test integration -- --nocapture
```

**Remote:**
```bash
RELAY_DATA_ADDR="[IP]:7878" RELAY_CONTROL_ADDR="[IP]:8080" cargo test --test integration -- --nocapture
```

## License

This project is licensed under the MIT License.
