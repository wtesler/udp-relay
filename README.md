# UDP Relay Server

A high-performance, lock-free, thread-per-core UDP relay server written in Rust. 

The server is designed for extremely low-latency UDP packet forwarding between peers. It employs a modern thread-per-core architecture, avoiding lock contention on the data path, and utilizes batched kernel I/O for maximum throughput.

## Features & Architecture

- **Thread-per-core Architecture:** One OS thread is spawned per CPU core and pinned permanently using `core_affinity`.
- **SO_REUSEPORT Socket Binding:** Each local worker thread binds its own socket to the same address, letting the kernel balance incoming hardware queues across CPU cores.
- **Lock-free Internal Routing:** Sessions are owned by individual workers. Packets arriving on a worker for a session it doesn't own are seamlessly forwarded to the correct core using an internal wait-free/lock-free SPSC (Single Producer, Single Consumer) ring buffer mesh.
- **Batched I/O via `recvmmsg` / `sendmmsg`:** Minimizes syscall overhead by fetching and sending batches of packets simultaneously. 
- **Decoupled Control Plane:** An HTTP server runs on a dedicated, separate thread to handle session lifecycle management (create, join, disconnect) without pausing the data plane.

## Build Requirements

- Rust (edition 2021)
- Linux (Requires `recvmmsg`, `sendmmsg` socket APIs)

To build for optimal release mode (enables LTO and native CPU targeting):

```bash
cargo build --release
```

## Running the Server

Start the server using default settings or pass command-line arguments to customize.

```bash
./target/release/udp-relay 0.0.0.0:7878 --control 0.0.0.0:8080 --workers 4
```

Alternatively, use the `PORT` environment variable:

```bash
PORT=8080 ./target/release/udp-relay 0.0.0.0:7878
```

### Options

| Flag | Default | Description |
|-----------|---------|-------------|
| `[bind_addr]` | `0.0.0.0:7878` | The UDP data-plane socket address to bind to. |
| `--control` | `0.0.0.0:8080` | The HTTP control-plane address (or set `PORT` env var). |
| `--workers` | (Auto) | Number of pinned worker threads (defaults to the number of CPU cores). |
| `--timeout` | `30` | Seconds of inactivity before an active session is reaped. |
| `--max-sessions` | `65536` | Maximum sessions permitted per worker. |
| `--recv-buf` | `8388608` | UDP socket receive buffer size (SO_RCVBUF) in bytes. |
| `--send-buf` | `8388608` | UDP socket send buffer size (SO_SNDBUF) in bytes. |

## Control-Plane API

The control plane offers a lightweight HTTP/JSON API to manage peer sessions.

### `GET /health`
Returns the status of the server and the number of active workers.

### `POST /sessions`
Creates a new session for a client waiting for a peer.
- **Response `201`:** `{"session_token": "0x...", "join_code": "123", "worker_id": 0}`

### `POST /sessions/<join_code>/join`
Allows a peer to join an existing session utilizing a join code.
- **Response `200`:** `{"session_token": "0x..."}`

### `DELETE /sessions/<token>`
Destroys the session securely via its session token.
- **Response `204`:** Empty response.

## Data-Plane Protocol

Every UDP packet sent between the client and the server needs a **5-byte header** to route packets effectively to the right sessions:

```text
 Byte 0       : PacketType (1 byte)
 Bytes 1..5   : Session Token (4 bytes, little-endian u32)
 Bytes 5..    : Payload
```

### Packet Types

- `0x01` : **Data** — Normal payload relay.
- `0x02` : **Heartbeat** — Keeps the session alive (payload is ignored/optional).
- `0x03` : **Disconnect** — Gracefully signals session drop.

### Session Token

The 4-byte Token provided by the HTTP API is structurally bit-packed for instant routing inside the server:
- `bits [0..6)` : **Worker ID** (routes directly to up to 64 cores).
- `bits [6..32)`: **Slab Index** (instant arrays lookups per worker).

### Integration

Local:

`cargo test --test integration -- --nocapture`

Remote:

`RELAY_DATA_ADDR="35.202.111.209:7878" RELAY_CONTROL_ADDR="35.202.111.209:8080" cargo test --test integration -- --nocapture`

### Google Cloud

gcloud auth login --update-adc

gcloud auth application-default login

(Maybe) gcloud config set project tesler-udp-relay


## License

This project is licensed under standard open-source constraints (e.g. MIT/Apache).
