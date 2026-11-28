//! High-performance, lock-free, thread-per-core UDP relay server.
//!
//! # Architecture
//!
//! - **Thread-per-core workers**: Each worker runs on a dedicated OS thread pinned
//!   to a CPU core via `core_affinity`, owning its own `SO_REUSEPORT` UDP socket,
//!   session table, and pre-allocated I/O buffers.
//! - **Lock-free routing mesh**: Packets landing on a non-owning worker are
//!   forwarded via wait-free SPSC ring buffers with cached cursors and cache-line
//!   padding.
//! - **Batched Linux I/O**: Uses `recvmmsg` and `sendmmsg` with zero hot-path
//!   allocations and adaptive busy-spin / `poll` + `eventfd` idle wakeup.
//! - **Decoupled HTTP control plane**: Manages session lifecycle, health checks,
//!   and JSON/Prometheus metrics without contending with the data plane.

pub mod config;
pub mod control;
pub mod io;
pub mod metrics;
pub mod protocol;
pub mod ring;
pub mod server;
pub mod session;
pub mod timer;
pub mod worker;

pub use config::Config;
pub use server::RelayServer;
