//! High-level [`RelayServer`] runtime managing worker threads, the HTTP
//! control plane, core pinning, and clean shutdown.

use std::io;
use std::net::SocketAddr;
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use crate::config::Config;
use crate::control::{self, WorkerCommand, WorkerEndpoint};
use crate::io::{self as relay_io, WorkerWakeup};
use crate::metrics::{AggregateMetrics, WorkerMetrics};
use crate::ring::{self, WorkerRings};
use crate::worker;

/// A running UDP relay server instance.
///
/// Dropping a [`RelayServer`] automatically initiates graceful shutdown and
/// joins all threads. Call [`shutdown`](Self::shutdown) explicitly to collect
/// final [`AggregateMetrics`].
pub struct RelayServer {
    data_addr: SocketAddr,
    control_addr: SocketAddr,
    worker_count: usize,
    bpf_steering_active: bool,
    start_time: Instant,
    shutdown_flag: Arc<AtomicBool>,
    http_server: Arc<tiny_http::Server>,
    wakeups: Vec<Arc<WorkerWakeup>>,
    worker_handles: Vec<JoinHandle<WorkerMetrics>>,
    control_handle: Option<JoinHandle<()>>,
}

impl RelayServer {
    /// Start a new relay server with an internal shutdown flag.
    pub fn start(config: Config) -> io::Result<Self> {
        Self::start_with_shutdown(config, Arc::new(AtomicBool::new(false)))
    }

    /// Start a new relay server wired to an external `shutdown_flag` (e.g., from a signal handler).
    pub fn start_with_shutdown(
        config: Config,
        shutdown_flag: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        config
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.0))?;

        let start_time = Instant::now();
        let worker_count = config.worker_count;

        // ── 1. Determine CPU core assignments ────────────────────────────
        let (control_core, worker_cores) = assign_cores(worker_count, config.pin_cores);

        // ── 2. Bind all SO_REUSEPORT UDP sockets in exact worker order ───
        // Binding worker 0 first resolves port 0 (ephemeral port) so workers
        // 1..N bind to the exact same port, and Linux indexes reuseport slots
        // 0..N-1 in bind order for SO_ATTACH_REUSEPORT_CBPF steering.
        let mut sockets = Vec::with_capacity(worker_count);
        let (first_fd, bound_data_addr) = relay_io::create_socket(
            config.bind_addr,
            config.recv_buf_size,
            config.send_buf_size,
            config.busy_poll,
        )?;
        sockets.push(first_fd);
        for _ in 1..worker_count {
            let (fd, _) = relay_io::create_socket(
                bound_data_addr,
                config.recv_buf_size,
                config.send_buf_size,
                config.busy_poll,
            )?;
            sockets.push(fd);
        }

        // ── 3. Attach kernel cBPF steering or allocate SPSC fallback mesh ─
        let bpf_steering_active = if worker_count > 1 && config.bpf_steering {
            match relay_io::attach_reuseport_cbpf(sockets[0].as_raw_fd(), worker_count) {
                Ok(()) => true,
                Err(e) => {
                    log::warn!(
                        "SO_ATTACH_REUSEPORT_CBPF unavailable ({}); falling back to SPSC ring mesh",
                        e
                    );
                    false
                }
            }
        } else {
            false
        };

        let (worker_rings, steering_desc) = if worker_count == 1 {
            (vec![WorkerRings::empty(1)], "single-worker (direct)".to_string())
        } else if bpf_steering_active {
            (
                (0..worker_count)
                    .map(|_| WorkerRings::empty(worker_count))
                    .collect(),
                "kernel cBPF (SO_ATTACH_REUSEPORT_CBPF, 0 ring hops)".to_string(),
            )
        } else {
            let cap = config
                .ring_capacity
                .unwrap_or_else(|| ring::default_ring_capacity(worker_count));
            (
                ring::build_ring_mesh_with_capacity(worker_count, cap),
                format!("SPSC ring mesh ({} rings x {} slots)", worker_count * (worker_count - 1), cap),
            )
        };

        // ── 4. Bind HTTP control-plane socket before spawning threads ────
        let http_server = Arc::new(tiny_http::Server::http(config.control_addr).map_err(|e| {
            io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("failed to bind HTTP control plane on {}: {}", config.control_addr, e),
            )
        })?);
        let bound_control_addr = http_server
            .server_addr()
            .to_ip()
            .unwrap_or(config.control_addr);

        // ── 5. Allocate wakeup eventfds & control channels ───────────────
        let mut wakeups = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            wakeups.push(Arc::new(WorkerWakeup::new()?));
        }

        let mut worker_endpoints = Vec::with_capacity(worker_count);
        let mut cmd_rxs = Vec::with_capacity(worker_count);
        for wakeup in &wakeups {
            let (tx, rx) = mpsc::channel::<WorkerCommand>();
            worker_endpoints.push(WorkerEndpoint {
                tx,
                wakeup: Arc::clone(wakeup),
            });
            cmd_rxs.push(rx);
        }

        log::info!("UDP Relay Server starting");
        log::info!("  Data plane          : {}", bound_data_addr);
        log::info!("  Control plane       : {}", bound_control_addr);
        log::info!("  Workers             : {}", worker_count);
        log::info!("  Packet steering     : {}", steering_desc);
        log::info!("  Batch size          : {}", config.batch_size);
        log::info!(
            "  Timeouts            : active={}s pending={}s",
            config.session_timeout_secs,
            config.pending_timeout_secs
        );
        log::info!("  Max sessions/worker : {}", config.max_sessions_per_worker);
        log::info!(
            "  Idle policy         : {}",
            if config.busy_poll {
                "busy-poll".to_string()
            } else {
                format!("adaptive ({}us spin -> poll)", config.idle_spin_us)
            }
        );
        log::info!(
            "  Control auth        : {}",
            if config.api_key.is_some() {
                "enabled (Bearer)"
            } else {
                "disabled"
            }
        );

        // ── 5. Spawn data-plane worker threads ───────────────────────────
        let mut worker_handles = Vec::with_capacity(worker_count);
        for (i, ((socket, rings), cmd_rx)) in sockets
            .into_iter()
            .zip(worker_rings)
            .zip(cmd_rxs)
            .enumerate()
        {
            let cfg = config.clone();
            let core_opt = worker_cores[i];
            let all_wakeups: Vec<Arc<WorkerWakeup>> = wakeups.clone();
            let shutdown = Arc::clone(&shutdown_flag);

            let handle = thread::Builder::new()
                .name(format!("worker-{i}"))
                .stack_size(2 * 1024 * 1024)
                .spawn(move || {
                    let pinned = core_opt.and_then(|cid| {
                        if core_affinity::set_for_current(cid) {
                            Some(cid.id)
                        } else {
                            log::warn!("[worker-{}] failed to pin to core {}", i, cid.id);
                            None
                        }
                    });

                    worker::run_worker(
                        i as u8,
                        pinned,
                        socket,
                        &cfg,
                        rings,
                        &all_wakeups,
                        &cmd_rx,
                        &shutdown,
                    )
                })?;

            worker_handles.push(handle);
        }

        // ── 6. Spawn control-plane HTTP thread ───────────────────────────
        let ctrl_cfg = config.clone();
        let ctrl_server = Arc::clone(&http_server);
        let ctrl_shutdown = Arc::clone(&shutdown_flag);
        let control_handle = thread::Builder::new()
            .name("control-plane".into())
            .spawn(move || {
                if let Some(cid) = control_core {
                    if !core_affinity::set_for_current(cid) {
                        log::warn!("failed to pin control plane to core {}", cid.id);
                    } else {
                        log::info!("Control plane pinned to core {}", cid.id);
                    }
                }
                log::info!("Control plane listening on {}", bound_control_addr);
                control::run_control_plane(
                    ctrl_server,
                    &ctrl_cfg,
                    worker_endpoints,
                    ctrl_shutdown,
                    start_time,
                    bpf_steering_active,
                );
            })?;

        log::info!("All {} worker(s) started. Relay is live.", worker_count);

        Ok(Self {
            data_addr: bound_data_addr,
            control_addr: bound_control_addr,
            worker_count,
            bpf_steering_active,
            start_time,
            shutdown_flag,
            http_server,
            wakeups,
            worker_handles,
            control_handle: Some(control_handle),
        })
    }

    /// Actual bound UDP data-plane socket address (resolved if port `0` was configured).
    pub fn data_addr(&self) -> SocketAddr {
        self.data_addr
    }

    /// Actual bound HTTP control-plane socket address (resolved if port `0` was configured).
    pub fn control_addr(&self) -> SocketAddr {
        self.control_addr
    }

    /// Number of active data-plane workers.
    pub fn worker_count(&self) -> usize {
        self.worker_count
    }

    /// Whether Linux `SO_ATTACH_REUSEPORT_CBPF` kernel steering is active.
    pub fn bpf_steering_active(&self) -> bool {
        self.bpf_steering_active
    }

    /// Shared shutdown signal flag.
    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown_flag)
    }

    /// Signal shutdown, wake all threads, join them, and return final metrics.
    pub fn shutdown(mut self) -> AggregateMetrics {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> AggregateMetrics {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        self.http_server.unblock();
        for w in &self.wakeups {
            w.wake();
        }

        if let Some(ctrl) = self.control_handle.take() {
            if let Err(e) = ctrl.join() {
                log::error!("control-plane thread panicked: {:?}", e);
            }
        }

        let mut final_metrics = Vec::with_capacity(self.worker_handles.len());
        for (i, handle) in self.worker_handles.drain(..).enumerate() {
            match handle.join() {
                Ok(m) => final_metrics.push(m),
                Err(e) => log::error!("worker-{} thread panicked: {:?}", i, e),
            }
        }

        AggregateMetrics::from_workers(self.start_time.elapsed().as_secs(), final_metrics)
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        if self.control_handle.is_some() || !self.worker_handles.is_empty() {
            let _ = self.stop_and_join();
        }
    }
}

/// Choose CPU core pinning assignments for the control plane and workers.
///
/// - When `pin_cores` is `false` or core detection is unavailable: no pinning.
/// - When `>= 2` cores are available: core 0 is reserved for the control plane,
///   and workers are pinned to cores `1..` (wrapping around if `worker_count`
///   exceeds `cores - 1`, with a warning).
/// - When only 1 core is available: logs a warning and runs unpinned instead of panicking.
fn assign_cores(
    worker_count: usize,
    pin_cores: bool,
) -> (
    Option<core_affinity::CoreId>,
    Vec<Option<core_affinity::CoreId>>,
) {
    if !pin_cores {
        return (None, vec![None; worker_count]);
    }

    let Some(core_ids) = core_affinity::get_core_ids() else {
        log::warn!("could not detect CPU core IDs; running unpinned");
        return (None, vec![None; worker_count]);
    };

    if core_ids.len() < 2 {
        log::warn!(
            "only {} CPU core detected; running control plane and workers without dedicated core isolation",
            core_ids.len()
        );
        return (None, vec![None; worker_count]);
    }

    let control_core = Some(core_ids[0]);
    let worker_pool = &core_ids[1..];
    if worker_count > worker_pool.len() {
        log::warn!(
            "requested {} workers with only {} worker cores available; multiple workers will share cores",
            worker_count,
            worker_pool.len()
        );
    }

    let worker_cores = (0..worker_count)
        .map(|i| Some(worker_pool[i % worker_pool.len()]))
        .collect();

    (control_core, worker_cores)
}
