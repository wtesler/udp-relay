/// High-performance, lock-free, thread-per-core UDP relay server.
///
/// Architecture:
///   - One OS thread per CPU core, each pinned via `core_affinity`
///   - Each thread owns a `SO_REUSEPORT` socket bound to the same address
///   - Session tables are per-worker (no shared state on the data path)
///   - Cross-worker packet forwarding via lock-free SPSC ring buffers
///   - Batched I/O via `recvmmsg` / `sendmmsg` (Linux-only)
///   - HTTP control plane on a separate thread for session create/join/destroy

mod config;
mod control;
mod io;
mod metrics;
mod protocol;
mod ring;
mod session;
mod timer;
mod worker;

use std::sync::mpsc;
use std::sync::Arc;
use std::thread;

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_timestamp_millis()
        .init();

    let config = config::Config::from_args();

    log::info!("╔═══════════════════════════════════════════════════════╗");
    log::info!("║          UDP Relay Server — Starting Up               ║");
    log::info!("╚═══════════════════════════════════════════════════════╝");
    log::info!("  Data plane : {}", config.bind_addr);
    log::info!("  Control    : {}", config.control_addr);
    log::info!("  Workers    : {}", config.worker_count);
    log::info!("  Batch size : {}", config.batch_size);
    log::info!("  Session timeout : {}s", config.session_timeout_secs);
    log::info!("  Max sessions/worker : {}", config.max_sessions_per_worker);
    log::info!(
        "  Socket buffers : recv={}MiB send={}MiB",
        config.recv_buf_size / (1024 * 1024),
        config.send_buf_size / (1024 * 1024),
    );

    // ── Detect CPU cores ──────────────────────────────────────────
    let core_ids = core_affinity::get_core_ids().expect("failed to get CPU core IDs");
    if core_ids.len() < 2 {
        panic!("UDP relay requires at least 2 CPU cores (1 for control plane, >=1 for workers).");
    }

    let control_core = core_ids[0];
    let worker_cores = &core_ids[1..];
    let worker_count = config.worker_count.min(worker_cores.len());

    log::info!(
        "  Available cores: {} (1 reserved for control, using {} for workers)",
        core_ids.len(),
        worker_count
    );

    // ── Create cross-worker ring mesh ─────────────────────────────
    let ring_mesh = Arc::new(ring::RingMesh::new(worker_count));

    // ── Create command channels (control plane → workers) ─────────
    let mut cmd_txs = Vec::with_capacity(worker_count);
    let mut cmd_rxs = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let (tx, rx) = mpsc::channel();
        cmd_txs.push(tx);
        cmd_rxs.push(Some(rx));
    }

    // ── Spawn worker threads ──────────────────────────────────────
    let mut worker_handles = Vec::with_capacity(worker_count);

    for i in 0..worker_count {
        let core_id = worker_cores[i];
        let config = config.clone();
        let ring_mesh = Arc::clone(&ring_mesh);
        let cmd_rx = cmd_rxs[i].take().unwrap();

        let handle = thread::Builder::new()
            .name(format!("worker-{}", i))
            .stack_size(2 * 1024 * 1024) // 2 MiB stack
            .spawn(move || {
                // Pin to core.
                if !core_affinity::set_for_current(core_id) {
                    log::warn!("[worker-{}] failed to pin to core {:?}", i, core_id);
                }

                worker::run_worker(
                    i as u8,
                    core_id.id,
                    &config,
                    &ring_mesh,
                    &cmd_rx,
                );
            })
            .expect("failed to spawn worker thread");

        worker_handles.push(handle);
    }

    // ── Spawn control-plane thread ────────────────────────────────
    let control_config = config.clone();
    let control_handle = thread::Builder::new()
        .name("control-plane".into())
        .spawn(move || {
            // Pin control plane and its internally spawned threads to the reserved core.
            if !core_affinity::set_for_current(control_core) {
                log::warn!("failed to pin control plane to core {:?}", control_core);
            }
            control::run_control_plane(&control_config, cmd_txs);
        })
        .expect("failed to spawn control-plane thread");

    log::info!("All workers started. Relay is live.");

    // ── Wait for workers (they run forever) ───────────────────────
    for handle in worker_handles {
        handle.join().expect("worker thread panicked");
    }
    control_handle.join().expect("control-plane thread panicked");
}
