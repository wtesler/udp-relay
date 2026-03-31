/// Core worker loop: recv → route → send.
///
/// Each worker runs on a dedicated OS thread pinned to a CPU core.
/// It owns its own session table, socket, and I/O buffers.
/// Cross-worker packets arrive via the SPSC ring mesh.

use std::sync::Arc;

use crate::config::Config;
use crate::control::WorkerCommand;
use crate::io::{self, RecvState, SendState};
use crate::metrics::WorkerMetrics;
use crate::protocol::{self, PacketType};
use crate::ring::RingMesh;
use crate::session::{LookupResult, SessionTable};
use crate::timer::CoarseClock;

/// Maximum commands to drain from the control channel per loop iteration.
const MAX_COMMANDS_PER_ITER: usize = 16;

/// Maximum ring-buffer entries to drain per loop iteration.
const MAX_RING_DRAIN: usize = 128;

/// Run a worker on the current thread. This function never returns.
pub fn run_worker(
    worker_id: u8,
    core_id: usize,
    config: &Config,
    ring_mesh: &Arc<RingMesh>,
    cmd_rx: &std::sync::mpsc::Receiver<WorkerCommand>,
) {
    log::info!("[worker-{}] starting on core {}", worker_id, core_id);

    // Create our SO_REUSEPORT socket (same addr as every other worker).
    let fd = io::create_socket(config.bind_addr, config.recv_buf_size, config.send_buf_size)
        .expect("failed to create socket");

    log::info!(
        "[worker-{}] bound to {} (fd={})",
        worker_id,
        config.bind_addr,
        fd
    );

    // Pre-allocate all I/O state, then wire up internal pointers.
    let mut recv = RecvState::new();
    let mut send = SendState::new();
    recv.init(); // must be called after final move
    send.init();

    // Session table — fully owned by this worker.
    let mut sessions = SessionTable::new(
        worker_id,
        config.max_sessions_per_worker,
        config.session_timeout_secs,
        config.pending_timeout_secs,
    );

    let mut metrics = WorkerMetrics::new();
    let worker_count = ring_mesh.worker_count();
    let mut clock = CoarseClock::new();

    loop {
        clock.tick();
        let now = clock.now_secs();

        // ── 1. Drain control-plane commands ──────────────────────────
        drain_commands(worker_id, cmd_rx, &mut sessions, &mut metrics, now);

        // ── 2. Drain incoming forwarded packets from other workers ──
        drain_rings(
            worker_id,
            fd,
            ring_mesh,
            &mut send,
            &mut sessions,
            &mut metrics,
            now,
        );

        // ── 3. Receive batch from kernel ─────────────────────────────
        let count = match io::recv_batch(fd, &mut recv) {
            Ok(n) => n,
            Err(e) => {
                log::error!("[worker-{}] recvmmsg error: {}", worker_id, e);
                continue;
            }
        };

        if count > 0 {
            metrics.recv_syscalls += 1;
            metrics.packets_received += count as u64;
        }

        // ── 4. Process each received datagram ────────────────────────
        for i in 0..count {
            let (addr, data) = recv.get_packet(i);

            // Parse header.
            let header = match protocol::decode(data) {
                Some(h) => h,
                None => {
                    metrics.packets_dropped += 1;
                    continue;
                }
            };

            // Handle disconnect.
            if header.packet_type == PacketType::Disconnect {
                let slab_key = header.session_index() as usize;
                sessions.remove(slab_key);
                continue;
            }

            // Check if this packet's session is owned by our worker.
            let owner = header.worker_id();
            if owner != worker_id {
                // Forward to the correct worker via the ring.
                if (owner as usize) < worker_count {
                    let ring = ring_mesh.get(worker_id as usize, owner as usize);
                    if !ring.try_push(addr, data) {
                        metrics.packets_dropped += 1; // ring full
                    } else {
                        metrics.packets_forwarded_out += 1;
                    }
                } else {
                    metrics.packets_dropped += 1;
                }
                continue;
            }

            // Dynamically learn the endpoint and get the peer's address.
            let slab_key = header.session_index() as usize;
            match sessions.learn_and_relay(slab_key, header.is_peer_b(), addr, now) {
                LookupResult::Relay { peer_addr, slab_key } => {
                    // Don't forward to 0.0.0.0:0 (invalid argument to sendmmsg)
                    if peer_addr != crate::session::CompactAddr::ZERO {
                        // Relay: strip the 5-byte header and forward the payload.
                        let payload = &data[protocol::HEADER_SIZE..];
                        if send.queue(peer_addr, payload) {
                            // Batch is full — flush now.
                            flush_send(fd, &mut send, &mut metrics);
                        }
                        metrics.packets_relayed += 1;
                    } else {
                        metrics.packets_dropped += 1;
                    }
                    sessions.touch(slab_key, now);
                }
                LookupResult::Pending => {
                    // Session exists but peer hasn't joined yet; drop.
                    metrics.packets_dropped += 1;
                }
                LookupResult::NotFound => {
                    metrics.packets_dropped += 1;
                }
            }
        }

        // ── 5. Flush any remaining queued sends ──────────────────────
        if send.pending > 0 {
            flush_send(fd, &mut send, &mut metrics);
        }

        // ── 6. Periodic maintenance ──────────────────────────────────
        let reaped = sessions.maybe_sweep(false, now);
        if reaped > 0 {
            metrics.sessions_expired += reaped as u64;
            log::debug!("[worker-{}] reaped {} expired sessions", worker_id, reaped);
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn drain_commands(
    worker_id: u8,
    cmd_rx: &std::sync::mpsc::Receiver<WorkerCommand>,
    sessions: &mut SessionTable,
    metrics: &mut WorkerMetrics,
    now: u32,
) {
    for _ in 0..MAX_COMMANDS_PER_ITER {
        match cmd_rx.try_recv() {
            Ok(cmd) => match cmd {
                WorkerCommand::CreateSession {
                    join_code,
                    response_tx,
                } => {
                    let token = sessions.create(join_code, now);
                    metrics.sessions_created += 1;
                    metrics.sessions_pending += 1;
                    let _ = response_tx.send(Ok(token));
                    log::debug!(
                        "[worker-{}] created session token={:#010x} join_code={}",
                        worker_id,
                        token,
                        join_code
                    );
                }
                WorkerCommand::JoinSession {
                    join_code,
                    response_tx,
                } => match sessions.join(join_code, now) {
                    Ok(token) => {
                        metrics.sessions_active += 1;
                        if metrics.sessions_pending > 0 {
                            metrics.sessions_pending -= 1;
                        }
                        let _ = response_tx.send(Ok(token));
                        log::debug!(
                            "[worker-{}] joined session token={:#010x} join_code={}",
                            worker_id,
                            token,
                            join_code
                        );
                    }
                    Err(e) => {
                        let _ = response_tx.send(Err(e.to_string()));
                    }
                },
                WorkerCommand::DestroySession { token } => {
                    sessions.remove_by_token(token);
                    if metrics.sessions_active > 0 {
                        metrics.sessions_active -= 1;
                    }
                    log::debug!(
                        "[worker-{}] destroyed session token={:#010x}",
                        worker_id,
                        token
                    );
                }
            },
            Err(std::sync::mpsc::TryRecvError::Empty) => break,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                log::warn!("[worker-{}] command channel disconnected", worker_id);
                break;
            }
        }
    }
}

fn drain_rings(
    worker_id: u8,
    fd: std::os::unix::io::RawFd,
    ring_mesh: &Arc<RingMesh>,
    send: &mut SendState,
    sessions: &mut SessionTable,
    metrics: &mut WorkerMetrics,
    now: u32,
) {
    let worker_count = ring_mesh.worker_count();
    for src in 0..worker_count {
        if src == worker_id as usize {
            continue;
        }
        let ring = ring_mesh.get(src, worker_id as usize);
        for _ in 0..MAX_RING_DRAIN {
            match ring.try_pop() {
                Some((addr, data)) => {
                    metrics.packets_forwarded_in += 1;

                    // Parse header to get session index.
                    let header = match protocol::decode(data) {
                        Some(h) => h,
                        None => {
                            metrics.packets_dropped += 1;
                            continue;
                        }
                    };

                    // Look up session by index directly and learn the source address.
                    let slab_key = header.session_index() as usize;
                    match sessions.learn_and_relay(slab_key, header.is_peer_b(), addr, now) {
                        LookupResult::Relay { peer_addr, slab_key } => {
                            if peer_addr != crate::session::CompactAddr::ZERO {
                                let payload = &data[protocol::HEADER_SIZE..];
                                if send.queue(peer_addr, payload) {
                                    flush_send(fd, send, metrics);
                                }
                                metrics.packets_relayed += 1;
                            } else {
                                metrics.packets_dropped += 1;
                            }
                            sessions.touch(slab_key, now);
                        }
                        _ => {
                            metrics.packets_dropped += 1;
                        }
                    }
                }
                None => break,
            }
        }
    }
}

#[inline]
fn flush_send(fd: std::os::unix::io::RawFd, send: &mut SendState, metrics: &mut WorkerMetrics) {
    match io::send_batch(fd, send) {
        Ok(_) => {
            metrics.send_syscalls += 1;
        }
        Err(e) => {
            log::error!("sendmmsg error: {}", e);
        }
    }
}
