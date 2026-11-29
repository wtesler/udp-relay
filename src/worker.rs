//! Core data-plane worker loop: recv -> route -> send.
//!
//! Each worker runs on a dedicated OS thread (optionally pinned to a CPU core),
//! owning its own `SO_REUSEPORT` UDP socket, [`SessionTable`], and heap-pinned
//! [`RecvState`]/[`SendState`] buffers. Cross-worker packets arrive via
//! wait-free SPSC rings and wake parked workers via `eventfd`.

use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};

use crate::config::Config;
use crate::control::WorkerCommand;
use crate::io::{self, RecvState, SendState, WorkerWakeup};
use crate::metrics::WorkerMetrics;
use crate::protocol::{self, PacketHeader, PacketType};
use crate::ring::WorkerRings;
use crate::session::{DisconnectOutcome, LookupResult, PeerAddr, SessionTable};
use crate::timer::CoarseClock;

/// Maximum control-plane commands drained per worker loop iteration.
const MAX_COMMANDS_PER_ITER: usize = 32;

/// Maximum packets drained per incoming SPSC ring per loop iteration.
const MAX_RING_DRAIN_PER_SRC: usize = 128;

/// Maximum poll timeout (ms) while parked so timeout sweeps still run promptly.
const IDLE_POLL_TIMEOUT_MS: i32 = 250;

/// Run a data-plane worker loop on the current thread until `shutdown` is set.
///
/// Returns the worker's final [`WorkerMetrics`] snapshot upon clean exit.
#[allow(clippy::too_many_arguments)]
pub fn run_worker(
    worker_id: u8,
    pinned_core: Option<usize>,
    socket: OwnedFd,
    config: &Config,
    mut rings: WorkerRings,
    wakeups: &[Arc<WorkerWakeup>],
    cmd_rx: &mpsc::Receiver<WorkerCommand>,
    shutdown: &Arc<AtomicBool>,
) -> WorkerMetrics {
    let fd = socket.as_raw_fd();
    match pinned_core {
        Some(core) => log::info!("[worker-{}] started on core {} (fd={})", worker_id, core, fd),
        None => log::info!("[worker-{}] started unpinned (fd={})", worker_id, fd),
    }

    let mut recv = RecvState::new(config.batch_size);
    let mut send = SendState::new(config.batch_size);

    let mut sessions = SessionTable::new(
        worker_id,
        config.max_sessions_per_worker,
        config.session_timeout_secs,
        config.pending_timeout_secs,
    );

    let mut metrics = WorkerMetrics::new(worker_id);
    let worker_count = rings.worker_count();
    let my_wakeup = &wakeups[worker_id as usize];

    let mut clock = CoarseClock::new();
    let mut last_work_us: u64 = 0;
    let mut last_sweep_ms: u64 = 0;
    let sweep_batch_slots = (config.max_sessions_per_worker / 10).clamp(64, 4096);

    while !shutdown.load(Ordering::Relaxed) {
        clock.tick();
        let now_ms = clock.now_millis();
        let mut did_work = false;

        // ── 1. Drain control-plane commands ──────────────────────────────
        if drain_commands(worker_id, cmd_rx, &mut sessions, &mut metrics, now_ms) > 0 {
            did_work = true;
        }

        // ── 2. Drain incoming cross-worker SPSC rings (if allocated) ─────
        if rings.has_rings()
            && drain_rings(
                fd,
                &mut rings,
                send.as_mut(),
                &mut sessions,
                &mut metrics,
                now_ms,
            ) > 0
        {
            did_work = true;
            // Flush ring-copied sends before zero-copy local recv batch.
            if send.pending() > 0 {
                flush_send(fd, send.as_mut(), &mut metrics);
            }
        }

        // ── 3. Receive batch from kernel ─────────────────────────────────
        let count = match io::recv_batch(fd, recv.as_mut()) {
            Ok(n) => n,
            Err(e) => {
                log::error!("[worker-{}] recvmmsg error: {}", worker_id, e);
                0
            }
        };

        if count > 0 {
            did_work = true;
            metrics.recv_syscalls += 1;
            metrics.packets_received += count as u64;

            // Bitmask of destination workers we forwarded packets to in this batch.
            let mut forwarded_mask: u64 = 0;

            // ── 4. Process each received datagram (zero-copy local send) ─
            for i in 0..count {
                let pkt = recv.get_packet(i);

                if pkt.truncated {
                    metrics.packets_truncated += 1;
                    metrics.packets_dropped += 1;
                    continue;
                }

                let header = match protocol::decode(pkt.data) {
                    Some(h) => h,
                    None => {
                        metrics.packets_dropped += 1;
                        continue;
                    }
                };

                // Route to owning worker before inspecting session state.
                let owner = header.worker_id();
                if owner != worker_id {
                    let owner_idx = owner as usize;
                    if owner_idx < worker_count {
                        if let Some(prod) =
                            rings.outgoing.get_mut(owner_idx).and_then(Option::as_mut)
                        {
                            if prod.try_push(pkt.addr, pkt.data) {
                                metrics.packets_forwarded_out += 1;
                                forwarded_mask |= 1u64 << owner_idx;
                            } else {
                                metrics.ring_drops += 1;
                                metrics.packets_dropped += 1;
                            }
                        } else {
                            metrics.packets_dropped += 1;
                        }
                    } else {
                        metrics.packets_dropped += 1;
                    }
                    continue;
                }

                // SAFETY: `pkt.data` points into `recv.bufs[i]`, which stays immutable
                // for the duration of this `if count > 0` block; `send` is flushed
                // unconditionally below before `recv` is mutated again.
                process_local_packet::<true>(
                    fd,
                    header,
                    pkt.addr,
                    pkt.data,
                    send.as_mut(),
                    &mut sessions,
                    &mut metrics,
                    now_ms,
                );
            }

            // ── 5. Flush all zero-copy queued sends before next recv_batch ─
            if send.pending() > 0 {
                flush_send(fd, send.as_mut(), &mut metrics);
            }

            // Wake any sleeping destination workers once per batch (Dekker barrier).
            if forwarded_mask != 0 {
                std::sync::atomic::fence(Ordering::SeqCst);
                let mut mask = forwarded_mask;
                while mask != 0 {
                    let dst = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    wakeups[dst].wake_if_sleeping();
                }
            }
        }

        // ── 6. Time-based incremental timeout sweep (every 250ms) ────────
        if now_ms.saturating_sub(last_sweep_ms) >= 250 {
            last_sweep_ms = now_ms;
            let swept = sessions.sweep_batch(sweep_batch_slots, now_ms);
            if swept.peers_expired > 0 || swept.sessions_expired > 0 {
                metrics.peers_expired += swept.peers_expired as u64;
                metrics.sessions_expired += swept.sessions_expired as u64;
                log::debug!(
                    "[worker-{}] timeout sweep evicted {} peer(s), expired {} session(s)",
                    worker_id,
                    swept.peers_expired,
                    swept.sessions_expired
                );
            }
        }

        // ── 7. Adaptive idle strategy ────────────────────────────────────
        if did_work {
            last_work_us = clock.now_micros();
        } else if config.busy_poll {
            std::hint::spin_loop();
        } else {
            let idle_us = clock.now_micros().saturating_sub(last_work_us);
            if idle_us < config.idle_spin_us {
                std::hint::spin_loop();
            } else {
                // Dekker handshake: announce sleeping, fence, re-check work sources.
                my_wakeup.set_sleeping(true);
                std::sync::atomic::fence(Ordering::SeqCst);

                let work_pending = shutdown.load(Ordering::Relaxed)
                    || rings.has_incoming()
                    || drain_commands(worker_id, cmd_rx, &mut sessions, &mut metrics, now_ms) > 0;

                if work_pending {
                    my_wakeup.set_sleeping(false);
                    last_work_us = clock.now_micros();
                } else {
                    metrics.idle_parks += 1;
                    io::poll_for_work(fd, my_wakeup, IDLE_POLL_TIMEOUT_MS);
                    my_wakeup.set_sleeping(false);
                    clock.tick();
                    last_work_us = clock.now_micros();
                }
            }
        }
    }

    // Drain any final queued sends and synchronize gauges before exiting.
    if send.pending() > 0 {
        flush_send(fd, send.as_mut(), &mut metrics);
    }
    metrics.sessions_active = sessions.active_count();
    metrics.sessions_pending = sessions.pending_count();

    log::info!("[worker-{}] shutting down ({})", worker_id, metrics);
    metrics
}

// ---------------------------------------------------------------------------
// Unified local packet handler
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
#[inline]
fn process_local_packet<const ZERO_COPY: bool>(
    fd: RawFd,
    header: PacketHeader,
    addr: PeerAddr,
    data: &[u8],
    mut send: Pin<&mut SendState>,
    sessions: &mut SessionTable,
    metrics: &mut WorkerMetrics,
    now_ms: u64,
) {
    let slab_key = header.session_index();
    let generation = header.generation();
    let peer_id = header.peer_id();

    match header.packet_type {
        PacketType::Data => {
            match sessions.learn_and_relay(slab_key, generation, peer_id, addr, now_ms) {
                LookupResult::Relay { target_mask, peers } => {
                    let payload = &data[protocol::HEADER_SIZE..];
                    let payload_len = payload.len() as u64;
                    let mut mask = target_mask;
                    let mut sent_count = 0u64;

                    // Bitmask fan-out: for 2-peer sessions this executes once;
                    // for N-peer rooms it queues all N-1 peers into one sendmmsg
                    // batch pointing to the exact same zero-copy recv buffer.
                    while mask != 0 {
                        let dst = mask.trailing_zeros() as usize;
                        mask &= mask - 1;
                        let peer_addr = peers[dst];
                        let full = if ZERO_COPY {
                            // SAFETY: Caller guarantees `data` remains valid until `send_batch` flushes.
                            unsafe { send.as_mut().queue_zero_copy(peer_addr, payload) }
                        } else {
                            send.as_mut().queue(peer_addr, payload)
                        };
                        if full {
                            flush_send(fd, send.as_mut(), metrics);
                        }
                        sent_count += 1;
                    }

                    metrics.packets_relayed += sent_count;
                    metrics.bytes_relayed += sent_count * payload_len;
                }
                LookupResult::NoTargets | LookupResult::NotFound => {
                    metrics.packets_dropped += 1;
                }
            }
        }
        PacketType::Heartbeat => {
            if sessions.heartbeat(slab_key, generation, peer_id, addr, now_ms) {
                metrics.heartbeats_received += 1;
            } else {
                metrics.packets_dropped += 1;
            }
        }
        PacketType::Disconnect => match sessions.disconnect_peer(slab_key, generation, peer_id) {
            DisconnectOutcome::PeerLeft => {
                metrics.disconnects_received += 1;
            }
            DisconnectOutcome::SessionClosed => {
                metrics.disconnects_received += 1;
                metrics.sessions_closed += 1;
            }
            DisconnectOutcome::NotFound => {
                metrics.packets_dropped += 1;
            }
        },
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn drain_commands(
    worker_id: u8,
    cmd_rx: &mpsc::Receiver<WorkerCommand>,
    sessions: &mut SessionTable,
    metrics: &mut WorkerMetrics,
    now_ms: u64,
) -> usize {
    let mut processed = 0usize;
    for _ in 0..MAX_COMMANDS_PER_ITER {
        match cmd_rx.try_recv() {
            Ok(cmd) => {
                processed += 1;
                match cmd {
                    WorkerCommand::Create {
                        join_code,
                        max_peers,
                        response_tx,
                    } => {
                        let res = sessions.create(join_code, max_peers, now_ms);
                        if let Ok(token) = res {
                            metrics.sessions_created += 1;
                            log::debug!(
                                "[worker-{}] created session token={} join_code={} max_peers={}",
                                worker_id,
                                protocol::format_token(token),
                                protocol::format_join_code(join_code),
                                max_peers,
                            );
                        }
                        let _ = response_tx.send(res);
                    }
                    WorkerCommand::Join {
                        join_code,
                        response_tx,
                    } => {
                        let res = sessions.join(join_code, now_ms);
                        if let Ok(joined) = res {
                            log::debug!(
                                "[worker-{}] joined session token={} peer_id={} ({}/{}) join_code={}",
                                worker_id,
                                protocol::format_token(joined.token),
                                joined.peer_id,
                                joined.peer_count,
                                joined.max_peers,
                                protocol::format_join_code(join_code),
                            );
                        }
                        let _ = response_tx.send(res);
                    }
                    WorkerCommand::Info { token, response_tx } => {
                        let _ = response_tx.send(sessions.info_by_token(token));
                    }
                    WorkerCommand::DisconnectPeer { token, response_tx } => {
                        let outcome = sessions.disconnect_peer_by_token(token);
                        if outcome == DisconnectOutcome::SessionClosed {
                            metrics.sessions_closed += 1;
                        }
                        let _ = response_tx.send(outcome);
                    }
                    WorkerCommand::Destroy { token, response_tx } => {
                        let removed = sessions.remove_by_token(token);
                        if removed {
                            metrics.sessions_closed += 1;
                            log::debug!(
                                "[worker-{}] destroyed session token={}",
                                worker_id,
                                protocol::format_token(token),
                            );
                        }
                        let _ = response_tx.send(removed);
                    }
                    WorkerCommand::GetMetrics { response_tx } => {
                        metrics.sessions_active = sessions.active_count();
                        metrics.sessions_pending = sessions.pending_count();
                        let _ = response_tx.send(metrics.clone());
                    }
                }
            }
            Err(mpsc::TryRecvError::Empty) => break,
            Err(mpsc::TryRecvError::Disconnected) => break,
        }
    }
    processed
}

fn drain_rings(
    fd: RawFd,
    rings: &mut WorkerRings,
    mut send: Pin<&mut SendState>,
    sessions: &mut SessionTable,
    metrics: &mut WorkerMetrics,
    now_ms: u64,
) -> usize {
    let mut drained = 0usize;
    for consumer in &mut rings.incoming {
        for _ in 0..MAX_RING_DRAIN_PER_SRC {
            let popped = consumer.try_pop_with(|addr, data| {
                metrics.packets_forwarded_in += 1;
                if let Some(header) = protocol::decode(data) {
                    process_local_packet::<false>(
                        fd,
                        header,
                        addr,
                        data,
                        send.as_mut(),
                        sessions,
                        metrics,
                        now_ms,
                    );
                } else {
                    metrics.packets_dropped += 1;
                }
            });
            if popped.is_some() {
                drained += 1;
            } else {
                break;
            }
        }
    }
    drained
}

#[inline]
fn flush_send(fd: RawFd, send: Pin<&mut SendState>, metrics: &mut WorkerMetrics) {
    let outcome = io::send_batch(fd, send);
    metrics.send_syscalls += outcome.syscalls;
    metrics.send_errors += outcome.errors as u64;
}
