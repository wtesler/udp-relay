//! Per-worker and aggregate performance metrics.
//!
//! Each worker maintains its own [`WorkerMetrics`] struct entirely on its own
//! thread — zero atomics and zero cross-core contention on the data path.
//! Snapshots are queried on demand by the control plane via
//! [`crate::control::WorkerCommand::GetMetrics`].

use serde::Serialize;

/// Per-worker performance and session counters.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct WorkerMetrics {
    /// Worker identifier.
    pub worker_id: u8,
    /// Total datagrams received via `recvmmsg`.
    pub packets_received: u64,
    /// Datagrams successfully relayed to a peer.
    pub packets_relayed: u64,
    /// Total bytes of payload relayed to peers.
    pub bytes_relayed: u64,
    /// Heartbeat packets processed.
    pub heartbeats_received: u64,
    /// Disconnect packets processed.
    pub disconnects_received: u64,
    /// Datagrams dropped (malformed header, unknown/stale session, pending peer, ring full, truncated).
    pub packets_dropped: u64,
    /// Datagrams dropped specifically due to truncation (`MSG_TRUNC`).
    pub packets_truncated: u64,
    /// Datagrams dropped specifically because a cross-worker SPSC ring was full.
    pub ring_drops: u64,
    /// Datagrams that failed during `sendmmsg`.
    pub send_errors: u64,
    /// Datagrams forwarded to another worker via an SPSC ring.
    pub packets_forwarded_out: u64,
    /// Datagrams received from another worker via an SPSC ring.
    pub packets_forwarded_in: u64,
    /// Currently active (two-peer) sessions owned by this worker.
    pub sessions_active: u32,
    /// Currently pending (waiting-for-joiner) sessions owned by this worker.
    pub sessions_pending: u32,
    /// Cumulative sessions created on this worker.
    pub sessions_created: u64,
    /// Cumulative sessions reaped by the timeout sweeper.
    pub sessions_expired: u64,
    /// Cumulative individual peers evicted due to inactivity timeout.
    pub peers_expired: u64,
    /// Cumulative sessions closed via Disconnect packet or control-plane DELETE.
    pub sessions_closed: u64,
    /// Number of `recvmmsg` syscalls that returned >= 1 packet.
    pub recv_syscalls: u64,
    /// Number of `sendmmsg` syscalls executed.
    pub send_syscalls: u64,
    /// Number of times the worker parked in `poll()` while idle.
    pub idle_parks: u64,
}

impl WorkerMetrics {
    pub fn new(worker_id: u8) -> Self {
        Self {
            worker_id,
            ..Self::default()
        }
    }
}

/// Aggregated metrics across all workers, served by `GET /metrics`.
#[derive(Debug, Clone, Serialize)]
pub struct AggregateMetrics {
    pub uptime_secs: u64,
    pub worker_count: usize,
    pub packets_received: u64,
    pub packets_relayed: u64,
    pub bytes_relayed: u64,
    pub heartbeats_received: u64,
    pub disconnects_received: u64,
    pub packets_dropped: u64,
    pub packets_truncated: u64,
    pub ring_drops: u64,
    pub send_errors: u64,
    pub packets_forwarded_out: u64,
    pub packets_forwarded_in: u64,
    pub sessions_active: u64,
    pub sessions_pending: u64,
    pub sessions_created: u64,
    pub sessions_expired: u64,
    pub peers_expired: u64,
    pub sessions_closed: u64,
    pub recv_syscalls: u64,
    pub send_syscalls: u64,
    pub idle_parks: u64,
    pub workers: Vec<WorkerMetrics>,
}

impl AggregateMetrics {
    /// Aggregate a list of per-worker snapshots.
    pub fn from_workers(uptime_secs: u64, mut workers: Vec<WorkerMetrics>) -> Self {
        workers.sort_by_key(|w| w.worker_id);
        let mut agg = Self {
            uptime_secs,
            worker_count: workers.len(),
            packets_received: 0,
            packets_relayed: 0,
            bytes_relayed: 0,
            heartbeats_received: 0,
            disconnects_received: 0,
            packets_dropped: 0,
            packets_truncated: 0,
            ring_drops: 0,
            send_errors: 0,
            packets_forwarded_out: 0,
            packets_forwarded_in: 0,
            sessions_active: 0,
            sessions_pending: 0,
            sessions_created: 0,
            sessions_expired: 0,
            peers_expired: 0,
            sessions_closed: 0,
            recv_syscalls: 0,
            send_syscalls: 0,
            idle_parks: 0,
            workers: Vec::new(),
        };

        for w in &workers {
            agg.packets_received += w.packets_received;
            agg.packets_relayed += w.packets_relayed;
            agg.bytes_relayed += w.bytes_relayed;
            agg.heartbeats_received += w.heartbeats_received;
            agg.disconnects_received += w.disconnects_received;
            agg.packets_dropped += w.packets_dropped;
            agg.packets_truncated += w.packets_truncated;
            agg.ring_drops += w.ring_drops;
            agg.send_errors += w.send_errors;
            agg.packets_forwarded_out += w.packets_forwarded_out;
            agg.packets_forwarded_in += w.packets_forwarded_in;
            agg.sessions_active += w.sessions_active as u64;
            agg.sessions_pending += w.sessions_pending as u64;
            agg.sessions_created += w.sessions_created;
            agg.sessions_expired += w.sessions_expired;
            agg.peers_expired += w.peers_expired;
            agg.sessions_closed += w.sessions_closed;
            agg.recv_syscalls += w.recv_syscalls;
            agg.send_syscalls += w.send_syscalls;
            agg.idle_parks += w.idle_parks;
        }
        agg.workers = workers;
        agg
    }

    /// Render metrics in Prometheus text exposition format (0.0.4).
    pub fn to_prometheus(&self) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(2048);

        let _ = writeln!(out, "# HELP udp_relay_uptime_seconds Server uptime in seconds.");
        let _ = writeln!(out, "# TYPE udp_relay_uptime_seconds gauge");
        let _ = writeln!(out, "udp_relay_uptime_seconds {}", self.uptime_secs);

        let _ = writeln!(out, "# HELP udp_relay_workers Number of data-plane workers.");
        let _ = writeln!(out, "# TYPE udp_relay_workers gauge");
        let _ = writeln!(out, "udp_relay_workers {}", self.worker_count);

        macro_rules! counter {
            ($name:expr, $help:expr, $val:expr) => {
                let _ = writeln!(out, "# HELP {} {}", $name, $help);
                let _ = writeln!(out, "# TYPE {} counter", $name);
                let _ = writeln!(out, "{} {}", $name, $val);
            };
        }

        macro_rules! gauge {
            ($name:expr, $help:expr, $val:expr) => {
                let _ = writeln!(out, "# HELP {} {}", $name, $help);
                let _ = writeln!(out, "# TYPE {} gauge", $name);
                let _ = writeln!(out, "{} {}", $name, $val);
            };
        }

        counter!("udp_relay_packets_received_total", "Total UDP packets received.", self.packets_received);
        counter!("udp_relay_packets_relayed_total", "Total UDP packets relayed to peers.", self.packets_relayed);
        counter!("udp_relay_bytes_relayed_total", "Total payload bytes relayed.", self.bytes_relayed);
        counter!("udp_relay_heartbeats_received_total", "Total heartbeat packets received.", self.heartbeats_received);
        counter!("udp_relay_disconnects_received_total", "Total disconnect packets received.", self.disconnects_received);
        counter!("udp_relay_packets_dropped_total", "Total packets dropped.", self.packets_dropped);
        counter!("udp_relay_packets_truncated_total", "Total truncated packets dropped.", self.packets_truncated);
        counter!("udp_relay_ring_drops_total", "Total packets dropped due to full SPSC ring.", self.ring_drops);
        counter!("udp_relay_send_errors_total", "Total datagrams that failed to send.", self.send_errors);
        counter!("udp_relay_packets_forwarded_out_total", "Total packets pushed to SPSC rings.", self.packets_forwarded_out);
        counter!("udp_relay_packets_forwarded_in_total", "Total packets popped from SPSC rings.", self.packets_forwarded_in);
        gauge!("udp_relay_sessions_active", "Currently active two-peer sessions.", self.sessions_active);
        gauge!("udp_relay_sessions_pending", "Currently pending sessions awaiting joiner.", self.sessions_pending);
        counter!("udp_relay_sessions_created_total", "Total sessions created.", self.sessions_created);
        counter!("udp_relay_sessions_expired_total", "Total sessions expired by timeout.", self.sessions_expired);
        counter!("udp_relay_peers_expired_total", "Total individual peers evicted by timeout.", self.peers_expired);
        counter!("udp_relay_sessions_closed_total", "Total sessions explicitly closed.", self.sessions_closed);
        counter!("udp_relay_recv_syscalls_total", "Total non-empty recvmmsg syscalls.", self.recv_syscalls);
        counter!("udp_relay_send_syscalls_total", "Total sendmmsg syscalls.", self.send_syscalls);
        counter!("udp_relay_idle_parks_total", "Total worker idle poll parks.", self.idle_parks);

        out
    }
}

impl std::fmt::Display for WorkerMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "worker={} rx={} tx={} bytes={} hb={} disc={} drop={} trunc={} ring_drop={} send_err={} fwd_out={} fwd_in={} active={} pending={} created={} expired={} closed={}",
            self.worker_id,
            self.packets_received,
            self.packets_relayed,
            self.bytes_relayed,
            self.heartbeats_received,
            self.disconnects_received,
            self.packets_dropped,
            self.packets_truncated,
            self.ring_drops,
            self.send_errors,
            self.packets_forwarded_out,
            self.packets_forwarded_in,
            self.sessions_active,
            self.sessions_pending,
            self.sessions_created,
            self.sessions_expired,
            self.sessions_closed,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregates_worker_metrics_and_renders_prometheus() {
        let mut w0 = WorkerMetrics::new(0);
        w0.packets_received = 100;
        w0.packets_relayed = 90;
        w0.sessions_active = 3;

        let mut w1 = WorkerMetrics::new(1);
        w1.packets_received = 50;
        w1.packets_relayed = 45;
        w1.sessions_active = 2;
        w1.sessions_pending = 1;

        let agg = AggregateMetrics::from_workers(42, vec![w1, w0]);
        assert_eq!(agg.worker_count, 2);
        assert_eq!(agg.workers[0].worker_id, 0);
        assert_eq!(agg.workers[1].worker_id, 1);
        assert_eq!(agg.packets_received, 150);
        assert_eq!(agg.packets_relayed, 135);
        assert_eq!(agg.sessions_active, 5);
        assert_eq!(agg.sessions_pending, 1);

        let prom = agg.to_prometheus();
        assert!(prom.contains("udp_relay_uptime_seconds 42"));
        assert!(prom.contains("udp_relay_packets_received_total 150"));
        assert!(prom.contains("udp_relay_sessions_active 5"));
    }
}
