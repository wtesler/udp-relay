/// Per-worker performance counters.
///
/// These live entirely on the owning worker thread — no atomics, no sharing.
/// The control plane reads a *snapshot* via the metrics ring (see `worker.rs`).
#[derive(Debug, Default, Clone)]
pub struct WorkerMetrics {
    /// Total datagrams received via recvmmsg.
    pub packets_received: u64,
    /// Datagrams successfully relayed to the peer.
    pub packets_relayed: u64,
    /// Datagrams dropped (malformed header, unknown session, etc.).
    pub packets_dropped: u64,
    /// Datagrams forwarded to another worker via the SPSC ring.
    pub packets_forwarded_out: u64,
    /// Datagrams received from another worker via the SPSC ring.
    pub packets_forwarded_in: u64,
    /// Currently active (two-peer) sessions.
    pub sessions_active: u32,
    /// Currently pending (waiting-for-joiner) sessions.
    pub sessions_pending: u32,
    /// Cumulative sessions created.
    pub sessions_created: u64,
    /// Cumulative sessions reaped by the timeout sweeper.
    pub sessions_expired: u64,
    /// Number of recvmmsg syscalls made.
    pub recv_syscalls: u64,
    /// Number of sendmmsg syscalls made.
    pub send_syscalls: u64,
}

impl WorkerMetrics {
    pub fn new() -> Self {
        Self::default()
    }
}

impl std::fmt::Display for WorkerMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "rx={} tx={} drop={} fwd_out={} fwd_in={} active={} pending={} created={} expired={} recv_sys={} send_sys={}",
            self.packets_received,
            self.packets_relayed,
            self.packets_dropped,
            self.packets_forwarded_out,
            self.packets_forwarded_in,
            self.sessions_active,
            self.sessions_pending,
            self.sessions_created,
            self.sessions_expired,
            self.recv_syscalls,
            self.send_syscalls,
        )
    }
}
