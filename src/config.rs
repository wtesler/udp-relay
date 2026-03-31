use std::net::SocketAddr;

/// Server configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Address the UDP data-plane workers bind to.
    pub bind_addr: SocketAddr,
    /// Address the HTTP control-plane listens on.
    pub control_addr: SocketAddr,
    /// Number of worker threads (default: number of CPU cores).
    pub worker_count: usize,
    /// Maximum datagrams per recvmmsg / sendmmsg call.
    pub batch_size: usize,
    /// Seconds of inactivity before an active session is reaped.
    pub session_timeout_secs: u32,
    /// Seconds a pending (waiting-for-joiner) session may live.
    pub pending_timeout_secs: u32,
    /// Maximum sessions each worker will hold.
    pub max_sessions_per_worker: usize,
    /// SO_RCVBUF size in bytes.
    pub recv_buf_size: usize,
    /// SO_SNDBUF size in bytes.
    pub send_buf_size: usize,
}

impl Default for Config {
    fn default() -> Self {
        let cores = core_affinity::get_core_ids()
            .map(|c| c.len())
            .unwrap_or(1);

        let control_port = std::env::var("PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(8080);

        Self {
            bind_addr: "0.0.0.0:7878".parse().unwrap(),
            control_addr: format!("0.0.0.0:{}", control_port).parse().unwrap(),
            worker_count: cores,
            batch_size: 64,
            session_timeout_secs: 30,
            pending_timeout_secs: 60,
            max_sessions_per_worker: 65_536,
            recv_buf_size: 8 * 1024 * 1024, // 8 MiB
            send_buf_size: 8 * 1024 * 1024,
        }
    }
}

impl Config {
    /// Build a config from command-line arguments.
    ///
    /// Usage: udp-relay [bind_addr] [--control control_addr] [--workers N]
    pub fn from_args() -> Self {
        let mut cfg = Config::default();
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--control" => {
                    i += 1;
                    if let Some(addr) = args.get(i) {
                        cfg.control_addr = addr.parse().expect("invalid control address");
                    }
                }
                "--workers" => {
                    i += 1;
                    if let Some(n) = args.get(i) {
                        cfg.worker_count = n.parse().expect("invalid worker count");
                    }
                }
                "--timeout" => {
                    i += 1;
                    if let Some(n) = args.get(i) {
                        cfg.session_timeout_secs = n.parse().expect("invalid timeout");
                    }
                }
                "--max-sessions" => {
                    i += 1;
                    if let Some(n) = args.get(i) {
                        cfg.max_sessions_per_worker = n.parse().expect("invalid max sessions");
                    }
                }
                "--recv-buf" => {
                    i += 1;
                    if let Some(n) = args.get(i) {
                        cfg.recv_buf_size = n.parse().expect("invalid recv buf size");
                    }
                }
                "--send-buf" => {
                    i += 1;
                    if let Some(n) = args.get(i) {
                        cfg.send_buf_size = n.parse().expect("invalid send buf size");
                    }
                }
                other => {
                    // Positional: bind address
                    if !other.starts_with('-') {
                        cfg.bind_addr = other.parse().expect("invalid bind address");
                    }
                }
            }
            i += 1;
        }
        cfg
    }
}
