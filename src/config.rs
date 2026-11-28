//! Server configuration parsed from environment variables and CLI arguments.
//!
//! Precedence (highest to lowest):
//! 1. CLI flags / positional arguments
//! 2. Environment variables (`RELAY_*` and `PORT`)
//! 3. Built-in defaults

use std::fmt;
use std::net::SocketAddr;

use crate::protocol::{MAX_SESSIONS_PER_WORKER, MAX_WORKERS};

/// Minimum allowed batch size for `recvmmsg` / `sendmmsg`.
pub const MIN_BATCH_SIZE: usize = 1;
/// Maximum allowed batch size for `recvmmsg` / `sendmmsg`.
pub const MAX_BATCH_SIZE: usize = 1024;
/// Minimum socket buffer size (4 KiB).
pub const MIN_SOCKET_BUF: usize = 4096;

/// Result of parsing CLI arguments.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseOutcome {
    /// Successfully parsed and validated configuration.
    Config(Config),
    /// User requested `--help` / `-h`.
    Help(String),
    /// User requested `--version` / `-V`.
    Version(String),
}

/// Configuration parse or validation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// Server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Address the UDP data-plane workers bind to.
    pub bind_addr: SocketAddr,
    /// Address the HTTP control-plane listens on.
    pub control_addr: SocketAddr,
    /// Number of worker threads (default: `max(1, cores - 1)` capped at 64).
    pub worker_count: usize,
    /// Maximum datagrams per `recvmmsg` / `sendmmsg` call.
    pub batch_size: usize,
    /// Seconds of inactivity before an active session is reaped.
    pub session_timeout_secs: u32,
    /// Seconds a pending (waiting-for-joiner) session may live.
    pub pending_timeout_secs: u32,
    /// Maximum sessions each worker will hold.
    pub max_sessions_per_worker: usize,
    /// `SO_RCVBUF` size in bytes.
    pub recv_buf_size: usize,
    /// `SO_SNDBUF` size in bytes.
    pub send_buf_size: usize,
    /// Microseconds to busy-spin while idle before parking in `poll()`.
    /// Set to `0` to park immediately when idle; set `busy_poll = true` to never park.
    pub idle_spin_us: u64,
    /// If `true`, workers busy-spin continuously for minimum tail latency (uses 100% CPU/core).
    pub busy_poll: bool,
    /// Pin worker and control threads to dedicated CPU cores when available.
    pub pin_cores: bool,
    /// Attach a Linux `SO_ATTACH_REUSEPORT_CBPF` filter to steer UDP packets directly
    /// to their owning worker socket in the kernel (0% ring hops, 0 ring memory).
    pub bpf_steering: bool,
    /// Optional explicit power-of-two capacity per SPSC fallback ring (when BPF steering
    /// is disabled or unavailable). `None` auto-scales safely with `worker_count`.
    pub ring_capacity: Option<usize>,
    /// Optional Bearer API key protecting control-plane mutation and metrics endpoints.
    pub api_key: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        let cores = core_affinity::get_core_ids().map(|c| c.len()).unwrap_or(1);
        Self::default_for_cores(cores)
    }
}

impl Config {
    /// Construct defaults for a specific detected CPU core count.
    pub fn default_for_cores(cores: usize) -> Self {
        let default_workers = cores.saturating_sub(1).clamp(1, MAX_WORKERS);
        Self {
            bind_addr: "0.0.0.0:7878".parse().unwrap(),
            control_addr: "0.0.0.0:8080".parse().unwrap(),
            worker_count: default_workers,
            batch_size: 64,
            session_timeout_secs: 30,
            pending_timeout_secs: 60,
            max_sessions_per_worker: 65_536,
            recv_buf_size: 8 * 1024 * 1024, // 8 MiB
            send_buf_size: 8 * 1024 * 1024,
            idle_spin_us: 100,
            busy_poll: false,
            pin_cores: true,
            bpf_steering: true,
            ring_capacity: None,
            api_key: None,
        }
    }

    /// Build and validate configuration from process environment and `std::env::args()`.
    pub fn from_env_and_args() -> Result<ParseOutcome, ConfigError> {
        let cores = core_affinity::get_core_ids().map(|c| c.len()).unwrap_or(1);
        let args: Vec<String> = std::env::args().skip(1).collect();
        Self::parse_from(&args, |k| std::env::var(k).ok(), cores)
    }

    /// Pure parser accepting explicit args, env lookup closure, and core count (ideal for testing).
    pub fn parse_from<F>(
        args: &[String],
        env: F,
        available_cores: usize,
    ) -> Result<ParseOutcome, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = Self::default_for_cores(available_cores);

        // 1. Apply environment variables
        if let Some(port_str) = env("PORT") {
            let port: u16 = port_str
                .parse()
                .map_err(|_| ConfigError(format!("invalid PORT env var: '{port_str}'")))?;
            cfg.control_addr = SocketAddr::from(([0, 0, 0, 0], port));
        }
        if let Some(v) = env("RELAY_BIND_ADDR") {
            cfg.bind_addr = parse_socket_addr(&v, "RELAY_BIND_ADDR")?;
        }
        if let Some(v) = env("RELAY_CONTROL_ADDR") {
            cfg.control_addr = parse_socket_addr(&v, "RELAY_CONTROL_ADDR")?;
        }
        if let Some(v) = env("RELAY_WORKERS") {
            cfg.worker_count = parse_val(&v, "RELAY_WORKERS")?;
        }
        if let Some(v) = env("RELAY_BATCH_SIZE") {
            cfg.batch_size = parse_val(&v, "RELAY_BATCH_SIZE")?;
        }
        if let Some(v) = env("RELAY_TIMEOUT") {
            cfg.session_timeout_secs = parse_val(&v, "RELAY_TIMEOUT")?;
        }
        if let Some(v) = env("RELAY_PENDING_TIMEOUT") {
            cfg.pending_timeout_secs = parse_val(&v, "RELAY_PENDING_TIMEOUT")?;
        }
        if let Some(v) = env("RELAY_MAX_SESSIONS") {
            cfg.max_sessions_per_worker = parse_val(&v, "RELAY_MAX_SESSIONS")?;
        }
        if let Some(v) = env("RELAY_RECV_BUF") {
            cfg.recv_buf_size = parse_byte_size(&v, "RELAY_RECV_BUF")?;
        }
        if let Some(v) = env("RELAY_SEND_BUF") {
            cfg.send_buf_size = parse_byte_size(&v, "RELAY_SEND_BUF")?;
        }
        if let Some(v) = env("RELAY_IDLE_SPIN_US") {
            cfg.idle_spin_us = parse_val(&v, "RELAY_IDLE_SPIN_US")?;
        }
        if let Some(v) = env("RELAY_BUSY_POLL") {
            cfg.busy_poll = parse_bool(&v, "RELAY_BUSY_POLL")?;
        }
        if let Some(v) = env("RELAY_PIN_CORES") {
            cfg.pin_cores = parse_bool(&v, "RELAY_PIN_CORES")?;
        }
        if let Some(v) = env("RELAY_BPF_STEERING") {
            cfg.bpf_steering = parse_bool(&v, "RELAY_BPF_STEERING")?;
        }
        if let Some(v) = env("RELAY_RING_CAPACITY") {
            cfg.ring_capacity = Some(parse_val(&v, "RELAY_RING_CAPACITY")?);
        }
        if let Some(v) = env("RELAY_API_KEY") {
            if !v.is_empty() {
                cfg.api_key = Some(v);
            }
        }

        // 2. Apply CLI arguments (override env)
        let mut i = 0;
        let mut positional_seen = false;
        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "-h" || arg == "--help" {
                return Ok(ParseOutcome::Help(usage_text()));
            }
            if arg == "-V" || arg == "--version" {
                return Ok(ParseOutcome::Version(format!(
                    "{} {}",
                    env!("CARGO_PKG_NAME"),
                    env!("CARGO_PKG_VERSION")
                )));
            }

            // Support `--flag=value` syntax in addition to `--flag value`.
            let (flag, inline_val) = match arg.split_once('=') {
                Some((f, v)) if f.starts_with("--") => (f, Some(v)),
                _ => (arg, None),
            };

            let next_val = |idx: &mut usize, name: &str| -> Result<&str, ConfigError> {
                if let Some(v) = inline_val {
                    return Ok(v);
                }
                *idx += 1;
                args.get(*idx)
                    .map(|s| s.as_str())
                    .ok_or_else(|| ConfigError(format!("missing value for {name}")))
            };

            match flag {
                "--bind" => {
                    let v = next_val(&mut i, "--bind")?;
                    cfg.bind_addr = parse_socket_addr(v, "--bind")?;
                }
                "--control" => {
                    let v = next_val(&mut i, "--control")?;
                    cfg.control_addr = parse_socket_addr(v, "--control")?;
                }
                "--workers" => {
                    let v = next_val(&mut i, "--workers")?;
                    cfg.worker_count = parse_val(v, "--workers")?;
                }
                "--batch-size" => {
                    let v = next_val(&mut i, "--batch-size")?;
                    cfg.batch_size = parse_val(v, "--batch-size")?;
                }
                "--timeout" => {
                    let v = next_val(&mut i, "--timeout")?;
                    cfg.session_timeout_secs = parse_val(v, "--timeout")?;
                }
                "--pending-timeout" => {
                    let v = next_val(&mut i, "--pending-timeout")?;
                    cfg.pending_timeout_secs = parse_val(v, "--pending-timeout")?;
                }
                "--max-sessions" => {
                    let v = next_val(&mut i, "--max-sessions")?;
                    cfg.max_sessions_per_worker = parse_val(v, "--max-sessions")?;
                }
                "--recv-buf" => {
                    let v = next_val(&mut i, "--recv-buf")?;
                    cfg.recv_buf_size = parse_byte_size(v, "--recv-buf")?;
                }
                "--send-buf" => {
                    let v = next_val(&mut i, "--send-buf")?;
                    cfg.send_buf_size = parse_byte_size(v, "--send-buf")?;
                }
                "--idle-spin-us" => {
                    let v = next_val(&mut i, "--idle-spin-us")?;
                    cfg.idle_spin_us = parse_val(v, "--idle-spin-us")?;
                }
                "--busy-poll" => {
                    if let Some(v) = inline_val {
                        cfg.busy_poll = parse_bool(v, "--busy-poll")?;
                    } else {
                        cfg.busy_poll = true;
                    }
                }
                "--no-pin" => {
                    if inline_val.is_some() {
                        return Err(ConfigError("--no-pin does not take a value".into()));
                    }
                    cfg.pin_cores = false;
                }
                "--no-bpf-steering" => {
                    if inline_val.is_some() {
                        return Err(ConfigError("--no-bpf-steering does not take a value".into()));
                    }
                    cfg.bpf_steering = false;
                }
                "--ring-capacity" => {
                    let v = next_val(&mut i, "--ring-capacity")?;
                    cfg.ring_capacity = Some(parse_val(v, "--ring-capacity")?);
                }
                "--api-key" => {
                    let v = next_val(&mut i, "--api-key")?;
                    if v.is_empty() {
                        return Err(ConfigError("--api-key must not be empty".into()));
                    }
                    cfg.api_key = Some(v.to_string());
                }
                other if other.starts_with('-') => {
                    return Err(ConfigError(format!("unknown flag: '{other}'")));
                }
                positional => {
                    if positional_seen {
                        return Err(ConfigError(format!(
                            "unexpected extra positional argument: '{positional}'"
                        )));
                    }
                    positional_seen = true;
                    cfg.bind_addr = parse_socket_addr(positional, "bind_addr")?;
                }
            }
            i += 1;
        }

        cfg.validate()?;
        Ok(ParseOutcome::Config(cfg))
    }

    /// Validate all configuration constraints.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.worker_count == 0 || self.worker_count > MAX_WORKERS {
            return Err(ConfigError(format!(
                "worker_count must be between 1 and {MAX_WORKERS}, got {}",
                self.worker_count
            )));
        }
        if self.batch_size < MIN_BATCH_SIZE || self.batch_size > MAX_BATCH_SIZE {
            return Err(ConfigError(format!(
                "batch_size must be between {MIN_BATCH_SIZE} and {MAX_BATCH_SIZE}, got {}",
                self.batch_size
            )));
        }
        if self.session_timeout_secs == 0 {
            return Err(ConfigError("session_timeout_secs must be >= 1".into()));
        }
        if self.pending_timeout_secs == 0 {
            return Err(ConfigError("pending_timeout_secs must be >= 1".into()));
        }
        if self.max_sessions_per_worker == 0
            || self.max_sessions_per_worker > MAX_SESSIONS_PER_WORKER
        {
            return Err(ConfigError(format!(
                "max_sessions_per_worker must be between 1 and {MAX_SESSIONS_PER_WORKER}, got {}",
                self.max_sessions_per_worker
            )));
        }
        if self.recv_buf_size < MIN_SOCKET_BUF {
            return Err(ConfigError(format!(
                "recv_buf_size must be >= {MIN_SOCKET_BUF}, got {}",
                self.recv_buf_size
            )));
        }
        if self.send_buf_size < MIN_SOCKET_BUF {
            return Err(ConfigError(format!(
                "send_buf_size must be >= {MIN_SOCKET_BUF}, got {}",
                self.send_buf_size
            )));
        }
        if let Some(cap) = self.ring_capacity {
            if cap == 0 || !cap.is_power_of_two() || cap > 65_536 {
                return Err(ConfigError(format!(
                    "ring_capacity must be a power of two in 1..=65536, got {cap}"
                )));
            }
        }
        Ok(())
    }
}

fn parse_socket_addr(s: &str, name: &str) -> Result<SocketAddr, ConfigError> {
    s.parse()
        .map_err(|_| ConfigError(format!("invalid socket address for {name}: '{s}'")))
}

fn parse_val<T: std::str::FromStr>(s: &str, name: &str) -> Result<T, ConfigError> {
    s.parse()
        .map_err(|_| ConfigError(format!("invalid value for {name}: '{s}'")))
}

fn parse_bool(s: &str, name: &str) -> Result<bool, ConfigError> {
    match s.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(ConfigError(format!(
            "invalid boolean value for {name}: '{s}'"
        ))),
    }
}

/// Parse a byte size with optional unit suffix (`K`/`KiB`, `M`/`MiB`, `G`/`GiB`, `KB`, `MB`).
pub fn parse_byte_size(s: &str, name: &str) -> Result<usize, ConfigError> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(ConfigError(format!("empty byte size for {name}")));
    }

    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let num_part = &trimmed[..split_idx];
    let unit_part = trimmed[split_idx..].trim().to_ascii_lowercase();

    let base: usize = num_part
        .parse()
        .map_err(|_| ConfigError(format!("invalid byte size for {name}: '{s}'")))?;

    let multiplier: usize = match unit_part.as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        _ => {
            return Err(ConfigError(format!(
                "unknown byte size unit in {name}: '{s}'"
            )));
        }
    };

    base.checked_mul(multiplier)
        .ok_or_else(|| ConfigError(format!("byte size overflow for {name}: '{s}'")))
}

/// Return formatted CLI help text.
pub fn usage_text() -> String {
    format!(
        "\
udp-relay {version} — High-performance, lock-free, thread-per-core UDP relay server

USAGE:
    udp-relay [bind_addr] [OPTIONS]

ARGS:
    [bind_addr]                  UDP data-plane socket address (default: 0.0.0.0:7878, env: RELAY_BIND_ADDR)

OPTIONS:
    --bind <addr>                UDP data-plane socket address (same as positional bind_addr)
    --control <addr>             HTTP control-plane address (default: 0.0.0.0:8080, env: RELAY_CONTROL_ADDR / PORT)
    --workers <N>                Number of worker threads, 1..={max_workers} (default: max(1, cores-1), env: RELAY_WORKERS)
    --batch-size <N>             Max datagrams per recvmmsg/sendmmsg, {min_batch}..={max_batch} (default: 64, env: RELAY_BATCH_SIZE)
    --timeout <secs>             Active session inactivity timeout in seconds (default: 30, env: RELAY_TIMEOUT)
    --pending-timeout <secs>     Pending session join timeout in seconds (default: 60, env: RELAY_PENDING_TIMEOUT)
    --max-sessions <N>           Max concurrent sessions per worker, 1..={max_sess} (default: 65536, env: RELAY_MAX_SESSIONS)
    --recv-buf <bytes>           UDP SO_RCVBUF size, e.g. 8MiB or 8388608 (default: 8MiB, env: RELAY_RECV_BUF)
    --send-buf <bytes>           UDP SO_SNDBUF size, e.g. 8MiB or 8388608 (default: 8MiB, env: RELAY_SEND_BUF)
    --idle-spin-us <us>          Microseconds to busy-spin when idle before parking (default: 100, env: RELAY_IDLE_SPIN_US)
    --busy-poll                  Continuously busy-spin workers for lowest tail latency (env: RELAY_BUSY_POLL)
    --no-pin                     Disable CPU core pinning (env: RELAY_PIN_CORES=false)
    --no-bpf-steering            Disable kernel SO_ATTACH_REUSEPORT_CBPF steering and use SPSC rings (env: RELAY_BPF_STEERING=false)
    --ring-capacity <N>          Power-of-two SPSC fallback ring slots per worker pair (default: auto, env: RELAY_RING_CAPACITY)
    --api-key <key>              Require Bearer token on control-plane mutation/metrics endpoints (env: RELAY_API_KEY)
    -h, --help                   Print help information
    -V, --version                Print version information
",
        version = env!("CARGO_PKG_VERSION"),
        max_workers = MAX_WORKERS,
        min_batch = MIN_BATCH_SIZE,
        max_batch = MAX_BATCH_SIZE,
        max_sess = MAX_SESSIONS_PER_WORKER,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_strings(slice: &[&str]) -> Vec<String> {
        slice.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults_scale_with_cores() {
        assert_eq!(Config::default_for_cores(1).worker_count, 1);
        assert_eq!(Config::default_for_cores(2).worker_count, 1);
        assert_eq!(Config::default_for_cores(4).worker_count, 3);
        assert_eq!(Config::default_for_cores(128).worker_count, MAX_WORKERS);
    }

    #[test]
    fn parse_cli_flags_and_inline_values() {
        let args = to_strings(&[
            "127.0.0.1:9000",
            "--control=127.0.0.1:9001",
            "--workers",
            "4",
            "--batch-size",
            "32",
            "--timeout",
            "45",
            "--pending-timeout",
            "90",
            "--max-sessions",
            "1000",
            "--recv-buf",
            "4MiB",
            "--send-buf",
            "2048K",
            "--idle-spin-us",
            "250",
            "--busy-poll",
            "--no-pin",
            "--api-key",
            "secret-123",
        ]);

        let out = Config::parse_from(&args, |_| None, 8).unwrap();
        let ParseOutcome::Config(cfg) = out else {
            panic!("expected Config");
        };

        assert_eq!(cfg.bind_addr, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(cfg.control_addr, "127.0.0.1:9001".parse().unwrap());
        assert_eq!(cfg.worker_count, 4);
        assert_eq!(cfg.batch_size, 32);
        assert_eq!(cfg.session_timeout_secs, 45);
        assert_eq!(cfg.pending_timeout_secs, 90);
        assert_eq!(cfg.max_sessions_per_worker, 1000);
        assert_eq!(cfg.recv_buf_size, 4 * 1024 * 1024);
        assert_eq!(cfg.send_buf_size, 2 * 1024 * 1024);
        assert_eq!(cfg.idle_spin_us, 250);
        assert!(cfg.busy_poll);
        assert!(!cfg.pin_cores);
        assert_eq!(cfg.api_key.as_deref(), Some("secret-123"));
    }

    #[test]
    fn env_vars_and_cli_override() {
        let env = |k: &str| match k {
            "PORT" => Some("9999".to_string()),
            "RELAY_WORKERS" => Some("2".to_string()),
            "RELAY_TIMEOUT" => Some("15".to_string()),
            "RELAY_API_KEY" => Some("env-key".to_string()),
            _ => None,
        };
        let args = to_strings(&["--workers", "5"]);
        let ParseOutcome::Config(cfg) = Config::parse_from(&args, env, 8).unwrap() else {
            panic!("expected Config");
        };
        assert_eq!(cfg.control_addr.port(), 9999);
        assert_eq!(cfg.worker_count, 5); // CLI overrides env
        assert_eq!(cfg.session_timeout_secs, 15);
        assert_eq!(cfg.api_key.as_deref(), Some("env-key"));
    }

    #[test]
    fn rejects_invalid_args_and_bounds() {
        assert!(Config::parse_from(&to_strings(&["--unknown"]), |_| None, 4).is_err());
        assert!(Config::parse_from(&to_strings(&["--workers"]), |_| None, 4).is_err());
        assert!(Config::parse_from(&to_strings(&["--workers", "0"]), |_| None, 4).is_err());
        assert!(Config::parse_from(&to_strings(&["--workers", "65"]), |_| None, 4).is_err());
        assert!(Config::parse_from(&to_strings(&["--batch-size", "0"]), |_| None, 4).is_err());
        assert!(Config::parse_from(&to_strings(&["--timeout", "0"]), |_| None, 4).is_err());
        assert!(Config::parse_from(&to_strings(&["--max-sessions", "200000"]), |_| None, 4).is_err());
        assert!(Config::parse_from(&to_strings(&["--recv-buf", "100"]), |_| None, 4).is_err());
        assert!(Config::parse_from(&to_strings(&["--api-key", ""]), |_| None, 4).is_err());
        assert!(Config::parse_from(&to_strings(&["--ring-capacity", "100"]), |_| None, 4).is_err());
        assert!(Config::parse_from(&to_strings(&["--ring-capacity", "0"]), |_| None, 4).is_err());

        let ParseOutcome::Config(cfg) = Config::parse_from(
            &to_strings(&["--no-bpf-steering", "--ring-capacity", "256"]),
            |_| None,
            4,
        )
        .unwrap() else {
            panic!("expected Config");
        };
        assert!(!cfg.bpf_steering);
        assert_eq!(cfg.ring_capacity, Some(256));
    }

    #[test]
    fn help_and_version() {
        assert!(matches!(
            Config::parse_from(&to_strings(&["--help"]), |_| None, 4).unwrap(),
            ParseOutcome::Help(_)
        ));
        assert!(matches!(
            Config::parse_from(&to_strings(&["-V"]), |_| None, 4).unwrap(),
            ParseOutcome::Version(_)
        ));
    }

    #[test]
    fn byte_size_parsing() {
        assert_eq!(parse_byte_size("1024", "test").unwrap(), 1024);
        assert_eq!(parse_byte_size("4K", "test").unwrap(), 4096);
        assert_eq!(parse_byte_size("8MiB", "test").unwrap(), 8 * 1024 * 1024);
        assert_eq!(parse_byte_size("1G", "test").unwrap(), 1024 * 1024 * 1024);
        assert!(parse_byte_size("10TB", "test").is_err());
        assert!(parse_byte_size("", "test").is_err());
    }
}
