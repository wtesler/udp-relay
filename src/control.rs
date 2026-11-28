//! HTTP control plane for session lifecycle management, health checks, and metrics.
//!
//! Runs on a dedicated thread (pinned to core 0 when available), communicating
//! with data-plane workers via per-worker `mpsc` channels paired with `eventfd`
//! wakeups for immediate response even when workers are idle.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use rand::Rng;
use serde::Serialize;

use crate::config::Config;
use crate::io::WorkerWakeup;
use crate::metrics::{AggregateMetrics, WorkerMetrics};
use crate::protocol;
use crate::session::SessionError;

/// Timeout waiting for a worker thread to reply to a control command.
const WORKER_REPLY_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum retries if a randomly generated 64-bit join code collides.
const MAX_JOIN_CODE_RETRIES: usize = 3;

// ---------------------------------------------------------------------------
// Commands sent to workers
// ---------------------------------------------------------------------------

/// A command sent from the control plane to a specific data-plane worker.
pub enum WorkerCommand {
    Create {
        join_code: u64,
        response_tx: mpsc::Sender<Result<u32, SessionError>>,
    },
    Join {
        join_code: u64,
        response_tx: mpsc::Sender<Result<u32, SessionError>>,
    },
    Destroy {
        token: u32,
        response_tx: mpsc::Sender<bool>,
    },
    GetMetrics {
        response_tx: mpsc::Sender<WorkerMetrics>,
    },
}

/// Control-plane handle to send commands to a single worker and wake it if parked.
pub struct WorkerEndpoint {
    pub tx: mpsc::Sender<WorkerCommand>,
    pub wakeup: Arc<WorkerWakeup>,
}

impl WorkerEndpoint {
    #[inline]
    pub fn send(&self, cmd: WorkerCommand) -> Result<(), mpsc::SendError<WorkerCommand>> {
        self.tx.send(cmd)?;
        self.wakeup.wake();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// HTTP API payloads
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct CreateResponse {
    session_token: String,
    join_code: String,
    worker_id: u8,
}

#[derive(Serialize)]
struct JoinResponse {
    session_token: String,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    workers: usize,
    uptime_secs: u64,
    version: &'static str,
    bpf_steering: bool,
}

// ---------------------------------------------------------------------------
// Control plane server
// ---------------------------------------------------------------------------

/// Run the HTTP control-plane loop until `shutdown` becomes `true` or `server` closes.
pub fn run_control_plane(
    server: Arc<tiny_http::Server>,
    config: &Config,
    workers: Vec<WorkerEndpoint>,
    shutdown: Arc<AtomicBool>,
    start_time: Instant,
    bpf_steering: bool,
) {
    let worker_count = workers.len();
    assert!(worker_count > 0, "control plane requires at least 1 worker");

    let mut next_worker: usize = 0;

    while !shutdown.load(Ordering::Relaxed) {
        let request = match server.recv_timeout(Duration::from_millis(200)) {
            Ok(Some(req)) => req,
            Ok(None) => continue,
            Err(e) => {
                if !shutdown.load(Ordering::Relaxed) {
                    log::error!("control-plane HTTP recv error: {}", e);
                }
                break;
            }
        };

        handle_request(
            request,
            config,
            &workers,
            &mut next_worker,
            start_time,
            bpf_steering,
        );
    }

    log::info!("Control plane stopped.");
}

fn handle_request(
    request: tiny_http::Request,
    config: &Config,
    workers: &[WorkerEndpoint],
    next_worker: &mut usize,
    start_time: Instant,
    bpf_steering: bool,
) {
    let raw_url = request.url().to_string();
    let (path, query) = raw_url.split_once('?').unwrap_or((raw_url.as_str(), ""));
    let path = path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };
    let method = request.method().as_str();

    // ── Health check (always unauthenticated for LB probes) ──────────────
    if path == "/health" {
        if method != "GET" {
            respond_error(request, 405, "method not allowed");
            return;
        }
        let body = serde_json::to_string(&HealthResponse {
            status: "ok",
            workers: workers.len(),
            uptime_secs: start_time.elapsed().as_secs(),
            version: env!("CARGO_PKG_VERSION"),
            bpf_steering,
        })
        .unwrap();
        respond_json(request, 200, body);
        return;
    }

    // ── Optional Bearer API key authentication ───────────────────────────
    if let Some(expected_key) = config.api_key.as_deref() {
        if !is_authorized(&request, expected_key) {
            respond_unauthorized(request);
            return;
        }
    }

    // ── Metrics ──────────────────────────────────────────────────────────
    if path == "/metrics" || path == "/metrics/prometheus" {
        if method != "GET" {
            respond_error(request, 405, "method not allowed");
            return;
        }
        let want_prom = path == "/metrics/prometheus"
            || query.split('&').any(|kv| kv == "format=prometheus");
        handle_metrics(request, workers, start_time, want_prom);
        return;
    }

    // ── Create session: POST /sessions ───────────────────────────────────
    if path == "/sessions" {
        if method != "POST" {
            respond_error(request, 405, "method not allowed");
            return;
        }
        handle_create_session(request, workers, next_worker);
        return;
    }

    // ── Join session: POST /sessions/<join_code>/join ────────────────────
    if let Some(join_code_str) = path
        .strip_prefix("/sessions/")
        .and_then(|rest| rest.strip_suffix("/join"))
    {
        if method != "POST" {
            respond_error(request, 405, "method not allowed");
            return;
        }
        if join_code_str.contains('/') {
            respond_error(request, 400, "invalid join code");
            return;
        }
        handle_join_session(request, workers, join_code_str);
        return;
    }

    // ── Delete session: DELETE /sessions/<token> ─────────────────────────
    if let Some(token_str) = path.strip_prefix("/sessions/") {
        if !token_str.is_empty() && !token_str.contains('/') {
            if method != "DELETE" {
                respond_error(request, 405, "method not allowed");
                return;
            }
            handle_delete_session(request, workers, token_str);
            return;
        }
    }

    respond_error(request, 404, "not found");
}

// ---------------------------------------------------------------------------
// Endpoint handlers
// ---------------------------------------------------------------------------

fn handle_create_session(
    request: tiny_http::Request,
    workers: &[WorkerEndpoint],
    next_worker: &mut usize,
) {
    let worker_count = workers.len();
    let start_worker = *next_worker % worker_count;
    *next_worker = next_worker.wrapping_add(1);

    let mut rng = rand::rngs::OsRng;
    let mut last_error: Option<(u16, &'static str)> = None;

    for offset in 0..worker_count {
        let target_worker = (start_worker + offset) % worker_count;

        for _ in 0..MAX_JOIN_CODE_RETRIES {
            let join_code = protocol::make_join_code(target_worker as u8, rng.gen());
            let (resp_tx, resp_rx) = mpsc::channel();
            let cmd = WorkerCommand::Create {
                join_code,
                response_tx: resp_tx,
            };

            if workers[target_worker].send(cmd).is_err() {
                last_error = Some((503, "worker unavailable"));
                break;
            }

            match resp_rx.recv_timeout(WORKER_REPLY_TIMEOUT) {
                Ok(Ok(token)) => {
                    let body = serde_json::to_string(&CreateResponse {
                        session_token: protocol::format_token(token),
                        join_code: protocol::format_join_code(join_code),
                        worker_id: protocol::token_worker_id(token),
                    })
                    .unwrap();
                    respond_json(request, 201, body);
                    return;
                }
                Ok(Err(SessionError::JoinCodeCollision)) => {
                    // Retry with a fresh random join code on the same worker.
                    continue;
                }
                Ok(Err(SessionError::CapacityExceeded)) => {
                    last_error = Some((503, "server session capacity exceeded"));
                    break; // Try the next worker
                }
                Ok(Err(e)) => {
                    respond_error(request, 500, e.as_str());
                    return;
                }
                Err(_) => {
                    last_error = Some((504, "worker timeout"));
                    break;
                }
            }
        }
    }

    let (status, msg) = last_error.unwrap_or((500, "failed to create session"));
    respond_error(request, status, msg);
}

fn handle_join_session(
    request: tiny_http::Request,
    workers: &[WorkerEndpoint],
    join_code_str: &str,
) {
    let Some(join_code) = protocol::parse_join_code(join_code_str) else {
        respond_error(request, 400, "invalid join code");
        return;
    };

    let target_worker = protocol::join_code_worker_id(join_code) as usize;
    if target_worker >= workers.len() {
        respond_error(request, 404, "join code not found");
        return;
    }

    let (resp_tx, resp_rx) = mpsc::channel();
    let cmd = WorkerCommand::Join {
        join_code,
        response_tx: resp_tx,
    };

    if workers[target_worker].send(cmd).is_err() {
        respond_error(request, 503, "worker unavailable");
        return;
    }

    match resp_rx.recv_timeout(WORKER_REPLY_TIMEOUT) {
        Ok(Ok(token)) => {
            let body = serde_json::to_string(&JoinResponse {
                session_token: protocol::format_token(token),
            })
            .unwrap();
            respond_json(request, 200, body);
        }
        Ok(Err(SessionError::JoinCodeNotFound)) => {
            respond_error(request, 404, SessionError::JoinCodeNotFound.as_str());
        }
        Ok(Err(SessionError::AlreadyActive)) => {
            respond_error(request, 409, SessionError::AlreadyActive.as_str());
        }
        Ok(Err(e)) => {
            respond_error(request, 500, e.as_str());
        }
        Err(_) => {
            respond_error(request, 504, "worker timeout");
        }
    }
}

fn handle_delete_session(
    request: tiny_http::Request,
    workers: &[WorkerEndpoint],
    token_str: &str,
) {
    let Some(token) = protocol::parse_token(token_str) else {
        respond_error(request, 400, "invalid token");
        return;
    };

    let target_worker = protocol::token_worker_id(token) as usize;
    if target_worker >= workers.len() {
        respond_error(request, 404, "session not found");
        return;
    }

    let (resp_tx, resp_rx) = mpsc::channel();
    let cmd = WorkerCommand::Destroy {
        token,
        response_tx: resp_tx,
    };

    if workers[target_worker].send(cmd).is_err() {
        respond_error(request, 503, "worker unavailable");
        return;
    }

    match resp_rx.recv_timeout(WORKER_REPLY_TIMEOUT) {
        Ok(true) => {
            let response = tiny_http::Response::empty(204).with_header(no_store_header());
            let _ = request.respond(response);
        }
        Ok(false) => {
            respond_error(request, 404, "session not found");
        }
        Err(_) => {
            respond_error(request, 504, "worker timeout");
        }
    }
}

fn handle_metrics(
    request: tiny_http::Request,
    workers: &[WorkerEndpoint],
    start_time: Instant,
    prometheus: bool,
) {
    let (resp_tx, resp_rx) = mpsc::channel();
    let mut expected = 0usize;
    for w in workers {
        let cmd = WorkerCommand::GetMetrics {
            response_tx: resp_tx.clone(),
        };
        if w.send(cmd).is_ok() {
            expected += 1;
        }
    }

    let mut snapshots = Vec::with_capacity(expected);
    let deadline = Instant::now() + WORKER_REPLY_TIMEOUT;
    for _ in 0..expected {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match resp_rx.recv_timeout(remaining) {
            Ok(m) => snapshots.push(m),
            Err(_) => break,
        }
    }

    let agg = AggregateMetrics::from_workers(start_time.elapsed().as_secs(), snapshots);

    if prometheus {
        let body = agg.to_prometheus();
        let response = tiny_http::Response::from_string(body)
            .with_header(
                tiny_http::Header::from_bytes(
                    &b"Content-Type"[..],
                    &b"text/plain; version=0.0.4; charset=utf-8"[..],
                )
                .unwrap(),
            )
            .with_header(no_store_header())
            .with_status_code(200);
        let _ = request.respond(response);
    } else {
        let body = serde_json::to_string(&agg).unwrap();
        respond_json(request, 200, body);
    }
}

// ---------------------------------------------------------------------------
// Auth & HTTP response helpers
// ---------------------------------------------------------------------------

fn is_authorized(request: &tiny_http::Request, expected_key: &str) -> bool {
    for header in request.headers() {
        if header.field.equiv("Authorization") {
            if let Some(provided) = header.value.as_str().strip_prefix("Bearer ") {
                return constant_time_eq(provided.as_bytes(), expected_key.as_bytes());
            }
        }
    }
    false
}

/// Constant-time byte slice equality check to prevent timing side channels on API keys.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn no_store_header() -> tiny_http::Header {
    tiny_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]).unwrap()
}

fn json_content_type_header() -> tiny_http::Header {
    tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap()
}

fn respond_json(request: tiny_http::Request, status: u16, body: String) {
    let response = tiny_http::Response::from_string(body)
        .with_header(json_content_type_header())
        .with_header(no_store_header())
        .with_status_code(status);
    let _ = request.respond(response);
}

fn respond_error(request: tiny_http::Request, status: u16, msg: &str) {
    let body = serde_json::to_string(&ErrorResponse {
        error: msg.to_string(),
    })
    .unwrap();
    respond_json(request, status, body);
}

fn respond_unauthorized(request: tiny_http::Request) {
    let body = serde_json::to_string(&ErrorResponse {
        error: "unauthorized".into(),
    })
    .unwrap();
    let response = tiny_http::Response::from_string(body)
        .with_header(json_content_type_header())
        .with_header(no_store_header())
        .with_header(
            tiny_http::Header::from_bytes(&b"WWW-Authenticate"[..], &b"Bearer"[..]).unwrap(),
        )
        .with_status_code(401);
    let _ = request.respond(response);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secret1"));
        assert!(constant_time_eq(b"", b""));
    }
}
