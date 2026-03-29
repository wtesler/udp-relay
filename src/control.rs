/// HTTP control plane for session lifecycle management.
///
/// Runs on a dedicated thread, separate from the data-plane workers.
/// Communicates with workers via `std::sync::mpsc` channels.

use std::sync::mpsc;

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::session::CompactAddr;

// ---------------------------------------------------------------------------
// Commands sent to workers
// ---------------------------------------------------------------------------

/// A command sent from the control plane to a specific worker.
pub enum WorkerCommand {
    CreateSession {
        peer_a_addr: CompactAddr,
        join_code: u32,
        response_tx: mpsc::Sender<Result<u32, String>>,
    },
    JoinSession {
        join_code: u32,
        peer_b_addr: CompactAddr,
        response_tx: mpsc::Sender<Result<u32, String>>,
    },
    DestroySession {
        token: u32,
    },
}

// ---------------------------------------------------------------------------
// HTTP API types
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct CreateResponse {
    session_token: String,
    join_code: String,
    worker_id: u8,
}

#[derive(Deserialize)]
struct CreateRequest {
    /// Client's UDP source address (ip:port) so the worker can register it.
    client_addr: String,
}

#[derive(Deserialize)]
struct JoinRequest {
    client_addr: String,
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
    status: String,
    workers: usize,
}

// ---------------------------------------------------------------------------
// Control plane server
// ---------------------------------------------------------------------------

/// Run the HTTP control plane. This blocks the calling thread.
pub fn run_control_plane(
    config: &Config,
    worker_txs: Vec<mpsc::Sender<WorkerCommand>>,
) {
    let server = tiny_http::Server::http(config.control_addr)
        .unwrap_or_else(|e| panic!("Failed to start control-plane HTTP: {}", e));

    log::info!("Control plane listening on {}", config.control_addr);

    let worker_count = worker_txs.len();
    let mut next_worker: usize = 0;
    let join_code_counter = std::sync::atomic::AtomicU32::new(1);

    for mut request in server.incoming_requests() {
        let path = request.url().to_string();
        let method = request.method().to_string();

        match (method.as_str(), path.as_str()) {
            // ── Health check ────────────────────────────────────────
            ("GET", "/health") => {
                let body = serde_json::to_string(&HealthResponse {
                    status: "ok".into(),
                    workers: worker_count,
                })
                .unwrap();
                let response = tiny_http::Response::from_string(body)
                    .with_header(
                        tiny_http::Header::from_bytes(
                            &b"Content-Type"[..],
                            &b"application/json"[..],
                        )
                        .unwrap(),
                    )
                    .with_status_code(200);
                let _ = request.respond(response);
            }

            // ── Create session ──────────────────────────────────────
            ("POST", "/sessions") => {
                let mut body = String::new();
                if request.as_reader().read_to_string(&mut body).is_err() {
                    respond_error(request, 400, "failed to read body");
                    continue;
                }

                let create_req: CreateRequest = match serde_json::from_str(&body) {
                    Ok(r) => r,
                    Err(e) => {
                        respond_error(request, 400, &format!("invalid JSON: {}", e));
                        continue;
                    }
                };

                let client_addr: std::net::SocketAddr = match create_req.client_addr.parse() {
                    Ok(a) => a,
                    Err(e) => {
                        respond_error(
                            request,
                            400,
                            &format!("invalid client_addr: {}", e),
                        );
                        continue;
                    }
                };

                let compact = CompactAddr::from_socket_addr(client_addr);
                let join_code = join_code_counter
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

                // Round-robin worker selection
                let target_worker = next_worker % worker_count;
                next_worker = next_worker.wrapping_add(1);

                let (resp_tx, resp_rx) = mpsc::channel();
                let cmd = WorkerCommand::CreateSession {
                    peer_a_addr: compact,
                    join_code,
                    response_tx: resp_tx,
                };

                if worker_txs[target_worker].send(cmd).is_err() {
                    respond_error(request, 500, "worker unavailable");
                    continue;
                }

                match resp_rx.recv_timeout(std::time::Duration::from_secs(2)) {
                    Ok(Ok(token)) => {
                        let body = serde_json::to_string(&CreateResponse {
                            session_token: format!("{:#010x}", token),
                            join_code: format!("{}", join_code),
                            worker_id: (token & 0x3F) as u8,
                        })
                        .unwrap();
                        let response = tiny_http::Response::from_string(body)
                            .with_header(
                                tiny_http::Header::from_bytes(
                                    &b"Content-Type"[..],
                                    &b"application/json"[..],
                                )
                                .unwrap(),
                            )
                            .with_status_code(201);
                        let _ = request.respond(response);
                    }
                    Ok(Err(e)) => {
                        respond_error(request, 500, &e);
                    }
                    Err(_) => {
                        respond_error(request, 504, "worker timeout");
                    }
                }
            }

            // ── Join session ────────────────────────────────────────
            ("POST", p) if p.starts_with("/sessions/") && p.ends_with("/join") => {
                let join_code_str = &p["/sessions/".len()..p.len() - "/join".len()];
                let join_code: u32 = match join_code_str.parse() {
                    Ok(c) => c,
                    Err(_) => {
                        respond_error(request, 400, "invalid join code");
                        continue;
                    }
                };

                let mut body = String::new();
                if request.as_reader().read_to_string(&mut body).is_err() {
                    respond_error(request, 400, "failed to read body");
                    continue;
                }

                let join_req: JoinRequest = match serde_json::from_str(&body) {
                    Ok(r) => r,
                    Err(e) => {
                        respond_error(request, 400, &format!("invalid JSON: {}", e));
                        continue;
                    }
                };

                let client_addr: std::net::SocketAddr = match join_req.client_addr.parse() {
                    Ok(a) => a,
                    Err(e) => {
                        respond_error(
                            request,
                            400,
                            &format!("invalid client_addr: {}", e),
                        );
                        continue;
                    }
                };

                let compact = CompactAddr::from_socket_addr(client_addr);

                // Broadcast join to all workers (only the one holding the code will act).
                let (resp_tx, resp_rx) = mpsc::channel();
                let mut sent = false;
                for tx in &worker_txs {
                    let cmd = WorkerCommand::JoinSession {
                        join_code,
                        peer_b_addr: compact,
                        response_tx: resp_tx.clone(),
                    };
                    if tx.send(cmd).is_ok() {
                        sent = true;
                    }
                }

                if !sent {
                    respond_error(request, 500, "all workers unavailable");
                    continue;
                }

                // Drain responses from all workers until one succeeds or all fail.
                // With N workers, up to N-1 will reply Err (they don't own the join code).
                let mut result: Option<Result<u32, String>> = None;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
                for _ in 0..worker_count {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    match resp_rx.recv_timeout(remaining) {
                        Ok(Ok(token)) => {
                            result = Some(Ok(token));
                            break; // success — stop waiting
                        }
                        Ok(Err(e)) => {
                            result = Some(Err(e)); // keep trying
                        }
                        Err(_) => break, // timeout
                    }
                }

                match result {
                    Some(Ok(token)) => {
                        let body = serde_json::to_string(&JoinResponse {
                            session_token: format!("{:#010x}", token),
                        })
                        .unwrap();
                        let response = tiny_http::Response::from_string(body)
                            .with_header(
                                tiny_http::Header::from_bytes(
                                    &b"Content-Type"[..],
                                    &b"application/json"[..],
                                )
                                .unwrap(),
                            )
                            .with_status_code(200);
                        let _ = request.respond(response);
                    }
                    Some(Err(e)) => {
                        respond_error(request, 404, &e);
                    }
                    None => {
                        respond_error(request, 504, "worker timeout");
                    }
                }
            }

            // ── Delete session ──────────────────────────────────────
            ("DELETE", p) if p.starts_with("/sessions/") => {
                let token_str = &p["/sessions/".len()..];
                let token: u32 = match u32::from_str_radix(
                    token_str.trim_start_matches("0x"),
                    16,
                ) {
                    Ok(t) => t,
                    Err(_) => {
                        respond_error(request, 400, "invalid token");
                        continue;
                    }
                };

                let target_worker = (token & 0x3F) as usize;
                if target_worker < worker_count {
                    let cmd = WorkerCommand::DestroySession { token };
                    let _ = worker_txs[target_worker].send(cmd);
                }

                let response = tiny_http::Response::from_string("{}")
                    .with_status_code(204);
                let _ = request.respond(response);
            }

            // ── 404 ─────────────────────────────────────────────────
            _ => {
                respond_error(request, 404, "not found");
            }
        }
    }
}

fn respond_error(request: tiny_http::Request, status: u16, msg: &str) {
    let body = serde_json::to_string(&ErrorResponse {
        error: msg.to_string(),
    })
    .unwrap();
    let response = tiny_http::Response::from_string(body)
        .with_header(
            tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
                .unwrap(),
        )
        .with_status_code(status);
    let _ = request.respond(response);
}
