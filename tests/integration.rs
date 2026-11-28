//! Comprehensive integration test suite for the UDP relay server.
//!
//! Validates:
//! - Single-worker and multi-worker (cross-worker SPSC ring) data relay
//! - IPv4 and IPv6 loopback relay
//! - Heartbeat NAT pre-learning (without echoing empty packets to peers)
//! - Dynamic NAT rebinding mid-session
//! - Graceful `Disconnect` packets (including cross-worker routing)
//! - `DELETE /sessions/<token>` lifecycle and idempotency
//! - Active and pending session timeout expiry
//! - Capacity enforcement (HTTP 503) and control-plane error edge cases
//! - Optional Bearer API key authentication
//! - `/metrics` (JSON) and `/metrics/prometheus` endpoints
//! - Malformed, stale-generation, and truncated (`MSG_TRUNC`) packet drops
//! - Concurrent multi-session stress with zero cross-session leakage
//! - Compiled binary CLI flags and `SIGTERM` graceful shutdown
//!
//! Run locally:
//!   `cargo test --test integration -- --nocapture`
//!
//! Validate a remote deployment:
//!   `RELAY_DATA_ADDR="[IP]:7878" RELAY_CONTROL_ADDR="[IP]:8080" cargo test --test integration relay_multi_worker -- --nocapture`

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use udp_relay::protocol::{self, PacketHeader, PacketType};
use udp_relay::{Config, RelayServer};

// ─── Configuration ──────────────────────────────────────────────────────────

const RECV_TIMEOUT: Duration = Duration::from_millis(1500);
const NUM_WARMUP: u32 = 10;
const NUM_PINGS: u32 = 100;

// ─── Helpers ────────────────────────────────────────────────────────────────

fn test_config(workers: usize) -> Config {
    let mut cfg = Config::default_for_cores(workers + 1);
    cfg.bind_addr = "127.0.0.1:0".parse().unwrap();
    cfg.control_addr = "127.0.0.1:0".parse().unwrap();
    cfg.worker_count = workers;
    cfg.pin_cores = false;
    cfg.recv_buf_size = 512 * 1024;
    cfg.send_buf_size = 512 * 1024;
    cfg
}

fn http_req(
    method: &str,
    addr: &str,
    path: &str,
    auth_bearer: Option<&str>,
) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;

    match auth_bearer {
        Some(key) => write!(
            stream,
            "{method} {path} HTTP/1.0\r\nAuthorization: Bearer {key}\r\n\r\n"
        ),
        None => write!(stream, "{method} {path} HTTP/1.0\r\n\r\n"),
    }
    .ok()?;

    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;

    let status: u16 = raw.lines().next()?.split_whitespace().nth(1)?.parse().ok()?;
    let body_start = raw.find("\r\n\r\n")? + 4;
    Some((status, raw[body_start..].to_string()))
}

fn wait_for_health(control_addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some((200, _)) = http_req("GET", control_addr, "/health", None) {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("server did not become healthy within 5 seconds");
}

fn create_and_join(control_addr: &str) -> (u32, u32, String) {
    let (status, body) =
        http_req("POST", control_addr, "/sessions", None).expect("POST /sessions failed");
    assert_eq!(status, 201, "create failed: {body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let token_a = protocol::parse_token(v["session_token"].as_str().unwrap()).unwrap();
    let join_code = v["join_code"].as_str().unwrap().to_string();

    let (status, body) = http_req(
        "POST",
        control_addr,
        &format!("/sessions/{join_code}/join"),
        None,
    )
    .expect("POST /join failed");
    assert_eq!(status, 200, "join failed: {body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let token_b = protocol::parse_token(v["session_token"].as_str().unwrap()).unwrap();

    (token_a, token_b, join_code)
}

fn build_packet(packet_type: PacketType, token: u32, payload: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; protocol::HEADER_SIZE + payload.len()];
    protocol::encode(&mut pkt, &PacketHeader { packet_type, token });
    pkt[protocol::HEADER_SIZE..].copy_from_slice(payload);
    pkt
}

fn data_packet(token: u32, payload: &[u8]) -> Vec<u8> {
    build_packet(PacketType::Data, token, payload)
}

fn heartbeat_packet(token: u32) -> Vec<u8> {
    build_packet(PacketType::Heartbeat, token, &[])
}

fn disconnect_packet(token: u32) -> Vec<u8> {
    build_packet(PacketType::Disconnect, token, &[])
}

fn get_metrics_json(control_addr: &str) -> Value {
    let (status, body) = http_req("GET", control_addr, "/metrics", None).unwrap();
    assert_eq!(status, 200, "metrics failed: {body}");
    serde_json::from_str(&body).unwrap()
}

// ─── Ping-pong engine ───────────────────────────────────────────────────────

const PAYLOAD_LEN: usize = 16;
const MAGIC: u32 = 0xCAFE_F00D;

fn ping_pong(
    a: &UdpSocket,
    b: &UdpSocket,
    server: SocketAddr,
    token_a: u32,
    token_b: u32,
    count: u32,
) -> (Vec<Duration>, u32, u32) {
    let mut rtts = Vec::with_capacity(count as usize);
    let mut dropped: u32 = 0;
    let mut buf = [0u8; 2048];
    let epoch = Instant::now();

    for seq in 0..count {
        let send_ns = epoch.elapsed().as_nanos() as u64;
        let mut payload = [0u8; PAYLOAD_LEN];
        payload[0..4].copy_from_slice(&seq.to_le_bytes());
        payload[4..12].copy_from_slice(&send_ns.to_le_bytes());
        payload[12..16].copy_from_slice(&MAGIC.to_le_bytes());

        a.send_to(&data_packet(token_a, &payload), server).unwrap();

        let relay_len = match b.recv_from(&mut buf) {
            Ok((len, _)) => len,
            Err(_) => {
                dropped += 1;
                continue;
            }
        };

        assert_eq!(
            &buf[..relay_len],
            &payload,
            "data integrity failure on seq {seq}"
        );

        b.send_to(&data_packet(token_b, &buf[..relay_len]), server)
            .unwrap();

        match a.recv_from(&mut buf) {
            Ok((len, _)) => {
                let recv_ns = epoch.elapsed().as_nanos() as u64;
                assert_eq!(len, PAYLOAD_LEN, "echo length mismatch on seq {seq}");
                assert_eq!(
                    u32::from_le_bytes(buf[12..16].try_into().unwrap()),
                    MAGIC,
                    "magic mismatch on seq {seq}"
                );
                assert_eq!(
                    u32::from_le_bytes(buf[0..4].try_into().unwrap()),
                    seq,
                    "seq number mismatch"
                );
                let orig_ns = u64::from_le_bytes(buf[4..12].try_into().unwrap());
                rtts.push(Duration::from_nanos(recv_ns - orig_ns));
            }
            Err(_) => {
                dropped += 1;
            }
        }
    }

    (rtts, dropped, count)
}

fn run_ping_pong_suite(workers: usize, allow_remote: bool) {
    let is_remote = allow_remote && std::env::var("RELAY_DATA_ADDR").is_ok();

    let (server_guard, data_addr, control_addr) = if is_remote {
        let d: SocketAddr = std::env::var("RELAY_DATA_ADDR").unwrap().parse().unwrap();
        let c = std::env::var("RELAY_CONTROL_ADDR").expect("RELAY_CONTROL_ADDR required");
        wait_for_health(&c);
        (None, d, c)
    } else {
        let srv = RelayServer::start(test_config(workers)).expect("failed to start server");
        let d = srv.data_addr();
        let c = srv.control_addr().to_string();
        wait_for_health(&c);
        (Some(srv), d, c)
    };

    let dummy = UdpSocket::bind(if data_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .unwrap();
    dummy.connect(data_addr).unwrap();
    let local_ip = dummy.local_addr().unwrap().ip();

    let client_a = UdpSocket::bind(format!("{local_ip}:0")).unwrap();
    let client_b = UdpSocket::bind(format!("{local_ip}:0")).unwrap();
    client_a.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
    client_b.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();

    let (token_a, token_b, _) = create_and_join(&control_addr);

    // Register both peers cleanly via Heartbeat (no stray packets to drain!).
    client_a.send_to(&heartbeat_packet(token_a), data_addr).unwrap();
    client_b.send_to(&heartbeat_packet(token_b), data_addr).unwrap();
    thread::sleep(Duration::from_millis(50));

    ping_pong(&client_a, &client_b, data_addr, token_a, token_b, NUM_WARMUP);
    let (rtts, dropped, sent) =
        ping_pong(&client_a, &client_b, data_addr, token_a, token_b, NUM_PINGS);

    assert!(!rtts.is_empty(), "zero successful round-trips");
    assert!(
        dropped < sent / 5,
        "excessive packet loss: {dropped}/{sent}"
    );

    let mut sorted_us: Vec<u128> = rtts.iter().map(|d| d.as_micros()).collect();
    sorted_us.sort();
    let median = sorted_us[sorted_us.len() / 2];
    let max_median = if is_remote { 500_000 } else { 50_000 };
    assert!(
        median < max_median,
        "median RTT too high: {median}us (limit {max_median}us)"
    );

    if let Some(srv) = server_guard {
        let bpf_active = srv.bpf_steering_active();
        let metrics = srv.shutdown();
        assert!(metrics.packets_relayed >= (NUM_PINGS as u64) * 2 - (dropped as u64) * 2);
        assert!(metrics.heartbeats_received >= 2);
        if workers > 1 && bpf_active {
            assert_eq!(
                metrics.packets_forwarded_out, 0,
                "kernel cBPF steering should deliver 100% of packets directly with 0 ring hops"
            );
        }
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[test]
fn relay_single_worker() {
    run_ping_pong_suite(1, false);
}

#[test]
fn relay_multi_worker() {
    run_ping_pong_suite(4, true);
}

#[test]
fn relay_spsc_ring_fallback_multi_worker() {
    let mut cfg = test_config(4);
    cfg.bpf_steering = false;
    cfg.ring_capacity = Some(256);

    let srv = RelayServer::start(cfg).expect("failed to start SPSC fallback server");
    assert!(!srv.bpf_steering_active());
    let data_addr = srv.data_addr();
    let control_addr = srv.control_addr().to_string();
    wait_for_health(&control_addr);

    // Create 4 sessions (one owned by each worker 0..3) so SO_REUSEPORT hashing
    // guarantees cross-worker SPSC ring forwarding + cross-worker Disconnect.
    let mut sessions = Vec::new();
    for _ in 0..4 {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        a.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
        b.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
        let (ta, tb, _) = create_and_join(&control_addr);
        a.send_to(&heartbeat_packet(ta), data_addr).unwrap();
        b.send_to(&heartbeat_packet(tb), data_addr).unwrap();
        sessions.push((a, b, ta, tb));
    }
    thread::sleep(Duration::from_millis(50));

    for (a, b, ta, tb) in &sessions {
        let (rtts, dropped, _) = ping_pong(a, b, data_addr, *ta, *tb, 20);
        assert_eq!(dropped, 0);
        assert_eq!(rtts.len(), 20);
        a.send_to(&disconnect_packet(*ta), data_addr).unwrap();
    }
    thread::sleep(Duration::from_millis(60));

    let metrics = srv.shutdown();
    assert_eq!(metrics.packets_relayed, 4 * 20 * 2);
    assert_eq!(metrics.disconnects_received, 4);
    assert_eq!(metrics.sessions_active, 0);
    assert!(
        metrics.packets_forwarded_out > 0,
        "SPSC fallback mode should exercise cross-worker ring forwarding"
    );
    assert_eq!(metrics.packets_forwarded_out, metrics.packets_forwarded_in);
}

#[test]
fn relay_ipv6_loopback() {
    let mut cfg = test_config(2);
    cfg.bind_addr = "[::1]:0".parse().unwrap();
    let srv = RelayServer::start(cfg).expect("failed to start IPv6 relay");
    let data_addr = srv.data_addr();
    let control_addr = srv.control_addr().to_string();
    wait_for_health(&control_addr);

    let a = UdpSocket::bind("[::1]:0").unwrap();
    let b = UdpSocket::bind("[::1]:0").unwrap();
    a.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
    b.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();

    let (token_a, token_b, _) = create_and_join(&control_addr);
    a.send_to(&heartbeat_packet(token_a), data_addr).unwrap();
    b.send_to(&heartbeat_packet(token_b), data_addr).unwrap();
    thread::sleep(Duration::from_millis(50));

    let (rtts, dropped, _) = ping_pong(&a, &b, data_addr, token_a, token_b, 20);
    assert_eq!(dropped, 0);
    assert_eq!(rtts.len(), 20);

    let m = srv.shutdown();
    assert_eq!(m.packets_relayed, 40);
}

#[test]
fn heartbeat_learns_nat_and_does_not_relay() {
    let srv = RelayServer::start(test_config(2)).unwrap();
    let data_addr = srv.data_addr();
    let control_addr = srv.control_addr().to_string();
    wait_for_health(&control_addr);

    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").unwrap();
    a.set_read_timeout(Some(Duration::from_millis(120))).unwrap();
    b.set_read_timeout(Some(Duration::from_millis(120))).unwrap();

    // Create session (pending); Peer A sends Heartbeat BEFORE Peer B joins.
    let (status, body) = http_req("POST", &control_addr, "/sessions", None).unwrap();
    assert_eq!(status, 201);
    let v: Value = serde_json::from_str(&body).unwrap();
    let token_a = protocol::parse_token(v["session_token"].as_str().unwrap()).unwrap();
    let join_code = v["join_code"].as_str().unwrap();

    a.send_to(&heartbeat_packet(token_a), data_addr).unwrap();
    thread::sleep(Duration::from_millis(50));

    // Peer B joins and sends a Heartbeat.
    let (status, body) =
        http_req("POST", &control_addr, &format!("/sessions/{join_code}/join"), None).unwrap();
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    let token_b = protocol::parse_token(v["session_token"].as_str().unwrap()).unwrap();

    b.send_to(&heartbeat_packet(token_b), data_addr).unwrap();

    // Neither peer should receive any relayed packet from the heartbeats.
    let mut buf = [0u8; 64];
    assert!(a.recv_from(&mut buf).is_err(), "A should not receive heartbeat");
    assert!(b.recv_from(&mut buf).is_err(), "B should not receive heartbeat");

    // Because both peers pre-learned NAT via heartbeats, the very first data
    // packet from B immediately reaches A, and from A immediately reaches B!
    b.send_to(&data_packet(token_b, b"first-from-b"), data_addr)
        .unwrap();
    let (n, _) = a.recv_from(&mut buf).expect("A should receive B's packet");
    assert_eq!(&buf[..n], b"first-from-b");

    a.send_to(&data_packet(token_a, b"first-from-a"), data_addr)
        .unwrap();
    let (n, _) = b.recv_from(&mut buf).expect("B should receive A's packet");
    assert_eq!(&buf[..n], b"first-from-a");

    let metrics = srv.shutdown();
    assert_eq!(metrics.heartbeats_received, 2);
    assert_eq!(metrics.packets_relayed, 2);
    assert_eq!(metrics.bytes_relayed, 24);
}

#[test]
fn nat_rebinding_mid_session() {
    let srv = RelayServer::start(test_config(2)).unwrap();
    let data_addr = srv.data_addr();
    let control_addr = srv.control_addr().to_string();
    wait_for_health(&control_addr);

    let a1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").unwrap();
    a1.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
    b.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();

    let (token_a, token_b, _) = create_and_join(&control_addr);
    a1.send_to(&heartbeat_packet(token_a), data_addr).unwrap();
    b.send_to(&heartbeat_packet(token_b), data_addr).unwrap();
    thread::sleep(Duration::from_millis(50));

    let mut buf = [0u8; 128];
    a1.send_to(&data_packet(token_a, b"before-rebind"), data_addr)
        .unwrap();
    let (n, _) = b.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"before-rebind");

    // Simulate NAT rebind: Peer A moves to a brand-new local port.
    let a2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    a2.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
    assert_ne!(a1.local_addr().unwrap(), a2.local_addr().unwrap());

    a2.send_to(&data_packet(token_a, b"after-rebind"), data_addr)
        .unwrap();
    let (n, _) = b.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"after-rebind");

    // Reply from B must now route to A2, not A1.
    b.send_to(&data_packet(token_b, b"reply-to-new-nat"), data_addr)
        .unwrap();
    let (n, _) = a2.recv_from(&mut buf).expect("A2 should receive reply");
    assert_eq!(&buf[..n], b"reply-to-new-nat");
}

#[test]
fn disconnect_packet_closes_session_across_workers() {
    let srv = RelayServer::start(test_config(4)).unwrap();
    let data_addr = srv.data_addr();
    let control_addr = srv.control_addr().to_string();
    wait_for_health(&control_addr);

    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").unwrap();
    a.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    b.set_read_timeout(Some(Duration::from_millis(200))).unwrap();

    // Create two sessions so we can also prove disconnecting session 1 does NOT affect session 2.
    let (ta1, tb1, _) = create_and_join(&control_addr);
    let (ta2, tb2, _) = create_and_join(&control_addr);

    a.send_to(&heartbeat_packet(ta1), data_addr).unwrap();
    b.send_to(&heartbeat_packet(tb1), data_addr).unwrap();
    a.send_to(&heartbeat_packet(ta2), data_addr).unwrap();
    b.send_to(&heartbeat_packet(tb2), data_addr).unwrap();
    thread::sleep(Duration::from_millis(50));

    // Send a forged disconnect with wrong generation for session 2 -> must NOT kill session 2.
    let bad_gen_token = ta2 ^ (1u32 << protocol::GEN_SHIFT);
    a.send_to(&disconnect_packet(bad_gen_token), data_addr)
        .unwrap();
    thread::sleep(Duration::from_millis(50));

    // Session 2 still works!
    let mut buf = [0u8; 64];
    a.send_to(&data_packet(ta2, b"still-alive"), data_addr)
        .unwrap();
    let (n, _) = b.recv_from(&mut buf).expect("session 2 should survive");
    assert_eq!(&buf[..n], b"still-alive");

    // Send valid Disconnect for session 1 (from a separate socket so SO_REUSEPORT
    // may land on any worker and forward across rings).
    let d = UdpSocket::bind("127.0.0.1:0").unwrap();
    d.send_to(&disconnect_packet(ta1), data_addr).unwrap();
    thread::sleep(Duration::from_millis(80));

    // Session 1 traffic must now be dropped.
    a.send_to(&data_packet(ta1, b"should-drop"), data_addr)
        .unwrap();
    assert!(
        b.recv_from(&mut buf).is_err(),
        "session 1 should be closed after Disconnect"
    );

    let m = get_metrics_json(&control_addr);
    assert_eq!(m["sessions_active"].as_u64().unwrap(), 1);
    assert_eq!(m["disconnects_received"].as_u64().unwrap(), 1);
    assert_eq!(m["sessions_closed"].as_u64().unwrap(), 1);
}

#[test]
fn delete_session_endpoint_stops_relay_and_returns_404_on_second_call() {
    let srv = RelayServer::start(test_config(2)).unwrap();
    let data_addr = srv.data_addr();
    let control_addr = srv.control_addr().to_string();
    wait_for_health(&control_addr);

    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").unwrap();
    b.set_read_timeout(Some(Duration::from_millis(150))).unwrap();

    let (token_a, token_b, _) = create_and_join(&control_addr);
    a.send_to(&heartbeat_packet(token_a), data_addr).unwrap();
    b.send_to(&heartbeat_packet(token_b), data_addr).unwrap();
    thread::sleep(Duration::from_millis(50));

    let path = format!("/sessions/{}", protocol::format_token(token_a));
    let (status, body) = http_req("DELETE", &control_addr, &path, None).unwrap();
    assert_eq!(status, 204);
    assert!(body.is_empty(), "204 No Content must have an empty body");

    // Second DELETE returns 404
    let (status, _) = http_req("DELETE", &control_addr, &path, None).unwrap();
    assert_eq!(status, 404);

    // Subsequent data is dropped
    let mut buf = [0u8; 64];
    a.send_to(&data_packet(token_a, b"after-delete"), data_addr)
        .unwrap();
    assert!(b.recv_from(&mut buf).is_err());

    let m = get_metrics_json(&control_addr);
    assert_eq!(m["sessions_active"].as_u64().unwrap(), 0);
    assert_eq!(m["sessions_closed"].as_u64().unwrap(), 1);
}

#[test]
fn session_timeout_reaps_pending_and_active_sessions() {
    let mut cfg = test_config(2);
    cfg.session_timeout_secs = 1;
    cfg.pending_timeout_secs = 1;
    let srv = RelayServer::start(cfg).unwrap();
    let data_addr = srv.data_addr();
    let control_addr = srv.control_addr().to_string();
    wait_for_health(&control_addr);

    // 1. Pending session expires when nobody joins
    let (status, body) = http_req("POST", &control_addr, "/sessions", None).unwrap();
    assert_eq!(status, 201);
    let pending_jc = serde_json::from_str::<Value>(&body).unwrap()["join_code"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Active session kept alive with heartbeats while pending session expires
    let (token_a, _token_b, _) = create_and_join(&control_addr);
    let a = UdpSocket::bind("127.0.0.1:0").unwrap();

    for _ in 0..5 {
        thread::sleep(Duration::from_millis(450));
        a.send_to(&heartbeat_packet(token_a), data_addr).unwrap();
    }

    // Pending session should now be reaped, while active session is still alive!
    let m = get_metrics_json(&control_addr);
    assert_eq!(m["sessions_pending"].as_u64().unwrap(), 0);
    assert_eq!(m["sessions_active"].as_u64().unwrap(), 1);
    assert_eq!(m["sessions_expired"].as_u64().unwrap(), 1);

    let (status, _) = http_req(
        "POST",
        &control_addr,
        &format!("/sessions/{pending_jc}/join"),
        None,
    )
    .unwrap();
    assert_eq!(status, 404);

    // Now stop sending heartbeats; active session should also expire within ~2.2s
    thread::sleep(Duration::from_millis(2300));
    let m = get_metrics_json(&control_addr);
    assert_eq!(m["sessions_active"].as_u64().unwrap(), 0);
    assert_eq!(m["sessions_expired"].as_u64().unwrap(), 2);
}

#[test]
fn control_plane_edge_cases_and_capacity_enforcement() {
    let mut cfg = test_config(2);
    cfg.max_sessions_per_worker = 2; // total capacity = 4
    let srv = RelayServer::start(cfg).unwrap();
    let control_addr = srv.control_addr().to_string();
    wait_for_health(&control_addr);

    // Regression test: previously panicked with slice index out of bounds!
    let (status, _) = http_req("POST", &control_addr, "/sessions/join", None).unwrap();
    assert!(status == 400 || status == 404 || status == 405);

    // Invalid join code / nonexistent join code
    assert_eq!(
        http_req("POST", &control_addr, "/sessions/not-hex/join", None)
            .unwrap()
            .0,
        400
    );
    assert_eq!(
        http_req("POST", &control_addr, "/sessions/deadbeef00/join", None)
            .unwrap()
            .0,
        404
    );

    // Invalid DELETE token / wrong HTTP methods / unknown path
    assert_eq!(
        http_req("DELETE", &control_addr, "/sessions/zzzz", None)
            .unwrap()
            .0,
        400
    );
    assert_eq!(
        http_req("GET", &control_addr, "/sessions", None).unwrap().0,
        405
    );
    assert_eq!(
        http_req("POST", &control_addr, "/health", None).unwrap().0,
        405
    );
    assert_eq!(
        http_req("GET", &control_addr, "/does-not-exist", None)
            .unwrap()
            .0,
        404
    );
    // Query string on /health works
    assert_eq!(
        http_req("GET", &control_addr, "/health?probe=1", None)
            .unwrap()
            .0,
        200
    );

    // Fill capacity (4 sessions across 2 workers)
    let mut tokens = Vec::new();
    let mut join_codes = Vec::new();
    for _ in 0..4 {
        let (status, body) = http_req("POST", &control_addr, "/sessions", None).unwrap();
        assert_eq!(status, 201, "expected 201, got {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        tokens.push(v["session_token"].as_str().unwrap().to_string());
        join_codes.push(v["join_code"].as_str().unwrap().to_string());
    }

    // 5th session must fail with 503 Service Unavailable
    let (status, _) = http_req("POST", &control_addr, "/sessions", None).unwrap();
    assert_eq!(status, 503);

    // Double join: first succeeds (200), second fails (404)
    assert_eq!(
        http_req(
            "POST",
            &control_addr,
            &format!("/sessions/{}/join", join_codes[0]),
            None
        )
        .unwrap()
        .0,
        200
    );
    assert_eq!(
        http_req(
            "POST",
            &control_addr,
            &format!("/sessions/{}/join", join_codes[0]),
            None
        )
        .unwrap()
        .0,
        404
    );

    // Freeing one slot allows a new session to be created
    assert_eq!(
        http_req("DELETE", &control_addr, &format!("/sessions/{}", tokens[0]), None)
            .unwrap()
            .0,
        204
    );
    assert_eq!(
        http_req("POST", &control_addr, "/sessions", None).unwrap().0,
        201
    );
}

#[test]
fn control_plane_api_key_auth() {
    let mut cfg = test_config(1);
    cfg.api_key = Some("top-secret-key".into());
    let srv = RelayServer::start(cfg).unwrap();
    let control_addr = srv.control_addr().to_string();
    wait_for_health(&control_addr);

    // /health stays accessible without auth
    assert_eq!(
        http_req("GET", &control_addr, "/health", None).unwrap().0,
        200
    );

    // Protected endpoints reject missing or invalid Bearer tokens
    assert_eq!(
        http_req("POST", &control_addr, "/sessions", None).unwrap().0,
        401
    );
    assert_eq!(
        http_req("POST", &control_addr, "/sessions", Some("wrong-key"))
            .unwrap()
            .0,
        401
    );
    assert_eq!(
        http_req("GET", &control_addr, "/metrics", None).unwrap().0,
        401
    );

    // Valid Bearer token succeeds
    let (status, _) =
        http_req("POST", &control_addr, "/sessions", Some("top-secret-key")).unwrap();
    assert_eq!(status, 201);

    let (status, prom) = http_req(
        "GET",
        &control_addr,
        "/metrics/prometheus",
        Some("top-secret-key"),
    )
    .unwrap();
    assert_eq!(status, 200);
    assert!(prom.contains("udp_relay_sessions_created_total 1"));

    let (status, prom_q) = http_req(
        "GET",
        &control_addr,
        "/metrics?format=prometheus",
        Some("top-secret-key"),
    )
    .unwrap();
    assert_eq!(status, 200);
    assert!(prom_q.contains("udp_relay_sessions_pending 1"));
}

#[test]
fn malformed_and_truncated_packets_are_dropped() {
    let srv = RelayServer::start(test_config(2)).unwrap();
    let data_addr = srv.data_addr();
    let control_addr = srv.control_addr().to_string();
    wait_for_health(&control_addr);

    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").unwrap();
    b.set_read_timeout(Some(Duration::from_millis(120))).unwrap();

    let (token_a, token_b, _) = create_and_join(&control_addr);
    a.send_to(&heartbeat_packet(token_a), data_addr).unwrap();
    b.send_to(&heartbeat_packet(token_b), data_addr).unwrap();
    thread::sleep(Duration::from_millis(50));

    // 1. Too short
    a.send_to(&[0x01, 0x02], data_addr).unwrap();
    // 2. Invalid packet type
    a.send_to(&[0xFF, 0, 0, 0, 0, 1, 2, 3], data_addr).unwrap();
    // 3. Invalid worker ID (63 when only 2 workers exist)
    let bad_worker = protocol::make_token(63, false, 0, 0);
    a.send_to(&data_packet(bad_worker, b"nope"), data_addr)
        .unwrap();
    // 4. Oversized datagram (> MAX_PACKET_SIZE = 2048 -> triggers MSG_TRUNC)
    let oversized = data_packet(token_a, &[0xAB; 3000]);
    a.send_to(&oversized, data_addr).unwrap();

    // Peer B must receive NOTHING!
    let mut buf = [0u8; 4096];
    assert!(
        b.recv_from(&mut buf).is_err(),
        "corrupted/truncated packets must not be relayed"
    );

    let metrics = srv.shutdown();
    assert!(metrics.packets_truncated >= 1, "expected MSG_TRUNC drop");
    assert!(metrics.packets_dropped >= 4);
    assert_eq!(metrics.packets_relayed, 0);
}

#[test]
fn concurrent_multi_session_stress() {
    const SESSIONS: usize = 16;
    const MSGS_PER_SESSION: u32 = 30;

    let srv = RelayServer::start(test_config(4)).unwrap();
    let data_addr = srv.data_addr();
    let control_addr = srv.control_addr().to_string();
    wait_for_health(&control_addr);

    let mut handles = Vec::with_capacity(SESSIONS);
    for sid in 0..SESSIONS as u32 {
        let ctrl = control_addr.clone();
        handles.push(thread::spawn(move || {
            let a = UdpSocket::bind("127.0.0.1:0").unwrap();
            let b = UdpSocket::bind("127.0.0.1:0").unwrap();
            a.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
            b.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();

            let (ta, tb, _) = create_and_join(&ctrl);
            a.send_to(&heartbeat_packet(ta), data_addr).unwrap();
            b.send_to(&heartbeat_packet(tb), data_addr).unwrap();
            thread::sleep(Duration::from_millis(40));

            let mut buf = [0u8; 128];
            for seq in 0..MSGS_PER_SESSION {
                let mut payload = [0u8; 8];
                payload[0..4].copy_from_slice(&sid.to_le_bytes());
                payload[4..8].copy_from_slice(&seq.to_le_bytes());

                a.send_to(&data_packet(ta, &payload), data_addr).unwrap();
                let (n, _) = b.recv_from(&mut buf).expect("B recv timeout");
                assert_eq!(&buf[..n], &payload, "cross-session leak or corruption");

                b.send_to(&data_packet(tb, &buf[..n]), data_addr).unwrap();
                let (n, _) = a.recv_from(&mut buf).expect("A recv timeout");
                assert_eq!(&buf[..n], &payload);
            }
        }));
    }

    for h in handles {
        h.join().expect("session thread panicked");
    }

    let metrics = srv.shutdown();
    assert_eq!(metrics.sessions_created, SESSIONS as u64);
    assert_eq!(
        metrics.packets_relayed,
        (SESSIONS as u64) * (MSGS_PER_SESSION as u64) * 2
    );
}

#[test]
fn binary_cli_and_sigterm_graceful_shutdown() {
    let exe = env!("CARGO_BIN_EXE_udp-relay");

    // --help exits 0
    let out = Command::new(exe).arg("--help").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("USAGE:"));

    // --version exits 0
    let out = Command::new(exe).arg("--version").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("udp-relay"));

    // Invalid flag exits 2
    let out = Command::new(exe).arg("--not-a-flag").output().unwrap();
    assert_eq!(out.status.code(), Some(2));

    // Spawn real binary, verify health, send SIGTERM, verify clean exit code 0!
    let mut child = Command::new(exe)
        .args([
            "127.0.0.1:0",
            "--control",
            "127.0.0.1:19891",
            "--workers",
            "2",
            "--no-pin",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn udp-relay binary");

    wait_for_health("127.0.0.1:19891");

    // Send SIGTERM
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(
                status.success(),
                "expected exit code 0 on SIGTERM, got {status:?}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "binary did not shut down cleanly within 3s of SIGTERM"
        );
        thread::sleep(Duration::from_millis(25));
    }
}
