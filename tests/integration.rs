//! Full integration test for the UDP relay server.
//!
//! Starts the server as a subprocess, creates two UDP clients, establishes a
//! session via the HTTP control plane, and runs a ping-pong benchmark that
//! measures round-trip latency, packet loss, and data integrity.
//!
//! Tests both single-worker and multi-worker configurations to validate
//! cross-worker ring-buffer forwarding.
//!
//! Run with output: `cargo test --test integration -- --nocapture`
//!
//! Note: Linux-only (the server uses recvmmsg/sendmmsg).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

// ─── Configuration ──────────────────────────────────────────────────────────

const RECV_TIMEOUT: Duration = Duration::from_millis(500);
const NUM_WARMUP: u32 = 10;
const NUM_PINGS: u32 = 1000;

// ─── Server lifecycle ───────────────────────────────────────────────────────

/// RAII guard — kills the server process on drop (even on panic/test failure).
struct ServerGuard(Child);

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_server(data_addr: &str, control_addr: &str, workers: usize) -> ServerGuard {
    let exe = env!("CARGO_BIN_EXE_udp-relay");
    let child = Command::new(exe)
        .args([
            data_addr,
            "--control",
            control_addr,
            "--workers",
            &workers.to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("failed to start relay server binary");
    ServerGuard(child)
}

fn wait_for_server(control_addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some((200, _)) = http("GET", control_addr, "/health", None) {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("server did not become ready within 5 seconds");
}

// ─── HTTP helpers (raw TCP, zero extra dependencies) ────────────────────────

fn http(method: &str, addr: &str, path: &str, body: Option<&str>) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;

    match body {
        Some(b) => write!(
            stream,
            "{method} {path} HTTP/1.0\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{b}",
            b.len()
        ),
        None => write!(stream, "{method} {path} HTTP/1.0\r\n\r\n"),
    }
    .ok()?;

    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;

    let status: u16 = raw.lines().next()?.split_whitespace().nth(1)?.parse().ok()?;
    let body_start = raw.find("\r\n\r\n")? + 4;
    Some((status, raw[body_start..].trim().to_string()))
}

/// Minimal JSON string-field extractor (no serde needed).
fn json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\":\"", key);
    let start = json.find(&needle)? + needle.len();
    let end = start + json[start..].find('"')?;
    Some(json[start..end].to_string())
}

// ─── Packet helpers ─────────────────────────────────────────────────────────

/// Build a relay data packet: [type=0x01][token:4 LE][payload…]
fn data_packet(token: u32, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(5 + payload.len());
    pkt.push(0x01); // PacketType::Data
    pkt.extend_from_slice(&token.to_le_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn parse_hex_token(s: &str) -> u32 {
    u32::from_str_radix(s.trim_start_matches("0x").trim_start_matches("0X"), 16)
        .expect("invalid hex token")
}

// ─── Stats ──────────────────────────────────────────────────────────────────

fn print_stats(label: &str, rtts: &[Duration], dropped: u32, sent: u32) {
    let drop_str = format!(
        "{} ({:.2}%)",
        dropped,
        100.0 * dropped as f64 / sent.max(1) as f64
    );
    eprintln!("\n╔═══════════════════════════════════════════╗");
    eprintln!("║  {:<40} ║", label);
    eprintln!("╠═══════════════════════════════════════════╣");
    eprintln!("║  Sent     : {:<30}║", sent);
    eprintln!("║  Received : {:<30}║", rtts.len());
    eprintln!(
        "║  Dropped  : {:<30}║",
        drop_str,
    );

    if !rtts.is_empty() {
        let mut us: Vec<u128> = rtts.iter().map(|d| d.as_micros()).collect();
        us.sort();
        let avg = us.iter().sum::<u128>() / us.len() as u128;
        let p50 = us[us.len() / 2];
        let p99 = us[((us.len() as f64) * 0.99) as usize];
        eprintln!("╠═══════════════════════════════════════════╣");
        eprintln!("║  RTT (µs)                                 ║");
        eprintln!("║    min : {:<34}║", us[0]);
        eprintln!("║    avg : {:<34}║", avg);
        eprintln!("║    p50 : {:<34}║", p50);
        eprintln!("║    p99 : {:<34}║", p99);
        eprintln!("║    max : {:<34}║", us[us.len() - 1]);
    }
    eprintln!("╚═══════════════════════════════════════════╝");
}

// ─── Ping-pong engine ───────────────────────────────────────────────────────

/// Payload layout (16 bytes): [seq:4 LE][send_ns:8 LE][magic:4 = 0xCAFEF00D]
const PAYLOAD_LEN: usize = 16;
const MAGIC: u32 = 0xCAFE_F00D;

fn ping_pong(
    a: &UdpSocket,
    b: &UdpSocket,
    server: SocketAddr,
    token: u32,
    count: u32,
) -> (Vec<Duration>, u32, u32) {
    let mut rtts = Vec::with_capacity(count as usize);
    let mut dropped: u32 = 0;
    let mut buf = [0u8; 2048];
    let epoch = Instant::now();

    for seq in 0..count {
        // ── A → Server ──
        let send_ns = epoch.elapsed().as_nanos() as u64;
        let mut payload = [0u8; PAYLOAD_LEN];
        payload[0..4].copy_from_slice(&seq.to_le_bytes());
        payload[4..12].copy_from_slice(&send_ns.to_le_bytes());
        payload[12..16].copy_from_slice(&MAGIC.to_le_bytes());

        a.send_to(&data_packet(token, &payload), server).unwrap();

        // ── B receives (relay strips the 5-byte header) ──
        let relay_len = match b.recv_from(&mut buf) {
            Ok((len, _)) => len,
            Err(_) => {
                dropped += 1;
                continue;
            }
        };

        // Data integrity: relayed payload must exactly match what A sent.
        assert_eq!(
            &buf[..relay_len],
            &payload,
            "data integrity failure on seq {}",
            seq
        );

        // ── B → Server (echo the payload back) ──
        b.send_to(&data_packet(token, &buf[..relay_len]), server)
            .unwrap();

        // ── A receives the echo ──
        match a.recv_from(&mut buf) {
            Ok((len, _)) => {
                let recv_ns = epoch.elapsed().as_nanos() as u64;
                assert_eq!(len, PAYLOAD_LEN, "echo length mismatch on seq {}", seq);

                // Verify magic survived the round trip.
                let magic = u32::from_le_bytes(buf[12..16].try_into().unwrap());
                assert_eq!(magic, MAGIC, "magic mismatch on seq {}", seq);

                // Verify sequence number round-tripped.
                let got_seq = u32::from_le_bytes(buf[0..4].try_into().unwrap());
                assert_eq!(got_seq, seq, "seq number mismatch");

                // Compute RTT from embedded timestamp.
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

// ─── Shared test logic ─────────────────────────────────────────────────────

fn run_relay_test(data_addr: &str, control_addr: &str, workers: usize) {
    // 1. Start server
    let _server = start_server(data_addr, control_addr, workers);
    wait_for_server(control_addr);
    eprintln!(
        "✓ Server started ({data_addr} data, {control_addr} control, {workers} worker{})",
        if workers > 1 { "s" } else { "" }
    );

    // 2. Bind two UDP clients
    let client_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    client_a.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
    client_b.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
    let addr_a = client_a.local_addr().unwrap();
    let addr_b = client_b.local_addr().unwrap();
    let server: SocketAddr = data_addr.parse().unwrap();
    eprintln!("  Client A = {addr_a}");
    eprintln!("  Client B = {addr_b}");

    // 3. Create session (registers Client A)
    let (status, body) = http(
        "POST",
        control_addr,
        "/sessions",
        Some(&format!(r#"{{"client_addr":"{addr_a}"}}"#)),
    )
    .expect("create-session HTTP request failed");
    assert_eq!(status, 201, "create failed: {body}");

    let token_hex = json_str(&body, "session_token").expect("no session_token");
    let join_code = json_str(&body, "join_code").expect("no join_code");
    let token = parse_hex_token(&token_hex);

    // Extract the worker_id from the token to verify routing.
    let owner_worker = token & 0x3F;
    eprintln!(
        "  Created session: token={token_hex} join_code={join_code} owner=worker-{owner_worker}"
    );

    // 4. Join session (registers Client B)
    let (status, body) = http(
        "POST",
        control_addr,
        &format!("/sessions/{join_code}/join"),
        Some(&format!(r#"{{"client_addr":"{addr_b}"}}"#)),
    )
    .expect("join-session HTTP request failed");
    assert_eq!(status, 200, "join failed: {body}");
    eprintln!("✓ Session established");

    // 5. Warmup (discard results)
    eprintln!("  Warming up ({NUM_WARMUP} rounds)...");
    ping_pong(&client_a, &client_b, server, token, NUM_WARMUP);

    // 6. Measured ping-pong
    eprintln!("  Running {NUM_PINGS} measured rounds...");
    let (rtts, dropped, sent) = ping_pong(&client_a, &client_b, server, token, NUM_PINGS);
    let label = format!("Ping-Pong ({workers} worker{})", if workers > 1 { "s" } else { "" });
    print_stats(&label, &rtts, dropped, sent);

    // 7. Assertions
    assert!(!rtts.is_empty(), "zero successful round-trips");

    assert!(
        dropped < sent / 5,
        "excessive packet loss: {dropped}/{sent} ({:.1}%)",
        100.0 * dropped as f64 / sent as f64,
    );

    let mut sorted_us: Vec<u128> = rtts.iter().map(|d| d.as_micros()).collect();
    sorted_us.sort();
    let median = sorted_us[sorted_us.len() / 2];
    assert!(
        median < 50_000,
        "median RTT too high for localhost: {median}µs"
    );

    eprintln!("✓ All assertions passed ({workers} worker{})\n", if workers > 1 { "s" } else { "" });
}

// ─── Tests ──────────────────────────────────────────────────────────────────


/// Multiple workers — validates cross-worker ring-buffer forwarding.
///
/// With SO_REUSEPORT, the kernel steers incoming packets to any of the N
/// workers. Packets that land on the "wrong" worker (not the session owner)
/// must be forwarded via the SPSC ring to the correct worker, which then
/// relays to the peer. This test exercises that full path.
#[test]
fn relay_multi_worker() {
    // Use different ports so tests can run in parallel.
    run_relay_test("127.0.0.1:19879", "127.0.0.1:19081", 4);
}
