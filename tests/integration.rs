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

const RECV_TIMEOUT: Duration = Duration::from_millis(1500);
const NUM_WARMUP: u32 = 10;
const NUM_PINGS: u32 = 100;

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
    token_a: u32,
    token_b: u32,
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

        a.send_to(&data_packet(token_a, &payload), server).unwrap();

        // ── B receives (relay strips the 5-byte header) ──
        let relay_len = match b.recv_from(&mut buf) {
            Ok((len, _)) => len,
            Err(_) => {
                dropped += 1;
                eprintln!("  Ping {} timed out (B wait)", seq);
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
        b.send_to(&data_packet(token_b, &buf[..relay_len]), server)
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
                eprintln!("  Ping {} timed out (A echo wait)", seq);
            }
        }
    }

    (rtts, dropped, count)
}

// ─── Shared test logic ─────────────────────────────────────────────────────

fn run_relay_test(default_data: &str, default_control: &str, workers: usize) {
    let data_addr = std::env::var("RELAY_DATA_ADDR").unwrap_or_else(|_| default_data.to_string());
    let control_addr = std::env::var("RELAY_CONTROL_ADDR").unwrap_or_else(|_| default_control.to_string());
    
    let is_remote = std::env::var("RELAY_DATA_ADDR").is_ok();

    // 1. Start server
    let _server = if !is_remote {
        let s = start_server(&data_addr, &control_addr, workers);
        wait_for_server(&control_addr);
        eprintln!(
            "✓ Local server started ({data_addr} data, {control_addr} control, {workers} worker{})",
            if workers > 1 { "s" } else { "" }
        );
        Some(s)
    } else {
        eprintln!("✓ Using remote server ({data_addr} data, {control_addr} control)");
        wait_for_server(&control_addr);
        None
    };

    let server: SocketAddr = data_addr.parse().expect("invalid server data address");

    // 2. Bind two UDP clients
    // Discover the routeable local IP towards the server to bypass NAT loopback issues
    let dummy = UdpSocket::bind(if server.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).unwrap();
    dummy.connect(server).unwrap();
    let local_ip = dummy.local_addr().unwrap().ip();

    let client_a = UdpSocket::bind(format!("{}:0", local_ip)).unwrap();
    let client_b = UdpSocket::bind(format!("{}:0", local_ip)).unwrap();
    client_a.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
    client_b.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
    let addr_a = client_a.local_addr().unwrap();
    let addr_b = client_b.local_addr().unwrap();
    
    eprintln!("  Client A = {addr_a}");
    eprintln!("  Client B = {addr_b}");

    let (status, body) = http(
        "POST",
        &control_addr,
        "/sessions",
        None,
    )
    .expect("create-session HTTP request failed");
    assert_eq!(status, 201, "create failed: {body}");

    let token_a_hex = json_str(&body, "session_token").expect("no session_token");
    let join_code = json_str(&body, "join_code").expect("no join_code");
    let token_a = parse_hex_token(&token_a_hex);

    // Extract the worker_id from the token to verify routing.
    let owner_worker = token_a & 0x3F;
    eprintln!(
        "  Created session: token={token_a_hex} join_code={join_code} owner=worker-{owner_worker}"
    );

    let (status, body) = http(
        "POST",
        &control_addr,
        &format!("/sessions/{join_code}/join"),
        None,
    )
    .expect("join-session HTTP request failed");
    assert_eq!(status, 200, "join failed: {body}");
    
    let token_b_hex = json_str(&body, "session_token").expect("no session_token for join");
    let token_b = parse_hex_token(&token_b_hex);
    
    eprintln!("✓ Session established (client B token={token_b_hex})");

    // 5. Hole punch: both clients must send a packet so the server learns their addresses.
    // Since B is the "ponger", if B doesn't send first, B's address remains CompactAddr::ZERO 
    // and A's packets never reach B.
    let dummy_a = data_packet(token_a, b"punch");
    let dummy_b = data_packet(token_b, b"punch");
    client_a.send_to(&dummy_a, server).unwrap();
    client_b.send_to(&dummy_b, server).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    // Drain stray punch packets
    client_a.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
    client_b.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
    let mut drain_buf = [0u8; 64];
    while client_a.recv(&mut drain_buf).is_ok() {}
    while client_b.recv(&mut drain_buf).is_ok() {}
    
    // Restore timeouts
    client_a.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
    client_b.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();

    // 6. Warmup (discard results)
    eprintln!("  Warming up ({NUM_WARMUP} rounds)...");
    ping_pong(&client_a, &client_b, server, token_a, token_b, NUM_WARMUP);

    // 7. Measured ping-pong
    eprintln!("  Running {NUM_PINGS} measured rounds...");
    let (rtts, dropped, sent) = ping_pong(&client_a, &client_b, server, token_a, token_b, NUM_PINGS);
    let label = format!("Ping-Pong ({workers} worker{})", if workers > 1 { "s" } else { "" });
    print_stats(&label, &rtts, dropped, sent);

    // 8. Assertions
    assert!(!rtts.is_empty(), "zero successful round-trips");

    assert!(
        dropped < sent / 5,
        "excessive packet loss: {dropped}/{sent} ({:.1}%)",
        100.0 * dropped as f64 / sent as f64,
    );

    let mut sorted_us: Vec<u128> = rtts.iter().map(|d| d.as_micros()).collect();
    sorted_us.sort();
    let median = sorted_us[sorted_us.len() / 2];
    
    // Higher latency threshold for remote tests (500ms vs 50ms)
    let max_median = if std::env::var("RELAY_DATA_ADDR").is_ok() { 500_000 } else { 50_000 };
    assert!(
        median < max_median,
        "median RTT too high: {median}µs (limit {max_median}µs)"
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
