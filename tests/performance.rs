//! Performance & latency test suite for the UDP relay server.
//!
//! Prints detailed latency percentiles (min, avg, p50, p95, p99, max, jitter),
//! throughput (packets/sec & MiB/sec), packet loss, and server-side batching
//! and cross-worker ring forwarding metrics.
//!
//! Run locally (use `--release` for realistic production numbers):
//!   `cargo test --release --test performance -- --nocapture`
//!
//! Run against a remote deployment:
//!   `RELAY_DATA_ADDR="[IP]:7878" RELAY_CONTROL_ADDR="[IP]:8080" cargo test --release --test performance perf_ping_pong_multi_worker -- --nocapture`
//!
//! Optional environment overrides:
//!   - `PERF_PINGS`   : number of measured ping-pong rounds (default: 500)
//!   - `PERF_BURST`   : number of packets per throughput burst (default: 5000)
//!   - `RELAY_API_KEY`: Bearer token if control-plane auth is enabled on remote

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use udp_relay::io::{self as relay_io, SendState};
use udp_relay::metrics::AggregateMetrics;
use udp_relay::protocol::{self, PacketHeader, PacketType};
use udp_relay::session::PeerAddr;
use udp_relay::{Config, RelayServer};

// ─── Configuration ──────────────────────────────────────────────────────────

const RECV_TIMEOUT: Duration = Duration::from_millis(1500);
const DEFAULT_WARMUP: u32 = 25;
const DEFAULT_PINGS: u32 = 500;
const DEFAULT_BURST: u32 = 5_000;
const PAYLOAD_LEN: usize = 32;
const MAGIC: u32 = 0xCAFE_F00D;

fn env_u32(name: &str, default: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn perf_config(workers: usize) -> Config {
    let mut cfg = Config::default_for_cores(workers + 1);
    cfg.bind_addr = "127.0.0.1:0".parse().unwrap();
    cfg.control_addr = "127.0.0.1:0".parse().unwrap();
    cfg.worker_count = workers;
    cfg.pin_cores = false;
    cfg.recv_buf_size = 2 * 1024 * 1024;
    cfg.send_buf_size = 2 * 1024 * 1024;
    cfg
}

// ─── HTTP & Packet helpers ──────────────────────────────────────────────────

fn http_req(
    method: &str,
    addr: &str,
    path: &str,
    auth_bearer: Option<&str>,
) -> Option<(u16, String)> {
    let sock_addr: SocketAddr = addr.parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(2)).ok()?;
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

fn create_and_join(control_addr: &str, api_key: Option<&str>) -> (u32, u32, u8) {
    let (status, body) =
        http_req("POST", control_addr, "/sessions", api_key).expect("POST /sessions failed");
    assert_eq!(status, 201, "create failed: {body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let token_a = protocol::parse_token(v["session_token"].as_str().unwrap()).unwrap();
    let join_code = v["join_code"].as_str().unwrap();
    let worker_id = v["worker_id"].as_u64().unwrap() as u8;

    let (status, body) = http_req(
        "POST",
        control_addr,
        &format!("/sessions/{join_code}/join"),
        api_key,
    )
    .expect("POST /join failed");
    assert_eq!(status, 200, "join failed: {body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let token_b = protocol::parse_token(v["session_token"].as_str().unwrap()).unwrap();

    (token_a, token_b, worker_id)
}

fn build_packet(packet_type: PacketType, token: u32, payload: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; protocol::HEADER_SIZE + payload.len()];
    protocol::encode(&mut pkt, &PacketHeader { packet_type, token });
    pkt[protocol::HEADER_SIZE..].copy_from_slice(payload);
    pkt
}

fn bind_client_pair(target: SocketAddr) -> (UdpSocket, UdpSocket) {
    let probe = UdpSocket::bind(if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .unwrap();
    probe.connect(target).unwrap();
    let local_ip = probe.local_addr().unwrap().ip();

    let a = UdpSocket::bind(format!("{local_ip}:0")).unwrap();
    let b = UdpSocket::bind(format!("{local_ip}:0")).unwrap();
    a.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
    b.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
    (a, b)
}

fn register_peers(a: &UdpSocket, b: &UdpSocket, server: SocketAddr, ta: u32, tb: u32) {
    a.send_to(&build_packet(PacketType::Heartbeat, ta, &[]), server)
        .unwrap();
    b.send_to(&build_packet(PacketType::Heartbeat, tb, &[]), server)
        .unwrap();
    thread::sleep(Duration::from_millis(40));
}

// ─── Latency & Throughput reporting ─────────────────────────────────────────

struct LatencySummary {
    min_us: f64,
    avg_us: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    max_us: f64,
    jitter_us: f64,
}

fn compute_latency(rtts: &[Duration]) -> LatencySummary {
    let mut ns: Vec<u128> = rtts.iter().map(|d| d.as_nanos()).collect();
    ns.sort_unstable();

    let pct = |p: f64| -> f64 {
        let idx = (((ns.len() - 1) as f64) * p).round() as usize;
        ns[idx] as f64 / 1000.0
    };

    let sum_us: f64 = ns.iter().map(|&v| v as f64 / 1000.0).sum();
    let avg_us = sum_us / ns.len() as f64;
    let variance: f64 = ns
        .iter()
        .map(|&v| {
            let diff = (v as f64 / 1000.0) - avg_us;
            diff * diff
        })
        .sum::<f64>()
        / ns.len() as f64;

    LatencySummary {
        min_us: ns[0] as f64 / 1000.0,
        avg_us,
        p50_us: pct(0.50),
        p95_us: pct(0.95),
        p99_us: pct(0.99),
        max_us: ns[ns.len() - 1] as f64 / 1000.0,
        jitter_us: variance.sqrt(),
    }
}

fn print_latency_report(
    label: &str,
    rtts: &[Duration],
    dropped: u32,
    sent: u32,
    elapsed: Duration,
    metrics: Option<&AggregateMetrics>,
) {
    const W: usize = 62;
    let border = "═".repeat(W);
    let loss_pct = 100.0 * dropped as f64 / sent.max(1) as f64;
    let rps = rtts.len() as f64 / elapsed.as_secs_f64().max(1e-9);

    eprintln!("\n╔{border}╗");
    eprintln!("║  {:<59} ║", label);
    eprintln!("╠{border}╣");
    eprintln!(
        "║  Rounds   : {:<48} ║",
        format!("{sent} sent, {} ok, {dropped} dropped ({loss_pct:.2}%)", rtts.len())
    );
    eprintln!(
        "║  Rate     : {:<48} ║",
        format!("{rps:.0} RTT/s ({:.0} relayed pkt/s)", rps * 2.0)
    );

    if !rtts.is_empty() {
        let s = compute_latency(rtts);
        eprintln!("╠{border}╣");
        eprintln!(
            "║  {:<59} ║",
            "Round-Trip Latency (A -> Relay -> B -> Relay -> A)"
        );
        eprintln!("║    min    : {:>8.1} µs   (est 1-way: {:>7.1} µs)            ║", s.min_us, s.min_us / 2.0);
        eprintln!("║    avg    : {:>8.1} µs   (est 1-way: {:>7.1} µs)            ║", s.avg_us, s.avg_us / 2.0);
        eprintln!("║    p50    : {:>8.1} µs   (est 1-way: {:>7.1} µs)            ║", s.p50_us, s.p50_us / 2.0);
        eprintln!("║    p95    : {:>8.1} µs   (est 1-way: {:>7.1} µs)            ║", s.p95_us, s.p95_us / 2.0);
        eprintln!("║    p99    : {:>8.1} µs   (est 1-way: {:>7.1} µs)            ║", s.p99_us, s.p99_us / 2.0);
        eprintln!("║    max    : {:>8.1} µs   (est 1-way: {:>7.1} µs)            ║", s.max_us, s.max_us / 2.0);
        eprintln!("║    stddev : {:>8.1} µs                                      ║", s.jitter_us);
    }

    if let Some(m) = metrics {
        let avg_recv_batch = m.packets_received as f64 / m.recv_syscalls.max(1) as f64;
        let avg_send_batch = m.packets_relayed as f64 / m.send_syscalls.max(1) as f64;
        eprintln!("╠{border}╣");
        eprintln!("║  {:<59} ║", "Server Counters");
        eprintln!(
            "║    relayed  : {:<46} ║",
            format!("{} pkts ({} bytes)", m.packets_relayed, m.bytes_relayed)
        );
        eprintln!(
            "║    ring fwd : {:<46} ║",
            format!(
                "{} out / {} in (drops: {})",
                m.packets_forwarded_out, m.packets_forwarded_in, m.ring_drops
            )
        );
        eprintln!(
            "║    syscalls : {:<46} ║",
            format!(
                "recv={} ({:.2}/call) send={} ({:.2}/call)",
                m.recv_syscalls, avg_recv_batch, m.send_syscalls, avg_send_batch
            )
        );
    }
    eprintln!("╚{border}╝");
}

fn print_throughput_report(
    label: &str,
    payload_bytes: usize,
    sent: u32,
    received: u32,
    elapsed: Duration,
    metrics: &AggregateMetrics,
) {
    const W: usize = 62;
    let border = "═".repeat(W);
    let secs = elapsed.as_secs_f64().max(1e-9);
    let pps = received as f64 / secs;
    let mib_s = (received as f64 * payload_bytes as f64) / (1024.0 * 1024.0) / secs;
    let loss_pct = 100.0 * sent.saturating_sub(received) as f64 / sent.max(1) as f64;
    let avg_recv_batch = metrics.packets_received as f64 / metrics.recv_syscalls.max(1) as f64;
    let avg_send_batch = metrics.packets_relayed as f64 / metrics.send_syscalls.max(1) as f64;

    // Subtract the 2 registration heartbeats per flow? Just display exact server counters.
    eprintln!("\n╔{border}╗");
    eprintln!("║  {:<59} ║", label);
    eprintln!("╠{border}╣");
    eprintln!(
        "║  Payload    : {:<46} ║",
        format!("{payload_bytes} bytes ({sent} pkts sent)")
    );
    eprintln!(
        "║  Delivered  : {:<46} ║",
        format!("{received} pkts ({loss_pct:.2}% loss) in {:.1} ms", secs * 1000.0)
    );
    eprintln!(
        "║  Pipeline   : {:<46} ║",
        format!(
            "rx={} tx={} drop={} err={}",
            metrics.packets_received,
            metrics.packets_relayed,
            metrics.packets_dropped,
            metrics.send_errors
        )
    );
    eprintln!(
        "║  Throughput : {:<46} ║",
        format!("{pps:.0} pkt/s  ({mib_s:.2} MiB/s)")
    );
    eprintln!(
        "║  Batching   : {:<46} ║",
        format!("recv {avg_recv_batch:.1} pkt/sys, send {avg_send_batch:.1} pkt/sys")
    );
    eprintln!(
        "║  Ring fwd   : {:<46} ║",
        format!(
            "{} out / {} in (ring drops: {})",
            metrics.packets_forwarded_out, metrics.packets_forwarded_in, metrics.ring_drops
        )
    );
    eprintln!("╚{border}╝");
}

// ─── Ping-pong engine ───────────────────────────────────────────────────────

fn run_ping_pong(
    a: &UdpSocket,
    b: &UdpSocket,
    server: SocketAddr,
    token_a: u32,
    token_b: u32,
    count: u32,
) -> (Vec<Duration>, u32, Duration) {
    let mut rtts = Vec::with_capacity(count as usize);
    let mut dropped = 0u32;
    let mut buf = [0u8; 2048];
    let mut payload = [0u8; PAYLOAD_LEN];
    let start = Instant::now();

    for seq in 0..count {
        let send_ns = start.elapsed().as_nanos() as u64;
        payload[0..4].copy_from_slice(&seq.to_le_bytes());
        payload[4..12].copy_from_slice(&send_ns.to_le_bytes());
        payload[12..16].copy_from_slice(&MAGIC.to_le_bytes());

        a.send_to(&build_packet(PacketType::Data, token_a, &payload), server)
            .unwrap();

        let len = match b.recv_from(&mut buf) {
            Ok((n, _)) => n,
            Err(_) => {
                dropped += 1;
                continue;
            }
        };
        assert_eq!(&buf[..len], &payload, "payload corruption on seq {seq}");

        b.send_to(
            &build_packet(PacketType::Data, token_b, &buf[..len]),
            server,
        )
        .unwrap();

        match a.recv_from(&mut buf) {
            Ok((n, _)) => {
                let recv_ns = start.elapsed().as_nanos() as u64;
                assert_eq!(n, PAYLOAD_LEN);
                assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), seq);
                assert_eq!(u32::from_le_bytes(buf[12..16].try_into().unwrap()), MAGIC);
                let orig_ns = u64::from_le_bytes(buf[4..12].try_into().unwrap());
                rtts.push(Duration::from_nanos(recv_ns - orig_ns));
            }
            Err(_) => {
                dropped += 1;
            }
        }
    }

    (rtts, dropped, start.elapsed())
}

fn run_latency_bench(workers: usize, bpf_steering: bool, allow_remote: bool) {
    let num_pings = env_u32("PERF_PINGS", DEFAULT_PINGS);
    let api_key = std::env::var("RELAY_API_KEY").ok();
    let is_remote = allow_remote && std::env::var("RELAY_DATA_ADDR").is_ok();

    let (server_guard, data_addr, control_addr) = if is_remote {
        let d: SocketAddr = std::env::var("RELAY_DATA_ADDR").unwrap().parse().unwrap();
        let c = std::env::var("RELAY_CONTROL_ADDR").expect("RELAY_CONTROL_ADDR required");
        wait_for_health(&c);
        (None, d, c)
    } else {
        let mut cfg = perf_config(workers);
        cfg.bpf_steering = bpf_steering;
        let srv = RelayServer::start(cfg).expect("failed to start server");
        let d = srv.data_addr();
        let c = srv.control_addr().to_string();
        wait_for_health(&c);
        (Some(srv), d, c)
    };

    let (a, b) = bind_client_pair(data_addr);
    let (ta, tb, owner) = create_and_join(&control_addr, api_key.as_deref());
    register_peers(&a, &b, data_addr, ta, tb);

    // Warmup
    let _ = run_ping_pong(&a, &b, data_addr, ta, tb, DEFAULT_WARMUP);

    // Measured run
    let (rtts, dropped, elapsed) = run_ping_pong(&a, &b, data_addr, ta, tb, num_pings);
    let bpf_active = server_guard.as_ref().is_some_and(|s| s.bpf_steering_active());
    let metrics = server_guard.map(|s| s.shutdown());

    let mode = if is_remote {
        format!("Remote Ping-Pong (owner=worker-{owner})")
    } else if workers == 1 {
        format!("Local Ping-Pong (1 worker, zero-copy, owner=worker-{owner})")
    } else if bpf_active {
        format!("Local Ping-Pong ({workers}w, cBPF + zero-copy, owner=w{owner})")
    } else {
        format!("Local Ping-Pong ({workers}w, SPSC ring fallback, owner=w{owner})")
    };
    print_latency_report(&mode, &rtts, dropped, num_pings, elapsed, metrics.as_ref());

    assert!(!rtts.is_empty(), "zero successful round-trips");
    assert!(
        dropped < num_pings / 5,
        "excessive packet loss: {dropped}/{num_pings}"
    );
}

// ─── Performance Tests ──────────────────────────────────────────────────────

#[test]
fn perf_ping_pong_single_worker() {
    run_latency_bench(1, true, false);
}

#[test]
fn perf_ping_pong_multi_worker() {
    run_latency_bench(4, true, true);
}

#[test]
fn perf_ping_pong_spsc_fallback() {
    run_latency_bench(4, false, false);
}

#[test]
fn perf_throughput_burst() {
    let burst_count = env_u32("PERF_BURST", DEFAULT_BURST);

    for (payload_len, label) in [
        (64usize, "Burst Throughput — 64B Game Packets (4w, cBPF+ZC)"),
        (1200usize, "Burst Throughput — 1200B Media Packets (4w, cBPF+ZC)"),
    ] {
        let srv = RelayServer::start(perf_config(4)).unwrap();
        let data_addr = srv.data_addr();
        let control_addr = srv.control_addr().to_string();
        wait_for_health(&control_addr);

        let (a, b) = bind_client_pair(data_addr);
        let (ta, tb, _) = create_and_join(&control_addr, None);
        register_peers(&a, &b, data_addr, ta, tb);

        // Receiver thread drains Peer B as fast as packets arrive.
        let recv_handle = thread::spawn(move || {
            b.set_read_timeout(Some(Duration::from_millis(250))).unwrap();
            let mut buf = [0u8; 2048];
            let mut count = 0u32;
            let mut last_recv = Instant::now();

            while count < burst_count {
                match b.recv_from(&mut buf) {
                    Ok((n, _)) => {
                        assert_eq!(n, payload_len);
                        last_recv = Instant::now();
                        count += 1;
                    }
                    Err(_) => break,
                }
            }
            (count, last_recv)
        });

        let mut payload = vec![0x5Au8; payload_len];
        let send_start = Instant::now();
        for seq in 0..burst_count {
            payload[0..4].copy_from_slice(&seq.to_le_bytes());
            a.send_to(&build_packet(PacketType::Data, ta, &payload), data_addr)
                .unwrap();
        }

        let (received, last_recv) = recv_handle.join().unwrap();
        let elapsed = last_recv.saturating_duration_since(send_start);
        let metrics = srv.shutdown();

        print_throughput_report(label, payload_len, burst_count, received, elapsed, &metrics);
        assert!(
            received > burst_count / 2,
            "too few burst packets received: {received}/{burst_count}"
        );
    }
}

/// Multi-flow batched throughput test using `sendmmsg` across 4 parallel sessions
/// (one owned by each worker) to saturate the relay's `recvmmsg` + zero-copy `sendmmsg`
/// batching path rather than bottlenecking on a single client `send_to` loop.
#[test]
fn perf_throughput_batched_multi_flow() {
    const FLOWS: usize = 4;
    const PAYLOAD_LEN: usize = 64;
    const BATCH: usize = 32;
    let pkts_per_flow = env_u32("PERF_BURST", DEFAULT_BURST);

    let srv = RelayServer::start(perf_config(FLOWS)).unwrap();
    let data_addr = srv.data_addr();
    let control_addr = srv.control_addr().to_string();
    wait_for_health(&control_addr);

    let mut pairs = Vec::with_capacity(FLOWS);
    for _ in 0..FLOWS {
        let (a, b) = bind_client_pair(data_addr);
        let (ta, tb, _) = create_and_join(&control_addr, None);
        register_peers(&a, &b, data_addr, ta, tb);
        pairs.push((a, b, ta));
    }

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(FLOWS * 2 + 1));
    let mut recv_handles = Vec::with_capacity(FLOWS);
    let mut send_handles = Vec::with_capacity(FLOWS);
    let server_peer = PeerAddr::from_socket_addr(data_addr);

    for (a, b, ta) in pairs {
        let rb = std::sync::Arc::clone(&barrier);
        recv_handles.push(thread::spawn(move || {
            b.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            let mut buf = [0u8; 2048];
            let mut count = 0u32;
            let mut last_recv = Instant::now();
            rb.wait();
            while count < pkts_per_flow {
                match b.recv_from(&mut buf) {
                    Ok((n, _)) => {
                        assert_eq!(n, PAYLOAD_LEN);
                        last_recv = Instant::now();
                        count += 1;
                    }
                    Err(_) => break,
                }
            }
            (count, last_recv)
        }));

        let sb = std::sync::Arc::clone(&barrier);
        send_handles.push(thread::spawn(move || {
            let mut send_state = SendState::new(BATCH);
            let pkt = build_packet(PacketType::Data, ta, &[0x3Cu8; PAYLOAD_LEN]);
            sb.wait();
            for _ in 0..pkts_per_flow {
                if send_state.as_mut().queue(server_peer, &pkt) {
                    let _ = relay_io::send_batch(a.as_raw_fd(), send_state.as_mut());
                }
            }
            if send_state.pending() > 0 {
                let _ = relay_io::send_batch(a.as_raw_fd(), send_state.as_mut());
            }
        }));
    }

    barrier.wait();
    let start = Instant::now();

    for sh in send_handles {
        sh.join().unwrap();
    }
    let mut total_received = 0u32;
    let mut latest = start;
    for rh in recv_handles {
        let (c, t) = rh.join().unwrap();
        total_received += c;
        if t > latest {
            latest = t;
        }
    }

    let elapsed = latest.saturating_duration_since(start);
    let metrics = srv.shutdown();
    let total_sent = pkts_per_flow * FLOWS as u32;

    print_throughput_report(
        "Batched Multi-Flow (4 flows x sendmmsg, 4w cBPF+ZC)",
        PAYLOAD_LEN,
        total_sent,
        total_received,
        elapsed,
        &metrics,
    );

    assert!(
        total_received > total_sent / 2,
        "too few batched packets received: {total_received}/{total_sent}"
    );
}

#[test]
fn perf_concurrent_sessions_fanout() {
    const SESSIONS: usize = 8;
    let rounds = env_u32("PERF_PINGS", 150);

    let srv = RelayServer::start(perf_config(4)).unwrap();
    let data_addr = srv.data_addr();
    let control_addr = srv.control_addr().to_string();
    wait_for_health(&control_addr);

    let overall_start = Instant::now();
    let mut handles = Vec::with_capacity(SESSIONS);

    for _ in 0..SESSIONS {
        let ctrl = control_addr.clone();
        handles.push(thread::spawn(move || {
            let (a, b) = bind_client_pair(data_addr);
            let (ta, tb, _) = create_and_join(&ctrl, None);
            register_peers(&a, &b, data_addr, ta, tb);
            let _ = run_ping_pong(&a, &b, data_addr, ta, tb, 10);
            run_ping_pong(&a, &b, data_addr, ta, tb, rounds)
        }));
    }

    let mut all_rtts = Vec::with_capacity(SESSIONS * rounds as usize);
    let mut total_dropped = 0u32;
    for h in handles {
        let (rtts, dropped, _) = h.join().unwrap();
        all_rtts.extend(rtts);
        total_dropped += dropped;
    }

    let overall_elapsed = overall_start.elapsed();
    let metrics = srv.shutdown();
    let total_sent = (SESSIONS as u32) * rounds;

    print_latency_report(
        &format!("Concurrent Fan-out ({SESSIONS} sessions x {rounds} rounds, 4 workers)"),
        &all_rtts,
        total_dropped,
        total_sent,
        overall_elapsed,
        Some(&metrics),
    );

    assert!(!all_rtts.is_empty());
    assert!(total_dropped < total_sent / 5);
}

/// Benchmarks 32-peer room fan-out: 1 sender broadcasts a 64B packet to all 31
/// other peers in the room in a single zero-copy `sendmmsg` batch.
#[test]
fn perf_32_peer_room_broadcast() {
    const PEERS: usize = 32;
    const PAYLOAD_LEN: usize = 64;
    let rounds = env_u32("PERF_PINGS", 200);

    let srv = RelayServer::start(perf_config(4)).unwrap();
    let data_addr = srv.data_addr();
    let control_addr = srv.control_addr().to_string();
    wait_for_health(&control_addr);

    let (status, body) = http_req("POST", &control_addr, "/sessions", None).unwrap();
    assert_eq!(status, 201);
    let v: Value = serde_json::from_str(&body).unwrap();
    let join_code = v["join_code"].as_str().unwrap().to_string();
    let sender_token = protocol::parse_token(v["session_token"].as_str().unwrap()).unwrap();

    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender
        .send_to(&build_packet(PacketType::Heartbeat, sender_token, &[]), data_addr)
        .unwrap();

    let mut receivers = Vec::with_capacity(PEERS - 1);
    for _ in 1..PEERS {
        let (st, b) = http_req(
            "POST",
            &control_addr,
            &format!("/sessions/{join_code}/join"),
            None,
        )
        .unwrap();
        assert_eq!(st, 200);
        let tok = protocol::parse_token(
            serde_json::from_str::<Value>(&b).unwrap()["session_token"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(RECV_TIMEOUT)).unwrap();
        sock.send_to(&build_packet(PacketType::Heartbeat, tok, &[]), data_addr)
            .unwrap();
        receivers.push(sock);
    }
    thread::sleep(Duration::from_millis(60));

    let pkt = build_packet(PacketType::Data, sender_token, &[0x77u8; PAYLOAD_LEN]);
    let mut buf = [0u8; 256];
    let mut fanout_latencies = Vec::with_capacity(rounds as usize);

    // Warmup
    for _ in 0..10 {
        sender.send_to(&pkt, data_addr).unwrap();
        for r in &receivers {
            let _ = r.recv_from(&mut buf).unwrap();
        }
    }

    // Measure full 31-way broadcast completion time (from send until all 31 peers receive)
    let start = Instant::now();
    for _ in 0..rounds {
        let t0 = Instant::now();
        sender.send_to(&pkt, data_addr).unwrap();
        for r in &receivers {
            let (n, _) = r.recv_from(&mut buf).unwrap();
            assert_eq!(n, PAYLOAD_LEN);
        }
        fanout_latencies.push(t0.elapsed());
    }
    let elapsed = start.elapsed();
    let metrics = srv.shutdown();

    let s = compute_latency(&fanout_latencies);
    let total_relayed = rounds * (PEERS as u32 - 1);
    let pps = total_relayed as f64 / elapsed.as_secs_f64().max(1e-9);
    let avg_send_batch = metrics.packets_relayed as f64 / metrics.send_syscalls.max(1) as f64;
    let border = "═".repeat(62);

    eprintln!("\n╔{border}╗");
    eprintln!("║  {:<59} ║", "32-Peer Room Broadcast Fan-out (1 -> 31 peers, zero-copy)");
    eprintln!("╠{border}╣");
    eprintln!(
        "║  Broadcasts : {:<46} ║",
        format!("{rounds} x 31 peers = {total_relayed} relayed pkts (0.00% loss)")
    );
    eprintln!(
        "║  Throughput : {:<46} ║",
        format!("{pps:.0} relayed pkt/s (send batch: {avg_send_batch:.1} pkt/sys)")
    );
    eprintln!("╠{border}╣");
    eprintln!("║  {:<59} ║", "Full 31-Peer Fan-out Completion Latency (all 31 received)");
    eprintln!("║    min    : {:>8.1} µs                                      ║", s.min_us);
    eprintln!("║    p50    : {:>8.1} µs                                      ║", s.p50_us);
    eprintln!("║    p95    : {:>8.1} µs                                      ║", s.p95_us);
    eprintln!("║    p99    : {:>8.1} µs                                      ║", s.p99_us);
    eprintln!("║    max    : {:>8.1} µs                                      ║", s.max_us);
    eprintln!("╚{border}╝");

    assert_eq!(metrics.packets_relayed, (rounds as u64 + 10) * 31);
    assert_eq!(metrics.packets_forwarded_out, 0);
}
