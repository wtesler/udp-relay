//! Binary entry point for `udp-relay`.
//!
//! Parses configuration, installs `SIGINT`/`SIGTERM` handlers for graceful
//! shutdown, runs [`udp_relay::RelayServer`], and logs final aggregate metrics
//! on exit.

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use udp_relay::config::{Config, ParseOutcome};
use udp_relay::RelayServer;

static SIGNAL_SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    SIGNAL_SHUTDOWN.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_termination_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;

        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_timestamp_millis()
        .init();

    let config = match Config::from_env_and_args() {
        Ok(ParseOutcome::Config(cfg)) => cfg,
        Ok(ParseOutcome::Help(text)) => {
            print!("{text}");
            return ExitCode::SUCCESS;
        }
        Ok(ParseOutcome::Version(ver)) => {
            println!("{ver}");
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("error: {err}\n");
            eprintln!("{}", udp_relay::config::usage_text());
            return ExitCode::from(2);
        }
    };

    install_signal_handlers();

    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let server = match RelayServer::start_with_shutdown(config, Arc::clone(&shutdown_flag)) {
        Ok(s) => s,
        Err(e) => {
            log::error!("failed to start UDP relay server: {}", e);
            return ExitCode::FAILURE;
        }
    };

    // Wait until SIGINT or SIGTERM is received.
    while !SIGNAL_SHUTDOWN.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(50));
    }

    log::info!("Shutdown signal received. Stopping relay gracefully...");
    let summary = server.shutdown();
    log::info!(
        "Shutdown complete (uptime={}s rx={} tx={} bytes={} drop={} created={} expired={} closed={})",
        summary.uptime_secs,
        summary.packets_received,
        summary.packets_relayed,
        summary.bytes_relayed,
        summary.packets_dropped,
        summary.sessions_created,
        summary.sessions_expired,
        summary.sessions_closed,
    );

    ExitCode::SUCCESS
}
