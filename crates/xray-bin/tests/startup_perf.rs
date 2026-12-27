//! P0 startup readiness and peak RSS (manual, release build).
//!
//! Each round spawns the release `xun` binary on a minimal SOCKS
//! configuration, polls the listen port until it accepts, and records
//! the readiness time; the median over rounds is the report value (no
//! absolute line). `/proc/<pid>/status` sampling reports `VmHWM`
//! (peak RSS), `VmRSS`, and the thread count; the only assertion is
//! the pathological B-class ceiling on peak RSS (2x the 144 MiB
//! PEAK_cap of docs/metrics.md section 9.2, i.e. 288 MiB).
//!
//! ```text
//! cargo test --release -p xray-bin --test startup_perf -- --ignored --nocapture --test-threads=1
//! ```

use std::net::SocketAddr;
use std::time::{Duration, Instant};

mod common;
use common::guard::ProcessGuard;
use common::proc::snapshot;
use common::spawn_logged::spawn_tagged;
use common::xray_rs_bin::xray_rs_bin;

const BASE_PORT: u16 = 19660;
const ROUNDS: usize = 5;
const ACCEPT_PEAK_KIB: u64 = 288 * 1024;

fn temp_config(name: &str, content: String) -> String {
    common::config::temp_config("startup-perf", name, &content)
}

impl ProcessGuard {
    fn id(&self) -> u32 {
        self.child.id()
    }
}

fn config(port: u16) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"udp": true},
            "tag": "socks-in"
        }],
        "outbounds": [{"protocol": "freedom"}]
    })
    .to_string()
}

/// Poll `addr` until a TCP connect succeeds; returns the elapsed time.
fn time_ready(addr: SocketAddr, started: Instant) -> Duration {
    let deadline = started + Duration::from_secs(15);
    loop {
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return started.elapsed();
        }
        assert!(
            Instant::now() < deadline,
            "XUN not listening on {addr} within 15 s"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
#[ignore = "manual startup measurement; cargo test --release -p xray-bin --test startup_perf -- --ignored --nocapture --test-threads=1"]
fn startup_readiness_and_peak_rss() {
    let mut ready_ms: Vec<f64> = Vec::with_capacity(ROUNDS);
    for round in 0..ROUNDS {
        let port = BASE_PORT + round as u16;
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let tag = format!("startup-round-{round}-{}", std::process::id());
        let started = Instant::now();
        let process = spawn_tagged(
            "startup-perf",
            &tag,
            xray_rs_bin(),
            &[
                "-c",
                &temp_config(&format!("startup-{round}"), config(port)),
                "run",
            ],
        );
        let ready = time_ready(addr, started);
        std::thread::sleep(Duration::from_millis(200));
        let sample = snapshot(process.id());
        let ready_value = ready.as_secs_f64() * 1e3;
        ready_ms.push(ready_value);
        println!(
            "round {round}: ready {ready_value:.1} ms, VmHWM {} KiB, VmRSS {} KiB, Threads {}",
            sample.peak_kib, sample.rss_kib, sample.threads
        );
        assert!(
            sample.peak_kib <= ACCEPT_PEAK_KIB,
            "startup peak RSS {} KiB exceeds the {} KiB pathological ceiling",
            sample.peak_kib,
            ACCEPT_PEAK_KIB
        );
        drop(process);
        std::thread::sleep(Duration::from_millis(100));
    }
    ready_ms.sort_by(|a, b| a.partial_cmp(b).expect("readiness values are finite"));
    let median = ready_ms[ready_ms.len() / 2];
    println!(
        "startup readiness median over {ROUNDS} rounds: {median:.1} ms (report-only, no absolute line)"
    );
}
