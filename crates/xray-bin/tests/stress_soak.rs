//! 10k-concurrent stress and long-run soak for the XUN data path.
//!
//! Manual (Linux-only where metrics read `/proc`), REALITY-free except
//! `load_latency_decay`: the SOCKS inbound isolates the routing / dispatch /
//! relay hot path, and the routing rule points at a roundRobin balancer so
//! every connection and UDP association exercises the balancer pick (the
//! balancer hot path under load). REALITY handshake / throughput baselines
//! live in `perf_baseline.rs`.
//!
//! 1. `stress_10k_connections` — 10 000 concurrent SOCKS CONNECTs through
//!    the balancer, all must succeed; 1% of the held connections get a
//!    round-trip probe; RSS / fd / thread snapshots at base, peak and after
//!    release; 1 000 UDP associations round-trip; the fd count must fall
//!    back once everything closes (leak probe).
//! 2. `soak_long_run` — `SOAK_SECS` seconds (default 330, minimum 60;
//!    values below 60 or invalid are rejected). TCP churn (normal plus
//!    half-close and aborted-handshake variants with recovery checks),
//!    rotating UDP destinations, and 100 long-lived connections (50/50
//!    active/silent when `SOAK_SECS >= 330`, otherwise all active) run in
//!    parallel until the total deadline. Active connections are probed every
//!    10 s and at the end; each silent connection is timed from its own last
//!    activity and must EOF near `CONN_IDLE` (300 s), within roughly 325 s.
//!    RSS is sampled every second, with three brief churn-pause low-watermark
//!    samples under the same long-connection load, and final fd release is
//!    polled at 100 ms until three consecutive clean samples (15 s cap).
//! 3. `fault_load` — fault phases against a single-freedom-outbound server:
//!    slow peers (writes in flight against stalled readers; RSS/fd bound and
//!    full recovery), upstream disconnect (every tunnel EOFs, dials fail and
//!    are logged, recovery after the echo restarts), DNS fault (domain
//!    targets fail through a dead nameserver while IP-literal targets keep
//!    working; recovery through a fake resolver) and fd pressure
//!    (`prlimit --nofile` server: some connects served, observable
//!    failures, process survives).
//! 4. `release_reuse_cycle` — the same slow-peer load runs five times against
//!    one server: each cycle's released RSS must stay at that cycle's loaded
//!    watermark, and the cross-cycle trend is reported to separate a plateau
//!    (allocator arenas) from continued growth (fragmentation or leak).
//! 5. `load_latency_decay` — 50 workers keep 1 KiB echo round trips flowing
//!    through a VLESS+REALITY inbound for a 60 s window (the `perf_baseline.rs`
//!    client stack and server config, port-shifted); reports p50/p95/p99/max,
//!    jitter and throughput decay. A valid run needs all workers and enough
//!    samples. Per-window server CPU and runnable wait use Linux schedstat
//!    when available; the rates themselves are report-only.
//!
//! Prerequisites:
//! - Linux (`/proc/<pid>/status`, `/proc/<pid>/fd`, `prlimit`)
//! - `ulimit -n >= 30000` in the shell running cargo: the test process
//!   holds 10 000 client sockets, XUN holds roughly twice that.
//! - `load_latency_decay` needs neither of those: 50 connections.
//! - `cargo test --release -p xray-bin --test stress_soak -- --ignored --nocapture`
//!   (`SOAK_SECS=<seconds>` scales the soak; the stress test is fixed-size).
//!
//! Ports: echo 19320-19323 (19320 TCP, 19321-19323 UDP), SOCKS 10858-10859;
//! fault_load echo 19324-19325, SOCKS 10860-10863; load_latency_decay
//! echo 19848 + REALITY 19849 (see tests/common/README.md).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

mod common;
#[path = "stress_soak/metrics.rs"]
mod soak_metrics;
#[path = "stress_soak/workload.rs"]
mod soak_workload;
use common::config::temp_config;
use common::guard::ProcessGuard;
use common::net::{tcp_echo_on, udp_echo, wait_listening};
use common::proc::{Schedule, Threads, schedule, schedule_delta};
use common::reality;
use common::socks::{
    ROUNDTRIP_TIMEOUT, SocksDest, assert_udp_roundtrip, connect_async, udp_associate,
};
use common::spawn_xray::spawn_xray_rs;
use common::vless;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener as TokioTcpListener;
use tokio::net::TcpStream as TokioTcpStream;
use tokio::sync::{Notify, RwLock, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{MissedTickBehavior, timeout};
use xray_reality::handshake::RealityConnector;

const ECHO_TCP_PORT: u16 = 19320;
const ECHO_UDP_PORTS: [u16; 3] = [19321, 19322, 19323];
const SOCKS_STRESS_PORT: u16 = 10858;
const SOCKS_SOAK_PORT: u16 = 10859;

// stress_10k_connections

const CONNECTIONS: usize = 10_000;
/// Every Nth held connection gets a round-trip probe (1%).
const SAMPLE_EVERY: usize = 100;
const STRESS_UDP_ASSOCIATIONS: usize = 1_000;
/// How many UDP associations run concurrently (the rest queue on JoinSet).
const UDP_CONCURRENCY: usize = 200;

/// RSS growth budget for 10k connections: a leak probe with a generous
/// ceiling (~683 MiB), not a performance claim. Derived from the
/// per-connection heap delta `memory_profile` measures, with headroom.
const RSS_GROWTH_CEILING_KIB: u64 = 700_000;
/// After everything closes the fd count must fall back to the baseline
/// within this slack (closed sockets TIME_WAIT in the kernel, not as fds).
const FD_RELEASE_TOLERANCE: u64 = 200;
const STALLED_OPEN_CONCURRENCY: usize = 256;
const STALLED_READY_TIMEOUT: Duration = Duration::from_secs(15);

/// Contract P1 window: 10k connections silent for 60 s, at most 2 context
/// switches per 1k connections and 1% of one core.
const STATUS_IDLE_WINDOW: Duration = Duration::from_secs(60);
const IDLE_SWITCH_BUDGET: u64 = 20;
const IDLE_CPU_TICKS_BUDGET: u64 = 60;

/// Contract P0 pathological ceiling: twice PEAK_cap.
const STARTUP_PEAK_CEILING_KIB: u64 = 288 * 1024;

/// How long to let the server release before the released snapshot. Longer
/// than the SOCKS UDP sweep needs: an association ends as soon as its
/// control connection closes.
const RELEASE_WAIT: Duration = Duration::from_secs(15);

/// Long-lived connections opened and confirmed before grouping.
const LONG_CONNECTIONS: usize = 100;
/// Active half when `SOAK_SECS` enables real idle observation.
const LONG_ACTIVE_HALF: usize = LONG_CONNECTIONS / 2;
/// Silent half when `SOAK_SECS` enables real idle observation.
const LONG_SILENT_HALF: usize = LONG_CONNECTIONS - LONG_ACTIVE_HALF;
/// Active-connection probe cadence inside the soak.
const LONG_PROBE_EVERY: Duration = Duration::from_secs(10);
/// Concurrent TCP churn workers.
const CHURN_WORKERS: usize = 4;
/// Upper bound while waiting for in-flight churn operations to pause.
const CHURN_PAUSE_BOUND: Duration = Duration::from_secs(20);
/// Upper bound while stopping churn workers after the deadline.
const CHURN_STOP_BUDGET: Duration = Duration::from_secs(17);
/// Brief quiescent settle before each low-watermark RSS sample.
const LOW_WATERMARK_SETTLE: Duration = Duration::from_millis(500);
/// UDP rotation cadence.
const UDP_ROTATE_EVERY: Duration = Duration::from_secs(2);
/// Upper bound while stopping the UDP worker.
const UDP_STOP_BUDGET: Duration = Duration::from_secs(12);
/// Per-second RSS sampling cadence.
const RSS_SAMPLE_EVERY: Duration = Duration::from_secs(1);
/// Extra fd slack allowed after the soak releases its long connections.
const SOAK_FD_RELEASE_TOLERANCE: u64 = 2;
/// fd release polling interval.
const SOAK_FD_POLL_INTERVAL: Duration = Duration::from_millis(100);
/// Consecutive clean fd samples required before release is accepted.
const SOAK_FD_RELEASE_CONSECUTIVE: u32 = 3;
/// Maximum release polling window.
const SOAK_RELEASE_TIMEOUT: Duration = Duration::from_secs(15);
/// Upper bound for stopping the RSS sampler task.
const SAMPLER_STOP_BUDGET: Duration = Duration::from_secs(2);

const PROBE_PAYLOAD: &[u8] = b"stress-soak-probe";

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

fn write_config(name: &str, content: String) -> String {
    temp_config("stress-soak-cfg", name, &content)
}

/// The load config shared by both tests: one SOCKS inbound (UDP enabled),
/// two freedom outbounds as balancer candidates, and a catch-all rule
/// pointing every relay at the roundRobin balancer.
fn load_config(socks_port: u16) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"udp": true},
            "tag": "socks-in"
        }],
        "outbounds": [
            {"protocol": "freedom", "tag": "free-a"},
            {"protocol": "freedom", "tag": "free-b"}
        ],
        "routing": {
            "balancers": [{
                "tag": "bal",
                "selector": ["free-"],
                "strategy": {"type": "roundRobin"}
            }],
            "rules": [
                {"type": "field", "balancerTag": "bal", "network": "tcp,udp"}
            ]
        }
    })
    .to_string()
}

impl ProcessGuard {
    /// The server pid, for `/proc` metrics.
    fn id(&self) -> u32 {
        self.child.id()
    }
}

/// One `/proc` sample of the server process.
#[derive(Clone, Copy)]
struct Snapshot {
    rss_kib: u64,
    peak_kib: u64,
    threads: u64,
    fds: u64,
}

impl std::fmt::Display for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "rss {} KiB, peak {} KiB, threads {}, fds {}",
            self.rss_kib, self.peak_kib, self.threads, self.fds
        )
    }
}

fn status_field(pid: u32, prefix: &str) -> u64 {
    let status =
        std::fs::read_to_string(format!("/proc/{pid}/status")).expect("read server status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            return rest
                .trim()
                .trim_end_matches(" kB")
                .parse()
                .unwrap_or_else(|e| panic!("parse {prefix}: {e}"));
        }
    }
    panic!("{prefix} not found in /proc/{pid}/status");
}

fn snapshot(pid: u32) -> Snapshot {
    Snapshot {
        rss_kib: status_field(pid, "VmRSS:"),
        peak_kib: status_field(pid, "VmHWM:"),
        threads: status_field(pid, "Threads:"),
        fds: std::fs::read_dir(format!("/proc/{pid}/fd"))
            .expect("read server fd directory")
            .count() as u64,
    }
}

fn try_snapshot(pid: u32) -> Result<Snapshot, String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|error| format!("read server status: {error}"))?;
    let field = |prefix: &str| -> Result<u64, String> {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix(prefix) {
                return rest
                    .trim()
                    .trim_end_matches(" kB")
                    .parse()
                    .map_err(|error| format!("parse {prefix}: {error}"));
            }
        }
        Err(format!("{prefix} not found in /proc/{pid}/status"))
    };
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .map_err(|error| format!("read server fd directory: {error}"))?
        .count() as u64;
    Ok(Snapshot {
        rss_kib: field("VmRSS:")?,
        peak_kib: field("VmHWM:")?,
        threads: field("Threads:")?,
        fds,
    })
}

fn checked_snapshot(pid: u32, context: &str) -> Result<Snapshot, String> {
    let snap = try_snapshot(pid)?;
    if snap.rss_kib == 0 || snap.threads == 0 || snap.fds == 0 {
        return Err(format!("{context}: anomalous /proc sample {snap}"));
    }
    Ok(snap)
}

fn ctxt_switches(pid: u32) -> u64 {
    status_field(pid, "voluntary_ctxt_switches:")
        .saturating_add(status_field(pid, "nonvoluntary_ctxt_switches:"))
}

fn cpu_ticks(pid: u32) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("read server stat");
    let rest = stat.rsplit(')').next().expect("stat fields after comm");
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let utime: u64 = fields[11].parse().expect("utime");
    let stime: u64 = fields[12].parse().expect("stime");
    utime.saturating_add(stime)
}

/// One payload round-trip on an established tunnel; `Err` on any failure so
/// callers can count instead of panicking mid-load.
async fn round_trip(sock: &mut TokioTcpStream) -> Result<(), String> {
    sock.write_all(PROBE_PAYLOAD)
        .await
        .map_err(|e| format!("write: {e}"))?;
    let mut back = vec![0u8; PROBE_PAYLOAD.len()];
    timeout(ROUNDTRIP_TIMEOUT, sock.read_exact(&mut back))
        .await
        .map_err(|_| "roundtrip timed out".to_string())?
        .map_err(|e| format!("read: {e}"))?;
    if back != PROBE_PAYLOAD {
        return Err(format!("echo mismatch: {back:?}"));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual stress: Linux + ulimit -n >= 30000; cargo test --release -p xray-bin --test stress_soak -- --ignored --nocapture stress_10k_connections"]
async fn stress_10k_connections() {
    let echo_addr = loopback(ECHO_TCP_PORT);
    let socks_addr = loopback(SOCKS_STRESS_PORT);
    let udp_echo_addr = loopback(ECHO_UDP_PORTS[0]);
    tcp_echo_on(echo_addr).await;
    udp_echo(udp_echo_addr).await;

    let config = write_config("stress-soak-10k", load_config(SOCKS_STRESS_PORT));
    let server = spawn_xray_rs(&config);
    wait_listening(socks_addr, "XUN SOCKS5 (stress)");
    let pid = server.id();

    let base = snapshot(pid);
    println!("== stress_10k_connections ==");
    println!("base: {base}");
    assert!(
        base.peak_kib <= STARTUP_PEAK_CEILING_KIB,
        "startup peak {} KiB exceeds the {} KiB ceiling",
        base.peak_kib,
        STARTUP_PEAK_CEILING_KIB
    );

    // Phase A: open all connections concurrently and hold them.
    let mut opening: JoinSet<Result<TokioTcpStream, String>> = JoinSet::new();
    for _ in 0..CONNECTIONS {
        opening.spawn(connect_async(socks_addr, echo_addr));
    }
    let mut streams = Vec::with_capacity(CONNECTIONS);
    let mut failures: Vec<String> = Vec::new();
    while let Some(joined) = opening.join_next().await {
        match joined.expect("open task panicked") {
            Ok(stream) => streams.push(stream),
            Err(e) => failures.push(e),
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {CONNECTIONS} connects failed: {failures:?}",
        failures.len()
    );
    println!("opened {} connections", streams.len());

    let peak = snapshot(pid);
    println!("peak (all open): {peak}");

    let idle_before = ctxt_switches(pid);
    let idle_cpu_before = cpu_ticks(pid);
    tokio::time::sleep(STATUS_IDLE_WINDOW).await;
    let idle_switches = ctxt_switches(pid).saturating_sub(idle_before);
    let idle_cpu = cpu_ticks(pid).saturating_sub(idle_cpu_before);
    let per_1k = idle_switches as f64 / (CONNECTIONS / 1000) as f64;
    println!(
        "idle {:?} under {CONNECTIONS} held connections: {idle_switches} context switches \
         ({per_1k:.2} per 1k conn·window), {idle_cpu} cpu ticks",
        STATUS_IDLE_WINDOW,
    );
    assert!(
        idle_switches <= IDLE_SWITCH_BUDGET,
        "idle context switches {idle_switches} exceed the {} budget at {CONNECTIONS} connections",
        IDLE_SWITCH_BUDGET
    );
    assert!(
        idle_cpu <= IDLE_CPU_TICKS_BUDGET,
        "idle cpu ticks {idle_cpu} exceed the {} budget at {CONNECTIONS} connections",
        IDLE_CPU_TICKS_BUDGET
    );

    // Phase B: round-trip every Nth held connection.
    let mut sampled = 0usize;
    for (i, stream) in streams.iter_mut().enumerate() {
        if i % SAMPLE_EVERY != 0 {
            continue;
        }
        round_trip(stream)
            .await
            .unwrap_or_else(|e| panic!("probe #{i} failed: {e}"));
        sampled += 1;
    }
    println!("probed {sampled} sampled connections");

    // Phase C: UDP associations, each one a session with a round-trip.
    let mut associations: JoinSet<()> = JoinSet::new();
    for i in 0..STRESS_UDP_ASSOCIATIONS {
        associations.spawn(async move {
            let (_control, relay) = udp_associate(socks_addr).await;
            let udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind stress udp socket");
            let payload = format!("stress-udp-{i}").into_bytes();
            assert_udp_roundtrip(&udp, relay, udp_echo_addr, &payload, ROUNDTRIP_TIMEOUT).await;
        });
        // Bound the in-flight association count; JoinSet queues the rest.
        if associations.len() >= UDP_CONCURRENCY
            && let Some(joined) = associations.join_next().await
        {
            joined.expect("udp association task failed");
        }
    }
    while associations.join_next().await.is_some() {}
    println!("{STRESS_UDP_ASSOCIATIONS} UDP associations round-tripped");

    let steady = snapshot(pid);
    println!("steady (after probes + UDP): {steady}");

    // Phase D: release. Closing everything must give the fds back.
    drop(streams);
    tokio::time::sleep(RELEASE_WAIT).await;
    let released = snapshot(pid);
    println!("released (+{RELEASE_WAIT:?}): {released}");

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    assert!(
        released.rss_kib <= 32 * 1024,
        "RSS after 10k connections drained exceeds 32 MiB: {released}"
    );
    assert!(
        released.fds <= base.fds + FD_RELEASE_TOLERANCE,
        "fds must fall back after release: base {}, released {}",
        base.fds,
        released.fds
    );
    let growth_kib = peak.rss_kib.saturating_sub(base.rss_kib);
    assert!(
        growth_kib <= RSS_GROWTH_CEILING_KIB,
        "RSS growth over 10k connections: {growth_kib} KiB > ceiling {RSS_GROWTH_CEILING_KIB}"
    );
    println!(
        "== stress passed: RSS growth {growth_kib} KiB over {CONNECTIONS} connections ({} KiB/conn) ==",
        growth_kib / CONNECTIONS as u64
    );
}

fn evaluate_soak_metrics(
    raw_samples: &[(Duration, u64)],
    low_watermarks: &[u64],
    churn_rounds: u64,
    load: soak_workload::LowWatermarkLoad,
) -> Result<String, String> {
    let rss_samples: Vec<u64> = raw_samples
        .iter()
        .filter(|(at, _)| *at >= Duration::from_secs(soak_workload::SOAK_RSS_WARMUP_SECS))
        .map(|(_, rss)| *rss)
        .collect();
    if rss_samples.is_empty() {
        return Err(format!(
            "no RSS samples survived the {}-second warmup",
            soak_workload::SOAK_RSS_WARMUP_SECS
        ));
    }
    let global = soak_metrics::evaluate(&rss_samples, low_watermarks, churn_rounds)?;
    if load != soak_workload::LowWatermarkLoad::ActiveAfterSilentClose {
        return Ok(global);
    }
    let post_idle_samples: Vec<u64> = raw_samples
        .iter()
        .filter(|(at, _)| *at >= soak_workload::SOAK_POST_IDLE_START)
        .map(|(_, rss)| *rss)
        .collect();
    let post_idle = soak_metrics::evaluate(&post_idle_samples, low_watermarks, churn_rounds)
        .map_err(|error| format!("post-idle same-load evaluation: {error}"))?;
    Ok(format!(
        "global plateau: {global}\npost-idle same-load (>= {:?}): {post_idle}",
        soak_workload::SOAK_POST_IDLE_START
    ))
}

#[test]
fn extended_soak_post_idle_evaluation_catches_global_masked_leak() {
    let mut raw_samples: Vec<(Duration, u64)> = Vec::new();
    for second in 0..=1800u64 {
        let rss = if second < 340 {
            30 * 1024
        } else {
            let elapsed = second - 340;
            let total = 1800 - 340;
            12 * 1024 + (4 * 1024) * elapsed / total
        };
        raw_samples.push((Duration::from_secs(second), rss));
    }
    let low_watermarks = [12 * 1024u64, 13 * 1024, 14 * 1024 + 100];
    let warmup = Duration::from_secs(soak_workload::SOAK_RSS_WARMUP_SECS);
    let global_samples: Vec<u64> = raw_samples
        .iter()
        .filter(|(at, _)| *at >= warmup)
        .map(|(_, rss)| *rss)
        .collect();
    soak_metrics::evaluate(&global_samples, &low_watermarks, 464_073)
        .expect("the global mean alone masks the post-idle leak");
    evaluate_soak_metrics(
        &raw_samples,
        &low_watermarks,
        464_073,
        soak_workload::LowWatermarkLoad::AllLongConnections,
    )
    .expect("non-extended loads keep global-only evaluation");
    let error = evaluate_soak_metrics(
        &raw_samples,
        &low_watermarks,
        464_073,
        soak_workload::LowWatermarkLoad::ActiveAfterSilentClose,
    )
    .expect_err("post-idle same-load re-evaluation must catch the leak");
    assert!(error.contains("post-idle same-load evaluation"), "{error}");
    assert!(error.contains("leak"), "{error}");
}

#[test]
fn extended_soak_post_idle_window_covers_shortest_374_second_run() {
    let raw_samples: Vec<(Duration, u64)> = (1..=373u64)
        .map(|second| (Duration::from_secs(second), 12 * 1024))
        .collect();
    let post_idle_count = raw_samples
        .iter()
        .filter(|(at, _)| *at >= soak_workload::SOAK_POST_IDLE_START)
        .count();
    assert_eq!(post_idle_count, 34);
    evaluate_soak_metrics(
        &raw_samples,
        &[12 * 1024u64; 3],
        100,
        soak_workload::LowWatermarkLoad::ActiveAfterSilentClose,
    )
    .expect("the shortest 374 s run still has 34 comparable post-idle samples");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual soak: Linux + ulimit -n >= 30000; SOAK_SECS=330 cargo test --release -p xray-bin --test stress_soak -- --ignored --nocapture soak_long_run"]
async fn soak_long_run() {
    let raw_secs = match std::env::var("SOAK_SECS") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => panic!("invalid SOAK_SECS environment value: {error}"),
    };
    let total_secs = soak_workload::parse_soak_secs(raw_secs.as_deref())
        .unwrap_or_else(|error| panic!("{error}"));
    let observe_idle = total_secs >= soak_workload::SOAK_REAL_IDLE_MIN_SECS;

    let echo_addr = loopback(ECHO_TCP_PORT);
    let socks_addr = loopback(SOCKS_SOAK_PORT);
    let udp_echo_addrs: Vec<SocketAddr> = ECHO_UDP_PORTS.iter().map(|p| loopback(*p)).collect();
    tcp_echo_on(echo_addr).await;
    for addr in &udp_echo_addrs {
        udp_echo(*addr).await;
    }

    let config = write_config("stress-soak-socks", load_config(SOCKS_SOAK_PORT));
    let mut server = spawn_xray_rs(&config);
    wait_listening(socks_addr, "XUN SOCKS5 (soak)");
    let pid = server.id();

    println!("== soak_long_run ==");
    if observe_idle {
        println!(
            "duration {total_secs}s, real idle enabled (SOAK_SECS >= {})",
            soak_workload::SOAK_REAL_IDLE_MIN_SECS
        );
    } else {
        println!(
            "duration {total_secs}s (daily short), real idle skipped: no CONN_IDLE drop observation (SOAK_SECS < {})",
            soak_workload::SOAK_REAL_IDLE_MIN_SECS
        );
    }

    let base = checked_snapshot(pid, "soak base").unwrap_or_else(|error| panic!("{error}"));
    println!("base: {base}");

    let mut confirmed: Vec<(TokioTcpStream, Instant)> = Vec::with_capacity(LONG_CONNECTIONS);
    for index in 0..LONG_CONNECTIONS {
        let mut stream = timeout(ROUNDTRIP_TIMEOUT, connect_async(socks_addr, echo_addr))
            .await
            .unwrap_or_else(|_| panic!("long connection #{index} timed out"))
            .unwrap_or_else(|error| panic!("long connection #{index} failed: {error}"));
        round_trip(&mut stream).await.unwrap_or_else(|error| {
            panic!("long connection #{index} confirmation failed: {error}")
        });
        confirmed.push((stream, Instant::now()));
    }

    let (mut active, silent): (Vec<TokioTcpStream>, Vec<(TokioTcpStream, Instant)>) =
        if observe_idle {
            let mut active = Vec::with_capacity(LONG_ACTIVE_HALF);
            let mut silent = Vec::with_capacity(LONG_SILENT_HALF);
            for (index, (stream, last_activity)) in confirmed.drain(..).enumerate() {
                if index < LONG_ACTIVE_HALF {
                    active.push(stream);
                } else {
                    silent.push((stream, last_activity));
                }
            }
            (active, silent)
        } else {
            let active = confirmed.drain(..).map(|(stream, _)| stream).collect();
            (active, Vec::new())
        };
    println!(
        "long connections: {LONG_CONNECTIONS} confirmed, {} active, {} silent",
        active.len(),
        silent.len()
    );

    let started = Instant::now();
    let deadline = started + Duration::from_secs(total_secs);
    let stop = Arc::new(AtomicBool::new(false));
    let fail_fast = Arc::new(soak_workload::FailFast::new());

    let mut silent_readers: JoinSet<Result<Duration, String>> = JoinSet::new();
    let silent_expected = silent.len();
    for (stream, last_activity) in silent {
        let fail_fast = Arc::clone(&fail_fast);
        silent_readers.spawn(async move {
            let result = soak_workload::watch_silent_eof(stream, last_activity).await;
            if let Err(ref error) = result {
                fail_fast.fail(format!("silent idle connection failed: {error}"));
            }
            result
        });
    }

    let churn_gate = Arc::new(RwLock::new(()));
    let mut churn = JoinSet::new();
    for worker in 0..CHURN_WORKERS {
        let stop = Arc::clone(&stop);
        let fail_fast = Arc::clone(&fail_fast);
        let churn_gate = Arc::clone(&churn_gate);
        churn.spawn(async move {
            let mut stats = soak_workload::ChurnStats::default();
            let mut step = worker as u64;
            while !stop.load(Ordering::Relaxed) {
                let guard = churn_gate.read().await;
                if stop.load(Ordering::Relaxed) {
                    drop(guard);
                    break;
                }
                let kind = soak_workload::ChurnKind::for_step(step);
                let result = timeout(
                    soak_workload::CHURN_OP_BUDGET,
                    soak_workload::run_churn(kind, socks_addr, echo_addr),
                )
                .await;
                drop(guard);
                match result {
                    Ok(Ok(())) => {
                        stats.observe(kind);
                        step += 1;
                    }
                    Ok(Err(error)) => {
                        fail_fast.fail(format!(
                            "churn worker {worker} {kind:?} step {step} failed: {error}"
                        ));
                        break;
                    }
                    Err(_) => {
                        fail_fast.fail(format!(
                            "churn worker {worker} {kind:?} step {step} timed out after {:?}",
                            soak_workload::CHURN_OP_BUDGET
                        ));
                        break;
                    }
                }
            }
            stats
        });
    }

    let udp_task_stop = Arc::clone(&stop);
    let udp_fail_fast = Arc::clone(&fail_fast);
    let udp_echo_addrs_task = udp_echo_addrs.clone();
    let mut udp_task: JoinHandle<Result<u64, String>> = tokio::spawn(async move {
        let udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|error| format!("bind soak udp socket: {error}"))?;
        let mut sessions = 0u64;
        let mut next_rotate = started + UDP_ROTATE_EVERY;
        while !udp_task_stop.load(Ordering::Relaxed) && Instant::now() < deadline {
            let wake = next_rotate.min(deadline);
            let wait = wake.saturating_duration_since(Instant::now());
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
            if udp_task_stop.load(Ordering::Relaxed) || Instant::now() >= deadline {
                break;
            }
            let dest = udp_echo_addrs_task[sessions as usize % udp_echo_addrs_task.len()];
            let payload = format!("soak-udp-{sessions}").into_bytes();
            if let Err(error) =
                soak_workload::udp_roundtrip_checked(&udp, socks_addr, dest, &payload).await
            {
                udp_fail_fast.fail(format!("udp session #{sessions} failed: {error}"));
                return Err(error);
            }
            sessions += 1;
            next_rotate += UDP_ROTATE_EVERY;
            if next_rotate <= Instant::now() {
                next_rotate = Instant::now() + UDP_ROTATE_EVERY;
            }
        }
        Ok(sessions)
    });

    let (sampler_stop_tx, mut sampler_stop_rx) = oneshot::channel::<()>();
    let sampler_fail_fast = Arc::clone(&fail_fast);
    let mut sampler_task: JoinHandle<Result<Vec<(Duration, u64)>, String>> =
        tokio::spawn(async move {
            let mut samples: Vec<(Duration, u64)> = Vec::new();
            let mut tick = tokio::time::interval_at(
                tokio::time::Instant::from_std(started + RSS_SAMPLE_EVERY),
                RSS_SAMPLE_EVERY,
            );
            tick.set_missed_tick_behavior(MissedTickBehavior::Burst);
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let at = started.elapsed();
                        match checked_snapshot(pid, "soak RSS sample") {
                            Ok(snapshot) => samples.push((at, snapshot.rss_kib)),
                            Err(error) => {
                                sampler_fail_fast.fail(error.clone());
                                return Err(error);
                            }
                        }
                    }
                    _ = &mut sampler_stop_rx => break,
                }
            }
            Ok(samples)
        });

    let low_plan = soak_workload::plan_low_watermarks(total_secs, observe_idle);
    let mut low_targets: Vec<Instant> = low_plan
        .times
        .iter()
        .map(|offset| started + *offset)
        .collect();
    println!(
        "low-watermark rounds: {:?} ({})",
        low_plan.times,
        match low_plan.load {
            soak_workload::LowWatermarkLoad::AllLongConnections => "all long connections retained",
            soak_workload::LowWatermarkLoad::ActiveAfterSilentClose =>
                "active long connections after silent idle close",
        }
    );
    let mut low_watermarks: Vec<u64> = Vec::with_capacity(3);
    let mut next_probe = started + LONG_PROBE_EVERY;
    let mut probe_sweeps = 0u64;
    let mut idle_eof_times: Vec<Duration> = Vec::new();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        fail_fast.check();
        if let Some(status) = server.child.try_wait().expect("poll soak server") {
            panic!("soak server exited early: {status}");
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if !low_targets.is_empty() && now >= low_targets[0] {
            let pause_guard = timeout(CHURN_PAUSE_BOUND, churn_gate.write())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "churn workers did not quiesce within {:?} for low-watermark sample",
                        CHURN_PAUSE_BOUND
                    )
                });
            tokio::time::sleep(LOW_WATERMARK_SETTLE).await;
            fail_fast.check();
            let snapshot = checked_snapshot(pid, "low-watermark sample")
                .unwrap_or_else(|error| panic!("{error}"));
            low_watermarks.push(snapshot.rss_kib);
            println!(
                "low watermark #{} at {:.1}s: rss {} KiB, threads {}, fds {}",
                low_watermarks.len(),
                started.elapsed().as_secs_f64(),
                snapshot.rss_kib,
                snapshot.threads,
                snapshot.fds
            );
            low_targets.remove(0);
            drop(pause_guard);
            continue;
        }
        if now >= next_probe {
            for (index, stream) in active.iter_mut().enumerate() {
                round_trip(stream).await.unwrap_or_else(|error| {
                    panic!(
                        "active long connection #{index} probe failed at {:.1}s: {error}",
                        started.elapsed().as_secs_f64()
                    )
                });
            }
            probe_sweeps += 1;
            next_probe += LONG_PROBE_EVERY;
        }
        while let Some(joined) = silent_readers.try_join_next() {
            match joined.expect("silent EOF reader panicked") {
                Ok(elapsed) => idle_eof_times.push(elapsed),
                Err(error) => {
                    fail_fast.fail(format!("silent idle connection failed: {error}"));
                }
            }
        }
        fail_fast.check();
        tick.tick().await;
    }

    fail_fast.check();
    let _ = sampler_stop_tx.send(());
    stop.store(true, Ordering::Relaxed);

    for (index, stream) in active.iter_mut().enumerate() {
        round_trip(stream).await.unwrap_or_else(|error| {
            panic!(
                "active long connection #{index} final confirmation failed at {:.1}s: {error}",
                started.elapsed().as_secs_f64()
            )
        });
    }
    probe_sweeps += 1;
    fail_fast.check();

    while let Some(joined) = silent_readers.try_join_next() {
        match joined.expect("silent EOF reader panicked") {
            Ok(elapsed) => idle_eof_times.push(elapsed),
            Err(error) => {
                fail_fast.fail(format!("silent idle connection failed: {error}"));
            }
        }
    }
    if !silent_readers.is_empty() {
        let pending = silent_readers.len();
        silent_readers.abort_all();
        while silent_readers.join_next().await.is_some() {}
        panic!("{pending} silent idle readers still running at soak deadline");
    }
    fail_fast.check();
    if observe_idle {
        assert_eq!(
            idle_eof_times.len(),
            silent_expected,
            "silent idle readers did not all report completion"
        );
        let min_eof = idle_eof_times.iter().min().copied().unwrap_or_default();
        let max_eof = idle_eof_times.iter().max().copied().unwrap_or_default();
        println!(
            "silent idle EOF: {} connections dropped after min {:.1}s, max {:.1}s",
            idle_eof_times.len(),
            min_eof.as_secs_f64(),
            max_eof.as_secs_f64()
        );
    } else {
        assert!(idle_eof_times.is_empty());
    }

    let mut churn_stats = soak_workload::ChurnStats::default();
    let mut churn_task_error: Option<String> = None;
    let churn_deadline = tokio::time::Instant::now() + CHURN_STOP_BUDGET;
    while !churn.is_empty() {
        let remaining = churn_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            churn.abort_all();
            while churn.join_next().await.is_some() {}
            panic!("churn workers did not stop within {CHURN_STOP_BUDGET:?}");
        }
        match timeout(remaining, churn.join_next()).await {
            Ok(Some(joined)) => match joined {
                Ok(stats) => churn_stats.add(stats),
                Err(error) => churn_task_error = Some(format!("churn worker task failed: {error}")),
            },
            Ok(None) => break,
            Err(_) => {
                churn.abort_all();
                while churn.join_next().await.is_some() {}
                panic!("churn workers did not stop within {CHURN_STOP_BUDGET:?}");
            }
        }
    }
    if let Some(error) = churn_task_error {
        panic!("{error}");
    }

    let udp_result = match timeout(UDP_STOP_BUDGET, &mut udp_task).await {
        Ok(joined) => joined,
        Err(_) => {
            udp_task.abort();
            let _ = udp_task.await;
            panic!("udp task did not stop within {UDP_STOP_BUDGET:?}");
        }
    };
    let udp_sessions = match udp_result {
        Ok(Ok(sessions)) => sessions,
        Ok(Err(error)) => panic!("udp task failed: {error}"),
        Err(error) => panic!("udp task panicked: {error}"),
    };

    let sampler_result = match timeout(SAMPLER_STOP_BUDGET, &mut sampler_task).await {
        Ok(joined) => joined,
        Err(_) => {
            sampler_task.abort();
            let _ = sampler_task.await;
            panic!("RSS sampler task did not stop within {SAMPLER_STOP_BUDGET:?}");
        }
    };
    let raw_samples = match sampler_result {
        Ok(Ok(samples)) => samples,
        Ok(Err(error)) => panic!("RSS sampler failed: {error}"),
        Err(error) => panic!("RSS sampler panicked: {error}"),
    };
    fail_fast.check();

    assert_eq!(
        low_watermarks.len(),
        3,
        "expected three low-watermark rounds, got {}",
        low_watermarks.len()
    );
    let min_abnormal = (total_secs / 60).max(1);
    assert!(
        churn_stats.rounds >= total_secs,
        "churn rounds {} below minimum {}",
        churn_stats.rounds,
        total_secs
    );
    assert!(
        churn_stats.normal >= total_secs,
        "normal churn rounds {} below minimum {}",
        churn_stats.normal,
        total_secs
    );
    assert!(
        churn_stats.half_close >= min_abnormal,
        "half-close rounds {} below minimum {min_abnormal}",
        churn_stats.half_close
    );
    assert!(
        churn_stats.aborted_handshake >= min_abnormal,
        "aborted-handshake rounds {} below minimum {min_abnormal}",
        churn_stats.aborted_handshake
    );
    assert_eq!(
        churn_stats.recovery,
        churn_stats.half_close + churn_stats.aborted_handshake,
        "each abnormal churn round must finish with a recovery round-trip"
    );
    assert_eq!(
        churn_stats.normal + churn_stats.half_close + churn_stats.aborted_handshake,
        churn_stats.rounds,
        "churn kind counts must sum to the total rounds"
    );
    let min_probe_sweeps = total_secs / LONG_PROBE_EVERY.as_secs();
    assert!(
        probe_sweeps >= min_probe_sweeps,
        "long-connection probe sweeps {probe_sweeps} below minimum {min_probe_sweeps}"
    );
    let min_udp_sessions = (total_secs / UDP_ROTATE_EVERY.as_secs()).saturating_sub(2);
    assert!(
        udp_sessions >= min_udp_sessions,
        "UDP sessions {udp_sessions} below minimum {min_udp_sessions}"
    );

    let rss_samples: Vec<u64> = raw_samples
        .iter()
        .filter(|(at, _)| *at >= Duration::from_secs(soak_workload::SOAK_RSS_WARMUP_SECS))
        .map(|(_, rss)| *rss)
        .collect();
    assert!(
        !rss_samples.is_empty(),
        "no RSS samples survived the {}-second warmup",
        soak_workload::SOAK_RSS_WARMUP_SECS
    );
    let churn_rounds = churn_stats.rounds;
    let active_count = active.len();
    println!(
        "churn: {churn_rounds} rounds (normal {}, half-close {}, aborted-handshake {}, recovery {})",
        churn_stats.normal,
        churn_stats.half_close,
        churn_stats.aborted_handshake,
        churn_stats.recovery
    );
    println!(
        "udp: {udp_sessions} sessions; active probes: {probe_sweeps} sweeps x {active_count} connections; rss samples: {} post-warmup",
        rss_samples.len()
    );

    drop(active);
    let fd_limit = base.fds + SOAK_FD_RELEASE_TOLERANCE;
    let release_started = Instant::now();
    let qualified_fds = soak_workload::wait_fd_release(
        fd_limit,
        SOAK_FD_RELEASE_CONSECUTIVE,
        SOAK_FD_POLL_INTERVAL,
        SOAK_RELEASE_TIMEOUT,
        || async { checked_snapshot(pid, "soak release sample").map(|snapshot| snapshot.fds) },
    )
    .await
    .unwrap_or_else(|error| {
        panic!(
            "soak release: {error} (base fds {}, limit {fd_limit})",
            base.fds
        )
    });
    let released =
        checked_snapshot(pid, "soak released snapshot").unwrap_or_else(|error| panic!("{error}"));
    assert!(
        released.fds <= fd_limit,
        "fds rose after qualifying release: base {}, limit {fd_limit}, released {}",
        base.fds,
        released.fds
    );
    println!(
        "released after {:?}: {released}, fds {} -> {} (last qualified {qualified_fds}, limit {fd_limit}), threads {} -> {} ({:+})",
        release_started.elapsed(),
        base.fds,
        released.fds,
        base.threads,
        released.threads,
        released.threads as i64 - base.threads as i64
    );

    let metric_report =
        evaluate_soak_metrics(&raw_samples, &low_watermarks, churn_rounds, low_plan.load)
            .expect("soak metrics evaluation");
    println!("{metric_report}");
    println!(
        "== soak passed: {}s (requested {total_secs}s), churn {churn_rounds} rounds, {udp_sessions} udp sessions, probes {probe_sweeps} sweeps ==",
        started.elapsed().as_secs()
    );
}

// fault_load

const FAULT_ECHO_PORT: u16 = 19324;
const FAULT_ECHO_KILLABLE_PORT: u16 = 19325;
const SOCKS_FAULT_PORT: u16 = 10860;
const SOCKS_DNS_FAULT_PORT: u16 = 10861;
const SOCKS_FD_PRESSURE_PORT: u16 = 10862;
const SOCKS_REUSE_PORT: u16 = 10863;
const SOCKS_BULK_PORT: u16 = 10877;
/// Capacity model: `C_bulk = 144 KiB` per connection at `N_bulk = 4,000`.
const BULK_CONNECTIONS: usize = 4_000;
const BULK_CYCLES: usize = 3;
const C_BULK_KIB_PER_CONNECTION: u64 = 144;
/// Cross-cycle bound from the second cycle on: arenas are sized after the
/// first full cycle, so only a leak keeps growing.
const BULK_PLATEAU_SLACK_KIB: u64 = 16 * 1024;

/// Slow-peer load: connections keep writing while the client stops reading,
/// so the server's relay buffers sit full for the whole stall window.
const SLOW_PEER_CONNECTIONS: usize = 500;
const SLOW_PEER_PAYLOAD_BYTES: usize = 1024 * 1024;
const SLOW_PEER_READ_KEEP: usize = 64 * 1024;
/// Let the buffers settle before the loaded snapshot.
const SLOW_PEER_SETTLE: Duration = Duration::from_secs(5);
const SLOW_PEER_STALL: Duration = Duration::from_secs(60);
/// Leak-probe ceiling for RSS growth while the slow peers stall (generous
/// by design; the measured value is the record, not the ceiling).
const SLOW_PEER_RSS_CEILING_KIB: u64 = 100 * 1024;
/// Disconnect budget for every tunnel once the echo upstream dies.
const DISCONNECT_EOF_BUDGET: Duration = Duration::from_secs(5);
const DISCONNECT_CONNECTIONS: usize = 50;
const DISCONNECT_RECOVERY_CONNECTIONS: usize = 100;
/// DNS fault: concurrent domain CONNECTs against a dead nameserver, plus
/// IP-literal control connections that must not touch DNS at all.
const DNS_FAULT_ATTEMPTS: usize = 20;
const DNS_CONTROL_CONNECTIONS: usize = 50;
const DNS_RECOVERY_CONNECTIONS: usize = 50;
const DNS_ATTEMPT_BUDGET: Duration = Duration::from_secs(20);
/// Failure-path latency bound: `ForceIP` fails the dial right after the dead
/// nameserver refuses, with no system-resolver fallback. The recorded flake
/// this bounds: under `UseIP`, `.example` system fallback took 11-19 s per
/// attempt and breached [`DNS_ATTEMPT_BUDGET`].
const DNS_FAILURE_LATENCY_BOUND: Duration = Duration::from_secs(10);
/// fd pressure: server under `prlimit --nofile`, connects until the limit
/// shows up as observable failures. The attempts run concurrently and hold
/// their sockets on a barrier: fd usage depends on simultaneously-open
/// connections, so only a full burst can reach the cap.
const FD_PRESSURE_NOFILE: u32 = 128;
const FD_PRESSURE_ATTEMPTS: usize = 200;
const FD_PRESSURE_ATTEMPT_BUDGET: Duration = Duration::from_secs(10);
/// Teardown window and released-state budgets shared by the phases.
const FAULT_RELEASE_WAIT: Duration = Duration::from_secs(15);
/// Post-release RSS budget, aligned with the loaded criterion. The relay
/// buffer keeps 32 KiB per connection resident after release.
const FAULT_RELEASE_RSS_CEILING_KIB: u64 = 100 * 1024;
/// Slack for the sharper no-growth check: released RSS must stay at the
/// phase's loaded watermark (allocator retention) rather than above it
/// (a leak keeps growing after the load is gone).
const FAULT_RELEASE_RSS_SLACK_KIB: u64 = 5 * 1024;

/// One config shared by the slow-peer / disconnect / fd-pressure phases:
/// one SOCKS inbound, one freedom outbound, no routing table — the default
/// outbound is deterministic, unlike the balancer the other tests exercise.
fn fault_config(socks_port: u16) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"udp": true},
            "tag": "socks-in"
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}]
    })
    .to_string()
}

/// DNS config for the fault / recovery phases: the nameserver is a parameter
/// (dead port while faulted, fake responder for recovery) and the freedom
/// outbound resolves domain targets itself (`domainStrategy: ForceIP` —
/// resolve-fail dials fail closed instead of falling back to the system
/// resolver, keeping the fault-phase latency deterministic).
fn dns_fault_config(socks_port: u16, nameserver: &str) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "dns": {"servers": [nameserver]},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "tag": "socks-in"
        }],
        "outbounds": [{
            "protocol": "freedom",
            "tag": "direct",
            "settings": {"domainStrategy": "ForceIP"}
        }]
    })
    .to_string()
}

/// Spawn `xun` with its output appended to `log`: the phases that assert
/// on failure log lines need the server's stderr on disk.
fn spawn_xray_rs_logged(config_path: &str, log: &std::path::Path) -> ProcessGuard {
    let mut command = std::process::Command::new(common::xray_rs_bin::xray_rs_bin());
    command.args(["-c", config_path, "run"]);
    common::spawn_logged::logged(command, log)
}

/// `connect_dest` with `Result` semantics: refusal scenarios count failures
/// instead of panicking.
async fn try_connect_dest(
    socks_addr: SocketAddr,
    dest: SocksDest<'_>,
    port: u16,
) -> Result<TokioTcpStream, String> {
    let mut sock = TokioTcpStream::connect(socks_addr)
        .await
        .map_err(|e| format!("socks tcp connect: {e}"))?;
    sock.write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| e.to_string())?;
    let mut method = [0u8; 2];
    sock.read_exact(&mut method)
        .await
        .map_err(|e| format!("socks method reply: {e}"))?;
    if method != [0x05, 0x00] {
        return Err(format!("SOCKS5 greeting rejected: {method:?}"));
    }
    let mut req = vec![0x05, 0x01, 0x00];
    req.extend_from_slice(&dest.to_wire());
    req.extend_from_slice(&port.to_be_bytes());
    sock.write_all(&req).await.map_err(|e| e.to_string())?;
    let mut reply = [0u8; 10];
    sock.read_exact(&mut reply)
        .await
        .map_err(|e| format!("socks connect reply: {e}"))?;
    if reply[1] != 0x00 {
        return Err(format!("SOCKS5 CONNECT failed: REP {:#x}", reply[1]));
    }
    Ok(sock)
}

/// An in-process echo whose listener *and* accepted sockets can be torn down
/// at once — the upstream-disconnect signal for established relays.
struct KillableEcho {
    addr: SocketAddr,
    kill: Arc<Notify>,
}

async fn killable_echo(addr: SocketAddr) -> KillableEcho {
    let listener = TokioTcpListener::bind(addr)
        .await
        .expect("bind killable echo");
    let addr = listener.local_addr().unwrap();
    let kill = Arc::new(Notify::new());
    let task_kill = Arc::clone(&kill);
    tokio::spawn(async move {
        let mut conns: JoinSet<()> = JoinSet::new();
        loop {
            tokio::select! {
                _ = task_kill.notified() => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { continue };
                    conns.spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        loop {
                            match sock.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if sock.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
        // Dropping the JoinSet aborts every connection task, closing all
        // accepted sockets at once.
        drop(conns);
    });
    KillableEcho { addr, kill }
}

impl KillableEcho {
    /// Stop the listener and drop every accepted socket.
    fn kill(&self) {
        self.kill.notify_waiters();
    }
}

/// Minimal UDP nameserver answering every A query with `answer` (loopback:
/// the resolved target reaches the in-process echo).
async fn fake_udp_dns(answer: Ipv4Addr) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind fake dns");
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((read, peer)) = socket.recv_from(&mut buf).await else {
                return;
            };
            if read < 12 {
                continue;
            }
            let mut reply = buf[..read].to_vec();
            reply[2] |= 0x80; // QR: this is a response
            reply[3] |= 0x80; // RA
            reply[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
            // Answer: pointer to the question name, A, IN, TTL 60.
            reply.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
            reply.extend_from_slice(&60u32.to_be_bytes());
            reply.extend_from_slice(&4u16.to_be_bytes());
            reply.extend_from_slice(&answer.octets());
            let _ = socket.send_to(&reply, peer).await;
        }
    });
    addr
}

/// A loopback port with no listener: a TCP nameserver pointed there fails
/// with an immediate connect refusal instead of the 8 s query timeout.
async fn dead_nameserver_port() -> u16 {
    let listener = TokioTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind dead nameserver port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

/// Teardown window after a fault phase: fds back to `base` within the stress
/// tolerance; RSS within the release ceiling and — sharper — not above the
/// phase's loaded watermark + slack. A true leak keeps growing after the
/// load is gone; allocator retention (freed heap not returned to the OS
/// within the window) stays at the loaded level.
async fn release_fault_load(
    pid: u32,
    base: Snapshot,
    loaded: Snapshot,
    label: &str,
    ceiling_kib: u64,
) -> Snapshot {
    tokio::time::sleep(FAULT_RELEASE_WAIT).await;
    let released = snapshot(pid);
    println!("{label} released (+{FAULT_RELEASE_WAIT:?}): {released}");
    assert!(
        released.fds <= base.fds + FD_RELEASE_TOLERANCE,
        "{label}: fds must fall back after release: base {}, released {}",
        base.fds,
        released.fds
    );
    assert!(
        released.rss_kib <= loaded.rss_kib + FAULT_RELEASE_RSS_SLACK_KIB,
        "{label}: RSS grew after release: loaded {}, released {}",
        loaded.rss_kib,
        released.rss_kib
    );
    let growth = released.rss_kib.saturating_sub(base.rss_kib);
    assert!(
        growth <= ceiling_kib,
        "{label}: RSS after release grew {growth} KiB > ceiling {ceiling_kib}"
    );
    released
}

/// One stalled-reader cycle: `connections` SOCKS relays each push
/// `SLOW_PEER_PAYLOAD_BYTES` while the client stops reading after
/// `SLOW_PEER_READ_KEEP`, then the whole load is released at once. The
/// loaded watermark is checked against `ceiling_kib`; the released watermark
/// is checked against that same loaded watermark. Returns the released RSS.
async fn stalled_cycle(
    pid: u32,
    base: Snapshot,
    connections: usize,
    socks_port: u16,
    label: &str,
    ceiling_kib: u64,
) -> u64 {
    let echo = killable_echo((Ipv4Addr::LOCALHOST, 0).into()).await;
    let echo_addr = echo.addr;
    let mut readers = Vec::with_capacity(connections);
    let mut writers: Vec<JoinHandle<()>> = Vec::with_capacity(connections);
    let mut ready_count = 0usize;
    let mut opening: JoinSet<(tokio::io::ReadHalf<TokioTcpStream>, JoinHandle<()>, bool)> =
        JoinSet::new();
    let mut pending = connections;
    loop {
        while opening.len() < STALLED_OPEN_CONCURRENCY && pending > 0 {
            pending -= 1;
            opening.spawn(async move {
                let sock = connect_async(loopback(socks_port), echo_addr)
                    .await
                    .expect("stalled-cycle connect");
                let (mut read_half, mut write_half) = tokio::io::split(sock);
                let writer = tokio::spawn(async move {
                    let chunk = vec![0xA5u8; 8192];
                    let chunks = SLOW_PEER_PAYLOAD_BYTES / chunk.len();
                    for _ in 0..chunks {
                        if write_half.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                });
                let mut seen = vec![0u8; SLOW_PEER_READ_KEEP];
                let ready = matches!(
                    timeout(STALLED_READY_TIMEOUT, read_half.read_exact(&mut seen)).await,
                    Ok(Ok(_))
                );
                (read_half, writer, ready)
            });
        }
        if opening.is_empty() {
            break;
        }
        let (read_half, writer, ready) = opening
            .join_next()
            .await
            .expect("stalled-cycle open queue")
            .expect("stalled-cycle connection");
        readers.push(read_half);
        writers.push(writer);
        if ready {
            ready_count += 1;
        }
    }
    println!("{label} open: {ready_count}/{connections} connections echoed the keep bytes");
    assert!(
        ready_count * 100 >= connections * 95,
        "{label}: only {ready_count}/{connections} connections carried echoed bytes"
    );

    tokio::time::sleep(SLOW_PEER_SETTLE).await;
    let loaded = snapshot(pid);
    let growth = loaded.rss_kib.saturating_sub(base.rss_kib);
    println!(
        "{label} loaded: {loaded}, growth {growth} KiB ({} KiB/conn)",
        growth / connections as u64
    );
    assert!(
        growth <= ceiling_kib,
        "{label}: loaded RSS grew {growth} KiB > ceiling {ceiling_kib}"
    );
    drop(readers);
    for writer in &writers {
        writer.abort();
    }
    drop(writers);
    echo.kill();
    release_fault_load(pid, base, loaded, label, ceiling_kib)
        .await
        .rss_kib
}

/// Five identical slow-peer cycles against one server, each backed by a fresh
/// killable echo so the relays end at once. The leak criterion is per cycle:
/// after release the RSS must stay at that cycle's loaded watermark and must
/// not exceed the absolute growth ceiling. The cross-cycle trend is reported,
/// not asserted: a plateau means allocator retention, continued growth means
/// fragmentation.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual leak probe: Linux; cargo test --release -p xray-bin --test stress_soak -- --ignored --nocapture release_reuse_cycle"]
async fn release_reuse_cycle() {
    const CYCLES: usize = 5;
    let config = write_config("stress-soak-reuse", fault_config(SOCKS_REUSE_PORT));
    let server = spawn_xray_rs(&config);
    wait_listening(loopback(SOCKS_REUSE_PORT), "XUN SOCKS5 (reuse cycle)");
    let pid = server.id();
    let base = snapshot(pid);

    println!("== release_reuse_cycle ==");
    println!("base: {base}");

    let mut released_rss = Vec::with_capacity(CYCLES);
    for cycle in 1..=CYCLES {
        released_rss.push(
            stalled_cycle(
                pid,
                base,
                SLOW_PEER_CONNECTIONS,
                SOCKS_REUSE_PORT,
                &format!("cycle {cycle}"),
                FAULT_RELEASE_RSS_CEILING_KIB,
            )
            .await,
        );
    }

    println!("released watermarks (KiB): {released_rss:?}");
    for (i, pair) in released_rss.windows(2).enumerate() {
        let delta = pair[1].saturating_sub(pair[0]);
        println!("cycle {}→{} released delta: {delta} KiB", i + 1, i + 2);
    }
    let first = released_rss[0];
    let last = released_rss[released_rss.len() - 1];
    let rising = released_rss.windows(2).filter(|p| p[1] > p[0]).count();
    println!(
        "cross-cycle trend: first {first} KiB, last {last} KiB, total {} KiB, rising pairs {rising}/{} (report only)",
        last.saturating_sub(first),
        released_rss.len() - 1
    );
    println!("== release_reuse_cycle passed: each release stayed at its loaded watermark ==");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual capacity: Linux + ulimit -n >= 30000; cargo test --release -p xray-bin --test stress_soak bulk_4k_three_cycles -- --ignored --nocapture --test-threads=1"]
async fn bulk_4k_three_cycles() {
    let ceiling_kib = BULK_CONNECTIONS as u64 * C_BULK_KIB_PER_CONNECTION;
    let config = write_config("stress-soak-bulk", fault_config(SOCKS_BULK_PORT));
    let server = spawn_xray_rs(&config);
    wait_listening(loopback(SOCKS_BULK_PORT), "XUN SOCKS5 (bulk 4k)");
    let pid = server.id();
    let base = snapshot(pid);

    println!("== bulk_4k_three_cycles ==");
    println!("base: {base}");
    println!(
        "capacity model: {BULK_CONNECTIONS} x {C_BULK_KIB_PER_CONNECTION} KiB = {ceiling_kib} KiB"
    );

    let mut released_rss = Vec::with_capacity(BULK_CYCLES);
    for cycle in 1..=BULK_CYCLES {
        released_rss.push(
            stalled_cycle(
                pid,
                base,
                BULK_CONNECTIONS,
                SOCKS_BULK_PORT,
                &format!("bulk cycle {cycle}"),
                ceiling_kib,
            )
            .await,
        );
    }

    println!("released watermarks (KiB): {released_rss:?}");
    let mut rising = 0usize;
    for (i, pair) in released_rss.windows(2).enumerate() {
        let delta = pair[1].saturating_sub(pair[0]);
        println!("cycle {}→{} released delta: {delta} KiB", i + 1, i + 2);
        if pair[1] > pair[0] {
            rising += 1;
        }
        if i > 0 {
            assert!(
                delta <= BULK_PLATEAU_SLACK_KIB,
                "cycle {}→{} released RSS grew {delta} KiB > {BULK_PLATEAU_SLACK_KIB} KiB",
                i + 1,
                i + 2
            );
        }
    }
    println!(
        "== bulk 4k passed: loaded RSS under the capacity model each cycle, {rising} rising pairs =="
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual fault load: Linux; cargo test --release -p xray-bin --test stress_soak -- --ignored --nocapture fault_load"]
async fn fault_load() {
    let echo_addr = loopback(FAULT_ECHO_PORT);
    tcp_echo_on(echo_addr).await;
    let fault_logs = common::tmpdir::temp_scope_dir("stress-soak-fault");

    // Phase 1: slow peers
    {
        let config = write_config("stress-soak-fault-base", fault_config(SOCKS_FAULT_PORT));
        let server = spawn_xray_rs(&config);
        wait_listening(loopback(SOCKS_FAULT_PORT), "XUN SOCKS5 (fault base)");
        let pid = server.id();
        let base = snapshot(pid);
        println!("== fault_load: slow peers ==");
        println!("base: {base}");

        let mut readers = Vec::with_capacity(SLOW_PEER_CONNECTIONS);
        let mut writers: JoinSet<()> = JoinSet::new();
        for _ in 0..SLOW_PEER_CONNECTIONS {
            let sock = connect_async(loopback(SOCKS_FAULT_PORT), echo_addr)
                .await
                .expect("slow-peer connect");
            let (mut read_half, mut write_half) = tokio::io::split(sock);
            writers.spawn(async move {
                let chunk = vec![0xA5u8; 8192];
                let chunks = SLOW_PEER_PAYLOAD_BYTES / chunk.len();
                for _ in 0..chunks {
                    if write_half.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            });
            // Read a little, then stop: the rest queues against this reader.
            let mut seen = vec![0u8; SLOW_PEER_READ_KEEP];
            let _ = read_half.read_exact(&mut seen).await;
            readers.push(read_half);
        }

        tokio::time::sleep(SLOW_PEER_SETTLE).await;
        let loaded = snapshot(pid);
        println!("loaded (writes in flight): {loaded}");
        tokio::time::sleep(SLOW_PEER_STALL).await;
        let stalled = snapshot(pid);
        println!("stalled (+{SLOW_PEER_STALL:?}): {stalled}");
        assert_eq!(
            loaded.fds, stalled.fds,
            "fds must hold steady while the slow peers stall"
        );
        let growth = stalled.rss_kib.saturating_sub(base.rss_kib);
        assert!(
            growth <= SLOW_PEER_RSS_CEILING_KIB,
            "RSS under stalled slow peers grew {growth} KiB > ceiling {SLOW_PEER_RSS_CEILING_KIB}"
        );

        drop(readers);
        drop(writers);
        release_fault_load(
            pid,
            base,
            loaded,
            "slow peers",
            FAULT_RELEASE_RSS_CEILING_KIB,
        )
        .await;
    }

    // Phase 2: upstream disconnect
    {
        println!("== fault_load: upstream disconnect ==");
        let config = write_config("stress-soak-disconnect", fault_config(SOCKS_FAULT_PORT));
        let log = fault_logs.join("disconnect.log");
        let server = spawn_xray_rs_logged(&config, &log);
        wait_listening(loopback(SOCKS_FAULT_PORT), "XUN SOCKS5 (disconnect)");
        let pid = server.id();
        let base = snapshot(pid);

        let echo = killable_echo(loopback(FAULT_ECHO_KILLABLE_PORT)).await;
        let mut tunnels = Vec::with_capacity(DISCONNECT_CONNECTIONS);
        for _ in 0..DISCONNECT_CONNECTIONS {
            let mut sock = connect_async(loopback(SOCKS_FAULT_PORT), echo.addr)
                .await
                .expect("disconnect connect");
            round_trip(&mut sock)
                .await
                .expect("disconnect tunnel roundtrip");
            tunnels.push(sock);
        }
        let held = snapshot(pid);
        println!("held: {held}");

        echo.kill();
        for (i, tunnel) in tunnels.iter_mut().enumerate() {
            let mut buf = [0u8; 64];
            match timeout(DISCONNECT_EOF_BUDGET, tunnel.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {}
                other => panic!(
                    "tunnel #{i} must end within {DISCONNECT_EOF_BUDGET:?} after the upstream dies: {other:?}"
                ),
            }
        }
        println!("{DISCONNECT_CONNECTIONS} tunnels closed after the upstream died");
        drop(tunnels);

        // Fresh dials fail while the upstream is gone — visibly in the log.
        assert!(
            connect_async(loopback(SOCKS_FAULT_PORT), echo.addr)
                .await
                .is_err(),
            "dials against a dead upstream must fail"
        );
        let log_text = std::fs::read_to_string(&log).expect("read disconnect log");
        assert!(
            log_text.contains("dial failed"),
            "the refused dial must be observable in the server log"
        );

        // Restart the upstream on the same port; fresh dials must recover.
        tokio::time::sleep(Duration::from_millis(500)).await;
        tcp_echo_on(echo.addr).await;
        for i in 0..DISCONNECT_RECOVERY_CONNECTIONS {
            let mut sock = connect_async(loopback(SOCKS_FAULT_PORT), echo.addr)
                .await
                .unwrap_or_else(|e| panic!("recovery connect #{i} failed: {e}"));
            round_trip(&mut sock)
                .await
                .unwrap_or_else(|e| panic!("recovery roundtrip #{i} failed: {e}"));
            sock.shutdown().await.ok();
        }
        println!("{DISCONNECT_RECOVERY_CONNECTIONS} recovery connects succeeded");
        release_fault_load(pid, base, held, "disconnect", FAULT_RELEASE_RSS_CEILING_KIB).await;
    }

    // Phase 3: dns fault + recovery
    {
        println!("== fault_load: dns fault ==");
        let dead_port = dead_nameserver_port().await;
        let config = write_config(
            "stress-soak-dns-fault",
            dns_fault_config(
                SOCKS_DNS_FAULT_PORT,
                &format!("tcp://127.0.0.1:{dead_port}"),
            ),
        );
        let log = fault_logs.join("dns-fault.log");
        let server = spawn_xray_rs_logged(&config, &log);
        wait_listening(loopback(SOCKS_DNS_FAULT_PORT), "XUN SOCKS5 (dns fault)");

        // Control: IP-literal targets never resolve — DNS death must not
        // touch them.
        for _ in 0..DNS_CONTROL_CONNECTIONS {
            let mut sock = connect_async(loopback(SOCKS_DNS_FAULT_PORT), echo_addr)
                .await
                .expect("dns control connect");
            round_trip(&mut sock).await.expect("dns control roundtrip");
            sock.shutdown().await.ok();
        }
        println!("{DNS_CONTROL_CONNECTIONS} control connects (IP targets) succeeded");

        // Fault: domain targets must fail while the nameserver is dead.
        let mut attempts: JoinSet<(bool, Duration)> = JoinSet::new();
        for i in 0..DNS_FAULT_ATTEMPTS {
            attempts.spawn(async move {
                let domain = format!("fault{i}.example");
                let started = Instant::now();
                let outcome = matches!(
                    timeout(
                        DNS_ATTEMPT_BUDGET,
                        try_connect_dest(
                            loopback(SOCKS_DNS_FAULT_PORT),
                            SocksDest::Domain(&domain),
                            FAULT_ECHO_PORT,
                        ),
                    )
                    .await,
                    Ok(Err(_))
                );
                (outcome, started.elapsed())
            });
        }
        let mut failed = 0usize;
        let mut max_attempt = Duration::ZERO;
        while let Some(joined) = attempts.join_next().await {
            let (outcome, elapsed) = joined.expect("dns fault attempt panicked");
            max_attempt = max_attempt.max(elapsed);
            if outcome {
                failed += 1;
            }
        }
        assert_eq!(
            failed, DNS_FAULT_ATTEMPTS,
            "every domain target must fail while the nameserver is dead"
        );
        assert!(
            max_attempt <= DNS_FAILURE_LATENCY_BOUND,
            "domain targets must fail fast without the system-resolver fallback: \
             max attempt {max_attempt:?} > bound {DNS_FAILURE_LATENCY_BOUND:?}"
        );
        let log_text = std::fs::read_to_string(&log).expect("read dns fault log");
        assert!(
            log_text.contains("no address for"),
            "the dns failure path must be observable in the server log"
        );
        println!(
            "{DNS_FAULT_ATTEMPTS} domain targets failed as expected (max attempt {max_attempt:?})"
        );

        // Recovery: a reachable resolver comes back through a server restart.
        drop(server);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let resolver_addr = fake_udp_dns(Ipv4Addr::LOCALHOST).await;
        let config = write_config(
            "stress-soak-dns-recover",
            dns_fault_config(SOCKS_DNS_FAULT_PORT, &format!("udp://{resolver_addr}")),
        );
        let server = spawn_xray_rs_logged(&config, &fault_logs.join("dns-recover.log"));
        wait_listening(loopback(SOCKS_DNS_FAULT_PORT), "XUN SOCKS5 (dns recovery)");
        for i in 0..DNS_RECOVERY_CONNECTIONS {
            let mut sock = try_connect_dest(
                loopback(SOCKS_DNS_FAULT_PORT),
                SocksDest::Domain("recovered.example"),
                FAULT_ECHO_PORT,
            )
            .await
            .unwrap_or_else(|e| panic!("recovery domain connect #{i} failed: {e}"));
            round_trip(&mut sock)
                .await
                .unwrap_or_else(|e| panic!("recovery domain roundtrip #{i} failed: {e}"));
            sock.shutdown().await.ok();
        }
        println!("{DNS_RECOVERY_CONNECTIONS} recovery domain connects succeeded");
        let _ = &server;
    }

    // Phase 4: fd pressure
    {
        println!("== fault_load: fd pressure ==");
        let config = write_config(
            "stress-soak-fd-pressure",
            fault_config(SOCKS_FD_PRESSURE_PORT),
        );
        let log = fault_logs.join("fd-pressure.log");
        let mut command = std::process::Command::new("prlimit");
        command
            .arg(format!("--nofile={FD_PRESSURE_NOFILE}"))
            .arg("--")
            .arg(common::xray_rs_bin::xray_rs_bin())
            .args(["-c", &config, "run"]);
        let mut server = common::spawn_logged::logged(command, &log);
        wait_listening(loopback(SOCKS_FD_PRESSURE_PORT), "XUN SOCKS5 (fd pressure)");
        let pid = server.id();
        let base = snapshot(pid);
        println!("base: {base}");

        let mut attempts: JoinSet<bool> = JoinSet::new();
        let barrier = Arc::new(tokio::sync::Barrier::new(FD_PRESSURE_ATTEMPTS));
        for _ in 0..FD_PRESSURE_ATTEMPTS {
            let barrier = Arc::clone(&barrier);
            attempts.spawn(async move {
                let mut outcome = false;
                let sock = timeout(
                    FD_PRESSURE_ATTEMPT_BUDGET,
                    try_connect_dest(
                        loopback(SOCKS_FD_PRESSURE_PORT),
                        SocksDest::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                        FAULT_ECHO_PORT,
                    ),
                )
                .await;
                if let Ok(Ok(mut sock)) = sock {
                    outcome = round_trip(&mut sock).await.is_ok();
                    sock.shutdown().await.ok();
                }
                // Hold the socket until every attempt has reached its end
                // state, so the burst really is simultaneous.
                barrier.wait().await;
                outcome
            });
        }
        let mut ok = 0usize;
        let mut failed = 0usize;
        while let Some(joined) = attempts.join_next().await {
            if joined.expect("fd pressure attempt panicked") {
                ok += 1;
            } else {
                failed += 1;
            }
        }
        println!("fd pressure: {ok} served, {failed} rejected");
        assert!(
            ok >= 1,
            "the server must still serve some connects at the fd limit"
        );
        assert!(
            failed >= 1,
            "the fd limit must show up as observable connect failures"
        );
        let log_text = std::fs::read_to_string(&log).expect("read fd pressure log");
        assert!(
            log_text.contains("Too many open files"),
            "fd exhaustion must be observable in the server log"
        );
        assert!(
            server
                .child
                .try_wait()
                .expect("poll fd pressure server")
                .is_none(),
            "the server must survive fd exhaustion"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        println!("aftermath: {}", snapshot(pid));
    }

    println!("== fault_load passed ==");
}

// load_latency_decay

// REALITY identity: the same keys/uuid `perf_baseline.rs` uses — the load
// server below is its XUN config with different ports.
const PRIVATE_KEY: &str = "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE";
const PUBLIC_KEY: &str = "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4";
const SERVER_NAME: &str = "addons.mozilla.org";
const SHORT_ID: &str = "abcd1234";
const UUID: &str = "12345678-1234-1234-1234-123456789abc";

const LOAD_ECHO_PORT: u16 = 19848;
const LOAD_REALITY_PORT: u16 = 19849;
/// Concurrent echo workers; each holds its own established connection.
const LOAD_WORKERS: usize = 50;
/// Total measured load window.
const LOAD_WINDOW_SECS: u64 = 60;
/// First/last sub-window whose round-trips/sec are compared for decay.
const LOAD_DECAY_WINDOW: Duration = Duration::from_secs(10);
/// Per-round-trip payload.
const LOAD_PAYLOAD_BYTES: usize = 1024;
/// Sanity floor, the only measured-value assertion: fewer completed round
/// trips than this is not a distribution, so the run fails loud instead of
/// printing a meaningless baseline.
const LOAD_MIN_ROUNDTRIPS: u64 = 1000;

const LOAD_WINDOWS: usize = (LOAD_WINDOW_SECS / LOAD_DECAY_WINDOW.as_secs()) as usize;

fn load_window(elapsed: Duration) -> Option<usize> {
    let index = elapsed.as_secs() / LOAD_DECAY_WINDOW.as_secs();
    (index < LOAD_WINDOWS as u64).then_some(index as usize)
}

fn sample_boundary(pid: u32, boundary: Instant) -> (Duration, Option<Threads>) {
    let threads = schedule(pid);
    let lag = boundary.elapsed();
    (lag, threads.filter(|_| lag <= LOAD_DECAY_WINDOW / 100))
}

#[test]
fn load_windows_exclude_overrun_and_use_half_open_intervals() {
    assert_eq!(load_window(Duration::ZERO), Some(0));
    assert_eq!(
        load_window(LOAD_DECAY_WINDOW - Duration::from_nanos(1)),
        Some(0)
    );
    assert_eq!(load_window(LOAD_DECAY_WINDOW), Some(1));
    let end = Duration::from_secs(LOAD_WINDOW_SECS);
    assert_eq!(
        load_window(end - Duration::from_nanos(1)),
        Some(LOAD_WINDOWS - 1)
    );
    assert_eq!(load_window(end), None);
}

#[test]
fn schedule_counts_all_threads_and_rejects_churn_or_reset() {
    let a = Schedule {
        run_ns: 7,
        wait_ns: 2,
    };
    let b = Schedule {
        run_ns: 9,
        wait_ns: 5,
    };
    let start = Threads::from([(1, a), (2, a)]);
    let end = Threads::from([(1, b), (2, b)]);
    assert_eq!(
        schedule_delta(&start, &end),
        Some(Schedule {
            run_ns: 4,
            wait_ns: 6
        })
    );
    assert_eq!(schedule_delta(&end, &start), None);
    assert_eq!(
        schedule_delta(&start, &Threads::from([(1, b), (3, b)])),
        None
    );
    assert_eq!(schedule_delta(&start, &Threads::from([(1, b)])), None);
}

/// Percentile in milliseconds over sorted nanosecond samples.
fn percentile_ms(samples: &[u64], p: f64) -> f64 {
    let idx = ((samples.len() as f64 - 1.0) * p).round() as usize;
    samples[idx] as f64 / 1e6
}

/// The load config for `load_latency_decay`: one VLESS+REALITY inbound whose
/// REALITY dest is the echo backend, one freedom outbound allowed to dial
/// loopback — the XUN arm of `perf_baseline.rs`'s config, port-shifted.
fn reality_config(echo_addr: SocketAddr) -> String {
    format!(
        r#"{{
    "log": {{"loglevel": "warning"}},
    "inbounds": [
        {{
            "listen": "127.0.0.1",
            "port": {port},
            "protocol": "vless",
            "settings": {{
                "clients": [{{"id": "{uuid}", "flow": ""}}],
                "decryption": "none"
            }},
            "streamSettings": {{
                "network": "tcp",
                "security": "reality",
                "realitySettings": {{
                    "dest": "{echo}",
                    "serverNames": ["{server_name}"],
                    "privateKey": "{private_key}",
                    "shortIds": ["{short_id}"],
                    "maxTimeDiff": 60000
                }}
            }},
            "tag": "vless-reality-in"
        }}
    ],
    "outbounds": [{{"protocol": "freedom", "settings": {{"finalRules": [{{"action": "allow", "ip": ["127.0.0.0/8"]}}]}}}}]
}}"#,
        port = LOAD_REALITY_PORT,
        uuid = UUID,
        echo = echo_addr,
        server_name = SERVER_NAME,
        private_key = PRIVATE_KEY,
        short_id = SHORT_ID,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual load-latency: Linux; cargo test --release -p xray-bin --test stress_soak -- --ignored --nocapture load_latency_decay"]
async fn load_latency_decay() {
    let echo_addr = loopback(LOAD_ECHO_PORT);
    let reality_addr = loopback(LOAD_REALITY_PORT);
    tcp_echo_on(echo_addr).await;

    let config = write_config("stress-soak-load", reality_config(echo_addr));
    let server = spawn_xray_rs(&config);
    wait_listening(reality_addr, "XUN VLESS+REALITY (load)");

    let connector = RealityConnector::new(reality::client_config(
        PUBLIC_KEY,
        SERVER_NAME,
        SHORT_ID,
        "firefox",
    ))
    .expect("connector")
    .with_timeout(Duration::from_secs(10));
    let request = vless::request_bytes(UUID, LOAD_ECHO_PORT);

    // One established connection per worker before the clock starts: the
    // window measures sustained relay throughput, not handshakes.
    let mut transports = Vec::with_capacity(LOAD_WORKERS);
    for _ in 0..LOAD_WORKERS {
        transports.push(reality::open_connection(&connector, reality_addr, &request).await);
    }

    let started = Instant::now();
    let (_, mut previous) = sample_boundary(server.id(), started);
    let deadline = started + Duration::from_secs(LOAD_WINDOW_SECS);
    let payload = vec![0xA5u8; LOAD_PAYLOAD_BYTES];

    let mut workers = JoinSet::new();
    for mut transport in transports {
        let payload = payload.clone();
        workers.spawn(async move {
            let mut windows = [0u64; LOAD_WINDOWS];
            let mut samples = Vec::new();
            let mut overrun = 0;
            let mut failed = 0u64;
            let mut back = vec![0u8; LOAD_PAYLOAD_BYTES];
            while Instant::now() < deadline {
                let t0 = Instant::now();
                let round = async {
                    transport
                        .write_all(&payload)
                        .await
                        .map_err(|e| format!("write: {e}"))?;
                    transport
                        .read_exact(&mut back)
                        .await
                        .map_err(|e| format!("read: {e}"))?;
                    if back != payload {
                        return Err("echo mismatch".to_string());
                    }
                    Ok(())
                };
                match timeout(ROUNDTRIP_TIMEOUT, round).await {
                    Ok(Ok(_)) => {
                        let completed = Instant::now();
                        let Some(index) = load_window(completed - started) else {
                            overrun += 1;
                            break;
                        };
                        windows[index] += 1;
                        samples.push((completed - t0).as_nanos() as u64);
                    }
                    // A failed or timed-out round trip leaves the tunnel's
                    // byte stream undefined: retire this connection.
                    Ok(Err(e)) => {
                        failed += 1;
                        println!("worker connection failed: {e}");
                        break;
                    }
                    Err(_) => {
                        failed += 1;
                        println!("worker round trip timed out");
                        break;
                    }
                }
            }
            (windows, samples, failed, overrun)
        });
    }

    let mut timings = Vec::with_capacity(LOAD_WINDOWS);
    for window in 1..=LOAD_WINDOWS {
        let boundary = started + LOAD_DECAY_WINDOW * window as u32;
        tokio::time::sleep_until(boundary.into()).await;
        let (lag, current) = sample_boundary(server.id(), boundary);
        let delta = previous
            .as_ref()
            .zip(current.as_ref())
            .and_then(|(a, b)| schedule_delta(a, b));
        timings.push((lag, delta));
        previous = current;
    }

    let mut windows = [0u64; LOAD_WINDOWS];
    let mut overruns = 0;
    let mut failures = 0u64;
    let mut joined = 0usize;
    let mut latencies = Vec::new();
    while let Some(worker) = workers.join_next().await {
        let (counts, mut samples, failed, overrun) = worker.expect("load worker panicked");
        overruns += overrun;
        for (total, count) in windows.iter_mut().zip(counts) {
            *total += count;
        }
        latencies.append(&mut samples);
        failures += failed;
        joined += 1;
    }
    assert_eq!(joined, LOAD_WORKERS, "all workers must join");

    let total = latencies.len() as u64;
    assert_eq!(total, windows.iter().sum::<u64>());
    assert!(
        total >= LOAD_MIN_ROUNDTRIPS,
        "only {total} round trips completed in {LOAD_WINDOW_SECS}s ({failures} failed) — not a usable load run"
    );

    latencies.sort_unstable();
    let p50 = percentile_ms(&latencies, 0.50);
    let p95 = percentile_ms(&latencies, 0.95);
    let p99 = percentile_ms(&latencies, 0.99);
    let max = percentile_ms(&latencies, 1.00);
    let rps = total as f64 / LOAD_WINDOW_SECS as f64;

    println!("== load_latency_decay ==");
    println!(
        "{} workers, {} B echo round trips, {}s window",
        LOAD_WORKERS, LOAD_PAYLOAD_BYTES, LOAD_WINDOW_SECS
    );
    println!("round trips: {total} completed, {failures} failed");
    println!("completed after the measurement window: {overruns}");
    println!("throughput: {rps:.1} round-trips/s");
    println!("latency ms: p50 {p50:.2}, p95 {p95:.2}, p99 {p99:.2}, max {max:.2}");
    println!("jitter (p95 - p50): {:.2} ms", p95 - p50);

    let window = LOAD_DECAY_WINDOW.as_secs_f64();
    for (i, (count, (lag, delta))) in windows.iter().zip(timings).enumerate() {
        let rates = match delta {
            Some(s) if *count > 0 => format!(
                "cpu {:.2} us/rt, runnable wait {:.2} us/rt",
                s.run_ns as f64 / *count as f64 / 1e3,
                s.wait_ns as f64 / *count as f64 / 1e3,
            ),
            _ => "scheduler n/a".to_owned(),
        };
        println!(
            "window {}: {:.1} rt/s, server {rates}, sample lag {:.2} ms",
            i + 1,
            *count as f64 / window,
            lag.as_secs_f64() * 1e3,
        );
    }
    let first_window = windows[0];
    let last_window = windows[LOAD_WINDOWS - 1];
    if first_window > 0 {
        let first_rps = first_window as f64 / window;
        let last_rps = last_window as f64 / window;
        let decay = (last_rps - first_rps) / first_rps * 100.0;
        println!(
            "first/last {:?}: {:.1} / {:.1} round-trips/s",
            LOAD_DECAY_WINDOW, first_rps, last_rps
        );
        println!("decay: {decay:+.1}% (negative = degradation)");
    } else {
        println!("decay: n/a (no round trips in the first window)");
    }
    assert_eq!(failures, 0, "load workers must not retire early");
    println!("== load_latency_decay passed: {total} round trips, {rps:.1}/s, p50 {p50:.2} ms ==");
}
