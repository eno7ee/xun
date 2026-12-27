//! Performance baseline (manual, release build).
//!
//! Measures the REALITY data path against a real server binary. When the
//! official `xray-core` binary is available, every scenario runs against
//! both servers with the *same* client and the same echo backend, so the
//! delta between the two columns isolates the server implementation:
//!
//! 1. Handshake latency: TCP connect + REALITY handshake + VLESS
//!    request/response round trip, sequentially, N samples.
//! 2. Echo throughput: one established connection, 64 MiB written while
//!    concurrently reading the echo; reports aggregate (up+down) Gbps.
//! 3. Connection memory: 1000 concurrent established connections, server
//!    RSS delta from /proc/<pid>/status. Only the per-connection delta is
//!    comparable; the xray-core total includes the Go runtime baseline.
//! 4. CPU: process CPU seconds (utime + stime from /proc/<pid>/stat,
//!    jiffies divided by CLK_TCK) sampled around the latency and
//!    throughput scenarios - server side (all spawned server processes;
//!    for xray-core that includes the fallback-target process) and
//!    client side (this test process, which also runs the echo server
//!    and the tokio runtime - identical harness for both backends, so
//!    the server delta is the comparison signal).
//! 5. Handshake rate (report-only): the latency scenario's prime round
//!    trip repeated sequentially for a fixed 5 s wall-clock window;
//!    reports primes/s plus server CPU s/1k connects over the window,
//!    with no acceptance line.
//!
//! The xray-core backend additionally runs a separate TLS endpoint as its
//! REALITY fallback target (see `Backend::spawn_server` for why). The
//! xray-core binary is resolved from `XRAY_CORE_BIN` or, failing that,
//! `<repo root>/xray-core-bin/xray`. When it is missing, only XUN runs.
//!
//! Run with the release profile (debug numbers are meaningless):
//!
//! ```text
//! cargo test --release -p xray-bin --test perf_baseline -- --ignored --nocapture
//! ```

use std::net::SocketAddr;
use std::process::Command;
use std::time::{Duration, Instant};

mod common;
use common::cert;
use common::guard::ProcessGuard;
use common::net::{spawn_tcp_echo_thread, wait_listening};
use common::reality;
use common::spawn::drained;
use common::vless;
use common::xray_core_bin::xray_core_bin;
use common::xray_rs_bin::xray_rs_bin;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use xray_reality::handshake::RealityConnector;

const ECHO_PORT: u16 = 19219;
const REALITY_PORT: u16 = 19450;
/// Port of the separate xray-core TLS endpoint used as the REALITY fallback
/// target. Only exercised by xray-core's per-connection target probe; the
/// measured data path never touches it.
const TARGET_TLS_PORT: u16 = 19220;

const PRIVATE_KEY: &str = "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE";
const PUBLIC_KEY: &str = "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4";
const SERVER_NAME: &str = "addons.mozilla.org";
const SHORT_ID: &str = "abcd1234";
const UUID: &str = "12345678-1234-1234-1234-123456789abc";

const HANDSHAKE_SAMPLES: usize = 200;
const THROUGHPUT_BYTES: usize = 64 * 1024 * 1024; // 64 MiB each direction
const MEMORY_CONNECTIONS: usize = 1000;
const MEMORY_PROBE_BYTES: usize = 1024;
/// Wall-clock window for the sustained handshake-rate scenario.
const HANDSHAKE_RATE_WINDOW: Duration = Duration::from_secs(5);
/// Budget for waiting out the memory scenario's connection teardown
/// before starting the rate window.
const HANDSHAKE_RATE_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
/// Test-process thread count below which the per-connection echo threads
/// of a previous scenario are considered drained (the runtime baseline
/// is ~15).
const ECHO_THREADS_DRAINED: u32 = 100;

/// Acceptance lines (docs/metrics.md). The test asserts them so a
/// regression cannot pass unnoticed behind a print-only report.
const ACCEPT_HANDSHAKE_P50_MS: f64 = 50.0;
const ACCEPT_HANDSHAKE_P95_MS: f64 = 50.0;
const ACCEPT_THROUGHPUT_GBPS: f64 = 1.0;
/// Per-connection memory increment: the server RSS delta over 1000 held
/// connections, divided by the connection count.
const ACCEPT_MEMORY_PER_CONN_KIB: f64 = 64.0;
/// Server throughput CPU relative to the xray-core baseline, same round.
const ACCEPT_SERVER_CPU_FACTOR: f64 = 1.25;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Backend {
    XrayRs,
    XrayCore,
}

impl Backend {
    fn label(self) -> &'static str {
        match self {
            Backend::XrayRs => "XUN",
            Backend::XrayCore => "xray-core",
        }
    }

    /// Spawn the server process(es) for this backend. The xray-core
    /// backend runs two processes: a plain-TLS vless endpoint as the
    /// REALITY fallback target, and the REALITY server under test.
    /// xray-core contacts the target with a TLS handshake during
    /// REALITY processing, so the target must be a functional TLS endpoint:
    /// the plain echo server makes every handshake fail ("failed to read
    /// client hello"), a remote site adds its RTT to every handshake, and
    /// a TLS inbound inside the same process silently stalls handshakes.
    /// The target is off the measured path (VLESS data goes to the
    /// destination the client requests, the echo server), so this does not
    /// skew the comparison.
    fn spawn_server(self, echo_addr: SocketAddr) -> ServerHandle {
        match self {
            Backend::XrayRs => {
                let process = spawn_process(
                    xray_rs_bin(),
                    &["-c", &temp_config("xun", xray_rs_config(echo_addr)), "run"],
                );
                let pid = process.id();
                ServerHandle {
                    pids: vec![pid],
                    main_pid: pid,
                    _processes: vec![process],
                }
            }
            Backend::XrayCore => {
                let cert = cert::xray_core_tls_cert(SERVER_NAME);
                let target = spawn_process(
                    &xray_core_bin().to_string_lossy(),
                    &[
                        "run",
                        "-c",
                        &temp_config(
                            "xray-core-target",
                            cert::camo_tls_target_config(&cert, TARGET_TLS_PORT, UUID),
                        ),
                    ],
                );
                wait_listening(target_addr(), "xray-core TLS target");
                let process = spawn_process(
                    &xray_core_bin().to_string_lossy(),
                    &["run", "-c", &temp_config("xray-core", xray_core_config())],
                );
                let pid = process.id();
                ServerHandle {
                    pids: vec![target.id(), pid],
                    main_pid: pid,
                    _processes: vec![target, process],
                }
            }
        }
    }
}

/// The spawned server processes for one backend. RSS is measured on the
/// main (REALITY) process; CPU is summed across all of them (the
/// xray-core fallback target participates in handshake processing).
/// Dropping the handle kills everything.
struct ServerHandle {
    /// All spawned server processes; CPU is summed across them (the
    /// xray-core fallback target participates in handshake processing).
    pids: Vec<u32>,
    /// The main (REALITY) process; RSS is measured on it.
    main_pid: u32,
    _processes: Vec<ProcessGuard>,
}

/// Write a config to an absolute temp path (neither implementation may
/// depend on cwd) and return its path.
fn temp_config(name: &str, config: String) -> String {
    common::config::temp_config("perf-baseline", name, &config)
}

impl ProcessGuard {
    /// PID of the spawned process (for `/proc` sampling in this test).
    fn id(&self) -> u32 {
        self.child.id()
    }
}

fn spawn_process(program: &str, args: &[&str]) -> ProcessGuard {
    let mut command = Command::new(program);
    command.args(args);
    drained(command)
}

fn target_addr() -> SocketAddr {
    format!("127.0.0.1:{TARGET_TLS_PORT}").parse().unwrap()
}

fn xray_rs_config(echo_addr: SocketAddr) -> String {
    format!(
        r#"{{
    "log": {{"loglevel": "warning"}},
    "inbounds": [
        {{
            "listen": "127.0.0.1",
            "port": {port},
            "protocol": "vless",
            "settings": {{
                "clients": [{{"id": "{uuid}"}}],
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
        port = REALITY_PORT,
        uuid = UUID,
        echo = echo_addr,
        server_name = SERVER_NAME,
        private_key = PRIVATE_KEY,
        short_id = SHORT_ID,
    )
}

fn xray_core_config() -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": REALITY_PORT,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": UUID, "flow": ""}],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "show": false,
                        "target": format!("127.0.0.1:{TARGET_TLS_PORT}"),
                        "xver": 0,
                        "serverNames": [SERVER_NAME],
                        "privateKey": PRIVATE_KEY,
                        "shortIds": [SHORT_ID, ""]
                    }
                },
                "tag": "vless-reality-in"
            }
        ],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {
                "finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]
            }
        }]
    })
    .to_string()
}

/// Server RSS in KiB, read from /proc/<pid>/status.
fn server_rss_kib(pid: u32) -> u64 {
    let status =
        std::fs::read_to_string(format!("/proc/{}/status", pid)).expect("read server status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let field = rest.trim().trim_end_matches(" kB");
            return field.parse().expect("VmRSS value");
        }
    }
    panic!("VmRSS not found");
}

/// Jiffies per second for the /proc/<pid>/stat CPU time fields.
/// Linux userland is essentially always 100; query getconf to be sure.
fn clk_tck() -> f64 {
    std::process::Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<f64>().ok())
        .unwrap_or(100.0)
}

/// Process CPU seconds (utime + stime, all threads) from /proc/<pid>/stat.
///
/// The comm field (2) may contain spaces and parentheses, so split after
/// the last `)` and index from there: fields[11]/[12] are utime/stime
/// (overall fields 14/15) in jiffies. Reaped-children time (cutime/cstime)
/// is deliberately not included - server processes are tracked via their
/// own pids.
fn process_cpu_secs(pid: u32, clk: f64) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid))
        .unwrap_or_else(|e| panic!("read /proc/{pid}/stat: {e}"));
    let after_comm = stat.rsplit_once(')').expect("stat format").1;
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    let utime: f64 = fields[11].parse().expect("utime");
    let stime: f64 = fields[12].parse().expect("stime");
    (utime + stime) / clk
}

/// Sum of process CPU seconds over the server process group.
fn server_cpu_secs(pids: &[u32], clk: f64) -> f64 {
    pids.iter().map(|&pid| process_cpu_secs(pid, clk)).sum()
}

fn cpu_model() -> String {
    let info = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    info.lines()
        .find(|l| l.starts_with("model name"))
        .and_then(|l| l.split(':').nth(1))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".into())
}

fn percentile(samples: &mut [Duration], p: f64) -> Duration {
    samples.sort();
    let idx = ((samples.len() as f64 - 1.0) * p).round() as usize;
    samples[idx]
}

/// Test-process thread count from /proc/self/status. Each live echo
/// connection owns one thread here (spawn_tcp_echo_thread), so this is
/// the drain signal for a previous scenario's connection pool.
fn self_thread_count() -> u32 {
    let status = std::fs::read_to_string("/proc/self/status").expect("read self status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Threads:") {
            return rest.trim().parse().expect("Threads value");
        }
    }
    panic!("Threads not found");
}

/// Sustained REALITY handshake rate (report-only): repeat the latency
/// scenario's prime round trip sequentially for a fixed wall-clock
/// window, counting completed primes. Returns primes/s and server CPU
/// seconds per 1000 connects over the window (same normalization as the
/// latency CPU rows). Deliberately not part of assert_acceptance.
async fn handshake_rate_scenario(
    backend: Backend,
    connector: &RealityConnector,
    server_addr: SocketAddr,
    request: &[u8],
    server: &ServerHandle,
    clk: f64,
) -> (f64, f64) {
    let deadline = Instant::now() + HANDSHAKE_RATE_DRAIN_TIMEOUT;
    while Instant::now() < deadline && self_thread_count() >= ECHO_THREADS_DRAINED {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if self_thread_count() >= ECHO_THREADS_DRAINED {
        println!("note: echo thread pool did not fully drain before the rate window");
    }
    let cpu0_client = process_cpu_secs(std::process::id(), clk);
    let cpu0_server = server_cpu_secs(&server.pids, clk);
    let start = Instant::now();
    let mut primes = 0usize;
    while start.elapsed() < HANDSHAKE_RATE_WINDOW {
        let mut transport = reality::open_connection(connector, server_addr, request).await;
        transport.shutdown().await.ok();
        primes += 1;
    }
    let elapsed = start.elapsed();
    let server_cpu_delta = server_cpu_secs(&server.pids, clk) - cpu0_server;
    let client_cpu_delta = process_cpu_secs(std::process::id(), clk) - cpu0_client;
    let per_1k = 1000.0 / primes as f64;
    let primes_per_s = primes as f64 / elapsed.as_secs_f64();
    let server_cpu_s_per_1k = server_cpu_delta * per_1k;
    println!(
        "\n=== {} handshake rate ({} s window, prime roundtrip loop) ===",
        backend.label(),
        HANDSHAKE_RATE_WINDOW.as_secs()
    );
    println!("primes: {}", primes);
    println!("rate: {:.1} primes/s", primes_per_s);
    println!(
        "cpu: server {:.3} s (=> {:.3} s/1k connects), client+echo {:.3} s",
        server_cpu_delta, server_cpu_s_per_1k, client_cpu_delta
    );
    (primes_per_s, server_cpu_s_per_1k)
}

struct BaselineResults {
    handshake_avg_ms: f64,
    handshake_p50_ms: f64,
    handshake_p95_ms: f64,
    handshake_max_ms: f64,
    gbps: f64,
    per_conn_kib: f64,
    /// Server CPU seconds for the 200-connection latency scenario,
    /// normalized to 1000 connections.
    handshake_server_cpu_s_per_1k: f64,
    /// Test-process CPU seconds for the same scenario, per 1000
    /// connections (client + echo + runtime, identical harness per
    /// backend).
    handshake_client_cpu_s_per_1k: f64,
    /// Server CPU seconds / GiB for the 64 MiB each-way throughput run.
    throughput_server_cpu_s_per_gib: f64,
    /// Test-process CPU seconds / GiB for the same run.
    throughput_client_cpu_s_per_gib: f64,
    /// Completed prime round trips per second over the sustained-rate
    /// window (report-only; no acceptance line).
    handshake_primes_per_s: f64,
    /// Server CPU seconds per 1000 connects over the same window,
    /// normalized like the latency-scenario CPU rows.
    rate_server_cpu_s_per_1k: f64,
}

/// Run all scenarios against one server; the client side is shared across
/// backends so measured deltas come from the server implementation.
async fn run_all_scenarios(
    backend: Backend,
    connector: &RealityConnector,
    server_addr: SocketAddr,
    request: &[u8],
    server: &ServerHandle,
) -> BaselineResults {
    let clk = clk_tck();
    // handshake latency
    let cpu0_client = process_cpu_secs(std::process::id(), clk);
    let cpu0_server = server_cpu_secs(&server.pids, clk);
    let mut samples = Vec::with_capacity(HANDSHAKE_SAMPLES);
    for _ in 0..HANDSHAKE_SAMPLES {
        let t0 = Instant::now();
        let mut transport = reality::open_connection(connector, server_addr, request).await;
        samples.push(t0.elapsed());
        transport.shutdown().await.ok();
    }
    let avg = samples.iter().sum::<Duration>() / samples.len() as u32;
    println!(
        "\n=== {} connect latency ({} samples, handshake + VLESS + echo roundtrip) ===",
        backend.label(),
        HANDSHAKE_SAMPLES
    );
    println!("avg: {:>8.2} ms", avg.as_secs_f64() * 1e3);
    println!(
        "p50: {:>8.2} ms",
        percentile(&mut samples, 0.50).as_secs_f64() * 1e3
    );
    println!(
        "p95: {:>8.2} ms",
        percentile(&mut samples, 0.95).as_secs_f64() * 1e3
    );
    println!(
        "max: {:>8.2} ms",
        percentile(&mut samples, 1.00).as_secs_f64() * 1e3
    );
    let handshake_avg_ms = avg.as_secs_f64() * 1e3;
    let handshake_p50_ms = percentile(&mut samples, 0.50).as_secs_f64() * 1e3;
    let handshake_p95_ms = percentile(&mut samples, 0.95).as_secs_f64() * 1e3;
    let handshake_max_ms = percentile(&mut samples, 1.00).as_secs_f64() * 1e3;
    let client_cpu_delta = process_cpu_secs(std::process::id(), clk) - cpu0_client;
    let server_cpu_delta = server_cpu_secs(&server.pids, clk) - cpu0_server;
    let per_1k = 1000.0 / HANDSHAKE_SAMPLES as f64;
    let handshake_server_cpu_s_per_1k = server_cpu_delta * per_1k;
    let handshake_client_cpu_s_per_1k = client_cpu_delta * per_1k;
    println!(
        "cpu (jiffies/CLK_TCK, all server processes summed): \
         server {:.3} s (=> {:.3} s/1k conns), client+echo {:.3} s (=> {:.3} s/1k conns)",
        server_cpu_delta,
        handshake_server_cpu_s_per_1k,
        client_cpu_delta,
        handshake_client_cpu_s_per_1k
    );

    // echo throughput
    let cpu0_client = process_cpu_secs(std::process::id(), clk);
    let cpu0_server = server_cpu_secs(&server.pids, clk);
    let transport = reality::open_connection(connector, server_addr, request).await;
    let (mut read_half, mut write_half) = tokio::io::split(transport);

    let chunk = vec![0xA5u8; 64 * 1024];
    let chunks = THROUGHPUT_BYTES / chunk.len();
    let t0 = Instant::now();
    let writer = tokio::spawn(async move {
        for _ in 0..chunks {
            write_half.write_all(&chunk).await.expect("write");
        }
        write_half.flush().await.expect("flush");
        // No shutdown here: half-closing the write side makes the echo chain
        // (server proxy + echo server) tear the connection down before the
        // echoed bytes come back.
    });
    let mut received = 0usize;
    let mut buf = vec![0u8; 128 * 1024];
    while received < THROUGHPUT_BYTES {
        let n = read_half.read(&mut buf).await.expect("read");
        assert!(n > 0, "echo ended early at {} bytes", received);
        received += n;
    }
    let elapsed = t0.elapsed();
    writer.await.expect("writer task");
    let gbps = (2.0 * THROUGHPUT_BYTES as f64 * 8.0) / elapsed.as_secs_f64() / 1e9;
    let gib = 2.0 * THROUGHPUT_BYTES as f64 / (1_u64 << 30) as f64;
    let client_cpu_delta = process_cpu_secs(std::process::id(), clk) - cpu0_client;
    let server_cpu_delta = server_cpu_secs(&server.pids, clk) - cpu0_server;
    let throughput_server_cpu_s_per_gib = server_cpu_delta / gib;
    let throughput_client_cpu_s_per_gib = client_cpu_delta / gib;
    println!(
        "\n=== {} echo throughput ({} MiB each way) ===",
        backend.label(),
        THROUGHPUT_BYTES / 1024 / 1024
    );
    println!("elapsed: {:.3} s", elapsed.as_secs_f64());
    println!("aggregate (up+down): {:.2} Gbps", gbps);
    println!("single direction:    {:.2} Gbps", gbps / 2.0);
    println!(
        "cpu: server {:.3} s (=> {:.3} s/GiB relayed), client+echo {:.3} s (=> {:.3} s/GiB)",
        server_cpu_delta,
        throughput_server_cpu_s_per_gib,
        client_cpu_delta,
        throughput_client_cpu_s_per_gib
    );

    // connection memory
    let rss_before = server_rss_kib(server.main_pid);
    println!(
        "\n=== {} connection memory ({} connections) ===",
        backend.label(),
        MEMORY_CONNECTIONS
    );
    println!("server RSS before: {} KiB", rss_before);

    let mut transports = Vec::with_capacity(MEMORY_CONNECTIONS);
    let mut probe = vec![0u8; MEMORY_PROBE_BYTES];
    for i in 0..MEMORY_CONNECTIONS {
        let mut transport = reality::open_connection(connector, server_addr, request).await;
        transport.write_all(&probe).await.expect("probe write");
        transport.read_exact(&mut probe).await.expect("probe read");
        transports.push(transport);
        if (i + 1) % 250 == 0 {
            println!("  {} connections established", i + 1);
        }
    }
    // Let socket buffers drain; for the Go server the GC may still be
    // settling, so treat the number as indicative and report it as measured.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let rss_after = server_rss_kib(server.main_pid);
    let delta = rss_after.saturating_sub(rss_before);
    println!("server RSS after:  {} KiB", rss_after);
    println!("delta:             {} KiB total", delta);
    println!(
        "per connection:    {:.1} KiB",
        delta as f64 / MEMORY_CONNECTIONS as f64
    );

    drop(transports);
    // sustained handshake rate (report-only)
    let (handshake_primes_per_s, rate_server_cpu_s_per_1k) =
        handshake_rate_scenario(backend, connector, server_addr, request, server, clk).await;
    BaselineResults {
        handshake_avg_ms,
        handshake_p50_ms,
        handshake_p95_ms,
        handshake_max_ms,
        gbps,
        per_conn_kib: delta as f64 / MEMORY_CONNECTIONS as f64,
        handshake_server_cpu_s_per_1k,
        handshake_client_cpu_s_per_1k,
        throughput_server_cpu_s_per_gib,
        throughput_client_cpu_s_per_gib,
        handshake_primes_per_s,
        rate_server_cpu_s_per_1k,
    }
}

/// Assert the acceptance lines of docs/metrics.md.
///
/// The CPU line is a same-round paired comparison: both backends are
/// measured back to back by the same harness in one run, so the ratio
/// isolates the server implementation. A tripped line means the host was
/// too noisy to judge from one round — re-run before drawing conclusions.
fn assert_acceptance(rs: &BaselineResults, core: Option<&BaselineResults>) {
    assert!(
        rs.handshake_p50_ms < ACCEPT_HANDSHAKE_P50_MS,
        "handshake p50 {:.2} ms exceeds the {:.0} ms acceptance line",
        rs.handshake_p50_ms,
        ACCEPT_HANDSHAKE_P50_MS
    );
    assert!(
        rs.handshake_p95_ms < ACCEPT_HANDSHAKE_P95_MS,
        "handshake p95 {:.2} ms exceeds the {:.0} ms pathological ceiling",
        rs.handshake_p95_ms,
        ACCEPT_HANDSHAKE_P95_MS
    );
    assert!(
        rs.gbps > ACCEPT_THROUGHPUT_GBPS,
        "single-connection throughput {:.2} Gbps is below the {:.1} Gbps acceptance line",
        rs.gbps,
        ACCEPT_THROUGHPUT_GBPS
    );
    assert!(
        rs.per_conn_kib < ACCEPT_MEMORY_PER_CONN_KIB,
        "connection memory {:.1} KiB/conn exceeds the {:.0} KiB/conn acceptance line",
        rs.per_conn_kib,
        ACCEPT_MEMORY_PER_CONN_KIB
    );
    if let Some(core) = core {
        assert!(
            rs.throughput_server_cpu_s_per_gib
                <= ACCEPT_SERVER_CPU_FACTOR * core.throughput_server_cpu_s_per_gib,
            "server CPU {:.3} s/GiB exceeds {:.2}x the xray-core baseline \
             ({:.3} s/GiB) in the same round",
            rs.throughput_server_cpu_s_per_gib,
            ACCEPT_SERVER_CPU_FACTOR,
            core.throughput_server_cpu_s_per_gib
        );
    }
}

fn print_comparison(rs: &BaselineResults, core: &BaselineResults) {
    println!("\n=== comparison: XUN vs xray-core (same client, same echo backend) ===");
    println!(
        "{:<28}{:>12}{:>12}{:>14}",
        "metric", "XUN", "xray-core", "XUN vs core"
    );
    for (label, a, b, digits) in [
        (
            "handshake avg (ms)",
            rs.handshake_avg_ms,
            core.handshake_avg_ms,
            2,
        ),
        (
            "handshake p50 (ms)",
            rs.handshake_p50_ms,
            core.handshake_p50_ms,
            2,
        ),
        (
            "handshake p95 (ms)",
            rs.handshake_p95_ms,
            core.handshake_p95_ms,
            2,
        ),
        (
            "handshake max (ms)",
            rs.handshake_max_ms,
            core.handshake_max_ms,
            2,
        ),
        (
            "handshake rate (primes/s)",
            rs.handshake_primes_per_s,
            core.handshake_primes_per_s,
            1,
        ),
        ("throughput (Gbps, up+down)", rs.gbps, core.gbps, 2),
        (
            "memory per-conn (KiB)",
            rs.per_conn_kib,
            core.per_conn_kib,
            1,
        ),
        (
            "server cpu s/GiB (throughput)",
            rs.throughput_server_cpu_s_per_gib,
            core.throughput_server_cpu_s_per_gib,
            3,
        ),
        (
            "client cpu s/GiB (throughput)",
            rs.throughput_client_cpu_s_per_gib,
            core.throughput_client_cpu_s_per_gib,
            3,
        ),
        (
            "server cpu s/1k connects",
            rs.handshake_server_cpu_s_per_1k,
            core.handshake_server_cpu_s_per_1k,
            3,
        ),
        (
            "server cpu s/1k (rate win)",
            rs.rate_server_cpu_s_per_1k,
            core.rate_server_cpu_s_per_1k,
            3,
        ),
        (
            "client cpu s/1k connects",
            rs.handshake_client_cpu_s_per_1k,
            core.handshake_client_cpu_s_per_1k,
            3,
        ),
    ] {
        println!(
            "{:<28}{:>12.*}{:>12.*}{:>+13.0}%",
            label,
            digits,
            a,
            digits,
            b,
            (a - b) / b * 100.0
        );
    }
    println!("\nnote: shared container, loopback network; memory compares the");
    println!("per-connection delta only (the xray-core total includes the Go");
    println!("runtime baseline). CPU = utime+stime from /proc/<pid>/stat over");
    println!("each scenario, server side summed across its processes (xray-core");
    println!("includes the fallback target); client rows are this test process");
    println!("(client + echo + runtime, identical harness per backend). Re-run");
    println!("before drawing conclusions: single-run throughput on this host");
    println!("can vary by >20%.");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual performance baseline; run with cargo test --release -p xray-bin --test perf_baseline -- --ignored --nocapture"]
async fn performance_baseline() {
    let echo_addr: SocketAddr = format!("127.0.0.1:{}", ECHO_PORT).parse().unwrap();
    let server_addr: SocketAddr = format!("127.0.0.1:{}", REALITY_PORT).parse().unwrap();

    println!("=== environment ===");
    println!("cpu: {}", cpu_model());
    println!("note: shared container, loopback network; numbers are environment-specific");

    spawn_tcp_echo_thread(echo_addr);

    let connector = RealityConnector::new(reality::client_config(
        PUBLIC_KEY,
        SERVER_NAME,
        SHORT_ID,
        "firefox",
    ))
    .expect("connector")
    .with_timeout(Duration::from_secs(10));
    let request = vless::request_bytes(UUID, echo_addr.port());

    let core_bin = xray_core_bin();
    let mut backends = vec![Backend::XrayRs];
    if core_bin.exists() {
        backends.push(Backend::XrayCore);
    } else {
        println!(
            "\nnote: xray-core binary not found at {} (override with XRAY_CORE_BIN);",
            core_bin.display()
        );
        println!("running the XUN baseline only");
    }

    let mut results = Vec::with_capacity(backends.len());
    for (i, &backend) in backends.iter().enumerate() {
        if i > 0 {
            // Let the previous server's sockets drain before rebinding the port.
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        println!("\n########## backend: {} ##########", backend.label());
        let server = backend.spawn_server(echo_addr);
        wait_listening(server_addr, backend.label());
        let r = run_all_scenarios(backend, &connector, server_addr, &request, &server).await;
        drop(server);
        results.push((backend, r));
    }

    if let [(_, rs), (_, core)] = results.as_slice() {
        print_comparison(rs, core);
    }

    let rs = results
        .iter()
        .find(|(backend, _)| *backend == Backend::XrayRs)
        .map(|(_, results)| results)
        .expect("XUN backend always runs");
    let core = results
        .iter()
        .find(|(backend, _)| *backend == Backend::XrayCore)
        .map(|(_, results)| results);
    assert_acceptance(rs, core);
    println!("\nacceptance lines (docs/metrics.md §1): all met");
}
