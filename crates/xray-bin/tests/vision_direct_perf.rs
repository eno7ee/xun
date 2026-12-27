//! Vision direct-copy throughput baseline (manual, release build).
//!
//! The inner TLS 1.3 session runs between this test process (client and
//! echo server, both through the in-process `xray-tls` stack) and rides
//! SOCKS -> XUN client (`flow=xtls-rprx-vision`) -> REALITY server.
//! Each backend (XUN, and pinned xray-core when present) runs in the
//! same round against the same client and the same inner echo server, so
//! the server column isolates the server implementation like
//! `perf_baseline`.
//!
//! Prime is one fresh SOCKS connection plus the inner TLS handshake plus
//! a 16-byte echo round trip; 200 sequential samples give p50/p95. The
//! throughput arm sends 64 MiB each way over one established inner TLS
//! connection and reports aggregate (up+down) Gbps. Server CPU comes
//! from `/proc/<pid>/stat` utime+stime sampled around the throughput
//! arm, normalized to s/GiB. A half-duplex 64 KiB transfer asserts byte
//! identity, and the XUN server log must contain the direct-copy
//! engagement line, proving the Vision switch actually fired.
//!
//! ```text
//! cargo test --release -p xray-bin --test vision_direct_perf -- --ignored --nocapture --test-threads=1
//! ```

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use xray_tls::tls_client::{TlsClient, TlsClientConfig, TlsStream};
use xray_tls::tls_server::{self, TlsServerConfig};
use xray_tls::x509::TrustStore;

mod common;
use common::cert;
use common::guard::ProcessGuard;
use common::net::wait_listening;
use common::socks;
use common::spawn_logged::spawn_tagged;
use common::tmpdir::temp_scope_dir;
use common::xray_core_bin::xray_core_bin;
use common::xray_rs_bin::xray_rs_bin;

const REALITY_PORT: u16 = 19640;
const CAMO_TLS_PORT: u16 = 19641;
const SOCKS_PORT: u16 = 19642;

const PRIVATE_KEY: &str = "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE";
const PUBLIC_KEY: &str = "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4";
const SERVER_NAME: &str = "addons.mozilla.org";
const SHORT_ID: &str = "abcd1234";
const UUID: &str = "12345678-1234-1234-1234-123456789abc";
const FLOW_VISION: &str = "xtls-rprx-vision";
const INNER_SERVER_NAME: &str = "direct.example.com";
const SCOPE: &str = "vision-direct-perf";

const PRIME_SAMPLES: usize = 200;
const PRIME_BYTES: usize = 16;
const INTEGRITY_BYTES: usize = 64 * 1024;
const THROUGHPUT_BYTES: usize = 64 * 1024 * 1024;

const ACCEPT_PRIME_P50_MS: f64 = 50.0;
const ACCEPT_THROUGHPUT_GBPS: f64 = 1.0;
const ACCEPT_SERVER_CPU_FACTOR: f64 = 1.25;

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn fixture(name: &str) -> String {
    let path = format!(
        "{}/../xray-tls/tests/fixtures/pki/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn inner_trust_store() -> TrustStore {
    let mut store = TrustStore::empty();
    store
        .add_pem(&fixture("root-ca.pem"))
        .expect("the root certificate must load");
    store
}

/// Bind the inner TLS echo server on an ephemeral port; each accepted
/// connection speaks TLS 1.3 through `xray-tls` and echoes bytes back.
async fn spawn_inner_tls_echo() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind inner TLS echo");
    let addr = listener.local_addr().expect("inner TLS echo address");
    let config = TlsServerConfig::from_pem(
        &fixture("leaf-direct.pem"),
        "",
        &fixture("leaf-direct-key.pem"),
    )
    .expect("the inner TLS server certificate must load");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let config = config.clone();
            tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                let Ok(mut tls) =
                    tls_server::accept(stream, config, Some(Duration::from_secs(30))).await
                else {
                    eprintln!("inner echo: accept failed");
                    return;
                };
                eprintln!("inner echo: accepted");
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match tls.read(&mut buf).await {
                        Ok(0) => {
                            eprintln!("inner echo: read 0 (eof)");
                            break;
                        }
                        Err(e) => {
                            eprintln!("inner echo: read err {e}");
                            break;
                        }
                        Ok(n) => {
                            eprintln!("inner echo: read {n}, echoing");
                            if let Err(e) = tls.write_all(&buf[..n]).await {
                                eprintln!("inner echo: write err {e}");
                                break;
                            }
                        }
                    }
                }
                eprintln!("inner echo: connection task done");
            });
        }
    });
    addr
}

/// Open one prime connection: fresh SOCKS tunnel plus inner TLS handshake.
async fn open_inner(
    socks_addr: SocketAddr,
    inner_addr: SocketAddr,
    trust: &TrustStore,
) -> TlsStream<tokio::net::TcpStream> {
    let raw = socks::connect_async(socks_addr, inner_addr)
        .await
        .expect("SOCKS connect to the inner TLS echo");
    let _ = raw.set_nodelay(true);
    let config = TlsClientConfig::new(INNER_SERVER_NAME).with_trust_store(trust.clone());
    TlsClient::new(raw, config)
        .with_timeout(Duration::from_secs(10))
        .connect()
        .await
        .expect("inner TLS handshake")
}

fn clk_tck() -> f64 {
    std::process::Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<f64>().ok())
        .unwrap_or(100.0)
}

fn process_cpu_secs(pid: u32, clk: f64) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .unwrap_or_else(|e| panic!("read /proc/{pid}/stat: {e}"));
    let after_comm = stat.rsplit_once(')').expect("stat format").1;
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    let utime: f64 = fields[11].parse().expect("utime");
    let stime: f64 = fields[12].parse().expect("stime");
    (utime + stime) / clk
}

fn percentile(samples: &mut [Duration], p: f64) -> Duration {
    samples.sort();
    let idx = ((samples.len() as f64 - 1.0) * p).round() as usize;
    samples[idx]
}

fn temp_config(name: &str, config: String) -> String {
    common::config::temp_config(SCOPE, name, &config)
}

impl ProcessGuard {
    fn id(&self) -> u32 {
        self.child.id()
    }
}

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
}

/// Spawned server processes for one backend; dropping kills everything.
/// For xray-core the fallback TLS target is a second process whose CPU
/// participates in handshake processing, so CPU sums over all pids.
struct ServerHandle {
    pids: Vec<u32>,
    _processes: Vec<ProcessGuard>,
}

fn reality_server_config(target: SocketAddr) -> String {
    serde_json::json!({
        "log": {"loglevel": "info"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": REALITY_PORT,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": UUID, "flow": FLOW_VISION}],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "target": target.to_string(),
                    "serverNames": [SERVER_NAME],
                    "privateKey": PRIVATE_KEY,
                    "shortIds": [SHORT_ID]
                }
            },
            "tag": "vless-reality-in"
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {
                "finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]
            }
        }]
    })
    .to_string()
}

fn rs_client_config() -> String {
    serde_json::json!({
        "log": {"loglevel": "info"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": SOCKS_PORT,
            "protocol": "socks",
            "settings": {"udp": true},
            "tag": "socks-in"
        }],
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": REALITY_PORT,
                    "users": [{"id": UUID, "encryption": "none", "flow": FLOW_VISION}]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "fingerprint": "firefox",
                    "serverNames": [SERVER_NAME],
                    "publicKey": PUBLIC_KEY,
                    "shortIds": [SHORT_ID]
                }
            },
            "tag": "vless-reality-out"
        }]
    })
    .to_string()
}

/// Spawn one backend server. Returns the handle and, for the XUN
/// backend, the log file path carrying its `[VISION]` lines.
fn spawn_server(backend: Backend) -> (ServerHandle, Option<PathBuf>) {
    match backend {
        Backend::XrayRs => {
            let tag = format!("vision-rs-server-{}", std::process::id());
            let log = temp_scope_dir(SCOPE).join(format!("{tag}.log"));
            let process = spawn_tagged(
                SCOPE,
                &tag,
                xray_rs_bin(),
                &[
                    "-c",
                    &temp_config("vision-rs-server", reality_server_config(loopback(1))),
                    "run",
                ],
            );
            wait_listening(loopback(REALITY_PORT), "XUN REALITY server");
            let pid = process.id();
            (
                ServerHandle {
                    pids: vec![pid],
                    _processes: vec![process],
                },
                Some(log),
            )
        }
        Backend::XrayCore => {
            let target = cert::spawn_xray_core_tls_target(
                &xray_core_bin(),
                CAMO_TLS_PORT,
                SERVER_NAME,
                UUID,
                SCOPE,
            );
            let tag = format!("vision-core-server-{}", std::process::id());
            let process = spawn_tagged(
                SCOPE,
                &tag,
                &xray_core_bin().to_string_lossy(),
                &[
                    "run",
                    "-c",
                    &temp_config(
                        "vision-core-server",
                        reality_server_config(loopback(CAMO_TLS_PORT)),
                    ),
                ],
            );
            wait_listening(loopback(REALITY_PORT), "xray-core REALITY server");
            let pids = vec![target.id(), process.id()];
            (
                ServerHandle {
                    pids,
                    _processes: vec![target, process],
                },
                None,
            )
        }
    }
}

struct VisionResults {
    prime_p50_ms: f64,
    prime_p95_ms: f64,
    gbps: f64,
    server_cpu_s_per_gib: f64,
}

/// One backend arm: primes, the half-duplex integrity transfer, then the
/// 64 MiB each-way throughput run with server CPU sampled around it.
async fn run_backend(
    backend: Backend,
    socks_addr: SocketAddr,
    inner_addr: SocketAddr,
    trust: &TrustStore,
    server: &ServerHandle,
) -> VisionResults {
    let clk = clk_tck();
    let mut samples = Vec::with_capacity(PRIME_SAMPLES);
    for _ in 0..PRIME_SAMPLES {
        let t0 = Instant::now();
        let mut tls = open_inner(socks_addr, inner_addr, trust).await;
        let probe = [0xA5u8; PRIME_BYTES];
        tls.write_all(&probe).await.expect("prime write");
        let mut back = [0u8; PRIME_BYTES];
        tls.read_exact(&mut back).await.expect("prime read");
        assert_eq!(back, probe, "prime echo mismatch");
        samples.push(t0.elapsed());
    }
    let p50 = percentile(&mut samples, 0.50).as_secs_f64() * 1e3;
    let p95 = percentile(&mut samples, 0.95).as_secs_f64() * 1e3;
    println!(
        "\n=== {} prime ({} samples: SOCKS + inner TLS + {}B echo) ===",
        backend.label(),
        PRIME_SAMPLES,
        PRIME_BYTES
    );
    println!("p50: {p50:.2} ms");
    println!("p95: {p95:.2} ms");

    let mut tls = open_inner(socks_addr, inner_addr, trust).await;
    let payload: Vec<u8> = (0..INTEGRITY_BYTES).map(|i| (i * 7 % 251) as u8).collect();
    tls.write_all(&payload).await.expect("integrity write");
    tls.flush().await.expect("integrity flush");
    let mut echoed = vec![0u8; INTEGRITY_BYTES];
    tls.read_exact(&mut echoed).await.expect("integrity read");
    assert_eq!(
        echoed,
        payload,
        "half-duplex {} KiB transfer is not byte-identical",
        INTEGRITY_BYTES / 1024
    );
    println!("half-duplex {} KiB: byte-identical", INTEGRITY_BYTES / 1024);
    drop(tls);

    let cpu0 = server
        .pids
        .iter()
        .map(|&pid| process_cpu_secs(pid, clk))
        .sum::<f64>();
    let tls = open_inner(socks_addr, inner_addr, trust).await;
    let (mut read_half, mut write_half) = tokio::io::split(tls);
    let chunk = vec![0xA5u8; 64 * 1024];
    let chunks = THROUGHPUT_BYTES / chunk.len();
    let t0 = Instant::now();
    let writer = tokio::spawn(async move {
        for _ in 0..chunks {
            write_half
                .write_all(&chunk)
                .await
                .expect("throughput write");
        }
        write_half.flush().await.expect("throughput flush");
    });
    let mut received = 0usize;
    let mut buf = vec![0u8; 128 * 1024];
    while received < THROUGHPUT_BYTES {
        let want = (THROUGHPUT_BYTES - received).min(buf.len());
        let n = read_half
            .read(&mut buf[..want])
            .await
            .expect("throughput read");
        assert!(n > 0, "echo ended early at {received} bytes");
        received += n;
    }
    let elapsed = t0.elapsed();
    writer.await.expect("writer task");
    let server_cpu = server
        .pids
        .iter()
        .map(|&pid| process_cpu_secs(pid, clk))
        .sum::<f64>()
        - cpu0;
    let gbps = (2.0 * THROUGHPUT_BYTES as f64 * 8.0) / elapsed.as_secs_f64() / 1e9;
    let gib = 2.0 * THROUGHPUT_BYTES as f64 / (1_u64 << 30) as f64;
    let server_cpu_s_per_gib = server_cpu / gib;
    println!(
        "\n=== {} throughput ({} MiB each way) ===",
        backend.label(),
        THROUGHPUT_BYTES / 1024 / 1024
    );
    println!("elapsed: {:.3} s", elapsed.as_secs_f64());
    println!("aggregate (up+down): {gbps:.2} Gbps");
    println!("single direction:    {:.2} Gbps", gbps / 2.0);
    println!("server cpu: {server_cpu:.3} s (=> {server_cpu_s_per_gib:.3} s/GiB)");

    VisionResults {
        prime_p50_ms: p50,
        prime_p95_ms: p95,
        gbps,
        server_cpu_s_per_gib,
    }
}

/// Poll the XUN server log for the direct-copy engagement line.
fn assert_direct_copy_logged(log: &PathBuf) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = std::fs::read_to_string(log).unwrap_or_default();
        if text.contains("[VISION] direct copy engaged") {
            println!("rs server log: direct copy engagement line present");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "[VISION] direct copy engaged line missing from the rs server log"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual performance baseline; cargo test --release -p xray-bin --test vision_direct_perf -- --ignored --nocapture --test-threads=1"]
async fn vision_direct_performance_baseline() {
    let inner_addr = spawn_inner_tls_echo().await;
    let trust = inner_trust_store();
    let socks_addr = loopback(SOCKS_PORT);

    let client_tag = format!("vision-rs-client-{}", std::process::id());
    let _client = spawn_tagged(
        SCOPE,
        &client_tag,
        xray_rs_bin(),
        &[
            "-c",
            &temp_config("vision-rs-client", rs_client_config()),
            "run",
        ],
    );
    wait_listening(socks_addr, "XUN SOCKS inbound");

    let mut backends = vec![Backend::XrayRs];
    if xray_core_bin().exists() {
        backends.push(Backend::XrayCore);
    } else {
        println!(
            "SKIP xray-core comparison: pinned binary not found at {}",
            xray_core_bin().display()
        );
    }

    let mut results: Vec<(Backend, VisionResults)> = Vec::new();
    for (i, &backend) in backends.iter().enumerate() {
        if i > 0 {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        println!("\n########## backend: {} ##########", backend.label());
        let (server, log) = spawn_server(backend);
        let r = run_backend(backend, socks_addr, inner_addr, &trust, &server).await;
        if let Some(log) = &log {
            assert_direct_copy_logged(log);
        }
        drop(server);
        results.push((backend, r));
    }

    let rs = &results
        .iter()
        .find(|(b, _)| *b == Backend::XrayRs)
        .expect("XUN backend always runs")
        .1;
    assert!(
        rs.prime_p50_ms < ACCEPT_PRIME_P50_MS,
        "vision prime p50 {:.2} ms exceeds the {:.0} ms acceptance line",
        rs.prime_p50_ms,
        ACCEPT_PRIME_P50_MS
    );
    assert!(
        rs.gbps > ACCEPT_THROUGHPUT_GBPS,
        "vision throughput {:.2} Gbps is below the {:.1} Gbps acceptance line",
        rs.gbps,
        ACCEPT_THROUGHPUT_GBPS
    );
    match results.iter().find(|(b, _)| *b == Backend::XrayCore) {
        Some((_, core)) => {
            println!(
                "comparison: rs prime p50 {:.2} ms (p95 {:.2} ms) / core {:.2} ms (p95 {:.2} ms); rs {:.2} Gbps / core {:.2} Gbps; rs cpu {:.3} s/GiB / core {:.3} s/GiB (ratio {:.2})",
                rs.prime_p50_ms,
                rs.prime_p95_ms,
                core.prime_p50_ms,
                core.prime_p95_ms,
                rs.gbps,
                core.gbps,
                rs.server_cpu_s_per_gib,
                core.server_cpu_s_per_gib,
                rs.server_cpu_s_per_gib / core.server_cpu_s_per_gib,
            );
            assert!(
                rs.server_cpu_s_per_gib <= ACCEPT_SERVER_CPU_FACTOR * core.server_cpu_s_per_gib,
                "vision server CPU {:.3} s/GiB exceeds {:.2}x the xray-core baseline ({:.3} s/GiB) in the same round",
                rs.server_cpu_s_per_gib,
                ACCEPT_SERVER_CPU_FACTOR,
                core.server_cpu_s_per_gib
            );
        }
        None => println!("SKIP server CPU comparison: no xray-core backend in this round"),
    }
    println!("\nacceptance lines: all met");
}
