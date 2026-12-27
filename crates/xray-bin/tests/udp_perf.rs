//! UDP forwarding performance (manual, release build).
//!
//! Measures the UDP data path end to end through a full SOCKS5
//! UDP-ASSOCIATE -> VLESS+REALITY -> freedom -> UDP echo chain. Both arms
//! use the identical XUN SOCKS+REALITY client harness and the same
//! in-process UDP echo, so when the official `xray-core` binary is
//! available, the delta between the two columns isolates the server
//! implementation:
//!
//! 1. Bulk throughput: 20000 datagrams of 1200 bytes sent through the
//!    chain while concurrently receiving the echoes, under a sliding
//!    in-flight window; datagrams whose echo did not come back are
//!    re-blasted for BULK_RETRIES rounds. Reports packets/sec, effective
//!    payload Gbps (up+down), and the loss that survives the retries.
//!    Loopback UDP drops datagrams under burst, so loss is reported,
//!    never asserted, and each receive phase stops on a no-progress
//!    budget instead of waiting forever for datagrams that were dropped.
//! 2. Per-packet latency: 2000 strictly sequential ping-pong datagrams
//!    (send one, await its echo, then the next); reports avg/p50/p95/max
//!    RTT.
//!
//! Server arms: XUN REALITY server vs xray-core REALITY server. The
//! xray-core backend additionally runs a separate plain-TLS endpoint as
//! its REALITY fallback target (see `Backend::spawn_server` for why).
//! The xray-core binary is resolved from `XRAY_CORE_BIN` or, failing
//! that, `<repo root>/xray-core-bin/xray`. When it is missing, only
//! XUN runs.
//!
//! Report-only: docs/metrics.md declares no acceptance lines for UDP
//! forwarding, so nothing here is asserted.
//!
//! Ports are a unique block (see tests/common/README.md):
//! echo 19620 / REALITY 19621 / xray-core TLS target 19622 / SOCKS 19623.
//!
//! Run with the release profile (debug numbers are meaningless):
//!
//! ```text
//! cargo test --release -p xray-bin --test udp_perf -- --ignored --nocapture --test-threads=1
//! ```

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::time::timeout;

mod common;
use common::cert;
use common::guard::ProcessGuard;
use common::net::{loopback_addr, udp_echo, wait_listening};
use common::proc::{schedule, schedule_delta};
use common::socks;
use common::spawn_xray::{spawn_xray_core, spawn_xray_rs};
use common::xray_core_bin::xray_core_bin;

const ECHO_PORT: u16 = 19620;
const REALITY_PORT: u16 = 19621;
/// Port of the separate xray-core TLS endpoint used as the REALITY fallback
/// target. Only exercised by xray-core's per-connection target probe; the
/// measured UDP data path never touches it.
const TARGET_TLS_PORT: u16 = 19622;
const SOCKS_PORT: u16 = 19623;

const PRIVATE_KEY: &str = "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE";
const PUBLIC_KEY: &str = "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4";
const SERVER_NAME: &str = "addons.mozilla.org";
const SHORT_ID: &str = "abcd1234";
const UUID: &str = "12345678-1234-1234-1234-123456789abc";

const BULK_PACKETS: usize = 20000;
const BULK_PAYLOAD: usize = 1200;
/// Bulk rounds: the initial blast plus this many retries of whatever the
/// echoes lost on the way (loopback UDP drops datagrams under burst even
/// when every stage is healthy).
const BULK_RETRIES: usize = 3;
/// Sliding in-flight window for the bulk run: caps datagrams sent but not
/// yet echoed so the send rate self-throttles to roughly the chain's pace
/// instead of overflowing kernel socket buffers with one burst. The exact
/// value is not critical; loss is reported either way.
const BULK_INFLIGHT: usize = 256;
const LATENCY_SAMPLES: usize = 2000;
const LATENCY_PAYLOAD: usize = 64;
/// Warm-up ping count (and payload size); primes the association, the
/// server session tables, and the 1200-byte MTU path before timing.
const WARMUP_PINGS: usize = 8;
const WARMUP_PAYLOAD: usize = 1200;
/// Warm-up sequence base, kept far from the bulk sequence space for
/// readable logs only; sequence numbers are matched per ping-pong call.
const WARMUP_SEQ_BASE: u64 = 1 << 40;

/// Round-trip budget for a single datagram, per attempt.
const DATAGRAM_TIMEOUT: Duration = Duration::from_secs(20);
/// Send attempts per ping-pong datagram before it counts as lost.
const SEND_ATTEMPTS: usize = 3;
/// Bulk receive phase, per round: stop when no echo arrives within this
/// window. Dropped datagrams never arrive, so waiting longer would only
/// hang; the healthy chain delivers within milliseconds.
const RECEIVE_IDLE: Duration = Duration::from_secs(5);

fn temp_config(name: &str, content: String) -> String {
    common::config::temp_config("udp-perf", name, &content)
}

fn echo_addr() -> SocketAddr {
    loopback_addr(ECHO_PORT)
}

fn reality_addr() -> SocketAddr {
    loopback_addr(REALITY_PORT)
}

fn target_addr() -> SocketAddr {
    loopback_addr(TARGET_TLS_PORT)
}

fn socks_addr() -> SocketAddr {
    loopback_addr(SOCKS_PORT)
}

/// XUN REALITY server config; the same shape is accepted by XUN
/// and xray-core (see udp_interop.rs).
fn reality_server_config(target: SocketAddr) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [common::inbound::reality_inbound(
            REALITY_PORT,
            &target.to_string(),
            UUID,
            SERVER_NAME,
            PRIVATE_KEY,
            SHORT_ID,
            None,
        )],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {
                "finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]
            }
        }]
    })
    .to_string()
}

/// xray-core REALITY server config, the perf_baseline.rs shape (its
/// `xray_core_config`): the target must point at a live TLS endpoint.
fn xray_core_reality_config() -> String {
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
                        "target": target_addr().to_string(),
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

/// Plain-TLS vless inbound for xray-core's REALITY target (the target
/// must be a live TLS endpoint).
fn xray_core_tls_target_config() -> String {
    let pem = cert::xray_core_tls_cert(SERVER_NAME);
    cert::camo_tls_target_config(&pem, TARGET_TLS_PORT, UUID)
}

/// XUN client: SOCKS5 inbound (UDP enabled) with a VLESS+REALITY
/// outbound upstream. Identical content for both server arms, so the
/// measured delta isolates the server.
fn xray_rs_socks_config() -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": SOCKS_PORT,
                "protocol": "socks",
                "settings": {"udp": true},
                "tag": "socks-in"
            }
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": reality_addr().ip().to_string(),
                            "port": reality_addr().port(),
                            "users": [{"id": UUID, "encryption": "none"}]
                        }
                    ]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverNames": [SERVER_NAME],
                        "publicKey": PUBLIC_KEY,
                        "shortIds": [SHORT_ID],
                        "fingerprint": "firefox"
                    }
                },
                "tag": "vless-reality-out"
            }
        ]
    })
    .to_string()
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

    /// Spawn the server process(es) for this backend. The xray-core
    /// backend runs two processes: a plain-TLS vless endpoint as the
    /// REALITY fallback target, and the REALITY server under test.
    /// xray-core contacts the target with a TLS handshake during REALITY
    /// processing, so the target must be a functional TLS endpoint; the
    /// full reasoning (why an echo, a remote site, or an in-process TLS
    /// inbound does not work) is recorded on perf_baseline.rs
    /// `Backend::spawn_server`. The target is off the measured data path
    /// (VLESS UDP datagrams go to the destination the client requests,
    /// the echo server), so it does not skew the comparison. The XUN
    /// server never dials its target for authenticated clients (see
    /// udp_interop.rs), so its target only needs to be a well-formed
    /// address.
    fn spawn_server(self) -> Vec<ProcessGuard> {
        match self {
            Backend::XrayRs => vec![spawn_xray_rs(&temp_config(
                "xun-server",
                reality_server_config(echo_addr()),
            ))],
            Backend::XrayCore => {
                let target = spawn_xray_core(&temp_config(
                    "xray-core-target",
                    xray_core_tls_target_config(),
                ));
                wait_listening(target_addr(), "xray-core TLS target");
                let reality = spawn_xray_core(&temp_config(
                    "xray-core-reality",
                    xray_core_reality_config(),
                ));
                vec![target, reality]
            }
        }
    }
}

/// Payload of `len` bytes whose first 8 bytes carry a u64 BE sequence
/// number; the echo returns it untouched, which lets the receiver match
/// echoes to sends and count distinct arrivals.
fn seq_payload(seq: u64, len: usize) -> Vec<u8> {
    let mut payload = vec![0u8; len];
    payload[..8].copy_from_slice(&seq.to_be_bytes());
    payload
}

/// Parse the sequence number from an echoed payload (None if malformed).
fn payload_seq(payload: &[u8]) -> Option<u64> {
    if payload.len() >= 8 {
        Some(u64::from_be_bytes(payload[..8].try_into().unwrap()))
    } else {
        None
    }
}

struct BulkResult {
    /// All sendto() calls across rounds (the initial blast plus retries).
    sent: usize,
    /// All echoes received across rounds (duplicates included).
    received: usize,
    /// Distinct sequences that made it back.
    delivered: usize,
    /// Active delivery time: per round, from first send to last arrival,
    /// summed. The proof-of-quiet tails are excluded so a lossy tail
    /// does not deflate the rate.
    elapsed: Duration,
}

impl BulkResult {
    /// Echoed datagrams per second (round trips completed).
    fn pps(&self) -> f64 {
        self.received as f64 / self.elapsed.as_secs_f64()
    }

    /// Effective throughput counted over payload bytes only, both
    /// directions combined.
    fn gbps(&self) -> f64 {
        (self.sent + self.received) as f64 * BULK_PAYLOAD as f64 * 8.0
            / self.elapsed.as_secs_f64()
            / 1e9
    }

    /// Original datagrams that never showed up, retries included.
    fn loss_pct(&self) -> f64 {
        (BULK_PACKETS - self.delivered.min(BULK_PACKETS)) as f64 / BULK_PACKETS as f64 * 100.0
    }
}

struct RttResult {
    avg_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    max_ms: f64,
    lost: usize,
}

fn percentile(samples: &mut [Duration], p: f64) -> Duration {
    samples.sort();
    let idx = ((samples.len() as f64 - 1.0) * p).round() as usize;
    samples[idx]
}

/// One strict ping-pong: send a single datagram, await the echo carrying
/// its sequence number, and return the RTT. Resends up to SEND_ATTEMPTS
/// times; None means the echo never came back (counted as loss, never a
/// hang). Stale echoes from a previous resend are discarded.
async fn ping_pong(
    udp: &UdpSocket,
    relay_addr: SocketAddr,
    dst: SocketAddr,
    seq: u64,
    payload_len: usize,
) -> Option<Duration> {
    let frame = socks::udp_frame_ipv4(dst, &seq_payload(seq, payload_len));
    let mut buf = vec![0u8; 65535];
    for _ in 0..SEND_ATTEMPTS {
        let t0 = Instant::now();
        udp.send_to(&frame, relay_addr)
            .await
            .expect("send datagram");
        loop {
            match timeout(DATAGRAM_TIMEOUT, udp.recv_from(&mut buf)).await {
                Ok(Ok((n, _from))) => {
                    if n >= 18 && payload_seq(&buf[10..n]) == Some(seq) {
                        return Some(t0.elapsed());
                    }
                    // Stale or foreign datagram: keep waiting.
                }
                Ok(Err(_)) => break, // socket error: retry with a fresh send
                Err(_) => break,     // attempt budget elapsed: resend
            }
        }
    }
    None
}

/// Bulk throughput: blast BULK_PACKETS datagrams through the chain under
/// a BULK_INFLIGHT sliding window, re-blasting whatever went missing for
/// up to BULK_RETRIES rounds.
async fn run_bulk(udp: &Arc<UdpSocket>, relay_addr: SocketAddr, dst: SocketAddr) -> BulkResult {
    // Sequence numbers 0..N travel inside the payload and come back with
    // the echo, so arrivals can be matched to sends exactly.
    let mut pending: HashSet<u64> = (0..BULK_PACKETS as u64).collect();
    let mut sent_total = 0usize;
    let mut received_total = 0usize;
    let mut active = Duration::ZERO;

    for _ in 0..=BULK_RETRIES {
        if pending.is_empty() {
            break;
        }
        let (sent, received, round_active) = blast_round(udp, relay_addr, dst, &mut pending).await;
        sent_total += sent;
        received_total += received;
        active += round_active;
    }

    BulkResult {
        sent: sent_total,
        received: received_total,
        delivered: BULK_PACKETS - pending.len(),
        elapsed: active,
    }
}

/// One blast round: send every still-missing sequence under the sliding
/// window while concurrently receiving echoes, and stop when the whole
/// round arrived or the link went quiet for RECEIVE_IDLE. Removes
/// delivered sequences from `pending`; returns (sends, echoes received,
/// active delivery time).
async fn blast_round(
    udp: &Arc<UdpSocket>,
    relay_addr: SocketAddr,
    dst: SocketAddr,
    pending: &mut HashSet<u64>,
) -> (usize, usize, Duration) {
    let batch: Vec<u64> = pending.iter().copied().collect();
    let mut undelivered = batch.len();

    let window = Arc::new(tokio::sync::Semaphore::new(BULK_INFLIGHT.min(batch.len())));
    let sent_count = Arc::new(AtomicUsize::new(0));

    // Sender: each datagram consumes one window slot; the slot is
    // returned by the receiver when the echo comes back. mem::forget
    // keeps the permit alive past this task's stack frame.
    let sender = {
        let window = window.clone();
        let sent_count = sent_count.clone();
        let udp = udp.clone();
        tokio::spawn(async move {
            for seq in batch {
                let permit = window.acquire().await.expect("window open");
                std::mem::forget(permit);
                let frame = socks::udp_frame_ipv4(dst, &seq_payload(seq, BULK_PAYLOAD));
                udp.send_to(&frame, relay_addr).await.expect("bulk send");
                sent_count.fetch_add(1, Ordering::Relaxed);
            }
        })
    };

    // Receiver: drain echoes until every datagram of the round arrived,
    // or the link goes quiet for RECEIVE_IDLE (drops never arrive).
    let mut received = 0usize; // includes duplicates from earlier rounds
    let mut last_arrival: Option<Instant> = None;
    let t0 = Instant::now();
    let mut buf = vec![0u8; 65535];
    while undelivered > 0 {
        match timeout(RECEIVE_IDLE, udp.recv_from(&mut buf)).await {
            Ok(Ok((n, _from))) => {
                received += 1;
                window.add_permits(1);
                if n >= 18
                    && let Some(seq) = payload_seq(&buf[10..n])
                    && pending.remove(&seq)
                {
                    undelivered -= 1;
                    last_arrival = Some(Instant::now());
                }
            }
            Ok(Err(e)) => {
                println!("bulk receive error, stopping early: {e}");
                break;
            }
            Err(_) => break, // no progress within RECEIVE_IDLE
        }
    }
    let active = last_arrival.map(|t| t - t0).unwrap_or(Duration::ZERO);

    // The sender only ever blocks on the window, and the receiver returns
    // a slot per received echo: once everything arrived the sender is
    // finished, otherwise it is parked on slots that will never come —
    // stop it so the test cannot hang on lost datagrams.
    if undelivered == 0 {
        sender.await.expect("bulk sender task");
    } else {
        sender.abort();
    }

    (sent_count.load(Ordering::Relaxed), received, active)
}

/// Per-packet latency: LATENCY_SAMPLES strictly sequential ping-pong
/// datagrams, so each RTT sample covers an idle chain.
async fn run_latency(udp: &UdpSocket, relay_addr: SocketAddr, dst: SocketAddr) -> RttResult {
    let mut samples = Vec::with_capacity(LATENCY_SAMPLES);
    let mut lost = 0usize;
    for seq in 0..LATENCY_SAMPLES as u64 {
        match ping_pong(udp, relay_addr, dst, seq, LATENCY_PAYLOAD).await {
            Some(rtt) => samples.push(rtt),
            None => lost += 1,
        }
    }
    if samples.is_empty() {
        return RttResult {
            avg_ms: 0.0,
            p50_ms: 0.0,
            p95_ms: 0.0,
            max_ms: 0.0,
            lost,
        };
    }
    let avg = samples.iter().sum::<Duration>() / samples.len() as u32;
    RttResult {
        avg_ms: avg.as_secs_f64() * 1e3,
        p50_ms: percentile(&mut samples, 0.50).as_secs_f64() * 1e3,
        p95_ms: percentile(&mut samples, 0.95).as_secs_f64() * 1e3,
        max_ms: percentile(&mut samples, 1.00).as_secs_f64() * 1e3,
        lost,
    }
}

struct ArmResults {
    bulk: BulkResult,
    rtt: RttResult,
}

/// Bring up one full chain (server arm + the shared XUN SOCKS client)
/// and run both scenarios against it.
async fn run_arm(backend: Backend) -> ArmResults {
    let servers = backend.spawn_server();
    wait_listening(reality_addr(), backend.label());

    // XUN client: SOCKS5 + REALITY outbound, identical for both arms.
    let client = spawn_xray_rs(&temp_config("xun-client", xray_rs_socks_config()));
    wait_listening(socks_addr(), "XUN SOCKS5");

    let (control, relay_addr) = socks::udp_associate(socks_addr()).await;
    let udp = Arc::new(
        UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind client udp"),
    );

    // Warm the association (client + server session setup) so the timed
    // scenarios start with the data path hot.
    for i in 0..WARMUP_PINGS as u64 {
        ping_pong(
            &udp,
            relay_addr,
            echo_addr(),
            WARMUP_SEQ_BASE + i,
            WARMUP_PAYLOAD,
        )
        .await
        .expect("warmup ping lost");
    }

    let processes = [
        ("server", servers.last().expect("REALITY server").child.id()),
        ("client", client.child.id()),
        ("harness + echo", std::process::id()),
    ];
    let before = processes.map(|(_, pid)| schedule(pid));
    let bulk = run_bulk(&udp, relay_addr, echo_addr()).await;
    let after = processes.map(|(_, pid)| schedule(pid));
    println!(
        "\n=== {} bulk throughput ({} x {} B datagrams, in-flight window {}, up to {} retries) ===",
        backend.label(),
        BULK_PACKETS,
        BULK_PAYLOAD,
        BULK_INFLIGHT,
        BULK_RETRIES
    );
    println!(
        "delivered: {} of {} (sends {}, dups {}, loss {:.2}%)",
        bulk.delivered,
        BULK_PACKETS,
        bulk.sent,
        bulk.received - bulk.delivered,
        bulk.loss_pct()
    );
    for (((label, _), start), end) in processes.into_iter().zip(before).zip(after) {
        if bulk.delivered > 0
            && let Some((start, end)) = start.zip(end)
            && let Some(delta) = schedule_delta(&start, &end)
        {
            println!(
                "{label} per delivered datagram (including retries and quiet periods): cpu {:.3} us, runnable wait {:.3} us",
                delta.run_ns as f64 / bulk.delivered as f64 / 1e3,
                delta.wait_ns as f64 / bulk.delivered as f64 / 1e3,
            );
        }
    }
    println!("elapsed: {:.3} s", bulk.elapsed.as_secs_f64());
    println!("packets/sec: {:.0}", bulk.pps());
    println!("effective (payload up+down): {:.3} Gbps", bulk.gbps());

    let before = schedule(client.child.id());
    let rtt = run_latency(&udp, relay_addr, echo_addr()).await;
    let after = schedule(client.child.id());
    println!(
        "\n=== {} per-packet RTT ({} sequential ping-pong datagrams, {} B payload) ===",
        backend.label(),
        LATENCY_SAMPLES,
        LATENCY_PAYLOAD
    );
    println!("avg: {:>8.3} ms", rtt.avg_ms);
    println!("p50: {:>8.3} ms", rtt.p50_ms);
    println!("p95: {:>8.3} ms", rtt.p95_ms);
    println!("max: {:>8.3} ms", rtt.max_ms);
    println!("lost: {} of {}", rtt.lost, LATENCY_SAMPLES);
    if let Some((start, end)) = before.zip(after)
        && let Some(delta) = schedule_delta(&start, &end)
    {
        println!(
            "client per sequential ping (including retries): cpu {:.3} us, runnable wait {:.3} us",
            delta.run_ns as f64 / LATENCY_SAMPLES as f64 / 1e3,
            delta.wait_ns as f64 / LATENCY_SAMPLES as f64 / 1e3,
        );
    }

    drop(client);
    drop(control);
    drop(udp);
    drop(servers);
    ArmResults { bulk, rtt }
}

/// `XUN vs core` delta in percent, perf_baseline.rs sign convention
/// ((rs - core) / core). A zero baseline (e.g. a 0% loss column) prints
/// n/a instead of dividing by zero.
fn delta_pct(a: f64, b: f64) -> String {
    if b == 0.0 {
        "n/a".to_string()
    } else {
        format!("{:+.0}%", (a - b) / b * 100.0)
    }
}

fn print_comparison(rs: &ArmResults, core: &ArmResults) {
    println!(
        "\n=== UDP forwarding comparison: XUN vs xray-core (same client chain, same echo) ==="
    );
    println!(
        "{:<28}{:>12}{:>12}{:>14}",
        "metric", "XUN", "xray-core", "XUN vs core"
    );
    for (label, a, b, digits) in [
        ("bulk packets/sec", rs.bulk.pps(), core.bulk.pps(), 0),
        ("bulk Gbps (up+down)", rs.bulk.gbps(), core.bulk.gbps(), 3),
        ("bulk loss (%)", rs.bulk.loss_pct(), core.bulk.loss_pct(), 2),
        ("rtt avg (ms)", rs.rtt.avg_ms, core.rtt.avg_ms, 3),
        ("rtt p50 (ms)", rs.rtt.p50_ms, core.rtt.p50_ms, 3),
        ("rtt p95 (ms)", rs.rtt.p95_ms, core.rtt.p95_ms, 3),
        ("rtt max (ms)", rs.rtt.max_ms, core.rtt.max_ms, 3),
    ] {
        println!(
            "{:<28}{:>12.*}{:>12.*}{:>14}",
            label,
            digits,
            a,
            digits,
            b,
            delta_pct(a, b)
        );
    }
    println!();
    println!("report-only: metrics.md declares no acceptance lines for UDP forwarding");
    println!("note: shared container, loopback network; numbers are environment-specific");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual UDP forwarding performance; run with cargo test --release -p xray-bin --test udp_perf -- --ignored --nocapture --test-threads=1"]
async fn udp_perf() {
    println!("=== environment ===");
    println!("note: shared container, loopback network; numbers are environment-specific");

    // One echo server, shared by both arms.
    udp_echo(echo_addr()).await;

    let core_bin = xray_core_bin();
    let mut backends = vec![Backend::XrayRs];
    if core_bin.exists() {
        backends.push(Backend::XrayCore);
    } else {
        println!(
            "\nnote: xray-core binary not found at {} (override with XRAY_CORE_BIN);",
            core_bin.display()
        );
        println!("running the XUN arm only");
    }

    let mut results = Vec::with_capacity(backends.len());
    for (i, &backend) in backends.iter().enumerate() {
        if i > 0 {
            // Let the previous server's sockets drain before rebinding the port.
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        println!("\n########## backend: {} ##########", backend.label());
        results.push((backend, run_arm(backend).await));
    }

    if let [(_, rs), (_, core)] = results.as_slice() {
        print_comparison(rs, core);
    }
}
