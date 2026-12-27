//! Integration tests: mux.cool interop with xray-core.
//!
//! Two directions plus the throughput acceptance check:
//!
//! 1. `xray_core_client_mux_through_xray_rs_server` — the official xray-core
//!    binary as a VLESS+REALITY client with `mux.enabled`, the XUN
//!    binary as the REALITY server. Concurrent SOCKS connections multiplex
//!    over one tunnel (command=3) and must round-trip independently.
//! 2. `xray_rs_client_mux_through_xray_core_server` — the reverse direction:
//!    XUN as the mux client, xray-core as the REALITY server (its
//!    inbound always attaches a mux server worker).
//! 3. `mux_50_streams_parity_with_xray_core` (ignored, run manually)
//!    — Throughput acceptance: same-round 4-arm comparison
//!    (rs/core client × mux on/off); the assertion is XUN mux throughput
//!    ≥ 90% of the all-xray-core mux stack. The original ≤15%-loss budget vs
//!    independent tunnels proved unattainable for the reference
//!    implementation itself (all-xray-core loses ~56%, same as XUN), so
//!    the independent-tunnel arms are diagnostics only.
//!
//! Requires the xray-core binary at `xray-core-bin/xray` (project root,
//! gitignored; overridable via `XRAY_CORE_BIN`).
//! Run: `cargo test --release -p xray-bin --test mux_interop -- --ignored --nocapture`
//! (tests 1–2 also run in a plain `cargo test` when the binary is present).
//! The throughput arms measure CPU-bound rates, so run them serially
//! (`--test-threads=1`): two of them in parallel distort each other's
//! measurement.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;

mod common;
use common::cert::{camo_tls_target_config, xray_core_tls_cert};
use common::guard::ProcessGuard;
use common::net::{spawn_tcp_echo_thread, wait_listening};
use common::proc::snapshot;
use common::socks::{connect_async, round_trip_burst, stream_volume};
use common::spawn_logged::spawn_tagged;
use common::spawn_xray::spawn_xray_rs;
use common::xray_core_bin_str::xray_core_bin_str;

// Ports are unique per test file: cargo runs test binaries in parallel, so
// a reused port makes one side fail to bind (or talk to the wrong server).
const CORE2RS_ECHO_PORT: u16 = 19182;
const CORE2RS_REALITY_PORT: u16 = 19446;
const CORE2RS_SOCKS_PORT: u16 = 19811;

const RS2CORE_ECHO_PORT: u16 = 19183;
const RS2CORE_REALITY_PORT: u16 = 19447;
const RS2CORE_SOCKS_PORT: u16 = 19812;
/// Camouflage TLS target for the rs→xray-core direction: xray-core's REALITY
/// server borrows its ServerHello/certificate flight from `dest`, so dest
/// must be a real TLS server (a plain echo target would make every handshake
/// fall back after a successful session-id auth).
const RS2CORE_TLS_PORT: u16 = 19218;

const PERF_ECHO_PORT: u16 = 19215;
const PERF_REALITY_PORT: u16 = 19457;
const PERF_SOCKS_PORT: u16 = 19813;
const PERF_TLS_PORT: u16 = 19216;

// Ports for the xray-core baseline arm. It runs in the same binary as the
// parity arm above and nextest runs the tests of one binary in parallel, so
// it needs its own ports: sharing them makes one side fail to bind.
const BASE_ECHO_PORT: u16 = 19212;
const BASE_REALITY_PORT: u16 = 19454;
const BASE_SOCKS_PORT: u16 = 19816;
const BASE_TLS_PORT: u16 = 19213;

// Ports for the rs↔rs loopback throughput variant (rs mux client ↔ rs mux
// server — both ends of the mux pipeline are the XUN implementation).
const RSLOOP_ECHO_PORT: u16 = 19217;
const RSLOOP_REALITY_PORT: u16 = 19458;
const RSLOOP_SOCKS_PORT: u16 = 19814;

// Ports for the manual reader-stall high-water probe.
const HIGH_WATER_ECHO_PORT: u16 = 19472;
const HIGH_WATER_REALITY_PORT: u16 = 19474;
const HIGH_WATER_SOCKS_PORT: u16 = 10875;

/// REALITY keypair shared by all configs (matches the other interop tests).
const PRIVATE_KEY: &str = "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE";
const PUBLIC_KEY: &str = "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4";
const SERVER_NAME: &str = "addons.mozilla.org";
const SHORT_ID: &str = "abcd1234";
const UUID: &str = "12345678-1234-1234-1234-123456789abc";

fn write_config(name: &str, content: &str) -> PathBuf {
    common::tmpfile::temp_file_path("mux-interop", name, content)
}

// Direction 1: xray-core client (mux) -> XUN server

fn core_client_mux_config(socks_port: u16, reality_port: u16, concurrency: i16) -> String {
    core_client_config(socks_port, reality_port, Some(concurrency))
}

/// xray-core VLESS+REALITY client; `mux = None` leaves every SOCKS connection
/// on its own tunnel (the independent-tunnels baseline arm).
fn core_client_config(socks_port: u16, reality_port: u16, mux: Option<i16>) -> String {
    let mux_block = match mux {
        Some(concurrency) => format!(
            r#"            "mux": {{
                "enabled": true,
                "concurrency": {concurrency}
            }},
"#
        ),
        None => String::new(),
    };
    format!(
        r#"{{
    "log": {{"loglevel": "warning"}},
    "inbounds": [
        {{
            "listen": "127.0.0.1",
            "port": {socks_port},
            "protocol": "socks",
            "settings": {{"udp": false}},
            "tag": "socks-in"
        }}
    ],
    "outbounds": [
        {{
            "protocol": "vless",
            "settings": {{
                "vnext": [
                    {{
                        "address": "127.0.0.1",
                        "port": {reality_port},
                        "users": [
                            {{"id": "{uuid}", "encryption": "none", "flow": ""}}
                        ]
                    }}
                ]
            }},
            "streamSettings": {{
                "network": "tcp",
                "security": "reality",
                "realitySettings": {{
                    "fingerprint": "chrome",
                    "serverName": "{server_name}",
                    "publicKey": "{public_key}",
                    "shortId": "{short_id}"
                }}
            }},
{mux_block}            "tag": "vless-reality-out"
        }}
    ]
}}"#,
        socks_port = socks_port,
        reality_port = reality_port,
        uuid = UUID,
        server_name = SERVER_NAME,
        public_key = PUBLIC_KEY,
        short_id = SHORT_ID,
    )
}

fn server_config(reality_port: u16, dest_addr: SocketAddr, max_time_diff: bool) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [common::inbound::reality_inbound(
            reality_port,
            &dest_addr.to_string(),
            UUID,
            SERVER_NAME,
            PRIVATE_KEY,
            SHORT_ID,
            max_time_diff.then_some(60000),
        )],
        "outbounds": [{"protocol": "freedom", "settings": {
            "finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]
        }}]
    })
    .to_string()
}

#[test]
fn xray_core_client_mux_through_xray_rs_server() {
    let echo_addr: SocketAddr = format!("127.0.0.1:{}", CORE2RS_ECHO_PORT).parse().unwrap();
    let reality_addr: SocketAddr = format!("127.0.0.1:{}", CORE2RS_REALITY_PORT)
        .parse()
        .unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", CORE2RS_SOCKS_PORT).parse().unwrap();

    spawn_tcp_echo_thread(echo_addr);

    let rs_config = write_config(
        "xun-mux-interop-server.json",
        &server_config(CORE2RS_REALITY_PORT, echo_addr, true),
    );
    let xray_rs = spawn_tagged(
        "mux-interop",
        "core2rs-server",
        env!("CARGO_BIN_EXE_xun"),
        &["-c", rs_config.to_str().unwrap(), "run"],
    );
    wait_listening(reality_addr, "XUN REALITY server");

    let core_config = write_config(
        "xray-core-mux-interop-client.json",
        &core_client_mux_config(CORE2RS_SOCKS_PORT, CORE2RS_REALITY_PORT, 8),
    );
    let xray_core = spawn_tagged(
        "mux-interop",
        "core2rs-client",
        &xray_core_bin_str(),
        &["run", "-c", core_config.to_str().unwrap()],
    );
    wait_listening(socks_addr, "xray-core SOCKS5 inbound");

    // Concurrent SOCKS connections share the mux tunnel (concurrency 8);
    // each must round-trip independently.
    let mut joins = Vec::new();
    for worker in 0..4 {
        joins.push(std::thread::spawn(move || {
            round_trip_burst(socks_addr, echo_addr, "mux session", 4);
            worker
        }));
    }
    for join in joins {
        join.join().expect("mux worker failed");
    }

    drop(xray_core);
    drop(xray_rs);
}

// Direction 2: XUN client (mux) -> xray-core server

/// rs→core direction client. Firefox preset (no GREASE) on purpose: the
/// randomized Chrome GREASE payload intermittently makes xray-core's Go
/// crypto/tls reject the ClientHello at readClientHello, an interop flake
/// unrelated to mux behavior.
fn rs_client_config(socks_port: u16, reality_port: u16, mux_concurrency: Option<i16>) -> String {
    let mux = match mux_concurrency {
        Some(c) => format!(
            r#",
            "mux": {{"enabled": true, "concurrency": {c}}}"#
        ),
        None => String::new(),
    };
    format!(
        r#"{{
    "log": {{"loglevel": "warning"}},
    "inbounds": [
        {{
            "listen": "127.0.0.1",
            "port": {socks_port},
            "protocol": "socks",
            "settings": {{"udp": false}},
            "tag": "socks-in"
        }}
    ],
    "outbounds": [
        {{
            "protocol": "vless",
            "settings": {{
                "vnext": [
                    {{
                        "address": "127.0.0.1",
                        "port": {reality_port},
                        "users": [
                            {{"id": "{uuid}", "encryption": "none", "flow": ""}}
                        ]
                    }}
                ]
            }},
            "streamSettings": {{
                "network": "tcp",
                "security": "reality",
                "realitySettings": {{
                    "fingerprint": "firefox",
                    "serverNames": ["{server_name}"],
                    "publicKey": "{public_key}",
                    "shortIds": ["{short_id}"]
                }}
            }}{mux},
            "tag": "vless-reality-out"
        }}
    ]
}}"#,
        socks_port = socks_port,
        reality_port = reality_port,
        uuid = UUID,
        server_name = SERVER_NAME,
        public_key = PUBLIC_KEY,
        short_id = SHORT_ID,
        mux = mux,
    )
}

fn core_server_config(reality_port: u16, tls_target_addr: SocketAddr) -> String {
    // xray-core attaches a mux worker to every VLESS inbound automatically
    // (no config needed); dest must be the camouflage TLS target so the
    // REALITY handshake can borrow a real ServerHello/certificate flight.
    server_config(reality_port, tls_target_addr, false)
}

#[test]
fn xray_rs_client_mux_through_xray_core_server() {
    let echo_addr: SocketAddr = format!("127.0.0.1:{}", RS2CORE_ECHO_PORT).parse().unwrap();
    let reality_addr: SocketAddr = format!("127.0.0.1:{}", RS2CORE_REALITY_PORT)
        .parse()
        .unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", RS2CORE_SOCKS_PORT).parse().unwrap();
    let tls_addr: SocketAddr = format!("127.0.0.1:{}", RS2CORE_TLS_PORT).parse().unwrap();

    spawn_tcp_echo_thread(echo_addr);

    // Camouflage TLS target: xray-core's REALITY handshake borrows its
    // ServerHello/certificate flight from dest, so dest must speak TLS.
    let tls_cert = xray_core_tls_cert(SERVER_NAME);
    let tls_target_config = write_config(
        "xray-core-mux-tls-target.json",
        &camo_tls_target_config(&tls_cert, RS2CORE_TLS_PORT, UUID),
    );
    let _tls_target = spawn_tagged(
        "mux-interop",
        "rs2core-tls-target",
        &xray_core_bin_str(),
        &["run", "-c", tls_target_config.to_str().unwrap()],
    );
    wait_listening(tls_addr, "camouflage TLS target");

    let core_config = write_config(
        "xray-core-mux-interop-server.json",
        &core_server_config(RS2CORE_REALITY_PORT, tls_addr),
    );
    let xray_core = spawn_tagged(
        "mux-interop",
        "rs2core-server",
        &xray_core_bin_str(),
        &["run", "-c", core_config.to_str().unwrap()],
    );
    wait_listening(reality_addr, "xray-core REALITY server");

    let rs_config = write_config(
        "xun-mux-interop-client.json",
        &rs_client_config(RS2CORE_SOCKS_PORT, RS2CORE_REALITY_PORT, Some(8)),
    );
    let xray_rs = spawn_tagged(
        "mux-interop",
        "rs2core-client",
        env!("CARGO_BIN_EXE_xun"),
        &["-c", rs_config.to_str().unwrap(), "run"],
    );
    wait_listening(socks_addr, "XUN SOCKS5 inbound");

    let mut joins = Vec::new();
    for worker in 0..4 {
        joins.push(std::thread::spawn(move || {
            round_trip_burst(socks_addr, echo_addr, "mux session", 4);
            worker
        }));
    }
    for join in joins {
        join.join().expect("mux worker failed");
    }

    drop(xray_rs);
    drop(xray_core);
}

fn echo_gbps(bytes_per_direction: usize, elapsed: Duration) -> f64 {
    bytes_per_direction as f64 * 2.0 * 8.0 / elapsed.as_secs_f64() / 1e9
}

#[test]
fn echo_throughput_counts_bits_in_both_directions() {
    assert_eq!(echo_gbps(62_500_000, Duration::from_secs(1)), 1.0);
}

/// Compare 50 mux streams to the all-xray-core stack in the same round.
/// Independent tunnels are diagnostic only.
#[test]
#[ignore]
fn mux_50_streams_parity_with_xray_core() {
    const STREAMS: usize = 50;
    const BYTES_PER_STREAM: usize = 2 * 1024 * 1024;
    const ROUNDS: usize = 3;

    let echo_addr: SocketAddr = format!("127.0.0.1:{}", PERF_ECHO_PORT).parse().unwrap();
    let reality_addr: SocketAddr = format!("127.0.0.1:{}", PERF_REALITY_PORT).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", PERF_SOCKS_PORT).parse().unwrap();
    let tls_addr: SocketAddr = format!("127.0.0.1:{}", PERF_TLS_PORT).parse().unwrap();

    spawn_tcp_echo_thread(echo_addr);

    let tls_cert = xray_core_tls_cert(SERVER_NAME);
    let tls_target_config = write_config(
        "xray-core-mux-perf-tls-target.json",
        &camo_tls_target_config(&tls_cert, PERF_TLS_PORT, UUID),
    );
    let _tls_target = spawn_tagged(
        "mux-interop",
        "perf-tls-target",
        &xray_core_bin_str(),
        &["run", "-c", tls_target_config.to_str().unwrap()],
    );
    wait_listening(tls_addr, "camouflage TLS target");

    let core_config = write_config(
        "xray-core-mux-perf-server.json",
        &core_server_config(PERF_REALITY_PORT, tls_addr),
    );
    let _xray_core_server = spawn_tagged(
        "mux-interop",
        "perf-server",
        &xray_core_bin_str(),
        &["run", "-c", core_config.to_str().unwrap()],
    );
    wait_listening(reality_addr, "xray-core REALITY server");

    // One 50-stream volume measurement against a freshly spawned client
    // (xray-core or XUN, mux on/off), all on the same server and port
    // set so the four arms share one round.
    let run_arm = |core_client: bool, mux: Option<i16>, tag: &str| -> Vec<Duration> {
        let (bin, args): (String, Vec<String>) = if core_client {
            let cfg = write_config(
                &format!("xray-core-mux-perf-client-{tag}.json"),
                &core_client_config(PERF_SOCKS_PORT, PERF_REALITY_PORT, mux),
            );
            (
                xray_core_bin_str(),
                vec![
                    "run".to_string(),
                    "-c".to_string(),
                    cfg.to_str().unwrap().to_string(),
                ],
            )
        } else {
            let cfg = write_config(
                &format!("xun-mux-perf-client-{tag}.json"),
                &rs_client_config(PERF_SOCKS_PORT, PERF_REALITY_PORT, mux),
            );
            (
                env!("CARGO_BIN_EXE_xun").to_string(),
                vec![
                    "-c".to_string(),
                    cfg.to_str().unwrap().to_string(),
                    "run".to_string(),
                ],
            )
        };
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let client = spawn_tagged(
            "mux-interop",
            &format!("perf-client-{tag}"),
            &bin,
            &arg_refs,
        );
        wait_listening(socks_addr, "volume client SOCKS5 inbound");

        // Warm-up: one volume round-trip warms the REALITY handshake and
        // crypto paths before the clock starts.
        stream_volume(socks_addr, echo_addr, 64 * 1024);

        let mut samples = Vec::new();
        for _ in 0..ROUNDS {
            let started = Instant::now();
            let mut joins = Vec::new();
            for _ in 0..STREAMS {
                joins.push(std::thread::spawn(move || {
                    stream_volume(socks_addr, echo_addr, BYTES_PER_STREAM);
                }));
            }
            for join in joins {
                join.join().expect("volume worker failed");
            }
            samples.push(started.elapsed());
        }
        drop(client);
        samples
    };

    // Asserted arms first (closest conditions), diagnostics after.
    let rs_mux_samples = run_arm(false, Some(64), "rs-mux");
    let core_mux_samples = run_arm(true, Some(64), "core-mux");
    let rs_indep_samples = run_arm(false, None, "rs-indep");
    let core_indep_samples = run_arm(true, None, "core-indep");

    let median = |mut samples: Vec<Duration>| {
        samples.sort();
        samples[samples.len() / 2]
    };
    let gbps =
        |samples: &Vec<Duration>| echo_gbps(STREAMS * BYTES_PER_STREAM, median(samples.clone()));

    let rs_mux_gbps = gbps(&rs_mux_samples);
    let core_mux_gbps = gbps(&core_mux_samples);
    let rs_indep_gbps = gbps(&rs_indep_samples);
    let core_indep_gbps = gbps(&core_indep_samples);

    println!(
        "50 streams x 2 MiB x {ROUNDS} rounds (median, all-xray-core server): \
         rs mux {:.3} Gbps {:?} | core mux {:.3} Gbps {:?} | \
         rs independent {:.3} Gbps {:?} | core independent {:.3} Gbps {:?}",
        rs_mux_gbps,
        rs_mux_samples,
        core_mux_gbps,
        core_mux_samples,
        rs_indep_gbps,
        rs_indep_samples,
        core_indep_gbps,
        core_indep_samples,
    );
    println!(
        "mux-vs-independent loss: XUN {:.1}% | xray-core {:.1}%",
        (1.0 - rs_mux_gbps / rs_indep_gbps) * 100.0,
        (1.0 - core_mux_gbps / core_indep_gbps) * 100.0,
    );

    assert!(
        rs_mux_gbps >= 0.90 * core_mux_gbps,
        "XUN mux throughput {:.3} Gbps is below 90% of the all-xray-core \
         mux stack ({:.3} Gbps) in the same round",
        rs_mux_gbps,
        core_mux_gbps
    );
}

/// Diagnostic baseline (no assertion): the same 50-stream volume through the
/// all-xray-core stack (xray-core mux client → xray-core mux server), plus —
/// in the same round, same client process pattern — the mux-disabled arm
/// (50 independent REALITY tunnels). Prints xray-core's OWN mux-vs-
/// independent loss ratio, the fairness reference for the throughput budget:
/// if xray-core loses about as much, single-tunnel cost is inherent to the
/// scenario, not a XUN implementation gap.
#[test]
#[ignore]
fn xray_core_mux_stack_baseline_50_streams() {
    const STREAMS: usize = 50;
    const BYTES_PER_STREAM: usize = 2 * 1024 * 1024;
    const ROUNDS: usize = 3;

    let echo_addr: SocketAddr = format!("127.0.0.1:{}", BASE_ECHO_PORT).parse().unwrap();
    let reality_addr: SocketAddr = format!("127.0.0.1:{}", BASE_REALITY_PORT).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", BASE_SOCKS_PORT).parse().unwrap();
    let tls_addr: SocketAddr = format!("127.0.0.1:{}", BASE_TLS_PORT).parse().unwrap();

    spawn_tcp_echo_thread(echo_addr);

    let tls_cert = xray_core_tls_cert(SERVER_NAME);
    let tls_target_config = write_config(
        "xray-core-mux-baseline-tls-target.json",
        &camo_tls_target_config(&tls_cert, BASE_TLS_PORT, UUID),
    );
    let _tls_target = spawn_tagged(
        "mux-interop",
        "baseline-tls-target",
        &xray_core_bin_str(),
        &["run", "-c", tls_target_config.to_str().unwrap()],
    );
    wait_listening(tls_addr, "camouflage TLS target");

    let core_server = write_config(
        "xray-core-mux-baseline-server.json",
        &core_server_config(BASE_REALITY_PORT, tls_addr),
    );
    let _xray_core_server = spawn_tagged(
        "mux-interop",
        "baseline-server",
        &xray_core_bin_str(),
        &["run", "-c", core_server.to_str().unwrap()],
    );
    wait_listening(reality_addr, "xray-core REALITY server");

    let run_mode = |mux: Option<i16>, tag: &str| {
        let core_client = write_config(
            &format!("xray-core-mux-baseline-client-{tag}.json"),
            &core_client_config(BASE_SOCKS_PORT, BASE_REALITY_PORT, mux),
        );
        let xray_core = spawn_tagged(
            "mux-interop",
            &format!("baseline-client-{tag}"),
            &xray_core_bin_str(),
            &["run", "-c", core_client.to_str().unwrap()],
        );
        wait_listening(socks_addr, "xray-core SOCKS5 inbound");

        stream_volume(socks_addr, echo_addr, 64 * 1024);

        let mut samples = Vec::new();
        for _ in 0..ROUNDS {
            let started = Instant::now();
            let mut joins = Vec::new();
            for _ in 0..STREAMS {
                joins.push(std::thread::spawn(move || {
                    stream_volume(socks_addr, echo_addr, BYTES_PER_STREAM);
                }));
            }
            for join in joins {
                join.join().expect("volume worker failed");
            }
            samples.push(started.elapsed());
        }
        drop(xray_core);
        samples
    };

    let mux_samples = run_mode(Some(64), "on");
    let indep_samples = run_mode(None, "off");

    let median = |mut samples: Vec<Duration>| {
        samples.sort();
        samples[samples.len() / 2]
    };
    let mux_elapsed = median(mux_samples.clone());
    let indep_elapsed = median(indep_samples.clone());

    // Payload counts twice (uplink + echoed downlink).
    let mux_gbps = echo_gbps(STREAMS * BYTES_PER_STREAM, mux_elapsed);
    let indep_gbps = echo_gbps(STREAMS * BYTES_PER_STREAM, indep_elapsed);
    let loss = 1.0 - mux_gbps / indep_gbps;

    println!(
        "all-xray-core 50 streams x 2 MiB x {ROUNDS} rounds (median): mux(one tunnel) {:.3} Gbps {:?}, \
         independent tunnels {:.3} Gbps {:?}, xray-core's own mux throughput loss {:.1}%",
        mux_gbps,
        mux_elapsed,
        indep_gbps,
        indep_elapsed,
        loss * 100.0
    );
    println!("raw mux samples: {:?}", mux_samples);
    println!("raw independent samples: {:?}", indep_samples);
}

/// rs↔rs loopback diagnostic variant: both ends of the mux pipeline are the
/// XUN implementation, isolating the XUN mux cost from xray-core's
/// mux server (a single demux goroutine feeding an unbounded pipe — see the
/// diagnostic baseline above). The mux-vs-independent loss is a shape
/// property of the per-stream synchronized-echo closed ring, not an
/// implementation inefficiency (xray-core itself loses ~56% under the same
/// shape); the acceptance gate is `mux_50_streams_parity_with_xray_core`
/// (docs/metrics.md). This test prints the loss as a diagnostic and asserts
/// only a catastrophe floor.
#[test]
#[ignore]
fn rs_mux_loopback_50_streams() {
    const STREAMS: usize = 50;
    const BYTES_PER_STREAM: usize = 2 * 1024 * 1024;
    const ROUNDS: usize = 3;

    let echo_addr: SocketAddr = format!("127.0.0.1:{}", RSLOOP_ECHO_PORT).parse().unwrap();
    let reality_addr: SocketAddr = format!("127.0.0.1:{}", RSLOOP_REALITY_PORT)
        .parse()
        .unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", RSLOOP_SOCKS_PORT).parse().unwrap();

    spawn_tcp_echo_thread(echo_addr);

    // The rs REALITY server mints its own temporary certificate, so a plain
    // echo dest is sufficient here (no camouflage TLS target needed).
    let server = write_config(
        "xun-mux-loopback-server.json",
        &server_config(RSLOOP_REALITY_PORT, echo_addr, true),
    );
    let _xray_rs_server = spawn_tagged(
        "mux-interop",
        "loopback-server",
        env!("CARGO_BIN_EXE_xun"),
        &["-c", server.to_str().unwrap(), "run"],
    );
    wait_listening(reality_addr, "XUN REALITY server");

    let run_mode = |mux: Option<i16>, tag: &str| {
        let rs_config = write_config(
            &format!("xun-mux-loopback-client-{tag}.json"),
            &rs_client_config(RSLOOP_SOCKS_PORT, RSLOOP_REALITY_PORT, mux),
        );
        let xray_rs = spawn_tagged(
            "mux-interop",
            &format!("loopback-client-{tag}"),
            env!("CARGO_BIN_EXE_xun"),
            &["-c", rs_config.to_str().unwrap(), "run"],
        );
        wait_listening(socks_addr, "XUN SOCKS5 inbound");

        // Warm-up: one volume round-trip warms the REALITY handshake and
        // crypto paths before the clock starts.
        stream_volume(socks_addr, echo_addr, 64 * 1024);

        let mut samples = Vec::new();
        for _ in 0..ROUNDS {
            let started = Instant::now();
            let mut joins = Vec::new();
            for _ in 0..STREAMS {
                joins.push(std::thread::spawn(move || {
                    stream_volume(socks_addr, echo_addr, BYTES_PER_STREAM);
                }));
            }
            for join in joins {
                join.join().expect("volume worker failed");
            }
            samples.push(started.elapsed());
        }
        drop(xray_rs);
        samples
    };

    let mux_samples = run_mode(Some(64), "on");
    let indep_samples = run_mode(None, "off");

    let median = |mut samples: Vec<Duration>| {
        samples.sort();
        samples[samples.len() / 2]
    };
    let mux_elapsed = median(mux_samples.clone());
    let indep_elapsed = median(indep_samples.clone());

    // Payload counts twice (uplink + echoed downlink).
    let mux_gbps = echo_gbps(STREAMS * BYTES_PER_STREAM, mux_elapsed);
    let indep_gbps = echo_gbps(STREAMS * BYTES_PER_STREAM, indep_elapsed);
    let loss = 1.0 - mux_gbps / indep_gbps;

    println!(
        "rs↔rs 50 streams x 2 MiB x {ROUNDS} rounds (median): mux(one tunnel) {:.3} Gbps {:?}, \
         independent tunnels {:.3} Gbps {:?}, throughput loss {:.1}%",
        mux_gbps,
        mux_elapsed,
        indep_gbps,
        indep_elapsed,
        loss * 100.0
    );
    println!("raw mux samples: {:?}", mux_samples);
    println!("raw independent samples: {:?}", indep_samples);

    // Floor sits at ~30% of the independent rate: the historical median
    // loss is 46–55% with ±10% single-run noise, so only a catastrophic
    // regression (deadlock-level serialization, mis-sized buffers) trips it.
    assert!(
        loss <= 0.70,
        "rs↔rs mux throughput loss {:.1}% exceeds the 70% catastrophe floor (mux {:.3} Gbps vs independent {:.3} Gbps)",
        loss * 100.0,
        mux_gbps,
        indep_gbps
    );
}

impl ProcessGuard {
    fn id(&self) -> u32 {
        self.child.id()
    }
}

/// Mux uplink high-water under a reader stall: `SESSIONS` reader processes
/// stop reading after `READ_KEEP` bytes while the upstream keeps echoing, so
/// each session's uplink queue fills to its static bound and the server
/// holds it for the whole window. `concurrency: 1` gives every session its
/// own tunnel, so the per-tunnel bound is observed rather than shared.
///
/// The gate is the server's RSS growth against the derived per-session
/// budget (a 1 MiB tunnel uplink queue plus a 1 MiB session queue plus two
/// 32 KiB relay buffers, 25% slack and a fixed arena allowance). A queue
/// bound above 1 MiB would hold up to `PUSH_BYTES` per session and cross
/// the bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual mux high-water: Linux; cargo test --release -p xray-bin --test mux_interop mux_uplink_high_water_under_reader_stall -- --ignored --nocapture --test-threads=1"]
async fn mux_uplink_high_water_under_reader_stall() {
    const SESSIONS: usize = 64;
    const PUSH_BYTES: usize = 8 * 1024 * 1024;
    const READ_KEEP: usize = 64 * 1024;
    const SETTLE: Duration = Duration::from_secs(5);
    const RELEASE_WAIT: Duration = Duration::from_secs(15);
    const UPLINK_KIB_PER_SESSION: u64 = 1_024;
    const SESSION_QUEUE_KIB_PER_SESSION: u64 = 1_024;
    const RELAY_KIB_PER_SESSION: u64 = 64;
    const BOUND_FACTOR: f64 = 1.25;
    const SLACK_KIB: u64 = 4 * 1024;
    const FD_RELEASE_TOLERANCE: u64 = 200;

    let echo_addr: SocketAddr = format!("127.0.0.1:{HIGH_WATER_ECHO_PORT}").parse().unwrap();
    let reality_addr: SocketAddr = format!("127.0.0.1:{HIGH_WATER_REALITY_PORT}")
        .parse()
        .unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{HIGH_WATER_SOCKS_PORT}")
        .parse()
        .unwrap();

    spawn_tcp_echo_thread(echo_addr);

    let server_config_path = write_config(
        "xun-mux-high-water-server.json",
        &server_config(HIGH_WATER_REALITY_PORT, echo_addr, true),
    );
    let server = spawn_xray_rs(server_config_path.to_str().unwrap());
    wait_listening(reality_addr, "XUN REALITY server (high water)");
    let pid = server.id();
    let base = snapshot(pid);

    let client_config_path = write_config(
        "xun-mux-high-water-client.json",
        &rs_client_config(HIGH_WATER_SOCKS_PORT, HIGH_WATER_REALITY_PORT, Some(1)),
    );
    let client = spawn_xray_rs(client_config_path.to_str().unwrap());
    wait_listening(socks_addr, "XUN SOCKS5 inbound (high water)");

    println!("== mux_uplink_high_water_under_reader_stall ==");
    println!("base: {base}");

    let mut sessions: JoinSet<()> = JoinSet::new();
    for _ in 0..SESSIONS {
        let sock = connect_async(socks_addr, echo_addr)
            .await
            .expect("high-water SOCKS connect");
        sessions.spawn(async move {
            let (mut read_half, mut write_half) = tokio::io::split(sock);
            let push = async {
                let chunk = vec![0xA5u8; 8 * 1024];
                let mut sent = 0;
                while sent < PUSH_BYTES {
                    if write_half.write_all(&chunk).await.is_err() {
                        break;
                    }
                    sent += chunk.len();
                }
                std::future::pending::<()>().await;
            };
            let keep = async {
                let mut seen = vec![0u8; READ_KEEP];
                let _ = read_half.read_exact(&mut seen).await;
                std::future::pending::<()>().await;
            };
            tokio::join!(push, keep);
        });
    }
    println!("{SESSIONS} sessions pushing with readers stalled");

    tokio::time::sleep(SETTLE).await;
    let steady = snapshot(pid);
    let growth_kib = steady.rss_kib.saturating_sub(base.rss_kib);
    let per_session_kib = growth_kib / SESSIONS as u64;
    let bound_kib = (SESSIONS as f64
        * (UPLINK_KIB_PER_SESSION + SESSION_QUEUE_KIB_PER_SESSION + RELAY_KIB_PER_SESSION) as f64
        * BOUND_FACTOR) as u64
        + SLACK_KIB;
    println!("steady (queues full): {steady}");
    println!(
        "rss growth: {growth_kib} KiB ({per_session_kib} KiB/session), bound {bound_kib} KiB \
         ({} KiB/session x {SESSIONS})",
        UPLINK_KIB_PER_SESSION + SESSION_QUEUE_KIB_PER_SESSION + RELAY_KIB_PER_SESSION
    );
    assert!(
        growth_kib <= bound_kib,
        "mux uplink high-water {growth_kib} KiB exceeds the {bound_kib} KiB per-session bound"
    );

    drop(sessions);
    tokio::time::sleep(RELEASE_WAIT).await;
    let released = snapshot(pid);
    println!("released (+{RELEASE_WAIT:?}): {released}");
    assert!(
        released.fds <= base.fds + FD_RELEASE_TOLERANCE,
        "fds must fall back after release: base {}, released {}",
        base.fds,
        released.fds
    );
    assert!(
        released.rss_kib <= steady.rss_kib + 5 * 1024,
        "rss must not grow after release: steady {}, released {}",
        steady.rss_kib,
        released.rss_kib
    );
    drop(client);
    println!("== mux uplink high-water passed ==");
}
