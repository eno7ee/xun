//! Integration tests: XHTTP (splithttp) transport interop against the
//! pinned xray-core binary (docs/01a-protocol-details.md §10).
//!
//! Two planes, four directions:
//!
//! 1. `xray_core_client_xhttp_reality_through_xray_rs_server` — REALITY+xhttp,
//!    auto mode (stream-one over h2 for the core client without
//!    downloadSettings): the official xray-core binary as the client,
//!    XUN as the server.
//! 2. `xray_rs_client_xhttp_reality_through_xray_core_server` — reverse
//!    (without downloadSettings: both sides resolve auto to stream-one).
//! 3. `xray_core_client_xhttp_plain_through_xray_rs_server` — security=none,
//!    auto resolves to packet-up over h1.1: xray-core client, XUN server.
//! 4. `xray_rs_client_xhttp_plain_through_xray_core_server` — reverse.
//! 5. `xhttp_plain_wrong_path_answers_404_like_xray_core` — the hub's path
//!    admission: a raw h1 request off the configured path
//!    gets the same 404 from both implementations.
//! 6. `xhttp_stream_up_survives_idle_beyond_server_heartbeat` — the rs
//!    server's `scStreamUpServerSecs` heartbeat (01a §10.6): an idle
//!    stream-up session survives several heartbeat periods and still relays.
//! 7. `xhttp_throughput_10mib` (ignored, run manually) — 10 MiB loopback
//!    through the rs REALITY+xhttp stack with an all-xray-core control arm.
//! 8. `xray_rs_client_xhttp_reality_download_through_xray_core_server` —
//!    rs client with `downloadSettings` (REALITY+auto → stream-up): the
//!    download GET rides its own REALITY connection to the same server — the hub
//!    ties POST and GET together by session id, so a split deployment must
//!    land both connections on one hub.
//! 9. `xray_rs_client_xhttp_plain_download_through_xray_core_server` —
//!    plain packet-up with a security=none `downloadSettings` download connection.
//!
//! Ports avoid every other test file: echo 19240-19249 + 19261/19268/19275,
//! transports 19400-19417 + 19497/19499 (delay proxy 19410), REALITY TLS
//! targets 19486-19489 + 19498 + 19411/19413/19415/19416, SOCKS 19830-19838 +
//! 19843/19850/19865/19866.
//!
//! Requires the xray-core binary at `xray-core-bin/xray` (project root,
//! gitignored; overridable via `XRAY_CORE_BIN`).
//! Run: `cargo test -p xray-bin --test xhttp_interop` (throughput: add
//! `-- --ignored --nocapture`).
//!
//! Manual harnesses (10-13) need `-- --ignored --nocapture --test-threads=1`:
//! 10 delayed-window throughput, 11 steady-state throughput, 12 held-connection
//! memory, 13 per-session establishment latency.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

mod common;
use common::cert::spawn_xray_core_tls_target;
use common::guard::ProcessGuard;
use common::net::{spawn_tcp_echo_thread, wait_listening};
use common::socks::{round_trip_burst, stream_volume};
use common::spawn_logged::spawn_tagged;
use common::xray_core_bin::xray_core_bin;
use common::xray_core_bin_str::xray_core_bin_str;

// Direction 1: xray-core client (REALITY+xhttp) -> XUN server.
const C2RS_RE_ECHO_PORT: u16 = 19240;
const C2RS_RE_PORT: u16 = 19400;
const C2RS_RE_SOCKS_PORT: u16 = 19830;

// Direction 2: XUN client (REALITY+xhttp) -> xray-core server.
const RS2CORE_RE_ECHO_PORT: u16 = 19241;
const RS2CORE_RE_PORT: u16 = 19401;
const RS2CORE_RE_SOCKS_PORT: u16 = 19831;

// Direction 3: xray-core client (plain xhttp h1) -> XUN server.
const C2RS_PL_ECHO_PORT: u16 = 19242;
const C2RS_PL_PORT: u16 = 19402;
const C2RS_PL_SOCKS_PORT: u16 = 19832;

// Direction 4: XUN client (plain xhttp h1) -> xray-core server.
const RS2CORE_PL_ECHO_PORT: u16 = 19243;
const RS2CORE_PL_PORT: u16 = 19403;
const RS2CORE_PL_SOCKS_PORT: u16 = 19833;

// Negative-path servers (test 5).
const NEG_RS_PORT: u16 = 19404;
const NEG_CORE_PORT: u16 = 19405;

// Heartbeat (test 6): rs server with a 1s scStreamUpServerSecs window.
const HB_ECHO_PORT: u16 = 19244;
const HB_PORT: u16 = 19406;
const HB_SOCKS_PORT: u16 = 19834;

// Throughput (test 7): rs REALITY+xhttp stack and all-xray-core control.
const PERF_RS_ECHO_PORT: u16 = 19245;
const PERF_RS_PORT: u16 = 19407;
const PERF_RS_SOCKS_PORT: u16 = 19835;
const PERF_CORE_ECHO_PORT: u16 = 19246;
const PERF_CORE_PORT: u16 = 19408;
const PERF_CORE_SOCKS_PORT: u16 = 19836;
/// Plain (security=none, auto→packet-up over h1) throughput arms.
const PERF_RS_PLAIN_ECHO_PORT: u16 = 19247;
const PERF_RS_PLAIN_PORT: u16 = 19409;
const PERF_RS_PLAIN_SOCKS_PORT: u16 = 19837;

// Delayed-window throughput (manual, test 10): a userspace delay proxy
// between the client and the REALITY transport port approximates a
// real-RTT path without touching the system network stack. Per-chunk
// forwarding delay, not qdisc — see `forward_delayed`. Owns a full port
// block (target included): manual tests' listeners live for the whole
// process, so nothing may share with another manual test.
const DLW_TARGET_PORT: u16 = 19415;
const DLW_ECHO_PORT: u16 = 19249;
const DLW_TRANSPORT_PORT: u16 = 19409;
const DLW_PROXY_PORT: u16 = 19410;
const DLW_SOCKS_PORT: u16 = 19843;

// Steady-state throughput (manual, test 11): one 512 MiB round trip —
// large enough that session setup no longer amortizes into the number.
const SS_TARGET_PORT: u16 = 19411;
const SS_ECHO_PORT: u16 = 19261;
const SS_TRANSPORT_PORT: u16 = 19412;
const SS_SOCKS_PORT: u16 = 19850;

// Held-connection memory (manual, test 12): 200 open tunnels, server RSS
// sampled around the hold.
const MEM_TARGET_PORT: u16 = 19413;
const MEM_ECHO_PORT: u16 = 19268;
const MEM_TRANSPORT_PORT: u16 = 19414;
const MEM_SOCKS_PORT: u16 = 19865;

// Per-session establishment latency (manual, test 13): session 1 pays the
// fresh TCP+REALITY+h2 dial, sessions 2..N ride the outbound's pool.
const LT_TARGET_PORT: u16 = 19416;
const LT_ECHO_PORT: u16 = 19275;
const LT_TRANSPORT_PORT: u16 = 19417;
const LT_SOCKS_PORT: u16 = 19866;

// Download split shapes (tests 8-9): the download dialer points at the
// same server (see test 8's header).
const RS2CORE_DL_ECHO_PORT: u16 = 19247;
const RS2CORE_DL_PORT: u16 = 19497;
const RS2CORE_DL_SOCKS_PORT: u16 = 19837;
const RS2CORE_DL_TARGET_PORT: u16 = 19498;
const RS2CORE_PL_DL_ECHO_PORT: u16 = 19248;
const RS2CORE_PL_DL_PORT: u16 = 19499;
const RS2CORE_PL_DL_SOCKS_PORT: u16 = 19838;

// REALITY camouflage TLS targets (the dest each REALITY server steals its
// certificate from; one per test process so parallel nextest runs don't
// collide on the port).
const C2RS_RE_TARGET_PORT: u16 = 19486;
const RS2CORE_RE_TARGET_PORT: u16 = 19487;
const HB_TARGET_PORT: u16 = 19488;
const PERF_TARGET_PORT: u16 = 19489;

const UUID: &str = "12345678-1234-1234-1234-123456789abc";
const PATH: &str = "/xhttp";

/// REALITY keypair shared by both configs (server private key; client uses
/// the matching public key).
const PRIVATE_KEY: &str = "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE";
const PUBLIC_KEY: &str = "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4";
const SERVER_NAME: &str = "addons.mozilla.org";
const SHORT_ID: &str = "abcd1234";

fn write_config(name: &str, content: &str) -> PathBuf {
    common::tmpfile::temp_file_path("xhttp-interop", name, content)
}

/// `streamSettings` for security=none xhttp (identical shape on both sides).
fn plain_settings() -> String {
    format!(r#""network": "xhttp", "security": "none", "xhttpSettings": {{"path": "{PATH}"}}"#)
}

/// `streamSettings` for a REALITY+xhttp server: the private key, the
/// plural serverNames/shortIds and the fallback target (dest). The dest
/// must speak TLS: xray-core steals the ServerHello/certificate from it
/// after successful auth and degrades to raw forwarding otherwise, while
/// XUN synthesizes its own ServerHello unless the rs-only
/// `strict_target_handshake` option is set.
fn reality_server_settings(dest: SocketAddr) -> String {
    format!(
        r#""network": "xhttp", "security": "reality", "xhttpSettings": {{"path": "{PATH}"}}, "realitySettings": {{"dest": "{dest}", "serverNames": ["{SERVER_NAME}"], "privateKey": "{PRIVATE_KEY}", "shortIds": ["{SHORT_ID}"], "maxTimeDiff": 60000}}"#,
    )
}

/// `streamSettings` for a REALITY+xhttp client: fingerprint, singular
/// serverName and the public key.
fn reality_client_settings() -> String {
    format!(
        r#""network": "xhttp", "security": "reality", "xhttpSettings": {{"path": "{PATH}"}}, "realitySettings": {{"fingerprint": "chrome", "serverName": "{SERVER_NAME}", "publicKey": "{PUBLIC_KEY}", "shortId": "{SHORT_ID}"}}"#
    )
}

/// REALITY+xhttp client `streamSettings` with a `downloadSettings` download connection at
/// `download_port` (in these tests the same server — the hub ties POST and
/// GET together by session id, so a split deployment must land both connections on
/// one hub). The download connection carries its own REALITY settings; auto therefore
/// resolves to stream-up.
fn reality_client_settings_with_download(download_port: u16) -> String {
    format!(
        r#""network": "xhttp", "security": "reality", "xhttpSettings": {{"path": "{PATH}", "downloadSettings": {{"address": "127.0.0.1", "port": {download_port}, "network": "xhttp", "security": "reality", "realitySettings": {{"fingerprint": "chrome", "serverName": "{SERVER_NAME}", "publicKey": "{PUBLIC_KEY}", "shortId": "{SHORT_ID}"}}, "xhttpSettings": {{"path": "{PATH}"}}}}}}, "realitySettings": {{"fingerprint": "chrome", "serverName": "{SERVER_NAME}", "publicKey": "{PUBLIC_KEY}", "shortId": "{SHORT_ID}"}}"#
    )
}

/// Plain xhttp client `streamSettings` with a security=none
/// `downloadSettings` download connection at `download_port`.
fn plain_client_settings_with_download(download_port: u16) -> String {
    format!(
        r#""network": "xhttp", "security": "none", "xhttpSettings": {{"path": "{PATH}", "downloadSettings": {{"address": "127.0.0.1", "port": {download_port}, "network": "xhttp", "security": "none", "xhttpSettings": {{"path": "{PATH}"}}}}}}"#
    )
}

/// VLESS inbound over xhttp (server side; identical JSON for both binaries).
fn server_config(port: u16, settings: &str) -> String {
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
            "streamSettings": {{{settings}}},
            "tag": "vless-xhttp-in"
        }}
    ],
    "outbounds": [{{"protocol": "freedom", "settings": {{"finalRules": [{{"action": "allow", "ip": ["127.0.0.0/8"]}}]}}}}]
}}"#,
        port = port,
        uuid = UUID,
        settings = settings,
    )
}

/// VLESS outbound over xhttp behind a SOCKS inbound (client side; identical
/// JSON for both binaries).
fn client_config(socks_port: u16, server_port: u16, settings: &str) -> String {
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
                        "port": {server_port},
                        "users": [
                            {{"id": "{uuid}", "encryption": "none", "flow": ""}}
                        ]
                    }}
                ]
            }},
            "streamSettings": {{{settings}}},
            "tag": "vless-xhttp-out"
        }}
    ]
}}"#,
        socks_port = socks_port,
        server_port = server_port,
        uuid = UUID,
        settings = settings,
    )
}

/// Four concurrent workers each run a round-trip burst through the proxy.
fn run_concurrent_bursts(socks_addr: SocketAddr, echo_addr: SocketAddr) {
    let mut joins = Vec::new();
    for worker in 0..4 {
        joins.push(std::thread::spawn(move || {
            round_trip_burst(socks_addr, echo_addr, "xhttp transport", 4);
            worker
        }));
    }
    for join in joins {
        join.join().expect("worker failed");
    }
}

fn run_direction(
    label: &str,
    server: fn(u16) -> ProcessGuard,
    client: fn(u16, u16) -> ProcessGuard,
    socks_addr: SocketAddr,
    transport_addr: SocketAddr,
    echo_addr: SocketAddr,
) {
    spawn_tcp_echo_thread(echo_addr);
    let _server = server(transport_addr.port());
    wait_listening(transport_addr, &format!("{label} xhttp server"));
    let _client = client(socks_addr.port(), transport_addr.port());
    wait_listening(socks_addr, &format!("{label} SOCKS inbound"));
    run_concurrent_bursts(socks_addr, echo_addr);
}

// Direction 1: xray-core client (REALITY+xhttp) -> XUN server

#[test]
fn xray_core_client_xhttp_reality_through_xray_rs_server() {
    let _tls_target = spawn_xray_core_tls_target(
        &xray_core_bin(),
        C2RS_RE_TARGET_PORT,
        SERVER_NAME,
        UUID,
        "xhttp-interop",
    );
    run_direction(
        "c2rs-reality",
        |port| {
            let dest: SocketAddr = format!("127.0.0.1:{C2RS_RE_TARGET_PORT}").parse().unwrap();
            spawn_tagged(
                "xhttp-interop",
                "c2rs-reality-server",
                env!("CARGO_BIN_EXE_xun"),
                &[
                    "-c",
                    write_config(
                        "c2rs-reality-server.json",
                        &server_config(port, &reality_server_settings(dest)),
                    )
                    .to_str()
                    .unwrap(),
                    "run",
                ],
            )
        },
        |socks, server| {
            spawn_tagged(
                "xhttp-interop",
                "c2rs-reality-client",
                &xray_core_bin_str(),
                &[
                    "run",
                    "-c",
                    write_config(
                        "c2rs-reality-client.json",
                        &client_config(socks, server, &reality_client_settings()),
                    )
                    .to_str()
                    .unwrap(),
                ],
            )
        },
        format!("127.0.0.1:{C2RS_RE_SOCKS_PORT}").parse().unwrap(),
        format!("127.0.0.1:{C2RS_RE_PORT}").parse().unwrap(),
        format!("127.0.0.1:{C2RS_RE_ECHO_PORT}").parse().unwrap(),
    );
}

// Direction 2: XUN client (REALITY+xhttp) -> xray-core server

#[test]
fn xray_rs_client_xhttp_reality_through_xray_core_server() {
    let _tls_target = spawn_xray_core_tls_target(
        &xray_core_bin(),
        RS2CORE_RE_TARGET_PORT,
        SERVER_NAME,
        UUID,
        "xhttp-interop",
    );
    run_direction(
        "rs2core-reality",
        |port| {
            let dest: SocketAddr = format!("127.0.0.1:{RS2CORE_RE_TARGET_PORT}")
                .parse()
                .unwrap();
            spawn_tagged(
                "xhttp-interop",
                "rs2core-reality-server",
                &xray_core_bin_str(),
                &[
                    "run",
                    "-c",
                    write_config(
                        "rs2core-reality-server.json",
                        &server_config(port, &reality_server_settings(dest)),
                    )
                    .to_str()
                    .unwrap(),
                ],
            )
        },
        |socks, server| {
            spawn_tagged(
                "xhttp-interop",
                "rs2core-reality-client",
                env!("CARGO_BIN_EXE_xun"),
                &[
                    "-c",
                    write_config(
                        "rs2core-reality-client.json",
                        &client_config(socks, server, &reality_client_settings()),
                    )
                    .to_str()
                    .unwrap(),
                    "run",
                ],
            )
        },
        format!("127.0.0.1:{RS2CORE_RE_SOCKS_PORT}")
            .parse()
            .unwrap(),
        format!("127.0.0.1:{RS2CORE_RE_PORT}").parse().unwrap(),
        format!("127.0.0.1:{RS2CORE_RE_ECHO_PORT}").parse().unwrap(),
    );
}

// Direction 3: xray-core client (plain xhttp h1) -> XUN server

#[test]
fn xray_core_client_xhttp_plain_through_xray_rs_server() {
    run_direction(
        "c2rs-plain",
        |port| {
            spawn_tagged(
                "xhttp-interop",
                "c2rs-plain-server",
                env!("CARGO_BIN_EXE_xun"),
                &[
                    "-c",
                    write_config(
                        "c2rs-plain-server.json",
                        &server_config(port, &plain_settings()),
                    )
                    .to_str()
                    .unwrap(),
                    "run",
                ],
            )
        },
        |socks, server| {
            spawn_tagged(
                "xhttp-interop",
                "c2rs-plain-client",
                &xray_core_bin_str(),
                &[
                    "run",
                    "-c",
                    write_config(
                        "c2rs-plain-client.json",
                        &client_config(socks, server, &plain_settings()),
                    )
                    .to_str()
                    .unwrap(),
                ],
            )
        },
        format!("127.0.0.1:{C2RS_PL_SOCKS_PORT}").parse().unwrap(),
        format!("127.0.0.1:{C2RS_PL_PORT}").parse().unwrap(),
        format!("127.0.0.1:{C2RS_PL_ECHO_PORT}").parse().unwrap(),
    );
}

// Direction 4: XUN client (plain xhttp h1) -> xray-core server

#[test]
fn xray_rs_client_xhttp_plain_through_xray_core_server() {
    run_direction(
        "rs2core-plain",
        |port| {
            spawn_tagged(
                "xhttp-interop",
                "rs2core-plain-server",
                &xray_core_bin_str(),
                &[
                    "run",
                    "-c",
                    write_config(
                        "rs2core-plain-server.json",
                        &server_config(port, &plain_settings()),
                    )
                    .to_str()
                    .unwrap(),
                ],
            )
        },
        |socks, server| {
            spawn_tagged(
                "xhttp-interop",
                "rs2core-plain-client",
                env!("CARGO_BIN_EXE_xun"),
                &[
                    "-c",
                    write_config(
                        "rs2core-plain-client.json",
                        &client_config(socks, server, &plain_settings()),
                    )
                    .to_str()
                    .unwrap(),
                    "run",
                ],
            )
        },
        format!("127.0.0.1:{RS2CORE_PL_SOCKS_PORT}")
            .parse()
            .unwrap(),
        format!("127.0.0.1:{RS2CORE_PL_PORT}").parse().unwrap(),
        format!("127.0.0.1:{RS2CORE_PL_ECHO_PORT}").parse().unwrap(),
    );
}

// Download split shapes: rs client with downloadSettings -> xray-core server

#[test]
fn xray_rs_client_xhttp_reality_download_through_xray_core_server() {
    let _tls_target = spawn_xray_core_tls_target(
        &xray_core_bin(),
        RS2CORE_DL_TARGET_PORT,
        SERVER_NAME,
        UUID,
        "xhttp-interop",
    );
    run_direction(
        "rs2core-reality-dl",
        |port| {
            let dest: SocketAddr = format!("127.0.0.1:{RS2CORE_DL_TARGET_PORT}")
                .parse()
                .unwrap();
            spawn_tagged(
                "xhttp-interop",
                "rs2core-reality-dl-server",
                &xray_core_bin_str(),
                &[
                    "run",
                    "-c",
                    write_config(
                        "rs2core-reality-dl-server.json",
                        &server_config(port, &reality_server_settings(dest)),
                    )
                    .to_str()
                    .unwrap(),
                ],
            )
        },
        |socks, server| {
            spawn_tagged(
                "xhttp-interop",
                "rs2core-reality-dl-client",
                env!("CARGO_BIN_EXE_xun"),
                &[
                    "-c",
                    write_config(
                        "rs2core-reality-dl-client.json",
                        &client_config(
                            socks,
                            server,
                            &reality_client_settings_with_download(server),
                        ),
                    )
                    .to_str()
                    .unwrap(),
                    "run",
                ],
            )
        },
        format!("127.0.0.1:{RS2CORE_DL_SOCKS_PORT}")
            .parse()
            .unwrap(),
        format!("127.0.0.1:{RS2CORE_DL_PORT}").parse().unwrap(),
        format!("127.0.0.1:{RS2CORE_DL_ECHO_PORT}").parse().unwrap(),
    );
}

#[test]
fn xray_rs_client_xhttp_plain_download_through_xray_core_server() {
    run_direction(
        "rs2core-plain-dl",
        |port| {
            spawn_tagged(
                "xhttp-interop",
                "rs2core-plain-dl-server",
                &xray_core_bin_str(),
                &[
                    "run",
                    "-c",
                    write_config(
                        "rs2core-plain-dl-server.json",
                        &server_config(port, &plain_settings()),
                    )
                    .to_str()
                    .unwrap(),
                ],
            )
        },
        |socks, server| {
            spawn_tagged(
                "xhttp-interop",
                "rs2core-plain-dl-client",
                env!("CARGO_BIN_EXE_xun"),
                &[
                    "-c",
                    write_config(
                        "rs2core-plain-dl-client.json",
                        &client_config(socks, server, &plain_client_settings_with_download(server)),
                    )
                    .to_str()
                    .unwrap(),
                    "run",
                ],
            )
        },
        format!("127.0.0.1:{RS2CORE_PL_DL_SOCKS_PORT}")
            .parse()
            .unwrap(),
        format!("127.0.0.1:{RS2CORE_PL_DL_PORT}").parse().unwrap(),
        format!("127.0.0.1:{RS2CORE_PL_DL_ECHO_PORT}")
            .parse()
            .unwrap(),
    );
}

// Negative path: raw h1 request off the configured path

/// Send one raw h1 request, return the status line (or None on clean EOF).
fn raw_request_status(addr: SocketAddr, target: &str, host: &str) -> Option<String> {
    let mut stream = TcpStream::connect(addr).expect("connect xhttp hub");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let request = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).expect("write request");
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    let head = String::from_utf8_lossy(&response);
    head.lines().next().map(|line| line.to_string())
}

#[test]
fn xhttp_plain_wrong_path_answers_404_like_xray_core() {
    let off_path = format!("{PATH}wrong");

    let rs_config = write_config(
        "neg-rs-server.json",
        &server_config(NEG_RS_PORT, &plain_settings()),
    );
    let _rs = spawn_tagged(
        "xhttp-interop",
        "neg-rs-server",
        env!("CARGO_BIN_EXE_xun"),
        &["-c", rs_config.to_str().unwrap(), "run"],
    );
    wait_listening(
        format!("127.0.0.1:{NEG_RS_PORT}").parse().unwrap(),
        "rs xhttp negative server",
    );

    let core_config = write_config(
        "neg-core-server.json",
        &server_config(NEG_CORE_PORT, &plain_settings()),
    );
    let _core = spawn_tagged(
        "xhttp-interop",
        "neg-core-server",
        &xray_core_bin_str(),
        &["run", "-c", core_config.to_str().unwrap()],
    );
    wait_listening(
        format!("127.0.0.1:{NEG_CORE_PORT}").parse().unwrap(),
        "xray-core xhttp negative server",
    );

    let host = "127.0.0.1";
    for (label, port) in [("XUN", NEG_RS_PORT), ("xray-core", NEG_CORE_PORT)] {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let status = raw_request_status(addr, &off_path, host)
            .unwrap_or_else(|| panic!("{label}: no response for off-path request"));
        assert!(
            status.contains("404"),
            "{label}: off-path request expected 404, got {status:?}"
        );
    }
}

// Heartbeat: idle stream-up session survives beyond scStreamUpServerSecs

#[test]
fn xhttp_stream_up_survives_idle_beyond_server_heartbeat() {
    let echo_addr: SocketAddr = format!("127.0.0.1:{HB_ECHO_PORT}").parse().unwrap();
    let transport_addr: SocketAddr = format!("127.0.0.1:{HB_PORT}").parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{HB_SOCKS_PORT}").parse().unwrap();
    spawn_tcp_echo_thread(echo_addr);

    // REALITY's dest must be a real TLS server; spawn the camouflage target.
    let dest_addr: SocketAddr = format!("127.0.0.1:{HB_TARGET_PORT}").parse().unwrap();
    let _tls_target = spawn_xray_core_tls_target(
        &xray_core_bin(),
        HB_TARGET_PORT,
        SERVER_NAME,
        UUID,
        "xhttp-interop",
    );

    // The rs server heartbeats stream-up download connections every 1s.
    let server_settings = reality_server_settings(dest_addr).replace(
        r#""path": "/xhttp"}"#,
        r#""path": "/xhttp", "scStreamUpServerSecs": "1-1"}"#,
    );
    let rs_config = write_config("hb-server.json", &server_config(HB_PORT, &server_settings));
    let _rs = spawn_tagged(
        "xhttp-interop",
        "hb-server",
        env!("CARGO_BIN_EXE_xun"),
        &["-c", rs_config.to_str().unwrap(), "run"],
    );
    wait_listening(transport_addr, "xhttp heartbeat server");

    // The xray-core client keeps the session (auto → stream-one: a single
    // GET carrying both directions, no downloadSettings configured) open
    // while idle.
    let core_config = write_config(
        "hb-client.json",
        &client_config(HB_SOCKS_PORT, HB_PORT, &reality_client_settings()),
    );
    let _core = spawn_tagged(
        "xhttp-interop",
        "hb-client",
        &xray_core_bin_str(),
        &["run", "-c", core_config.to_str().unwrap()],
    );
    wait_listening(socks_addr, "xray-core SOCKS inbound");

    // One burst, then idle well past three heartbeat periods, then another
    // burst on the same connection: without the server heartbeat the session
    // would have been torn down in between.
    let mut tunnel = common::socks::connect(socks_addr, echo_addr).expect("socks5 connect");
    tunnel
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();

    let burst = |tunnel: &mut TcpStream, label: &str| {
        let payload = [0x5Au8; 4096];
        tunnel.write_all(&payload).expect("burst write");
        let mut seen = 0usize;
        let mut buf = [0u8; 4096];
        while seen < payload.len() {
            let n = tunnel.read(&mut buf).expect("burst read");
            assert!(n > 0, "{label}: connection closed mid-burst");
            seen += n;
        }
    };
    burst(&mut tunnel, "before idle");
    std::thread::sleep(Duration::from_secs(4));
    burst(&mut tunnel, "after idle");

    drop(tunnel);
}

// Throughput: 10 MiB through the rs REALITY+xhttp stack, all-core control

#[test]
#[ignore = "throughput measurement; run with -- --ignored --nocapture"]
fn xhttp_throughput_10mib() {
    let perf_dest: SocketAddr = format!("127.0.0.1:{PERF_TARGET_PORT}").parse().unwrap();
    xhttp_throughput_10mib_arm(
        "REALITY+xhttp",
        reality_settings_client_for_perf(),
        reality_server_settings(perf_dest),
        &[
            (PERF_RS_ECHO_PORT, PERF_RS_PORT, PERF_RS_SOCKS_PORT),
            (PERF_CORE_ECHO_PORT, PERF_CORE_PORT, PERF_CORE_SOCKS_PORT),
        ],
    );
}

/// Plain (security=none, auto→packet-up over h1) throughput: the h1
/// receive path the T18 optimizations target; the REALITY harness only
/// reaches the h2 receive path, so this leg pins the packet-up h1 shape.
/// No all-core control arm: a core client against a core plain hub drops
/// the tunnel mid-volume at this size (pre-existing core behavior — the
/// functional plain cases only ever pair one side with core, and pass).
#[test]
#[ignore = "throughput measurement; run with -- --ignored --nocapture"]
fn xhttp_throughput_10mib_plain_packet_up() {
    xhttp_throughput_10mib_arm(
        "plain packet-up",
        plain_settings(),
        plain_settings(),
        &[(
            PERF_RS_PLAIN_ECHO_PORT,
            PERF_RS_PLAIN_PORT,
            PERF_RS_PLAIN_SOCKS_PORT,
        )],
    );
}

const MIB: usize = 1024 * 1024;

fn bidirectional_gib_per_sec(one_way_bytes: usize, elapsed: Duration) -> f64 {
    one_way_bytes as f64 * 2.0 / elapsed.as_secs_f64() / (1024 * MIB) as f64
}

/// Shared 10 MiB throughput harness: one echo target, per-arm server+client
/// pair (rs arm and all-core control), `label` prefixes the report lines.
fn xhttp_throughput_10mib_arm(
    label: &str,
    client_settings: String,
    server_settings: String,
    ports: &[(u16, u16, u16)],
) {
    let core_bin = xray_core_bin_str();
    // Both arms' REALITY servers steal certificates from one shared target.
    let _tls_target = spawn_xray_core_tls_target(
        &xray_core_bin(),
        PERF_TARGET_PORT,
        SERVER_NAME,
        UUID,
        "xhttp-interop",
    );
    let core_arm = ports.len() > 1;
    let mut arms: Vec<(String, u16, u16, u16, &str, &str, String)> = vec![(
        format!("XUN {label}"),
        ports[0].0,
        ports[0].1,
        ports[0].2,
        env!("CARGO_BIN_EXE_xun"),
        env!("CARGO_BIN_EXE_xun"),
        client_settings.clone(),
    )];
    if core_arm {
        arms.push((
            format!("xray-core control {label}"),
            ports[1].0,
            ports[1].1,
            ports[1].2,
            core_bin.as_str(),
            core_bin.as_str(),
            client_settings,
        ));
    }
    for (arm_label, echo_port, transport_port, socks_port, server_bin, client_bin, settings) in
        &arms
    {
        let label = arm_label.as_str();
        let echo_addr: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
        let transport_addr: SocketAddr = format!("127.0.0.1:{transport_port}").parse().unwrap();
        let socks_addr: SocketAddr = format!("127.0.0.1:{socks_port}").parse().unwrap();
        spawn_tcp_echo_thread(echo_addr);

        let server_path = write_config(
            "perf-server.json",
            &server_config(*transport_port, &server_settings),
        );
        let server_args: &[&str] = if server_bin.ends_with("xun") {
            &["-c", server_path.to_str().unwrap(), "run"]
        } else {
            &["run", "-c", server_path.to_str().unwrap()]
        };
        let _server = spawn_tagged("xhttp-interop", "perf-server", server_bin, server_args);
        wait_listening(transport_addr, "perf xhttp server");

        let client_path = write_config(
            "perf-client.json",
            &client_config(*socks_port, *transport_port, settings),
        );
        let client_args: &[&str] = if client_bin.ends_with("xun") {
            &["-c", client_path.to_str().unwrap(), "run"]
        } else {
            &["run", "-c", client_path.to_str().unwrap()]
        };
        let _client = spawn_tagged("xhttp-interop", "perf-client", client_bin, client_args);
        wait_listening(socks_addr, "perf SOCKS inbound");

        let elapsed = stream_volume(socks_addr, echo_addr, 10 * MIB);
        let gib_per_sec = bidirectional_gib_per_sec(10 * MIB, elapsed);
        println!("{label}: 10 MiB round trip in {elapsed:?} ({gib_per_sec:.2} GiB/s effective)");
    }
}

/// Client-side REALITY settings for the perf loop (kept separate so the
/// arm table can hold one String per arm).
fn reality_settings_client_for_perf() -> String {
    reality_client_settings()
}

/// Forward one direction with per-chunk path delay: every forwarded chunk
/// sleeps `delay_ms / 2` (read live, so one proxy serves both arms) before
/// being written onward, so a round trip sees roughly `delay_ms` of path
/// delay. EOF half-closes only the write side — the other direction keeps
/// draining (stream-one is full duplex). `chunks`/`bytes` count forwarded
/// chunks for the run summary (chunk granularity bounds the proxy's own
/// throughput; it affects every arm equally).
fn forward_delayed(
    mut from: TcpStream,
    mut to: TcpStream,
    delay_ms: &AtomicU64,
    bytes: &AtomicU64,
    chunks: &AtomicU64,
) {
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let ms = delay_ms.load(Ordering::Relaxed);
                if ms > 0 {
                    std::thread::sleep(Duration::from_millis(ms / 2));
                }
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
                bytes.fetch_add(n as u64, Ordering::Relaxed);
                chunks.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    let _ = to.shutdown(std::net::Shutdown::Write);
}

/// Accept-loop delay proxy between the SOCKS client's dial and the REALITY
/// transport listener, injecting per-chunk delay on both directions. The
/// delay is read per chunk from `delay_ms`, so both arms share one stack.
/// Detached threads for the process lifetime (same pattern as
/// [`common::net::spawn_tcp_echo_thread`]).
fn spawn_delay_proxy(
    listen: SocketAddr,
    target: SocketAddr,
    delay_ms: Arc<AtomicU64>,
) -> (Arc<AtomicU64>, Arc<AtomicU64>) {
    let up_bytes = Arc::new(AtomicU64::new(0));
    let up_chunks = Arc::new(AtomicU64::new(0));
    let listener = std::net::TcpListener::bind(listen).expect("bind delay proxy");
    // Clones for the detached thread: a `move` closure captures by value,
    // so the originals must stay outside to be returned to the caller.
    let up_bytes_thread = Arc::clone(&up_bytes);
    let up_chunks_thread = Arc::clone(&up_chunks);
    let up_bytes_loop = Arc::clone(&up_bytes_thread);
    let up_chunks_loop = Arc::clone(&up_chunks_thread);
    std::thread::spawn(move || {
        while let Ok((client, _)) = listener.accept() {
            let Ok(server) = TcpStream::connect(target) else {
                continue;
            };
            // Nagle + delayed-ACK would otherwise stall every sub-MSS write
            // for tens of ms and dominate the 0 ms arm (the rs binaries set
            // NODELAY on their own sockets; the proxy must match).
            let _ = client.set_nodelay(true);
            let _ = server.set_nodelay(true);
            let client_to_server = client.try_clone().expect("clone client conn");
            let server_to_client = server.try_clone().expect("clone server conn");
            let delay = Arc::clone(&delay_ms);
            // Only the client→server direction is counted (the round trip
            // passes it twice; once is enough for the shape).
            let down_bytes = Arc::new(AtomicU64::new(0));
            let down_chunks = Arc::new(AtomicU64::new(0));
            let down_delay = Arc::clone(&delay_ms);
            let up_bytes_iter = Arc::clone(&up_bytes_loop);
            let up_chunks_iter = Arc::clone(&up_chunks_loop);
            std::thread::spawn(move || {
                forward_delayed(
                    client,
                    server_to_client,
                    &delay,
                    &up_bytes_iter,
                    &up_chunks_iter,
                )
            });
            std::thread::spawn(move || {
                forward_delayed(
                    server,
                    client_to_server,
                    &down_delay,
                    &down_bytes,
                    &down_chunks,
                )
            });
        }
    });
    (up_bytes, up_chunks)
}

/// 10 MiB through the rs REALITY+xhttp stack with an injected path delay:
/// the window-bound check. On loopback (delay 0) the h2 flow-control
/// windows cannot bind (RTT ≈ 0); at a real-RTT-like delay a too-small
/// receive window caps single-stream throughput near `window / RTT`.
/// One server stack serves both arms; only the proxy's delay changes.
/// Report-only, like `xhttp_throughput_10mib`.
#[test]
#[ignore = "delayed-window measurement; run with -- --ignored --nocapture"]
fn xhttp_throughput_10mib_delayed() {
    let _tls_target = spawn_xray_core_tls_target(
        &xray_core_bin(),
        DLW_TARGET_PORT,
        SERVER_NAME,
        UUID,
        "xhttp-interop",
    );
    let perf_dest: SocketAddr = format!("127.0.0.1:{PERF_TARGET_PORT}").parse().unwrap();
    let settings = reality_settings_client_for_perf();

    let echo_addr: SocketAddr = format!("127.0.0.1:{DLW_ECHO_PORT}").parse().unwrap();
    let transport_addr: SocketAddr = format!("127.0.0.1:{DLW_TRANSPORT_PORT}").parse().unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{DLW_PROXY_PORT}").parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{DLW_SOCKS_PORT}").parse().unwrap();

    spawn_tcp_echo_thread(echo_addr);
    let delay_ms = Arc::new(AtomicU64::new(0));
    let (up_bytes, up_chunks) = spawn_delay_proxy(proxy_addr, transport_addr, delay_ms.clone());

    let server_path = write_config(
        "dlw-server.json",
        &server_config(DLW_TRANSPORT_PORT, &reality_server_settings(perf_dest)),
    );
    let _server = spawn_tagged(
        "xhttp-interop",
        "dlw-server",
        env!("CARGO_BIN_EXE_xun"),
        &["-c", server_path.to_str().unwrap(), "run"],
    );
    wait_listening(transport_addr, "delayed-window xhttp server");

    // The client dials the delay proxy, not the server directly.
    let client_path = write_config(
        "dlw-client.json",
        &client_config(DLW_SOCKS_PORT, DLW_PROXY_PORT, &settings),
    );
    let _client = spawn_tagged(
        "xhttp-interop",
        "dlw-client",
        env!("CARGO_BIN_EXE_xun"),
        &["-c", client_path.to_str().unwrap(), "run"],
    );
    wait_listening(socks_addr, "delayed-window SOCKS inbound");

    // 0 ms = harness baseline (proxy overhead only); 25 ms ≈ a regional
    // real-network RTT.
    for (delay_label, ms) in [("0 ms", 0u64), ("25 ms", 25u64)] {
        delay_ms.store(ms, Ordering::Relaxed);
        let elapsed = stream_volume(socks_addr, echo_addr, 10 * MIB);
        let gib_per_sec = bidirectional_gib_per_sec(10 * MIB, elapsed);
        let chunks = up_chunks.load(Ordering::Relaxed);
        let avg = up_bytes
            .load(Ordering::Relaxed)
            .checked_div(chunks)
            .unwrap_or(0);
        println!(
            "XUN REALITY+xhttp, path delay {delay_label}: 10 MiB round trip in {elapsed:?} ({gib_per_sec:.2} GiB/s effective; proxy uplink {chunks} chunks, avg {avg} B)"
        );
    }
}

/// Steady-state throughput: same stack as `xhttp_throughput_10mib`, a
/// 512 MiB single round trip. The 10 MiB number amortizes session setup
/// (REALITY + h2 + GET head) over too few bytes to see it; this one shows
/// where the ceiling sits once setup no longer matters. Report-only.
#[test]
#[ignore = "steady-state measurement; run with -- --ignored --nocapture"]
fn xhttp_throughput_512mib() {
    let _tls_target = spawn_xray_core_tls_target(
        &xray_core_bin(),
        SS_TARGET_PORT,
        SERVER_NAME,
        UUID,
        "xhttp-interop",
    );
    let perf_dest: SocketAddr = format!("127.0.0.1:{SS_TARGET_PORT}").parse().unwrap();
    let echo_addr: SocketAddr = format!("127.0.0.1:{SS_ECHO_PORT}").parse().unwrap();
    let transport_addr: SocketAddr = format!("127.0.0.1:{SS_TRANSPORT_PORT}").parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{SS_SOCKS_PORT}").parse().unwrap();

    spawn_tcp_echo_thread(echo_addr);
    let server_path = write_config(
        "ss-server.json",
        &server_config(SS_TRANSPORT_PORT, &reality_server_settings(perf_dest)),
    );
    let _server = spawn_tagged(
        "xhttp-interop",
        "ss-server",
        env!("CARGO_BIN_EXE_xun"),
        &["-c", server_path.to_str().unwrap(), "run"],
    );
    wait_listening(transport_addr, "steady-state xhttp server");

    let client_path = write_config(
        "ss-client.json",
        &client_config(
            SS_SOCKS_PORT,
            SS_TRANSPORT_PORT,
            &reality_settings_client_for_perf(),
        ),
    );
    let _client = spawn_tagged(
        "xhttp-interop",
        "ss-client",
        env!("CARGO_BIN_EXE_xun"),
        &["-c", client_path.to_str().unwrap(), "run"],
    );
    wait_listening(socks_addr, "steady-state SOCKS inbound");

    let server_pid = _server.child.id();
    let client_pid = _client.child.id();
    std::thread::sleep(Duration::from_millis(500));
    let server_cpu0 = cpu_seconds(server_pid).expect("read server baseline CPU");
    let client_cpu0 = cpu_seconds(client_pid).expect("read client baseline CPU");
    let elapsed = stream_volume(socks_addr, echo_addr, 512 * MIB);
    let server_cpu = cpu_seconds(server_pid).expect("read server held CPU") - server_cpu0;
    let client_cpu = cpu_seconds(client_pid).expect("read client held CPU") - client_cpu0;
    let gib_per_sec = bidirectional_gib_per_sec(512 * MIB, elapsed);
    println!(
        "XUN REALITY+xhttp steady state: 512 MiB round trip in {elapsed:?} ({gib_per_sec:.2} GiB/s effective; CPU server {server_cpu:.2}s, client {client_cpu:.2}s)"
    );
}

/// Resident set size of one process, read from /proc (Linux only; the
/// perf harnesses already assume the same environment). statm field 1 is
/// resident pages — field 0 is virtual size and never tracks heap use.
fn rss_bytes(pid: u32) -> std::io::Result<u64> {
    let statm = std::fs::read_to_string(format!("/proc/{pid}/statm"))?;
    let resident_pages = statm
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "statm parse failed")
        })?;
    Ok(resident_pages * 4096)
}

/// Cumulative CPU seconds (utime + stime) of one process, read from
/// /proc/<pid>/stat fields 14/15 — kernel CLOCK_TCK granularity (100 Hz
/// typical). For report-only CPU deltas around a multi-second transfer.
fn cpu_seconds(pid: u32) -> std::io::Result<f64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let fields = stat
        .rsplit(')')
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "stat parse failed"))?;
    let mut parts = fields.split_whitespace();
    // After the state field: remaining values start at ppid (field 4),
    // so utime (field 14) sits at index 10 and stime at 11.
    let _state = parts.next();
    let vals: Vec<u64> = parts.filter_map(|v| v.parse().ok()).collect();
    let utime = vals[10];
    let stime = vals[11];
    Ok((utime + stime) as f64 / 100.0)
}

/// Per-connection server memory with many held sessions (the resource
/// contract's shape, on the xhttp path): hold 200 open tunnels through the
/// REALITY+xhttp stack, sample the server's RSS around the hold, and print
/// the per-connection increment. Report-only — the acceptance line in
/// docs/metrics.md §1 covers the tcp+REALITY path, not xhttp; this harness
/// makes the xhttp number visible (notably before/after uplink pooling).
#[test]
#[ignore = "memory measurement; run with -- --ignored --nocapture"]
fn xhttp_memory_held_connections() {
    const HELD_CONNS: usize = 200;
    const HOLD_SECS: u64 = 3;

    let _tls_target = spawn_xray_core_tls_target(
        &xray_core_bin(),
        MEM_TARGET_PORT,
        SERVER_NAME,
        UUID,
        "xhttp-interop",
    );
    let perf_dest: SocketAddr = format!("127.0.0.1:{MEM_TARGET_PORT}").parse().unwrap();
    let echo_addr: SocketAddr = format!("127.0.0.1:{MEM_ECHO_PORT}").parse().unwrap();
    let transport_addr: SocketAddr = format!("127.0.0.1:{MEM_TRANSPORT_PORT}").parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{MEM_SOCKS_PORT}").parse().unwrap();

    spawn_tcp_echo_thread(echo_addr);
    let server_path = write_config(
        "mem-server.json",
        &server_config(MEM_TRANSPORT_PORT, &reality_server_settings(perf_dest)),
    );
    let server = spawn_tagged(
        "xhttp-interop",
        "mem-server",
        env!("CARGO_BIN_EXE_xun"),
        &["-c", server_path.to_str().unwrap(), "run"],
    );
    wait_listening(transport_addr, "memory xhttp server");

    let client_path = write_config(
        "mem-client.json",
        &client_config(
            MEM_SOCKS_PORT,
            MEM_TRANSPORT_PORT,
            &reality_settings_client_for_perf(),
        ),
    );
    let _client = spawn_tagged(
        "xhttp-interop",
        "mem-client",
        env!("CARGO_BIN_EXE_xun"),
        &["-c", client_path.to_str().unwrap(), "run"],
    );
    wait_listening(socks_addr, "memory SOCKS inbound");

    let server_pid = server.child.id();
    let client_pid = _client.child.id();
    std::thread::sleep(Duration::from_millis(500));
    let baseline = rss_bytes(server_pid).expect("read server baseline RSS");
    let client_baseline = rss_bytes(client_pid).expect("read client baseline RSS");

    let mut held = Vec::with_capacity(HELD_CONNS);
    for i in 0..HELD_CONNS {
        match common::socks::connect(socks_addr, echo_addr) {
            Ok(t) => held.push(t),
            Err(e) => panic!("held tunnel {i} failed: {e}"),
        }
    }
    std::thread::sleep(Duration::from_secs(HOLD_SECS));
    let held_rss = rss_bytes(server_pid).expect("read server held RSS");
    let client_held = rss_bytes(client_pid).expect("read client held RSS");

    let delta = held_rss.saturating_sub(baseline);
    let per_conn = delta / HELD_CONNS as u64;
    println!(
        "XUN REALITY+xhttp server RSS with {HELD_CONNS} held tunnels: baseline {} KiB, held {} KiB, delta {} KiB ({} KiB/conn)",
        baseline / 1024,
        held_rss / 1024,
        delta / 1024,
        per_conn / 1024,
    );
    let client_delta = client_held.saturating_sub(client_baseline);
    println!(
        "XUN REALITY+xhttp client RSS with {HELD_CONNS} held tunnels: baseline {} KiB, held {} KiB, delta {} KiB ({} KiB/conn)",
        client_baseline / 1024,
        client_held / 1024,
        client_delta / 1024,
        client_delta / HELD_CONNS as u64 / 1024,
    );
}

/// Per-session establishment latency on the REALITY+xhttp stack (manual):
/// time each SOCKS session from dial to first echo byte — the connect()
/// reply only comes after the full stream-one establishment (transport dial,
/// VLESS request, h2 response headers), so the number includes the dial the
/// pool exists to skip. Session 1 dials fresh (plus first-use init);
/// sessions 2..{N-1} reuse the outbound's pooled h2 connection. Report-only:
/// quantifies the pooling win on the metric it targets, no acceptance line.
#[test]
#[ignore = "establishment latency; run with -- --ignored --nocapture"]
fn xhttp_establish_latency() {
    const SESSIONS: usize = 30;

    let _tls_target = spawn_xray_core_tls_target(
        &xray_core_bin(),
        LT_TARGET_PORT,
        SERVER_NAME,
        UUID,
        "xhttp-interop",
    );
    let perf_dest: SocketAddr = format!("127.0.0.1:{LT_TARGET_PORT}").parse().unwrap();
    let echo_addr: SocketAddr = format!("127.0.0.1:{LT_ECHO_PORT}").parse().unwrap();
    let transport_addr: SocketAddr = format!("127.0.0.1:{LT_TRANSPORT_PORT}").parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{LT_SOCKS_PORT}").parse().unwrap();

    spawn_tcp_echo_thread(echo_addr);
    let server_path = write_config(
        "lt-server.json",
        &server_config(LT_TRANSPORT_PORT, &reality_server_settings(perf_dest)),
    );
    let _server = spawn_tagged(
        "xhttp-interop",
        "lt-server",
        env!("CARGO_BIN_EXE_xun"),
        &["-c", server_path.to_str().unwrap(), "run"],
    );
    wait_listening(transport_addr, "latency xhttp server");

    let client_path = write_config(
        "lt-client.json",
        &client_config(
            LT_SOCKS_PORT,
            LT_TRANSPORT_PORT,
            &reality_settings_client_for_perf(),
        ),
    );
    let _client = spawn_tagged(
        "xhttp-interop",
        "lt-client",
        env!("CARGO_BIN_EXE_xun"),
        &["-c", client_path.to_str().unwrap(), "run"],
    );
    wait_listening(socks_addr, "latency SOCKS inbound");

    // Direct echo RTT as the floor the stack adds on top of.
    let mut direct = Vec::with_capacity(10);
    for _ in 0..10 {
        let t0 = std::time::Instant::now();
        let mut c = std::net::TcpStream::connect(echo_addr).expect("direct echo");
        c.write_all(b"ping").expect("direct write");
        let mut buf = [0u8; 4];
        c.read_exact(&mut buf).expect("direct echo read");
        direct.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let mut ms = Vec::with_capacity(SESSIONS);
    for i in 0..SESSIONS {
        let t0 = std::time::Instant::now();
        let mut tunnel = common::socks::connect(socks_addr, echo_addr)
            .unwrap_or_else(|e| panic!("session {i} connect: {e}"));
        tunnel.write_all(b"ping").expect("session write");
        let mut buf = [0u8; 4];
        tunnel.read_exact(&mut buf).expect("session echo read");
        ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        drop(tunnel);
    }

    let percentile = |samples: &mut [f64], p: f64| -> f64 {
        samples.sort_by(|a, b| a.total_cmp(b));
        let idx = (((samples.len() as f64 - 1.0) * p).round() as usize).min(samples.len() - 1);
        samples[idx]
    };
    let (cold, warm) = ms.split_at_mut(1);
    println!(
        "xhttp establishment latency over REALITY+xhttp: session 1 (cold dial + init) {:.1} ms; \
         pooled sessions 2..{SESSIONS} p50 {:.1} ms / p95 {:.1} ms; direct echo p50 {:.2} ms",
        cold[0],
        percentile(warm, 0.50),
        percentile(warm, 0.95),
        percentile(&mut direct, 0.50),
    );
}
