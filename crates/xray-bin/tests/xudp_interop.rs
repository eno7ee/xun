//! XUDP (UDP over mux) end-to-end interop tests — design plan
//! docs/design/udp-over-mux-xudp.md.
//!
//! The wire has two XUDP forms (docs/design/udp-over-mux-xudp.md): the independent 666 form
//! (one VLESS `command=Mux` connection per UDP destination, SessionID 0)
//! and the shared-tunnel 9527 form (UDP sessions multiplexed on a regular
//! tunnel, SessionIDs from 1). xray-core picks the form on the client:
//! Vision flow (or cone, non-53/443) rewrites `command=UDP` to
//! `v1.mux.cool:666`; with `mux.xudpConcurrency > 0` the UDP association
//! is dispatched through the shared tunnel instead. XUN always
//! uses the 666 form.
//!
//! Tests:
//! 1. core client (Vision) → rs server, 666 form;
//! 2. rs client (Vision) → core server, 666 form;
//! 3. rs client UDP/443 gate, both arms in one test (the two client
//!    processes would race for the UDP 443 bind in parallel): no `-udp443`
//!    suffix → client-local rejection (a bound UDP/443 echo proves the
//!    rejection is the gate, not a dead listener) while other destinations
//!    keep working; `-udp443` suffix → UDP/443 echoes;
//! 4. rs client (Vision) → rs server loopback;
//! 5. core client (mux + `xudpConcurrency`) → rs server, 9527 form;
//! 6. rs client → core server: one SOCKS source, two destinations
//!    concurrently ("DNS" + "QUIC") must keep independent XUDP sessions —
//!    the regression guard for source+dest-keyed GlobalIDs
//!    (docs/design/udp-over-mux-xudp.md: a shared GlobalID makes the server evict the first session).
//!
//! Ports are unique per test file and per test (cargo runs test binaries in
//! parallel): see the constants below; tests 3/4 additionally bind UDP
//! 127.0.0.1:443 and skip when the host refuses that (privileged ports on
//! Linux, or a local service already bound).
//!
//! Tests 1/2/3/5/6 need the project-local xray-core binary
//! (`xray-core-bin/xray`, gitignored) and skip loudly without it.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

mod common;
use common::cert::{camo_tls_target_config, xray_core_tls_cert};
use common::guard::ProcessGuard;
use common::net::{udp_echo, wait_listening};
use common::proc::{snapshot, udp_socket_memory};
use common::socks;
use common::spawn_xray::{spawn_xray_core, spawn_xray_rs};
use common::xray_core_bin::xray_core_bin;

// Test 1 (core client 666 → rs server).
const C2RS_ECHO_PORT: u16 = 19511;
const C2RS_REALITY_PORT: u16 = 19541;
const C2RS_SOCKS_PORT: u16 = 19851;

// Tests 2 (rs client 666 → core server) and 3/4 (UDP/443 gate arms, each
// with its own fully disjoint stack — cargo runs the tests in parallel).
const RS2CORE_ECHO_PORT: u16 = 19512;
const RS2CORE_TLS_PORT: u16 = 19513;
const RS2CORE_REALITY_PORT: u16 = 19542;
const RS2CORE_SOCKS_PORT: u16 = 19852;
const UDP443_NEG_ECHO_PORT: u16 = 19520;
const UDP443_NEG_TLS_PORT: u16 = 19514;
const UDP443_NEG_REALITY_PORT: u16 = 19543;
const UDP443_NEG_SOCKS_PORT: u16 = 19853;
const UDP443_POS_SOCKS_PORT: u16 = 19854;

// Test 5 (rs ↔ rs Vision loopback).
const RSLOOP_ECHO_PORT: u16 = 19515;
const RSLOOP_REALITY_PORT: u16 = 19544;
const RSLOOP_SOCKS_PORT: u16 = 19855;

// Test 6 (core client 9527 → rs server).
const MUX_ECHO_PORT: u16 = 19516;
const MUX_REALITY_PORT: u16 = 19545;
const MUX_SOCKS_PORT: u16 = 19856;

const XUDP_CAP_ECHO_PORT: u16 = 19521;
const XUDP_CAP_REALITY_PORT: u16 = 19547;
const XUDP_CAP_SOCKS_PORT: u16 = 10876;

// Test 7 (rs client → core server, one source, two destinations).
const CONC_DNS_ECHO_PORT: u16 = 19517;
const CONC_QUIC_ECHO_PORT: u16 = 19518;
const CONC_TLS_PORT: u16 = 19519;
const CONC_REALITY_PORT: u16 = 19546;
const CONC_SOCKS_PORT: u16 = 19857;

/// REALITY `dest` placeholders for rs servers: authenticated clients never
/// dial the camouflage target, so an unbound port is fine (udp_interop.rs).
const UNBOUND_TARGET_1: u16 = 19596;
const UNBOUND_TARGET_2: u16 = 19597;
const UNBOUND_TARGET_3: u16 = 19598;

/// REALITY keypair shared by all configs (matches the other interop tests).
const PRIVATE_KEY: &str = "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE";
const PUBLIC_KEY: &str = "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4";
const SERVER_NAME: &str = "addons.mozilla.org";
const SHORT_ID: &str = "abcd1234";
const UUID: &str = "12345678-1234-1234-1234-123456789abc";

const FLOW_VISION: &str = "xtls-rprx-vision";
const FLOW_VISION_UDP443: &str = "xtls-rprx-vision-udp443";

/// Round-trip budget for a single datagram.
const DATAGRAM_TIMEOUT: Duration = Duration::from_secs(20);
/// Budget before a client-locally rejected UDP route must have produced
/// silence (a working route echoes in well under a second).
const NO_REPLY_TIMEOUT: Duration = Duration::from_secs(3);

fn temp_config(name: &str, content: String) -> String {
    common::config::temp_config("xudp-interop", name, &content)
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// XUN and xray-core accept the same REALITY vless inbound shape
/// (see udp_interop.rs); `client_flow` is pinned on the single client so
/// the server accepts Vision-addon requests (the account flow must equal
/// the request flow).
fn reality_server_config(reality_port: u16, target: SocketAddr, client_flow: &str) -> String {
    let mut client = serde_json::json!({"id": UUID});
    if !client_flow.is_empty() {
        client["flow"] = serde_json::json!(client_flow);
    }
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": reality_port,
                "protocol": "vless",
                "settings": {
                    "clients": [client],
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

/// XUN client: SOCKS5 UDP inbound + VLESS+REALITY outbound with `flow`.
/// Firefox preset on purpose: randomized Chrome GREASE payloads intermittently
/// make xray-core's Go crypto/tls reject the ClientHello (see mux_interop.rs).
fn rs_client_config(socks_port: u16, server: SocketAddr, flow: &str) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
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
                            "address": "127.0.0.1",
                            "port": server.port(),
                            "users": [{"id": UUID, "encryption": "none", "flow": flow}]
                        }
                    ]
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
            }
        ]
    })
    .to_string()
}

/// xray-core client: SOCKS5 UDP inbound + VLESS+REALITY outbound.
/// `mux = Some((concurrency, xudp_concurrency))` puts the UDP association on the
/// shared 9527 tunnel; `None` keeps the independent 666 form.
fn core_client_config(
    socks_port: u16,
    server: SocketAddr,
    flow: &str,
    mux: Option<(i16, i16)>,
) -> String {
    let mut outbound = serde_json::json!({
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": "127.0.0.1",
                    "port": server.port(),
                    "users": [{"id": UUID, "encryption": "none", "flow": flow}]
                }
            ]
        },
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "fingerprint": "chrome",
                "serverName": SERVER_NAME,
                "publicKey": PUBLIC_KEY,
                "shortId": SHORT_ID
            }
        },
        "tag": "vless-reality-out"
    });
    if let Some((concurrency, xudp_concurrency)) = mux {
        outbound["mux"] = serde_json::json!({
            "enabled": true,
            "concurrency": concurrency,
            "xudpConcurrency": xudp_concurrency
        });
    }
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": true},
                "tag": "socks-in"
            }
        ],
        "outbounds": [outbound]
    })
    .to_string()
}

/// Plain-TLS vless inbound serving as the camouflage target for the
/// xray-core REALITY server (the target must be a live TLS endpoint).
fn xray_core_tls_target_config(tls_port: u16) -> String {
    let cert = xray_core_tls_cert(SERVER_NAME);
    camo_tls_target_config(&cert, tls_port, UUID)
}

/// Two-process xray-core server: camouflage TLS target + REALITY inbound.
/// Returns the guards in drop order (target first is fine either way).
fn spawn_core_reality_server(
    scope: &str,
    tls_port: u16,
    reality_port: u16,
    client_flow: &str,
) -> (common::guard::ProcessGuard, common::guard::ProcessGuard) {
    let tls_addr = loopback(tls_port);
    let target = spawn_xray_core(&temp_config(
        &format!("{scope}-tls-target"),
        xray_core_tls_target_config(tls_port),
    ));
    wait_listening(tls_addr, "xray-core TLS target");

    let reality_addr = loopback(reality_port);
    let reality = spawn_xray_core(&temp_config(
        &format!("{scope}-reality"),
        reality_server_config(reality_port, tls_addr, client_flow),
    ));
    wait_listening(reality_addr, "xray-core REALITY server");
    (target, reality)
}

/// Bind a UDP echo on `addr`; `Err` when the host refuses the port (test
/// callers skip instead of failing on environment limits).
async fn try_udp_echo(addr: SocketAddr) -> std::io::Result<()> {
    let socket = UdpSocket::bind(addr).await?;
    tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    Ok(())
}

/// Assert nothing comes back on the associate within the budget: the
/// client-local UDP gate must silence the route, not produce a reply.
async fn assert_no_reply(udp: &UdpSocket, relay_addr: SocketAddr, dst: SocketAddr, payload: &[u8]) {
    udp.send_to(&socks::udp_frame_ipv4(dst, payload), relay_addr)
        .await
        .expect("send associate datagram");
    let mut buf = [0u8; 2048];
    match timeout(NO_REPLY_TIMEOUT, udp.recv_from(&mut buf)).await {
        Err(_) => {}
        Ok(Ok((n, from))) => {
            panic!("route to {dst} must be rejected client-locally, got {n} bytes from {from}")
        }
        Ok(Err(e)) => panic!("recv_from failed: {e}"),
    }
}

fn require_xray_core() -> Option<std::path::PathBuf> {
    let core_bin = xray_core_bin();
    if !core_bin.exists() {
        println!(
            "xray-core binary not found at {}; skipping interop test",
            core_bin.display()
        );
        return None;
    }
    Some(core_bin)
}

// 1: xray-core client (Vision, 666 form) -> XUN server

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_client_vision_xudp_udp_through_xray_rs_server() {
    if require_xray_core().is_none() {
        return;
    }
    let echo_addr = loopback(C2RS_ECHO_PORT);
    let reality_addr = loopback(C2RS_REALITY_PORT);
    let socks_addr = loopback(C2RS_SOCKS_PORT);

    udp_echo(echo_addr).await;

    let server = spawn_xray_rs(&temp_config(
        "core2rs-server",
        reality_server_config(reality_addr.port(), loopback(UNBOUND_TARGET_1), FLOW_VISION),
    ));
    wait_listening(reality_addr, "XUN REALITY server");

    // Vision flow, no mux block: the core client rewrites every UDP request
    // to the independent XUDP 666 form.
    let client = spawn_xray_core(&temp_config(
        "core2rs-client",
        core_client_config(socks_addr.port(), reality_addr, FLOW_VISION, None),
    ));
    wait_listening(socks_addr, "xray-core SOCKS5 inbound");

    let (control, relay_addr) = socks::udp_associate(socks_addr).await;
    let udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client udp");

    socks::assert_udp_roundtrip(
        &udp,
        relay_addr,
        echo_addr,
        b"xudp-666-core2rs-small",
        DATAGRAM_TIMEOUT,
    )
    .await;
    socks::assert_udp_roundtrip(
        &udp,
        relay_addr,
        echo_addr,
        &[0xA5u8; 257],
        DATAGRAM_TIMEOUT,
    )
    .await;
    socks::assert_udp_roundtrip(
        &udp,
        relay_addr,
        echo_addr,
        &[0x5Au8; 1000],
        DATAGRAM_TIMEOUT,
    )
    .await;

    drop(udp);
    drop(control);
    drop(client);
    drop(server);
}

// 2: XUN client (Vision, 666 form) -> xray-core server

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xray_rs_client_vision_xudp_udp_through_xray_core_server() {
    if require_xray_core().is_none() {
        return;
    }
    let echo_addr = loopback(RS2CORE_ECHO_PORT);

    udp_echo(echo_addr).await;

    let (target, reality) = spawn_core_reality_server(
        "rs2core",
        RS2CORE_TLS_PORT,
        RS2CORE_REALITY_PORT,
        FLOW_VISION,
    );

    let client = spawn_xray_rs(&temp_config(
        "rs2core-client",
        rs_client_config(
            RS2CORE_SOCKS_PORT,
            loopback(RS2CORE_REALITY_PORT),
            FLOW_VISION,
        ),
    ));
    wait_listening(loopback(RS2CORE_SOCKS_PORT), "XUN SOCKS5 inbound");

    let (control, relay_addr) = socks::udp_associate(loopback(RS2CORE_SOCKS_PORT)).await;
    let udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client udp");

    socks::assert_udp_roundtrip(
        &udp,
        relay_addr,
        echo_addr,
        b"xudp-666-rs2core-small",
        DATAGRAM_TIMEOUT,
    )
    .await;
    socks::assert_udp_roundtrip(
        &udp,
        relay_addr,
        echo_addr,
        &[0x11u8; 512],
        DATAGRAM_TIMEOUT,
    )
    .await;

    drop(udp);
    drop(control);
    drop(client);
    drop(reality);
    drop(target);
}

// 3/4: the outbound UDP/443 gate (outbound-only, flow suffix)

/// Both arms of the flow-suffix gate in one test: the two client processes
/// would race for the UDP 443 bind in parallel, so they share one stack.
/// Without the `-udp443` suffix, Vision UDP to port 443 must be refused
/// client-locally (`XTLS rejected UDP/443 traffic`): a bound UDP/443 echo
/// stays silent while a regular destination on the
/// same association keeps echoing. With the suffix, UDP/443 rides XUDP 666
/// and echoes (the suffix normalizes back to plain Vision on the wire).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xray_rs_client_udp443_gate_follows_flow_suffix() {
    if require_xray_core().is_none() {
        return;
    }
    let echo_addr = loopback(UDP443_NEG_ECHO_PORT);
    let udp443_addr = SocketAddr::from(([127, 0, 0, 1], 443));
    if try_udp_echo(udp443_addr).await.is_err() {
        println!("UDP 127.0.0.1:443 unavailable on this host; skipping UDP/443 gate test");
        return;
    }

    udp_echo(echo_addr).await;

    let (target, reality) = spawn_core_reality_server(
        "udp443",
        UDP443_NEG_TLS_PORT,
        UDP443_NEG_REALITY_PORT,
        FLOW_VISION,
    );

    // Negative arm: no suffix → client-local rejection.
    let neg_client = spawn_xray_rs(&temp_config(
        "udp443-neg-client",
        rs_client_config(
            UDP443_NEG_SOCKS_PORT,
            loopback(UDP443_NEG_REALITY_PORT),
            FLOW_VISION,
        ),
    ));
    wait_listening(loopback(UDP443_NEG_SOCKS_PORT), "XUN SOCKS5 inbound");

    let (neg_control, neg_relay) = socks::udp_associate(loopback(UDP443_NEG_SOCKS_PORT)).await;
    let neg_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client udp");

    assert_no_reply(&neg_udp, neg_relay, udp443_addr, b"xudp-443-must-die").await;

    // The gate kills only the 443 route: the association itself stays up.
    socks::assert_udp_roundtrip(
        &neg_udp,
        neg_relay,
        echo_addr,
        b"xudp-443-neg-survivor",
        DATAGRAM_TIMEOUT,
    )
    .await;

    // Positive arm: `-udp443` suffix → the 443 destination echoes.
    let pos_client = spawn_xray_rs(&temp_config(
        "udp443-pos-client",
        rs_client_config(
            UDP443_POS_SOCKS_PORT,
            loopback(UDP443_NEG_REALITY_PORT),
            FLOW_VISION_UDP443,
        ),
    ));
    wait_listening(loopback(UDP443_POS_SOCKS_PORT), "XUN SOCKS5 inbound");

    let (pos_control, pos_relay) = socks::udp_associate(loopback(UDP443_POS_SOCKS_PORT)).await;
    let pos_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client udp");

    socks::assert_udp_roundtrip(
        &pos_udp,
        pos_relay,
        udp443_addr,
        b"xudp-443-suffix-allowed",
        DATAGRAM_TIMEOUT,
    )
    .await;

    drop(pos_udp);
    drop(pos_control);
    drop(neg_udp);
    drop(neg_control);
    drop(pos_client);
    drop(neg_client);
    drop(reality);
    drop(target);
}

// 5: XUN client (Vision) -> XUN server loopback

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xray_rs_vision_xudp_loopback() {
    let echo_addr = loopback(RSLOOP_ECHO_PORT);
    let reality_addr = loopback(RSLOOP_REALITY_PORT);

    udp_echo(echo_addr).await;

    let server = spawn_xray_rs(&temp_config(
        "rsloop-server",
        reality_server_config(reality_addr.port(), loopback(UNBOUND_TARGET_2), FLOW_VISION),
    ));
    wait_listening(reality_addr, "XUN REALITY server");

    let client = spawn_xray_rs(&temp_config(
        "rsloop-client",
        rs_client_config(RSLOOP_SOCKS_PORT, reality_addr, FLOW_VISION),
    ));
    wait_listening(loopback(RSLOOP_SOCKS_PORT), "XUN SOCKS5 inbound");

    let (control, relay_addr) = socks::udp_associate(loopback(RSLOOP_SOCKS_PORT)).await;
    let udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client udp");

    socks::assert_udp_roundtrip(
        &udp,
        relay_addr,
        echo_addr,
        b"xudp-loopback-small",
        DATAGRAM_TIMEOUT,
    )
    .await;
    socks::assert_udp_roundtrip(
        &udp,
        relay_addr,
        echo_addr,
        &[0xA5u8; 257],
        DATAGRAM_TIMEOUT,
    )
    .await;
    socks::assert_udp_roundtrip(
        &udp,
        relay_addr,
        echo_addr,
        &[0x5Au8; 1000],
        DATAGRAM_TIMEOUT,
    )
    .await;

    drop(udp);
    drop(control);
    drop(client);
    drop(server);
}

// 6: xray-core client (mux 9527 form) -> XUN server

/// `mux.xudpConcurrency > 0` dispatches UDP through the shared mux tunnel
/// (9527 form, GlobalID tail on the New frame) instead of 666.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_client_mux_xudp_udp_through_xray_rs_server() {
    if require_xray_core().is_none() {
        return;
    }
    let echo_addr = loopback(MUX_ECHO_PORT);
    let reality_addr = loopback(MUX_REALITY_PORT);

    udp_echo(echo_addr).await;

    let server = spawn_xray_rs(&temp_config(
        "mux-xudp-server",
        reality_server_config(reality_addr.port(), loopback(UNBOUND_TARGET_3), ""),
    ));
    wait_listening(reality_addr, "XUN REALITY server");

    let client = spawn_xray_core(&temp_config(
        "mux-xudp-client",
        core_client_config(MUX_SOCKS_PORT, reality_addr, "", Some((8, 8))),
    ));
    wait_listening(loopback(MUX_SOCKS_PORT), "xray-core SOCKS5 inbound");

    let (control, relay_addr) = socks::udp_associate(loopback(MUX_SOCKS_PORT)).await;
    let udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client udp");

    socks::assert_udp_roundtrip(
        &udp,
        relay_addr,
        echo_addr,
        b"xudp-9527-core2rs-small",
        DATAGRAM_TIMEOUT,
    )
    .await;
    socks::assert_udp_roundtrip(
        &udp,
        relay_addr,
        echo_addr,
        &[0x11u8; 512],
        DATAGRAM_TIMEOUT,
    )
    .await;

    drop(udp);
    drop(control);
    drop(client);
    drop(server);
}

// 7: one source, two destinations concurrently (GlobalID regression guard)

/// The rs client derives XUDP GlobalIDs from source+destination
/// (docs/design/udp-over-mux-xudp.md). If the derivation regressed to source-only, the second
/// destination's New would hit the server's GlobalID registry and evict the
/// first session, killing its route mid-test.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_source_two_destinations_keep_independent_xudp_sessions() {
    if require_xray_core().is_none() {
        return;
    }
    let dns_addr = loopback(CONC_DNS_ECHO_PORT);
    let quic_addr = loopback(CONC_QUIC_ECHO_PORT);

    udp_echo(dns_addr).await;
    udp_echo(quic_addr).await;

    let (target, reality) =
        spawn_core_reality_server("concurrent", CONC_TLS_PORT, CONC_REALITY_PORT, FLOW_VISION);

    let client = spawn_xray_rs(&temp_config(
        "concurrent-client",
        rs_client_config(CONC_SOCKS_PORT, loopback(CONC_REALITY_PORT), FLOW_VISION),
    ));
    wait_listening(loopback(CONC_SOCKS_PORT), "XUN SOCKS5 inbound");

    let (control, relay_addr) = socks::udp_associate(loopback(CONC_SOCKS_PORT)).await;
    let udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client udp");

    // Interleave: each destination keeps echoing after the other one's
    // XUDP session has been mounted on the server.
    for round in 0..4 {
        socks::assert_udp_roundtrip(
            &udp,
            relay_addr,
            dns_addr,
            format!("dns probe #{round}").as_bytes(),
            DATAGRAM_TIMEOUT,
        )
        .await;
        socks::assert_udp_roundtrip(
            &udp,
            relay_addr,
            quic_addr,
            format!("quic probe #{round}").as_bytes(),
            DATAGRAM_TIMEOUT,
        )
        .await;
    }

    drop(udp);
    drop(control);
    drop(client);
    drop(reality);
    drop(target);
}

impl ProcessGuard {
    fn id(&self) -> u32 {
        self.child.id()
    }
}

fn spawn_udp_echo(socket: UdpSocket) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4_096];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
}

/// One SOCKS5 UDP association through a XUN Vision client, reaching
/// `ENTRIES` distinct destinations. The rs client derives one Global ID per
/// `source|destination` pair on its 666 path, so every destination opens its
/// own XUDP tunnel and mints one server registry entry with one upstream
/// UDP socket.
///
/// The turn order keeps the decisive states observable: all `ENTRIES` are
/// live before the capacity snapshot; the next destination is refused while
/// every entry is `Active` and the held ones keep working; closing the
/// association moves the whole registry to `Expiring`, and the next
/// association is admitted by recycling one of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual registry capacity: Linux; cargo test --release -p xray-bin --test xudp_interop xudp_registry_capacity_1024 -- --ignored --nocapture --test-threads=1"]
async fn xudp_registry_capacity_1024() {
    const ENTRIES: usize = 1_024;
    const K_CAP_KIB: u64 = 256;
    const R_K_KIB: u64 = 256 * 1_024;
    const PER_SOCKET_REQUEST_KIB: u64 = 128;
    const RSS_PATHOLOGICAL_CEILING_KIB: u64 = 128 * 1_024;
    const NO_REPLY: Duration = Duration::from_secs(3);
    const EXPIRING_SETTLE: Duration = Duration::from_secs(5);
    const RECYCLE_BUDGET: Duration = Duration::from_secs(10);

    let echo_addr = loopback(XUDP_CAP_ECHO_PORT);
    let reality_addr = loopback(XUDP_CAP_REALITY_PORT);
    let socks_addr = loopback(XUDP_CAP_SOCKS_PORT);
    udp_echo(echo_addr).await;

    let mut destinations = Vec::with_capacity(ENTRIES);
    for _ in 0..ENTRIES {
        let socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind capacity echo socket");
        destinations.push(socket.local_addr().expect("capacity echo address"));
        spawn_udp_echo(socket);
    }

    let server = spawn_xray_rs(&temp_config(
        "xudp-capacity-server",
        reality_server_config(reality_addr.port(), loopback(UNBOUND_TARGET_3), FLOW_VISION),
    ));
    wait_listening(reality_addr, "XUN REALITY server (xudp capacity)");
    let pid = server.id();
    let base = snapshot(pid);

    let client = spawn_xray_rs(&temp_config(
        "xudp-capacity-client",
        rs_client_config(socks_addr.port(), reality_addr, FLOW_VISION),
    ));
    wait_listening(socks_addr, "XUN SOCKS5 inbound (xudp capacity)");

    println!("== xudp_registry_capacity_1024 ==");
    println!("base: {base}");

    let (control, relay) = socks::udp_associate(socks_addr).await;
    let udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind capacity client udp socket");
    for (i, destination) in destinations.iter().enumerate() {
        let payload = format!("xudp-capacity-{i}").into_bytes();
        socks::assert_udp_roundtrip(&udp, relay, *destination, &payload, DATAGRAM_TIMEOUT).await;
    }
    println!("{ENTRIES} registry entries round-tripped on one association");

    let steady = snapshot(pid);
    println!("steady (all entries active): {steady}");
    println!("client at steady: {}", snapshot(client.id()));
    let fd_growth = steady.fd_growth(&base);
    println!("fd growth: {fd_growth} (one tunnel socket and one upstream socket per entry)");
    assert!(
        fd_growth >= 2 * ENTRIES as u64 - 16,
        "fd growth {fd_growth} must cover the tunnel and upstream socket of every entry"
    );

    match udp_socket_memory(pid) {
        Some(memory) => {
            println!("kernel udp: {memory}");
            assert_eq!(
                memory.sockets, ENTRIES as u64,
                "each registry entry owns exactly one upstream UDP socket"
            );
            let per_socket = memory.request_kib_per_socket();
            println!("booked kernel per socket: {per_socket} KiB");
            assert!(
                per_socket <= 2 * K_CAP_KIB,
                "a socket must not book more than its doubled request ({K_CAP_KIB} KiB per direction), got {per_socket} KiB"
            );
            let requested_kib = memory.sockets * PER_SOCKET_REQUEST_KIB * 2;
            let per_association_kib = requested_kib / ENTRIES as u64;
            println!(
                "association request budget: {per_association_kib} KiB \
                 (1 socket x {PER_SOCKET_REQUEST_KIB} KiB x 2 directions), K_cap {K_CAP_KIB} KiB -> {:.2}x",
                per_association_kib as f64 / K_CAP_KIB as f64
            );
            println!(
                "workload request budget: {requested_kib} KiB, R_k {R_K_KIB} KiB -> {:.2}x",
                requested_kib as f64 / R_K_KIB as f64
            );
        }
        None => println!("kernel udp: n/a (ss not installed)"),
    }

    let growth_kib = steady.rss_kib.saturating_sub(base.rss_kib);
    println!(
        "rss growth: {growth_kib} KiB ({} KiB/entry)",
        growth_kib / ENTRIES as u64
    );
    assert!(
        growth_kib <= RSS_PATHOLOGICAL_CEILING_KIB,
        "rss growth {growth_kib} KiB exceeds the {RSS_PATHOLOGICAL_CEILING_KIB} KiB ceiling"
    );

    let extra = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind over-capacity echo socket");
    let extra_destination = extra.local_addr().expect("over-capacity echo address");
    spawn_udp_echo(extra);
    udp.send_to(
        &socks::udp_frame_ipv4(extra_destination, b"over-capacity"),
        relay,
    )
    .await
    .expect("send over-capacity datagram");
    let mut reply = vec![0u8; 4_096];
    assert!(
        timeout(NO_REPLY, udp.recv_from(&mut reply)).await.is_err(),
        "a destination above the entry limit must be refused while every entry is live"
    );
    println!(
        "destination {} refused (no reply within {NO_REPLY:?})",
        ENTRIES + 1
    );

    socks::assert_udp_roundtrip(
        &udp,
        relay,
        destinations[0],
        b"capacity-control-probe",
        DATAGRAM_TIMEOUT,
    )
    .await;
    println!("held entries still answer after the refusal");

    drop(udp);
    drop(control);
    tokio::time::sleep(EXPIRING_SETTLE).await;
    if let Some(memory) = udp_socket_memory(pid) {
        println!(
            "after association close (+{EXPIRING_SETTLE:?}): {} udp sockets",
            memory.sockets
        );
    }
    println!("client after close: {}", snapshot(client.id()));
    println!("server after close: {}", snapshot(pid));

    let (recycle_control, recycle_relay) = socks::udp_associate(socks_addr).await;
    let recycle_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind recycle client udp socket");
    let deadline = tokio::time::Instant::now() + RECYCLE_BUDGET;
    loop {
        recycle_udp
            .send_to(
                &socks::udp_frame_ipv4(destinations[0], b"recycle-probe"),
                recycle_relay,
            )
            .await
            .expect("send recycle datagram");
        if let Ok(Ok((n, _from))) =
            timeout(Duration::from_secs(1), recycle_udp.recv_from(&mut reply)).await
        {
            assert!(n > 10, "recycle reply too short: {n}");
            break;
        }
        println!("recycle attempt missed");
        assert!(
            tokio::time::Instant::now() < deadline,
            "an expiring entry must be recycled for a new association"
        );
    }
    println!("expiring entry recycled for a new association");

    drop(recycle_udp);
    drop(recycle_control);
    drop(client);
    drop(server);
}
