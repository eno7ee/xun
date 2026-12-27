//! Plain VLESS WebSocket and HTTPUpgrade (`security=none`) and TCP Vision
//! interop against the pinned xray-core binary in both directions.
//!
//! Requires `xray-core-bin/xray` or `XRAY_CORE_BIN`.
//! Run: `cargo nextest run -p xray-bin --test transport_interop`.

use std::net::SocketAddr;

mod common;
#[path = "common/transport.rs"]
mod transport;

use common::cert::spawn_xray_core_tls_target;
use common::config::temp_config;
use common::net::{spawn_tcp_echo_thread, wait_listening};
use common::xray_core_bin::xray_core_bin;
use transport::{Direction, UUID, assert_echo_data, client_config, server_config};

const WS_C2RS_BASE_PORT: u16 = 19720;
const WS_RS2CORE_BASE_PORT: u16 = 19723;
const HU_C2RS_BASE_PORT: u16 = 19726;
const HU_RS2CORE_BASE_PORT: u16 = 19729;
const VISION_C2RS_BASE_PORT: u16 = 19732;
const VISION_C2RS_UNBOUND_DEST_PORT: u16 = 19739;
const VISION_RS2CORE_BASE_PORT: u16 = 19735;
const VISION_RS2CORE_TLS_PORT: u16 = 19738;

const FLOW_VISION: &str = "xtls-rprx-vision";

const PRIVATE_KEY: &str = "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE";
const PUBLIC_KEY: &str = "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4";
const SERVER_NAME: &str = "addons.mozilla.org";
const SHORT_ID: &str = "abcd1234";

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn config_path(name: &str, content: &str) -> String {
    temp_config("transport-interop", name, content)
}

fn ws_stream_settings(path: &str) -> serde_json::Value {
    serde_json::json!({
        "network": "ws",
        "security": "none",
        "wsSettings": {"path": path}
    })
}

fn httpupgrade_stream_settings(path: &str) -> serde_json::Value {
    serde_json::json!({
        "network": "httpupgrade",
        "security": "none",
        "httpupgradeSettings": {"path": path}
    })
}

fn reality_server_stream_settings(dest: SocketAddr) -> serde_json::Value {
    serde_json::json!({
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
            "dest": dest.to_string(),
            "serverNames": [SERVER_NAME],
            "privateKey": PRIVATE_KEY,
            "shortIds": [SHORT_ID],
            "maxTimeDiff": 60000
        }
    })
}

fn reality_client_stream_settings() -> serde_json::Value {
    serde_json::json!({
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
            "fingerprint": "firefox",
            "serverName": SERVER_NAME,
            "publicKey": PUBLIC_KEY,
            "shortId": SHORT_ID
        }
    })
}

fn run_direction(
    label: &str,
    base_port: u16,
    direction: Direction,
    server_stream_settings: serde_json::Value,
    client_stream_settings: serde_json::Value,
    flow: &str,
) {
    let echo_port = base_port;
    let transport_port = base_port + 1;
    let socks_port = base_port + 2;
    let echo_addr = loopback(echo_port);
    let transport_addr = loopback(transport_port);
    let socks_addr = loopback(socks_port);

    spawn_tcp_echo_thread(echo_addr);

    let _server = direction.spawn_server(&config_path(
        &format!("{label}-server"),
        &server_config(transport_port, &server_stream_settings, flow),
    ));
    wait_listening(transport_addr, &format!("{label} server"));

    let _client = direction.spawn_client(&config_path(
        &format!("{label}-client"),
        &client_config(socks_port, transport_port, &client_stream_settings, flow),
    ));
    wait_listening(socks_addr, &format!("{label} SOCKS inbound"));

    assert_echo_data(socks_addr, echo_addr, label, 2);
}

#[test]
fn xray_core_client_ws_through_xray_rs_server() {
    run_direction(
        "core-to-rs-ws",
        WS_C2RS_BASE_PORT,
        Direction::CoreClientToRsServer,
        ws_stream_settings("/ws"),
        ws_stream_settings("/ws"),
        "",
    );
}

#[test]
fn xray_rs_client_ws_through_xray_core_server() {
    run_direction(
        "rs-to-core-ws",
        WS_RS2CORE_BASE_PORT,
        Direction::RsClientToCoreServer,
        ws_stream_settings("/ws"),
        ws_stream_settings("/ws"),
        "",
    );
}

#[test]
fn xray_core_client_httpupgrade_through_xray_rs_server() {
    run_direction(
        "core-to-rs-httpupgrade",
        HU_C2RS_BASE_PORT,
        Direction::CoreClientToRsServer,
        httpupgrade_stream_settings("/hu"),
        httpupgrade_stream_settings("/hu"),
        "",
    );
}

#[test]
fn xray_rs_client_httpupgrade_through_xray_core_server() {
    run_direction(
        "rs-to-core-httpupgrade",
        HU_RS2CORE_BASE_PORT,
        Direction::RsClientToCoreServer,
        httpupgrade_stream_settings("/hu"),
        httpupgrade_stream_settings("/hu"),
        "",
    );
}

#[test]
fn xray_core_client_tcp_vision_through_xray_rs_server() {
    run_direction(
        "core-to-rs-tcp-vision",
        VISION_C2RS_BASE_PORT,
        Direction::CoreClientToRsServer,
        reality_server_stream_settings(loopback(VISION_C2RS_UNBOUND_DEST_PORT)),
        reality_client_stream_settings(),
        FLOW_VISION,
    );
}

#[test]
fn xray_rs_client_tcp_vision_through_xray_core_server() {
    let tls_target_addr = loopback(VISION_RS2CORE_TLS_PORT);
    let _tls_target = spawn_xray_core_tls_target(
        &xray_core_bin(),
        VISION_RS2CORE_TLS_PORT,
        SERVER_NAME,
        UUID,
        "transport-interop",
    );
    run_direction(
        "rs-to-core-tcp-vision",
        VISION_RS2CORE_BASE_PORT,
        Direction::RsClientToCoreServer,
        reality_server_stream_settings(tls_target_addr),
        reality_client_stream_settings(),
        FLOW_VISION,
    );
}
