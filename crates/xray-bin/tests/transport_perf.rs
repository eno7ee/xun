//! WebSocket / HTTPUpgrade throughput (manual, release build).
//!
//! Each arm pairs a XUN server with a XUN client over plain
//! VLESS (`security=none`): REALITY cannot stack on ws/httpupgrade, so
//! the supported combination is the plain one. The volume leg mirrors
//! `xhttp_interop`'s 10 MiB harness: `stream_volume` pushes 10 MiB while
//! concurrently reading the echo back, and the reported rate is the
//! aggregate up+down bit rate over that round trip.
//!
//! ```text
//! cargo test --release -p xray-bin --test transport_perf -- --ignored --nocapture --test-threads=1
//! ```

use std::net::SocketAddr;
use std::time::Duration;

mod common;
use common::net::{spawn_tcp_echo_thread, wait_listening};
use common::socks::stream_volume;
use common::spawn_xray::spawn_xray_rs;

const WS_TRANSPORT_PORT: u16 = 19650;
const WS_SOCKS_PORT: u16 = 19651;
const WS_ECHO_PORT: u16 = 19652;

const HU_TRANSPORT_PORT: u16 = 19653;
const HU_SOCKS_PORT: u16 = 19654;
const HU_ECHO_PORT: u16 = 19655;

const PRIVATE_TRANSPORT_BYTES: usize = 10 * 1024 * 1024;
const ACCEPT_GBPS: f64 = 1.0;
const UUID: &str = "12345678-1234-1234-1234-123456789abc";

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn temp_config(name: &str, content: String) -> String {
    common::config::temp_config("transport-perf", name, &content)
}

/// Stream settings for one plain-VLESS transport arm.
fn stream_settings(network: &str) -> serde_json::Value {
    let mut settings = serde_json::json!({
        "network": network,
        "security": "none",
    });
    match network {
        "ws" => {
            settings["wsSettings"] = serde_json::json!({"path": "/ws-perf"});
        }
        _ => {
            settings["httpupgradeSettings"] = serde_json::json!({"path": "/hu-perf"});
        }
    }
    settings
}

fn server_config(network: &str, port: u16) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": UUID, "flow": ""}],
                "decryption": "none"
            },
            "streamSettings": stream_settings(network),
            "tag": "vless-in"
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

fn client_config(network: &str, socks_port: u16, server_port: u16) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"udp": true},
            "tag": "socks-in"
        }],
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": server_port,
                    "users": [{"id": UUID, "encryption": "none", "flow": ""}]
                }]
            },
            "streamSettings": stream_settings(network),
            "tag": "vless-out"
        }]
    })
    .to_string()
}

/// One 10 MiB round trip through a fresh rs client/server pair; returns
/// the aggregate up+down rate in Gbps.
fn run_arm(
    label: &str,
    network: &str,
    transport_port: u16,
    socks_port: u16,
    echo_port: u16,
) -> f64 {
    let echo_addr = loopback(echo_port);
    let transport_addr = loopback(transport_port);
    let socks_addr = loopback(socks_port);
    spawn_tcp_echo_thread(echo_addr);

    let _server = spawn_xray_rs(&temp_config(
        &format!("{label}-server"),
        server_config(network, transport_port),
    ));
    wait_listening(transport_addr, &format!("{label} server"));
    let _client = spawn_xray_rs(&temp_config(
        &format!("{label}-client"),
        client_config(network, socks_port, transport_port),
    ));
    wait_listening(socks_addr, &format!("{label} SOCKS inbound"));

    let elapsed: Duration = stream_volume(socks_addr, echo_addr, PRIVATE_TRANSPORT_BYTES);
    let gbps = (2.0 * PRIVATE_TRANSPORT_BYTES as f64 * 8.0) / elapsed.as_secs_f64() / 1e9;
    println!(
        "{label}: 10 MiB round trip in {elapsed:?} ({gbps:.2} Gbps aggregate up+down, single direction {:.2} Gbps)",
        gbps / 2.0
    );
    gbps
}

fn assert_arm(label: &str, network: &str, transport_port: u16, socks_port: u16, echo_port: u16) {
    let gbps = run_arm(label, network, transport_port, socks_port, echo_port);
    assert!(
        gbps >= ACCEPT_GBPS,
        "{label} throughput {gbps:.2} Gbps is below the {:.1} Gbps acceptance line",
        ACCEPT_GBPS
    );
}

#[test]
#[ignore = "manual throughput measurement; cargo test --release -p xray-bin --test transport_perf -- --ignored --nocapture --test-threads=1"]
fn ws_throughput_10mib() {
    assert_arm("ws", "ws", WS_TRANSPORT_PORT, WS_SOCKS_PORT, WS_ECHO_PORT);
}

#[test]
#[ignore = "manual throughput measurement; cargo test --release -p xray-bin --test transport_perf -- --ignored --nocapture --test-threads=1"]
fn httpupgrade_throughput_10mib() {
    assert_arm(
        "httpupgrade",
        "httpupgrade",
        HU_TRANSPORT_PORT,
        HU_SOCKS_PORT,
        HU_ECHO_PORT,
    );
}
