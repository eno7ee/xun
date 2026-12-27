//! Standard TLS (`security: tls`) over TCP, WebSocket, HTTPUpgrade and XHTTP
//! in both directions against the pinned xray-core binary.
//!
//! Requires `xray-core-bin/xray` or `XRAY_CORE_BIN`.
//! Run: `cargo nextest run -p xray-bin --test tls_interop`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

mod common;
#[path = "common/transport.rs"]
mod transport;

use common::cert::relabel_key_armor;
use common::config::temp_config;
use common::net::wait_listening;
use common::xray_core_bin::xray_core_bin;
use transport::{Direction, assert_echo_data, client_config, server_config};

const TCP_RS2CORE_BASE_PORT: u16 = 19740;
const TCP_C2RS_BASE_PORT: u16 = 19743;
const WS_RS2CORE_BASE_PORT: u16 = 19746;
const WS_C2RS_BASE_PORT: u16 = 19749;
const HU_RS2CORE_BASE_PORT: u16 = 19752;
const HU_C2RS_BASE_PORT: u16 = 19755;
const XHTTP_RS2CORE_BASE_PORT: u16 = 19758;
const XHTTP_C2RS_BASE_PORT: u16 = 19761;

const SERVER_NAME: &str = "tls.interop.test";

#[derive(Clone, Copy)]
enum Transport {
    Tcp,
    Ws,
    HttpUpgrade,
    Xhttp,
}

impl Transport {
    fn network(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ws => "ws",
            Self::HttpUpgrade => "httpupgrade",
            Self::Xhttp => "xhttp",
        }
    }
}

impl Transport {
    fn stream_settings(
        self,
        server: bool,
        cert_lines: &[String],
        key_lines: &[String],
    ) -> serde_json::Value {
        let tls_settings = if server {
            serde_json::json!({
                "certificates": [{
                    "certificate": cert_lines,
                    "key": key_lines
                }]
            })
        } else {
            serde_json::json!({
                "serverName": SERVER_NAME,
                "disableSystemRoot": true,
                "certificates": [{
                    "certificate": cert_lines,
                    "usage": "verify"
                }]
            })
        };
        let mut stream = serde_json::json!({
            "network": self.network(),
            "security": "tls",
            "tlsSettings": tls_settings
        });
        match self {
            Self::Tcp => {}
            Self::Ws => stream["wsSettings"] = serde_json::json!({"path": "/ws"}),
            Self::HttpUpgrade => {
                stream["httpupgradeSettings"] = serde_json::json!({"path": "/hu"});
            }
            Self::Xhttp => {
                stream["xhttpSettings"] =
                    serde_json::json!({"path": "/xhttp", "mode": "stream-one"});
            }
        }
        stream
    }
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn config_path(name: &str, content: &str) -> String {
    temp_config("tls-interop", name, content)
}

fn mint_ca_material(server_name: &str) -> (Vec<String>, Vec<String>) {
    let out = Command::new(xray_core_bin())
        .args([
            "tls",
            "cert",
            "--ca",
            "--domain",
            server_name,
            "--expire",
            "2h",
        ])
        .output()
        .expect("run xray tls cert --ca");
    assert!(
        out.status.success(),
        "xray tls cert --ca failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cert: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse xray tls cert output");
    let cert_lines: Vec<String> = cert["certificate"]
        .as_array()
        .expect("certificate array")
        .iter()
        .map(|line| line.as_str().expect("certificate line").to_string())
        .collect();
    let key_pem = cert["key"]
        .as_array()
        .expect("key array")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>()
        .join("\n");
    let key_lines = relabel_key_armor(&(key_pem + "\n"))
        .lines()
        .map(str::to_string)
        .collect();
    (cert_lines, key_lines)
}

struct TrackedEcho {
    accepted: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
}

fn spawn_tracked_echo(addr: SocketAddr) -> TrackedEcho {
    let listener = TcpListener::bind(addr).expect("bind echo");
    let accepted = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(AtomicUsize::new(0));
    let accepted_thread = Arc::clone(&accepted);
    let closed_thread = Arc::clone(&closed);
    thread::spawn(move || {
        while let Ok((mut socket, _)) = listener.accept() {
            accepted_thread.fetch_add(1, Ordering::SeqCst);
            let closed = Arc::clone(&closed_thread);
            thread::spawn(move || {
                let mut buf = [0u8; 16 * 1024];
                while let Ok(n) = socket.read(&mut buf) {
                    if n == 0 || socket.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                closed.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    TrackedEcho { accepted, closed }
}

fn wait_echo_closed(echo: &TrackedEcho, expected_min: usize, label: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let accepted = echo.accepted.load(Ordering::SeqCst);
        let closed = echo.closed.load(Ordering::SeqCst);
        if accepted >= expected_min && closed >= accepted {
            return;
        }
        if Instant::now() >= deadline {
            panic!(
                "{label}: echo connections did not close in time \
                 (accepted {accepted}, closed {closed}, expected at least {expected_min})"
            );
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn assert_echo_data_and_close(
    socks_addr: SocketAddr,
    echo_addr: SocketAddr,
    echo: &TrackedEcho,
    label: &str,
) {
    const WORKERS: usize = 4;
    assert_echo_data(socks_addr, echo_addr, label, WORKERS);
    wait_echo_closed(echo, WORKERS + 1, label);
}

fn run_direction(label: &str, base_port: u16, direction: Direction, transport: Transport) {
    let echo_port = base_port;
    let transport_port = base_port + 1;
    let socks_port = base_port + 2;
    let echo_addr = loopback(echo_port);
    let transport_addr = loopback(transport_port);
    let socks_addr = loopback(socks_port);

    let (cert_lines, key_lines) = mint_ca_material(SERVER_NAME);

    let echo = spawn_tracked_echo(echo_addr);

    let _server = direction.spawn_server(&config_path(
        &format!("{label}-server"),
        &server_config(
            transport_port,
            &transport.stream_settings(true, &cert_lines, &key_lines),
            "",
        ),
    ));
    wait_listening(transport_addr, &format!("{label} TLS server"));

    let _client = direction.spawn_client(&config_path(
        &format!("{label}-client"),
        &client_config(
            socks_port,
            transport_port,
            &transport.stream_settings(false, &cert_lines, &key_lines),
            "",
        ),
    ));
    wait_listening(socks_addr, &format!("{label} SOCKS inbound"));

    assert_echo_data_and_close(socks_addr, echo_addr, &echo, label);
}

#[test]
fn xray_rs_client_tcp_tls_through_xray_core_server() {
    run_direction(
        "rs-to-core-tcp-tls",
        TCP_RS2CORE_BASE_PORT,
        Direction::RsClientToCoreServer,
        Transport::Tcp,
    );
}

#[test]
fn xray_core_client_tcp_tls_through_xray_rs_server() {
    run_direction(
        "core-to-rs-tcp-tls",
        TCP_C2RS_BASE_PORT,
        Direction::CoreClientToRsServer,
        Transport::Tcp,
    );
}

#[test]
fn xray_rs_client_ws_tls_through_xray_core_server() {
    run_direction(
        "rs-to-core-ws-tls",
        WS_RS2CORE_BASE_PORT,
        Direction::RsClientToCoreServer,
        Transport::Ws,
    );
}

#[test]
fn xray_core_client_ws_tls_through_xray_rs_server() {
    run_direction(
        "core-to-rs-ws-tls",
        WS_C2RS_BASE_PORT,
        Direction::CoreClientToRsServer,
        Transport::Ws,
    );
}

#[test]
fn xray_rs_client_httpupgrade_tls_through_xray_core_server() {
    run_direction(
        "rs-to-core-httpupgrade-tls",
        HU_RS2CORE_BASE_PORT,
        Direction::RsClientToCoreServer,
        Transport::HttpUpgrade,
    );
}

#[test]
fn xray_core_client_httpupgrade_tls_through_xray_rs_server() {
    run_direction(
        "core-to-rs-httpupgrade-tls",
        HU_C2RS_BASE_PORT,
        Direction::CoreClientToRsServer,
        Transport::HttpUpgrade,
    );
}

#[test]
fn xray_rs_client_xhttp_tls_through_xray_core_server() {
    run_direction(
        "rs-to-core-xhttp-tls",
        XHTTP_RS2CORE_BASE_PORT,
        Direction::RsClientToCoreServer,
        Transport::Xhttp,
    );
}

#[test]
fn xray_core_client_xhttp_tls_through_xray_rs_server() {
    run_direction(
        "core-to-rs-xhttp-tls",
        XHTTP_C2RS_BASE_PORT,
        Direction::CoreClientToRsServer,
        Transport::Xhttp,
    );
}
