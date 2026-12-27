//! Process-level TLS XHTTP stream-one H2 drain regressions: an idle pooled
//! client connection must not hold the server past its drain budget, and an
//! active stream must keep running while new streams are refused.
//!
//! Ports: echo/transport/SOCKS 19770-19772 and 19773-19775.

#![cfg(unix)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

mod common;
use common::config::temp_config;
use common::guard::ProcessGuard;
use common::net::{echo_roundtrip, loopback_addr, spawn_tcp_echo_thread, wait_listening};
use common::socks;
use common::spawn_xray::spawn_xray_rs;

const UUID: &str = "12345678-1234-1234-1234-123456789abc";
const SERVER_NAME: &str = "test.example.com";
const PATH: &str = "/xhttp";
const GRACE_SECS: u64 = 5;

const LEAF_PEM: &str = include_str!("../../xray-tls/tests/fixtures/pki/leaf.pem");
const INTERMEDIATE_PEM: &str =
    include_str!("../../xray-tls/tests/fixtures/pki/intermediate-ca.pem");
const LEAF_KEY_PEM: &str = include_str!("../../xray-tls/tests/fixtures/pki/leaf-key.pem");
const ROOT_PEM: &str = include_str!("../../xray-tls/tests/fixtures/pki/root-ca.pem");

fn server_config(port: u16, grace: u64) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "shutdownGracePeriod": grace,
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": UUID, "flow": ""}],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "xhttpSettings": {"path": PATH, "mode": "stream-one"},
                "tlsSettings": {
                    "certificates": [{
                        "certificate": LEAF_PEM,
                        "certChain": INTERMEDIATE_PEM,
                        "key": LEAF_KEY_PEM
                    }]
                }
            },
            "tag": "vless-xhttp-in"
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}
        }]
    })
    .to_string()
}

fn client_config(socks_port: u16, server_port: u16) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"udp": false},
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
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "xhttpSettings": {"path": PATH, "mode": "stream-one"},
                "tlsSettings": {
                    "serverName": SERVER_NAME,
                    "disableSystemRoot": true,
                    "certificates": [{"certificate": ROOT_PEM, "usage": "verify"}]
                }
            },
            "tag": "vless-xhttp-out"
        }]
    })
    .to_string()
}

fn spawn_stack(
    name: &str,
    echo_port: u16,
    server_port: u16,
    socks_port: u16,
) -> (ProcessGuard, ProcessGuard, SocketAddr, SocketAddr) {
    let echo_addr = loopback_addr(echo_port);
    spawn_tcp_echo_thread(echo_addr);

    let server_path = temp_config(
        "xhttp-shutdown",
        &format!("{name}-server.json"),
        &server_config(server_port, GRACE_SECS),
    );
    let server = spawn_xray_rs(&server_path);
    wait_listening(
        loopback_addr(server_port),
        &format!("{name} XHTTP TLS server"),
    );

    let client_path = temp_config(
        "xhttp-shutdown",
        &format!("{name}-client.json"),
        &client_config(socks_port, server_port),
    );
    let client = spawn_xray_rs(&client_path);
    wait_listening(loopback_addr(socks_port), &format!("{name} SOCKS inbound"));

    (server, client, echo_addr, loopback_addr(socks_port))
}

fn send_sigterm(guard: &ProcessGuard) {
    let pid = guard.child.id() as libc::pid_t;
    // SAFETY: `pid` is the live child's pid and `kill` only reads the two
    // scalars passed to it.
    let result = unsafe { libc::kill(pid, libc::SIGTERM) };
    assert_eq!(result, 0, "kill(SIGTERM)");
}

async fn wait_exit(guard: &mut ProcessGuard, timeout: Duration) -> Option<i32> {
    let deadline = Instant::now() + timeout;
    loop {
        match guard.child.try_wait().expect("poll server child") {
            Some(status) => return status.code(),
            None if Instant::now() >= deadline => return None,
            None => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_pooled_client_does_not_hold_drain_budget() {
    let (mut server, mut client, echo_addr, socks_addr) =
        spawn_stack("idle-pool", 19770, 19771, 19772);

    let mut tunnel = socks::connect_async(socks_addr, echo_addr)
        .await
        .expect("SOCKS connect before drain");
    echo_roundtrip(&mut tunnel, b"before-drain").await;
    drop(tunnel);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let started = Instant::now();
    send_sigterm(&server);
    let code = wait_exit(&mut server, Duration::from_secs(GRACE_SECS + 4)).await;
    let elapsed = started.elapsed();

    assert_eq!(code, Some(0), "drain must exit 0, took {elapsed:?}");
    assert!(
        elapsed < Duration::from_secs(GRACE_SECS),
        "drain must finish before the {GRACE_SECS}s budget, took {elapsed:?}"
    );
    assert!(
        client.child.try_wait().expect("poll client").is_none(),
        "client must stay alive after the server exits"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drain_keeps_active_stream_and_refuses_new_streams() {
    let (mut server, mut client, echo_addr, socks_addr) =
        spawn_stack("active-stream", 19773, 19774, 19775);

    let mut active = socks::connect_async(socks_addr, echo_addr)
        .await
        .expect("active SOCKS connect");
    echo_roundtrip(&mut active, b"before-drain").await;

    let started = Instant::now();
    send_sigterm(&server);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        server.child.try_wait().expect("poll server").is_none(),
        "server must keep draining the active stream"
    );

    let new_stream = tokio::time::timeout(
        Duration::from_secs(2),
        socks::connect_async(socks_addr, echo_addr),
    )
    .await;
    match new_stream {
        Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("drain must refuse new streams"),
        Err(_) => panic!("new stream attempt did not fail within budget"),
    }
    assert!(
        server.child.try_wait().expect("poll server").is_none(),
        "server must keep the active stream alive"
    );
    echo_roundtrip(&mut active, b"during-drain").await;
    drop(active);

    let code = wait_exit(&mut server, Duration::from_secs(5)).await;
    let elapsed = started.elapsed();
    assert_eq!(
        code,
        Some(0),
        "clean drain after active stream ended, took {elapsed:?}"
    );
    assert!(
        client.child.try_wait().expect("poll client").is_none(),
        "client must stay alive after the server exits"
    );
}
