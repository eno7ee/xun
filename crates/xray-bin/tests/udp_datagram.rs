//! Plain VLESS command 2: fragmented requests and bidirectional datagram framing.

#![cfg(unix)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

mod common;
use common::config::temp_config;
use common::guard::ProcessGuard;
use common::net::{loopback_addr, wait_listening};
use common::spawn_xray::spawn_xray_rs;

const VLESS_PORT: u16 = 19281;
const UUID: &str = "12345678-1234-1234-1234-123456789abc";

const STEP_TIMEOUT: Duration = Duration::from_secs(5);
const EXIT_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_GRACE_SECS: u64 = 5;
const QUIET_WINDOW: Duration = Duration::from_millis(200);

const PAYLOAD_ONE: &[u8] = b"vless-udp-first-datagram";
const PAYLOAD_TWO: &[u8] = b"vless-udp-second-datagram";
const PAYLOAD_THREE: &[u8] = b"vless-udp-third-datagram";
const RESPONSE_ONE: &[u8] = b"udp-reply-alpha-01";
const RESPONSE_TWO: &[u8] = b"udp-reply-bravo-02";
const RESPONSE_THREE: &[u8] = b"udp-reply-charlie-03";

fn server_config(echo: SocketAddr) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "shutdownGracePeriod": SHUTDOWN_GRACE_SECS,
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": VLESS_PORT,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": UUID, "flow": ""}],
                "decryption": "none"
            },
            "streamSettings": {"network": "tcp", "security": "none"},
            "tag": "vless-udp-in"
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {
                "finalRules": [{
                    "action": "allow",
                    "network": "udp",
                    "ip": ["127.0.0.1/32"],
                    "port": echo.port().to_string()
                }]
            }
        }]
    })
    .to_string()
}

fn udp_request(port: u16) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(26);
    bytes.push(0x00);
    bytes.extend_from_slice(uuid::Uuid::parse_str(UUID).unwrap().as_bytes());
    bytes.push(0x00);
    bytes.push(0x02);
    bytes.extend_from_slice(&port.to_be_bytes());
    bytes.push(0x01);
    bytes.extend_from_slice(&[127, 0, 0, 1]);
    assert_eq!(bytes.len(), 26);
    bytes
}

fn framed(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn write_step(stream: &mut TcpStream, bytes: &[u8]) {
    timeout(STEP_TIMEOUT, stream.write_all(bytes))
        .await
        .expect("stream write timed out")
        .expect("stream write failed");
}

async fn read_exact_step(stream: &mut TcpStream, buf: &mut [u8]) {
    timeout(STEP_TIMEOUT, stream.read_exact(buf))
        .await
        .expect("stream read timed out")
        .expect("stream closed before the expected bytes arrived");
}

async fn wait_exit(guard: &mut ProcessGuard, budget: Duration) -> Option<i32> {
    let deadline = Instant::now() + budget;
    loop {
        match guard.child.try_wait().expect("poll child") {
            Some(status) => return status.code(),
            None if Instant::now() >= deadline => return None,
            None => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
}

fn send_sigterm(guard: &ProcessGuard) {
    let pid = guard.child.id() as libc::pid_t;
    // SAFETY: `pid` is the live child's pid and `kill` only reads the two
    // scalars passed to it.
    let result = unsafe { libc::kill(pid, libc::SIGTERM) };
    assert_eq!(result, 0, "kill(SIGTERM)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_udp_association_handles_fragments_adjacent_frames_and_zero_length() {
    let target_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = target_socket.local_addr().expect("target local addr");
    let inbound_addr = loopback_addr(VLESS_PORT);

    let config_path = temp_config("udp-datagram", "server.json", &server_config(echo_addr));
    let mut server = spawn_xray_rs(&config_path);
    wait_listening(inbound_addr, "XUN plain VLESS inbound");

    let mut stream = timeout(STEP_TIMEOUT, TcpStream::connect(inbound_addr))
        .await
        .expect("connect timed out")
        .expect("connect plain VLESS inbound");
    let _ = stream.set_nodelay(true);

    let request = udp_request(echo_addr.port());
    for byte in &request {
        write_step(&mut stream, std::slice::from_ref(byte)).await;
    }

    let first = framed(PAYLOAD_ONE);
    write_step(&mut stream, &first[..1]).await;
    tokio::time::sleep(QUIET_WINDOW).await;
    write_step(&mut stream, &first[1..12]).await;
    tokio::time::sleep(QUIET_WINDOW).await;
    write_step(&mut stream, &first[12..]).await;

    let mut adjacent = vec![0x00, 0x00];
    adjacent.extend_from_slice(&framed(PAYLOAD_TWO));
    adjacent.extend_from_slice(&[0x00, 0x00]);
    adjacent.extend_from_slice(&framed(PAYLOAD_THREE));
    tokio::time::sleep(QUIET_WINDOW).await;
    write_step(&mut stream, &adjacent).await;

    let mut sender = None;
    let mut buf = [0u8; 512];
    for (payload, reply) in [
        (PAYLOAD_ONE, RESPONSE_ONE),
        (PAYLOAD_TWO, RESPONSE_TWO),
        (PAYLOAD_THREE, RESPONSE_THREE),
    ] {
        let (n, from) = timeout(STEP_TIMEOUT, target_socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], payload);
        assert_eq!(*sender.get_or_insert(from), from);
        assert_eq!(
            target_socket.send_to(reply, from).await.unwrap(),
            reply.len()
        );
    }
    assert!(
        timeout(QUIET_WINDOW, target_socket.recv_from(&mut buf))
            .await
            .is_err()
    );
    let expected: Vec<u8> = [
        vec![0, 0],
        framed(RESPONSE_ONE),
        framed(RESPONSE_TWO),
        framed(RESPONSE_THREE),
    ]
    .concat();
    let mut replies = vec![0u8; expected.len()];
    read_exact_step(&mut stream, &mut replies).await;
    assert_eq!(replies, expected, "exact VLESS response stream bytes");

    let mut extra = [0u8; 8];
    match timeout(QUIET_WINDOW, stream.read(&mut extra)).await {
        Err(_) => {}
        Ok(Ok(0)) => panic!("stream closed before the association was shut down"),
        Ok(Ok(n)) => panic!("unexpected trailing bytes after three frames: {n}"),
        Ok(Err(error)) => panic!("unexpected stream error: {error}"),
    }

    timeout(STEP_TIMEOUT, stream.shutdown())
        .await
        .expect("stream shutdown timed out")
        .expect("stream shutdown failed");
    drop(stream);
    tokio::time::sleep(QUIET_WINDOW).await;

    send_sigterm(&server);
    let code = wait_exit(&mut server, EXIT_TIMEOUT).await;
    assert_eq!(
        code,
        Some(0),
        "server must drain cleanly after the association closed"
    );
}
