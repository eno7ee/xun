//! Loopback comparisons of HTTP, freedom and transport admission.

mod common;
#[allow(dead_code)]
#[path = "common/transport.rs"]
mod transport;

use common::config::temp_config;
use common::guard::ProcessGuard;
use common::net::{loopback_addr as addr, wait_listening};
use common::spawn_xray::{spawn_xray_core, spawn_xray_rs};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(6);

fn launch(port: u16, core: bool, config: Value) -> ProcessGuard {
    let path = temp_config("proxy-compat", &port.to_string(), &config.to_string());
    let guard = if core {
        spawn_xray_core(&path)
    } else {
        spawn_xray_rs(&path)
    };
    wait_listening(addr(port), "proxy");
    guard
}

async fn head(socket: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        assert!(buf.len() < 8192);
        buf.push(socket.read_u8().await.unwrap());
    }
    String::from_utf8(buf).unwrap()
}

#[tokio::test]
async fn http_forward_and_connect_match_core() {
    for (port, core) in [(19915, false), (19916, true)] {
        let _server = launch(
            port,
            core,
            json!({
                "inbounds":[{"protocol":"http","listen":"127.0.0.1","port":port,"settings":{}}],
                "outbounds":[{"protocol":"freedom"}]
            }),
        );
        let origin = TcpListener::bind(addr(0)).await.unwrap();
        let dest = origin.local_addr().unwrap();
        for tunnel in [false, true] {
            timeout(LIMIT, async {
                let mut client = TcpStream::connect(addr(port)).await.unwrap();
                let method = if tunnel {
                    format!("CONNECT {dest}")
                } else {
                    format!("GET http://{dest}/demo?q=1")
                };
                let request = format!("{method} HTTP/1.1\r\nHost: {dest}\r\n\r\n");
                client.write_all(request.as_bytes()).await.unwrap();
                let (mut peer, _) = origin.accept().await.unwrap();
                if tunnel {
                    assert!(head(&mut client).await.starts_with("HTTP/1.1 200 "));
                    client.write_all(b"ping").await.unwrap();
                    let mut bytes = [0; 4];
                    peer.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(&bytes, b"ping");
                } else {
                    assert!(
                        head(&mut peer)
                            .await
                            .starts_with("GET /demo?q=1 HTTP/1.1\r\n")
                    );
                    peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
                        .await
                        .unwrap();
                }
                peer.write_all(b"pong").await.unwrap();
                if !tunnel {
                    assert!(head(&mut client).await.starts_with("HTTP/1.1 200 "));
                }
                let mut reply = [0; 4];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"pong");
            })
            .await
            .unwrap();
        }
    }
}

fn vless(port: u16, stream: Value) -> Value {
    serde_json::from_str(&transport::server_config(port, &stream, "")).unwrap()
}

async fn request(port: u16, origin: &TcpListener) -> TcpStream {
    let mut client = TcpStream::connect(addr(port)).await.unwrap();
    let mut bytes =
        common::vless::request_bytes(transport::UUID, origin.local_addr().unwrap().port());
    bytes.extend_from_slice(b"ping");
    client.write_all(&bytes).await.unwrap();
    client
}

async fn verify_route(port: u16, origin: &TcpListener) {
    let mut client = request(port, origin).await;
    let (mut peer, _) = origin.accept().await.unwrap();
    let mut payload = [0; 4];
    peer.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"ping");
    peer.write_all(b"pong").await.unwrap();
    let mut reply = [0; 6];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"\0\0pong");
}

#[tokio::test]
async fn freedom_blocks_loopback_until_explicitly_allowed() {
    for (port, core) in [(19917, false), (19919, true)] {
        let origin = TcpListener::bind(addr(0)).await.unwrap();
        let stream = json!({"network":"tcp","security":"none"});
        let mut blocked = vless(port, stream.clone());
        blocked["outbounds"][0]["settings"] = json!({});
        let _default = launch(port, core, blocked);
        let _allowed = launch(port + 1, core, vless(port + 1, stream));
        let _client = request(port, &origin).await;
        assert!(
            timeout(Duration::from_millis(500), origin.accept())
                .await
                .is_err()
        );
        timeout(LIMIT, verify_route(port + 1, &origin))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn invalid_protocol_closes_only_the_affected_connection() {
    let port = 19921;
    let _server = launch(
        port,
        false,
        vless(port, json!({"network":"tcp","security":"none"})),
    );
    timeout(LIMIT, async {
        let origin = TcpListener::bind(addr(0)).await.unwrap();
        let mut bad = TcpStream::connect(addr(port)).await.unwrap();
        bad.write_all(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        bad.shutdown().await.unwrap();
        assert!(matches!(
            bad.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof
        ));
        verify_route(port, &origin).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn packet_up_rejects_stream_shapes_then_accepts_a_packet() {
    let port = 19922;
    let stream = json!({"network":"xhttp","security":"none","xhttpSettings":{"path":"/demo/","mode":"packet-up"}});
    let _server = launch(port, false, vless(port, stream));
    for (suffix, code) in [("", "400"), ("session", "400"), ("session/0", "200")] {
        timeout(LIMIT, async {
            let mut socket = TcpStream::connect(addr(port)).await.unwrap();
            let padding = "X".repeat(100);
            let request = format!(
                "POST /demo/{suffix}?x_padding={padding} HTTP/1.1\r\n\
                 Host: localhost\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx"
            );
            socket.write_all(request.as_bytes()).await.unwrap();
            let response = head(&mut socket).await;
            assert_eq!(
                response.split_whitespace().nth(1),
                Some(code),
                "{suffix}: {response}"
            );
        })
        .await
        .unwrap();
    }
}
