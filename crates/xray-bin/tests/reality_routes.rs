//! Local REALITY proxy and fallback routes through the CLI.

use serde_json::json;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::time::timeout;

mod common;
#[allow(dead_code)]
#[path = "common/transport.rs"]
mod transport;

use common::config::temp_config;
use common::guard::ProcessGuard;
use common::net::{direct_round_trip, loopback_addr, wait_listening};
use common::spawn_xray::spawn_xray_rs;

fn server(port: u16, target: u16, min: &str, max: &str) -> ProcessGuard {
    let settings = json!({"network":"tcp","security":"reality","realitySettings":{
        "target":loopback_addr(target).to_string(),"serverNames":["example.com"],
        "privateKey":"4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE","shortIds":["abcd"],
        "minClientVer":min,"maxClientVer":max
    }});
    let config = transport::server_config(port, &settings, "");
    let guard = spawn_xray_rs(&temp_config("routes", &format!("server-{port}"), &config));
    wait_listening(loopback_addr(port), "REALITY");
    guard
}

fn client(port: u16) -> ProcessGuard {
    let settings = json!({"network":"tcp","security":"reality","realitySettings":{
        "serverName":"example.com","fingerprint":"chrome","shortId":"abcd",
        "publicKey":"ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4"
    }});
    let config = transport::client_config(port + 1, port, &settings, "");
    let guard = spawn_xray_rs(&temp_config("routes", &format!("client-{port}"), &config));
    wait_listening(loopback_addr(port + 1), "SOCKS");
    guard
}

#[tokio::test]
async fn ordinary_reality_uplink_reaches_echo() {
    let fallback = TcpListener::bind(loopback_addr(0)).await.unwrap();
    let (a, b, c) = xray_reality::auth::DEFAULT_VERSION;
    let version = format!("{a}.{b}.{c}");
    let _server = server(
        19680,
        fallback.local_addr().unwrap().port(),
        &version,
        &version,
    );
    let _client = client(19680);
    let echo = common::net::spawn_tcp_echo(19688).await;
    timeout(Duration::from_secs(8), async {
        let mut tunnel = common::socks::connect_async(loopback_addr(19681), echo)
            .await
            .unwrap();
        common::net::echo_roundtrip(&mut tunnel, b"client speaks first").await;
    })
    .await
    .unwrap();
}

#[test]
fn fallback_matches_direct_echo_byte_for_byte() {
    let target = loopback_addr(19683);
    common::net::spawn_tcp_echo_thread(target);
    let _server = server(19682, target.port(), "0.0.0", "255.255.255");
    let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n\0\xff";
    let control = direct_round_trip(target, payload).unwrap();
    assert_eq!(control, payload);
    assert_eq!(
        direct_round_trip(loopback_addr(19682), payload).unwrap(),
        control
    );
}

#[tokio::test]
async fn client_version_range_routes_outside_bounds_to_fallback() {
    for (port, min, max) in [(19684, "255.0.0", "255.255.255"), (19686, "0.0.0", "0.0.1")] {
        let fallback = TcpListener::bind(loopback_addr(0)).await.unwrap();
        let origin = TcpListener::bind(loopback_addr(0)).await.unwrap();
        let _server = server(port, fallback.local_addr().unwrap().port(), min, max);
        let _client = client(port);
        let connect =
            common::socks::connect_async(loopback_addr(port + 1), origin.local_addr().unwrap());
        let capture = async {
            let (mut stream, _) = fallback.accept().await.unwrap();
            let mut header = [0; 6];
            stream.read_exact(&mut header).await.unwrap();
            assert_eq!((header[0], header[5]), (22, 1), "expected TLS ClientHello");
        };
        let (result, ()) = timeout(Duration::from_secs(8), async {
            tokio::join!(connect, capture)
        })
        .await
        .unwrap();
        assert!(
            result.is_err(),
            "excluded client reached the authenticated route"
        );
    }
}
