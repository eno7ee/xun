//! Plain VLESS UDP interoperability through a loopback wire observer.

use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

mod common;
#[allow(dead_code)]
#[path = "common/transport.rs"]
mod transport;

use common::config::temp_config;
use common::net::{loopback_addr, wait_listening};
use common::socks::{assert_udp_roundtrip, udp_associate};
use common::spawn_xray::{spawn_xray_core, spawn_xray_rs};
use common::xray_core_bin::xray_core_bin;
use serde_json::json;

async fn exchange(core_client: bool, port: u16) {
    let settings = json!({"network":"tcp","security":"none"});
    let server = transport::server_config(port, &settings, "");
    let scope = format!("udp-interop-{port}");
    let path = temp_config(&scope, "server", &server);
    let _server = if core_client {
        spawn_xray_rs(&path)
    } else {
        spawn_xray_core(&path)
    };
    let inbound = loopback_addr(port);
    wait_listening(inbound, "VLESS");
    let observer = TcpListener::bind(loopback_addr(0)).await.unwrap();
    let mut client: serde_json::Value = serde_json::from_str(&transport::client_config(
        port + 1,
        observer.local_addr().unwrap().port(),
        &settings,
        "",
    ))
    .unwrap();
    client["inbounds"][0]["settings"]["udp"] = true.into();
    let path = temp_config(&scope, "client", &client.to_string());
    let _client = if core_client {
        let mut command = Command::new(xray_core_bin());
        command
            .args(["run", "-c", &path])
            .env("XRAY_CONE_DISABLED", "true")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        common::spawn::drained(command)
    } else {
        spawn_xray_rs(&path)
    };
    let socks = loopback_addr(port + 1);
    wait_listening(socks, "SOCKS");
    let (_control, relay) = udp_associate(socks).await;
    let udp = UdpSocket::bind(loopback_addr(0)).await.unwrap();
    let echo = UdpSocket::bind(loopback_addr(0)).await.unwrap();
    let target = echo.local_addr().unwrap();
    let traffic = async {
        for payload in [b"first".as_slice(), b"second\0datagram"] {
            assert_udp_roundtrip(&udp, relay, target, payload, Duration::from_secs(5)).await;
        }
    };
    let reflect = async {
        let mut buf = [0; 64];
        for _ in 0..2 {
            let (n, from) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(&buf[..n], from).await.unwrap();
        }
    };
    let wire = async {
        let (mut incoming, _) = observer.accept().await.unwrap();
        let mut header = [0; 19];
        incoming.read_exact(&mut header).await.unwrap();
        assert_eq!(
            &header[17..],
            &[0, 2],
            "expected empty addon and UDP command"
        );
        let mut outgoing = TcpStream::connect(inbound).await.unwrap();
        outgoing.write_all(&header).await.unwrap();
        tokio::io::copy_bidirectional(&mut incoming, &mut outgoing)
            .await
            .unwrap();
        panic!("VLESS stream closed during UDP exchange");
    };
    tokio::select! {
        () = async { tokio::join!(traffic,reflect); } => (),
        () = wire => unreachable!(),
    }
}

#[tokio::test]
async fn udp_command_two_core_client_to_xun() {
    tokio::time::timeout(Duration::from_secs(15), exchange(true, 19690))
        .await
        .unwrap();
}

#[tokio::test]
async fn udp_command_two_xun_client_to_core() {
    tokio::time::timeout(Duration::from_secs(15), exchange(false, 19692))
        .await
        .unwrap();
}
