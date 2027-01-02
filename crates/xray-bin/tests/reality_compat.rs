//! REALITY certificate and fallback behavior on loopback.

mod common;
#[allow(dead_code)]
#[path = "common/transport.rs"]
mod transport;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use common::config::temp_config;
use common::guard::ProcessGuard;
use common::net::{
    direct_round_trip, loopback_addr as addr, spawn_tcp_echo_thread, wait_listening,
};
use common::spawn_xray::spawn_xray_rs;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use xray_reality::RealityError;
use xray_reality::config::RealityClientConfig;
use xray_reality::handshake::{HandshakeResult, RealityConnector};

const NAME: &str = "example.com";
const PUBLIC: &str = "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4";
const PRIVATE: &str = "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE";
const LIMIT: Duration = Duration::from_secs(8);

fn settings(target: u16) -> Value {
    json!({
        "target": addr(target).to_string(),
        "serverNames": [NAME], "privateKey": PRIVATE, "shortIds": ["abcd"]
    })
}

fn server(port: u16, reality: Value) -> ProcessGuard {
    let stream = json!({"network":"tcp","security":"reality","realitySettings":reality});
    let config = transport::server_config(port, &stream, "");
    let guard = spawn_xray_rs(&temp_config("reality-compat", &port.to_string(), &config));
    wait_listening(addr(port), "REALITY");
    guard
}

fn client() -> RealityClientConfig {
    common::reality::client_config(PUBLIC, NAME, "abcd", "chrome")
}

async fn connect(port: u16, config: RealityClientConfig) -> Result<HandshakeResult, RealityError> {
    RealityConnector::new(config)?
        .with_timeout(LIMIT)
        .connect(addr(port))
        .await
}

fn signed_fixture(port: u16) -> ProcessGuard {
    let mut cfg = settings(19900);
    cfg["mldsa65Seed"] = json!(B64.encode([1u8; 32]));
    server(port, cfg)
}

fn verifying_client(seed: u8) -> RealityClientConfig {
    let key = xray_crypto::mldsa::mldsa65_public_key_from_seed(&[seed; 32]);
    let mut cfg = client();
    cfg.mldsa65_verify = Some(B64.encode(key.as_bytes()));
    cfg
}

#[tokio::test]
async fn signed_certificate_completes_handshake() {
    let _server = signed_fixture(19901);
    assert!(matches!(
        connect(19901, verifying_client(1)).await.unwrap(),
        HandshakeResult::Success { .. }
    ));
}

#[tokio::test]
async fn mismatched_certificate_verifier_rejects_handshake() {
    let _server = signed_fixture(19902);
    assert!(matches!(connect(19902, verifying_client(2)).await,
        Err(RealityError::CertificateVerificationFailed(reason)) if reason.contains("ML-DSA-65")));
}

#[tokio::test]
async fn ordinary_tls_certificate_closes_proxy_route() {
    let _target = common::cert::spawn_xray_core_tls_target(
        &common::xray_core_bin::xray_core_bin(),
        19903,
        NAME,
        transport::UUID,
        "cert-route",
    );
    let _server = server(19904, settings(19903));
    let mut config = client();
    config.short_id = "4321".into();
    assert!(matches!(
        connect(19904, config).await.unwrap(),
        HandshakeResult::RealCertificate
    ));
    let stream = json!({"network":"tcp","security":"reality","realitySettings":{
        "serverName":NAME, "publicKey":PUBLIC, "shortId":"4321", "fingerprint":"chrome"
    }});
    let cfg = transport::client_config(19905, 19904, &stream, "");
    let _client = spawn_xray_rs(&temp_config("cert-route", "client", &cfg));
    wait_listening(addr(19905), "SOCKS");
    let origin = TcpListener::bind(addr(0)).await.unwrap();
    let result = timeout(
        LIMIT,
        common::socks::connect_async(addr(19905), origin.local_addr().unwrap()),
    )
    .await
    .unwrap();
    assert!(result.unwrap_err().contains("CONNECT failed"));
}

async fn expect_fallback(port: u16, config: RealityClientConfig, delayed: bool) {
    let target = TcpListener::bind(addr(0)).await.unwrap();
    let mut cfg = settings(target.local_addr().unwrap().port());
    cfg["maxTimeDiff"] = json!(2000);
    let _server = server(port, cfg);
    assert!(matches!(
        connect(port, client()).await.unwrap(),
        HandshakeResult::Success { .. }
    ));
    let observe = async {
        let (mut socket, _) = target.accept().await.unwrap();
        let mut header = [0; 6];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!((header[0], header[5]), (22, 1));
    };
    let run = async {
        if !delayed {
            return connect(port, config).await;
        }
        let proxy = TcpListener::bind(addr(0)).await.unwrap();
        let connector = RealityConnector::new(config).unwrap().with_timeout(LIMIT);
        let relay = async {
            let (mut src, _) = proxy.accept().await.unwrap();
            let mut first = [0; 1];
            src.peek(&mut first).await.unwrap();
            tokio::time::sleep(Duration::from_millis(2200)).await;
            let mut dst = TcpStream::connect(addr(port)).await.unwrap();
            tokio::io::copy_bidirectional(&mut src, &mut dst).await
        };
        let (result, _) = tokio::join!(connector.connect(proxy.local_addr().unwrap()), relay);
        result
    };
    let (result, ()) = timeout(LIMIT, async { tokio::join!(run, observe) })
        .await
        .unwrap();
    assert!(!matches!(result, Ok(HandshakeResult::Success { .. })));
}

#[tokio::test]
async fn unknown_short_id_selects_fallback() {
    let mut config = client();
    config.short_id = "1234".into();
    expect_fallback(19906, config, false).await;
}

#[tokio::test]
async fn expired_client_time_selects_fallback() {
    expect_fallback(19907, client(), true).await;
}

#[tokio::test]
async fn different_server_key_selects_fallback() {
    let mut config = client();
    config.public_key = "ax859Er2Z4ZkrhzaN14fhtCsN4ohJ4R6NNAKn9AQwh0".into();
    expect_fallback(19908, config, false).await;
}

#[test]
fn target_and_dest_relay_identical_payloads() {
    spawn_tcp_echo_thread(addr(19909));
    let mut alias = settings(19909);
    alias["dest"] = alias.as_object_mut().unwrap().remove("target").unwrap();
    let _target = server(19910, settings(19909));
    let _dest = server(19911, alias);
    for port in [19910, 19911] {
        let payload = b"GET /alias HTTP/1.0\r\n\r\n";
        assert_eq!(direct_round_trip(addr(port), payload).unwrap(), payload);
    }
}

#[test]
fn fallback_observes_configured_upload_and_download_rates() {
    use std::io::{Read, Write};
    spawn_tcp_echo_thread(addr(19912));
    for (port, direction) in [
        (19913, "limitFallbackDownload"),
        (19923, "limitFallbackUpload"),
    ] {
        let mut cfg = settings(19912);
        cfg[direction] = json!({"bytesPerSec":256});
        let _server = server(port, cfg);
        let mut stream = std::net::TcpStream::connect(addr(port)).unwrap();
        stream.set_read_timeout(Some(LIMIT)).unwrap();
        stream.set_write_timeout(Some(LIMIT)).unwrap();
        stream.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        let mut header = [0; 18];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(&header, b"GET / HTTP/1.0\r\n\r\n");
        let bytes = [b'a'; 512];
        let start = Instant::now();
        stream.write_all(&bytes).unwrap();
        let mut reply = [0; 512];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(reply, bytes);
        assert!(start.elapsed() >= Duration::from_millis(850), "{direction}");
    }
}

#[tokio::test]
async fn unreachable_target_closes_fallback_connection() {
    let target = TcpListener::bind(addr(0)).await.unwrap();
    let _server = server(19914, settings(target.local_addr().unwrap().port()));
    drop(target);
    let mut socket = TcpStream::connect(addr(19914)).await.unwrap();
    socket.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    let result = timeout(LIMIT, socket.read_u8()).await.unwrap();
    assert!(matches!(
        result.unwrap_err().kind(),
        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
    ));
}
