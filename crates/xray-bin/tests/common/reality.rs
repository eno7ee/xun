//! In-process REALITY client scaffolding for the manual perf tests. The
//! functional interop tests drive their own handshakes (different assertion
//! points); this module covers the shared connect-prime-relay sequence.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use xray_reality::config::RealityClientConfig;
use xray_reality::handshake::{HandshakeResult, RealityConnector};
use xray_reality::transport::{RealityTransport, TransportConfig};

/// Payload written right after the VLESS request, before reading the
/// response. xray-core couples the VLESS response header to the
/// target->client relay: with no data flowing, the header is only flushed
/// when the relay is torn down (connIdle, 300s), which stalls the client.
/// The priming roundtrip makes the response arrive immediately; client
/// behavior is identical for both backends.
pub const RESPONSE_PRIME: [u8; 16] = *b"reality-prime-16";

/// Standard client config; the firefox preset avoids the randomized Chrome
/// GREASE payload that intermittently makes xray-core's Go crypto/tls reject
/// the ClientHello at readClientHello (interop flake, see mux_interop).
pub fn client_config(
    public_key: &str,
    server_name: &str,
    short_id: &str,
    fingerprint: &str,
) -> RealityClientConfig {
    RealityClientConfig {
        public_key: public_key.to_string(),
        server_name: server_name.to_string(),
        short_id: short_id.to_string(),
        fingerprint: fingerprint.to_string(),
        post_quantum: false,
        mldsa65_verify: None,
    }
}

/// Establish one fully working connection: TCP + REALITY handshake +
/// VLESS request/response + one priming echo roundtrip. Returns the
/// transport ready for data.
pub async fn open_connection(
    connector: &RealityConnector,
    server_addr: SocketAddr,
    request: &[u8],
) -> RealityTransport<tokio::net::TcpStream> {
    let result = timeout(Duration::from_secs(30), connector.connect(server_addr))
        .await
        .expect("handshake timed out (server went silent)")
        .expect("handshake");
    let result = match result {
        HandshakeResult::Success {
            stream,
            client_app_keys,
            server_app_keys,
            algorithm,
            ..
        } => (stream, client_app_keys, server_app_keys, algorithm),
        other => panic!(
            "unexpected handshake result: {}",
            match &other {
                HandshakeResult::RealCertificate => {
                    "real certificate returned (fallback target); aborting".to_string()
                }
                HandshakeResult::Failed { reason } => format!("failed: {reason}"),
                HandshakeResult::Success { .. } => "success".to_string(),
            }
        ),
    };
    let (stream, client_keys, server_keys, algorithm) = result;
    let mut transport = RealityTransport::with_config(
        stream,
        &client_keys,
        &server_keys,
        TransportConfig {
            aead_algorithm: algorithm,
            ..Default::default()
        },
    )
    .expect("transport");

    transport.write_all(request).await.expect("vless request");
    transport
        .write_all(&RESPONSE_PRIME)
        .await
        .expect("prime payload");
    let mut response = [0u8; 2];
    transport
        .read_exact(&mut response)
        .await
        .expect("vless response");
    assert_eq!(response[0], 0, "VLESS response version");
    let mut prime_echo = [0u8; RESPONSE_PRIME.len()];
    transport
        .read_exact(&mut prime_echo)
        .await
        .expect("prime echo");
    assert_eq!(prime_echo, RESPONSE_PRIME, "prime echo mismatch");
    transport
}
