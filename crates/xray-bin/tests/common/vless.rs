//! VLESS wire-format client probes for e2e tests that speak VLESS directly
//! (no SOCKS front). Byte layout authority: `docs/01a-protocol-details.md`.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Encode a VLESS request header: version 0, raw UUID, no addon, TCP,
/// domain-name destination.
pub fn request_header(uuid: &str, host: &str, port: u16) -> Vec<u8> {
    let raw = uuid.replace('-', "");
    let mut bytes = Vec::with_capacity(128);
    bytes.push(0x00); // version
    for i in 0..16 {
        bytes.push(u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).expect("uuid hex"));
    }
    bytes.push(0x00); // addon length
    bytes.push(0x01); // command: TCP
    bytes.extend_from_slice(&port.to_be_bytes());
    bytes.push(0x02); // ATYP: domain (VLESS address types, not SOCKS)
    bytes.push(host.len() as u8);
    bytes.extend_from_slice(host.as_bytes());
    bytes
}

/// Open a VLESS connection to the given inbound address and complete the
/// handshake. xray-core defers the two-byte response until the first payload
/// leaves the target, so tests that need an immediate response should write
/// a probe payload right after the request (see the stats e2e variants).
pub async fn connect(peer: SocketAddr, uuid: &str, host: &str, port: u16) -> TcpStream {
    let mut sock = TcpStream::connect(peer)
        .await
        .expect("connect vless inbound");
    sock.write_all(&request_header(uuid, host, port))
        .await
        .expect("write vless request");
    let mut response = [0u8; 2];
    timeout(RESPONSE_TIMEOUT, sock.read_exact(&mut response))
        .await
        .expect("vless response timeout")
        .expect("read vless response");
    assert_eq!(response, [0x00, 0x00], "unexpected VLESS response");
    sock
}

/// Build the request for an IPv4 loopback target through the typed protocol
/// API (the in-process tests' counterpart to `request_header`).
pub fn request_bytes(uuid: &str, target_port: u16) -> Vec<u8> {
    use xray_vless::protocol::{Address, Command as VlessCommand, Uuid as VlessUuid, VlessRequest};
    let request = VlessRequest {
        version: 0,
        uuid: VlessUuid::parse(uuid).expect("valid uuid"),
        addon: bytes::Bytes::new(),
        command: VlessCommand::Tcp,
        port: target_port,
        address: Address::IPv4([127, 0, 0, 1]),
    };
    request.to_bytes().unwrap().to_vec()
}
