//! Readiness polling, echo servers, and round-trip probes shared by the e2e
//! binaries.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

/// Block until `addr` accepts TCP connections, panicking after 15s.
///
/// Tests needing a different budget (geo asset loading) define their own
/// deadline variant locally.
pub fn wait_listening(addr: SocketAddr, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    panic!("{what} not listening on {addr} in time");
}

/// `127.0.0.1:port`, the address form every e2e config uses.
pub fn loopback_addr(port: u16) -> SocketAddr {
    format!("127.0.0.1:{port}").parse().unwrap()
}

/// Detached std-thread streaming echo; returns once the listener is bound.
/// Serves until the test process exits.
pub fn spawn_tcp_echo_thread(addr: SocketAddr) {
    let listener = std::net::TcpListener::bind(addr).expect("bind echo");
    std::thread::spawn(move || {
        while let Ok((mut socket, _)) = listener.accept() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 16 * 1024];
                while let Ok(n) = socket.read(&mut buf) {
                    if n == 0 || socket.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
}

/// Tokio streaming echo bound to `addr`: every byte received is sent back
/// until the peer closes. The listener serves on a detached task.
pub async fn tcp_echo_on(addr: SocketAddr) {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind TCP echo");
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            sock.set_nodelay(true).ok();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
}

/// Tokio echo on loopback:`port`; returns the bound address.
pub async fn spawn_tcp_echo(port: u16) -> SocketAddr {
    let addr = loopback_addr(port);
    tcp_echo_on(addr).await;
    addr
}

/// Tokio UDP echo: every datagram is sent back to its sender.
pub async fn udp_echo(addr: SocketAddr) {
    let socket = tokio::net::UdpSocket::bind(addr)
        .await
        .expect("bind UDP echo");
    tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
}

/// One full round-trip of `payload` through an established stream; panics
/// when the echo does not match.
pub fn round_trip(tunnel: &mut std::net::TcpStream, payload: &[u8]) {
    tunnel.write_all(payload).expect("write payload");
    let mut buf = vec![0u8; payload.len()];
    tunnel.read_exact(&mut buf).expect("read echo reply");
    assert_eq!(&buf, payload, "payload did not round-trip");
}

/// Connect to `addr` directly (no proxy), send `blob`, and read back exactly
/// `blob.len()` echo bytes; the direct path is the control arm the fallback
/// transparency tests compare against.
pub fn direct_round_trip(addr: SocketAddr, blob: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = std::net::TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(blob)?;
    let mut out = vec![0u8; blob.len()];
    stream.read_exact(&mut out)?;
    Ok(out)
}

/// One full echo round-trip over an established async stream, 10 s budget.
pub async fn echo_roundtrip(sock: &mut tokio::net::TcpStream, payload: &[u8]) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    sock.write_all(payload).await.expect("write payload");
    let mut echoed = vec![0u8; payload.len()];
    timeout(Duration::from_secs(10), sock.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .expect("read echo");
    assert_eq!(&echoed, payload, "echo payload mismatch");
}
