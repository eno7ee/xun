//! SOCKS5 client-side test helpers: no-auth CONNECT (sync and async flavors),
//! UDP ASSOCIATE datagram framing, and the routing assertions built on them.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

use super::net::round_trip;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream as TokioTcpStream;
use tokio::time::timeout;

/// Budget for one echo round-trip through the proxy.
pub const ROUNDTRIP_TIMEOUT: Duration = Duration::from_secs(10);

/// Budget before a blackholed CONNECT must have ended the relay.
pub const BLACKHOLE_TCP_TIMEOUT: Duration = Duration::from_secs(5);

/// Destination address as it is encoded in a SOCKS5 request, so a test can
/// exercise the domain and the IP-literal wire forms.
#[derive(Clone, Copy)]
pub enum SocksDest<'a> {
    Domain(&'a str),
    Ip(IpAddr),
}

impl SocksDest<'_> {
    /// ATYP + address bytes, as SOCKS5 carries them.
    pub fn to_wire(self) -> Vec<u8> {
        match self {
            Self::Domain(host) => {
                let mut out = vec![0x03, host.len() as u8];
                out.extend_from_slice(host.as_bytes());
                out
            }
            Self::Ip(IpAddr::V4(ip)) => {
                let mut out = vec![0x01];
                out.extend_from_slice(&ip.octets());
                out
            }
            Self::Ip(IpAddr::V6(ip)) => {
                let mut out = vec![0x04];
                out.extend_from_slice(&ip.octets());
                out
            }
        }
    }

    /// IP literals map to the IP form; anything else stays a domain name.
    pub fn parse(host: &str) -> SocksDest<'_> {
        match host.parse::<IpAddr>() {
            Ok(ip) => SocksDest::Ip(ip),
            Err(_) => SocksDest::Domain(host),
        }
    }
}

/// Minimal no-auth SOCKS5 CONNECT over `socks_addr`, returning the tunnel.
/// Sync std flavor; asserts on protocol violations.
pub fn connect(socks_addr: SocketAddr, target: SocketAddr) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(socks_addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;

    // Greeting: no-auth
    stream.write_all(&[0x05, 0x01, 0x00])?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply)?;
    assert_eq!(reply, [0x05, 0x00], "SOCKS5 greeting rejected");

    let ip = match target.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(_) => panic!("test targets are IPv4"),
    };
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request)?;

    let mut connect_reply = [0u8; 10];
    stream.read_exact(&mut connect_reply)?;
    assert_eq!(connect_reply[0], 0x05, "not a SOCKS5 reply");
    assert_eq!(
        connect_reply[1], 0x00,
        "CONNECT failed: {}",
        connect_reply[1]
    );
    Ok(stream)
}

/// SOCKS5 CONNECT, async flavor. A failure reply maps to `Err` so refusal
/// scenarios can branch instead of panicking.
pub async fn connect_async(
    socks_addr: SocketAddr,
    target: SocketAddr,
) -> Result<TokioTcpStream, String> {
    let mut stream = TokioTcpStream::connect(socks_addr)
        .await
        .map_err(|e| format!("socks tcp connect: {e}"))?;
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| e.to_string())?;
    let mut reply = [0u8; 2];
    stream
        .read_exact(&mut reply)
        .await
        .map_err(|e| e.to_string())?;
    if reply != [0x05, 0x00] {
        return Err(format!("SOCKS5 greeting rejected: {reply:?}"));
    }
    let ip = match target.ip() {
        std::net::IpAddr::V4(ip) => ip.octets(),
        std::net::IpAddr::V6(_) => panic!("test targets are IPv4"),
    };
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&ip);
    request.extend_from_slice(&target.port().to_be_bytes());
    stream
        .write_all(&request)
        .await
        .map_err(|e| e.to_string())?;
    let mut connect_reply = [0u8; 10];
    stream
        .read_exact(&mut connect_reply)
        .await
        .map_err(|e| e.to_string())?;
    if connect_reply[1] != 0x00 {
        return Err(format!("SOCKS5 CONNECT failed: {}", connect_reply[1]));
    }
    Ok(stream)
}

/// SOCKS5 CONNECT to `dest` (all ATYP forms); returns the established stream
/// after the server's success reply (REP must be 0x00 — blackhole replies
/// success, then ends the relay with an immediate EOF).
pub async fn connect_dest(
    socks_addr: SocketAddr,
    dest: SocksDest<'_>,
    port: u16,
) -> TokioTcpStream {
    let mut sock = TokioTcpStream::connect(socks_addr)
        .await
        .expect("connect socks");
    sock.write_all(&[0x05, 0x01, 0x00]).await.expect("greeting");
    let mut method = [0u8; 2];
    sock.read_exact(&mut method).await.expect("method reply");
    assert_eq!(method, [0x05, 0x00], "unexpected SOCKS5 method reply");

    let mut req = vec![0x05, 0x01, 0x00];
    req.extend_from_slice(&dest.to_wire());
    req.extend_from_slice(&port.to_be_bytes());
    sock.write_all(&req).await.expect("connect request");

    let mut reply = [0u8; 10];
    sock.read_exact(&mut reply).await.expect("connect reply");
    assert_eq!(reply[1], 0x00, "SOCKS5 CONNECT failed: REP {:#x}", reply[1]);
    sock
}

/// SOCKS5 CONNECT to loopback `port` with `payload` appended to the request,
/// so the server's first read already carries it. Used by the sniffing
/// fixtures, whose probe bytes must arrive with the CONNECT that opens the
/// tunnel.
pub async fn connect_loopback_with_payload(
    socks_addr: SocketAddr,
    port: u16,
    payload: &[u8],
) -> TokioTcpStream {
    let mut sock = TokioTcpStream::connect(socks_addr)
        .await
        .expect("dial socks");
    sock.write_all(&[0x05, 0x01, 0x00]).await.expect("greeting");
    let mut method = [0u8; 2];
    sock.read_exact(&mut method).await.expect("method reply");
    assert_eq!(method, [0x05, 0x00], "no-auth expected");

    let mut request = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    request.extend_from_slice(&port.to_be_bytes());
    request.extend_from_slice(payload);
    sock.write_all(&request).await.expect("request");

    let mut reply = [0u8; 10];
    sock.read_exact(&mut reply).await.expect("connect reply");
    assert_eq!(
        reply[1], 0x00,
        "CONNECT must succeed, full reply {:02x?}",
        reply
    );
    sock
}

/// Assert a CONNECT gets REP 0x00 and then an immediate zero-byte EOF: the
/// blackhole accepted the relay and dropped it without payload. Nothing is
/// written before the EOF: the server closes without draining, so in-flight
/// client bytes would turn the close into a connection reset and mask the
/// clean-EOF assertion.
pub async fn assert_connect_blackholed(socks_addr: SocketAddr, dest: SocksDest<'_>, port: u16) {
    let mut sock = connect_dest(socks_addr, dest, port).await;

    let mut buf = [0u8; 64];
    let n = timeout(BLACKHOLE_TCP_TIMEOUT, sock.read(&mut buf))
        .await
        .expect("blackhole must end the relay promptly, not hang")
        .expect("read after blackhole");
    assert_eq!(n, 0, "blackhole must close with zero bytes, got {n}");
}

/// Assert a CONNECT reaches the TCP echo server through the default outbound.
pub async fn assert_connect_echoes(
    socks_addr: SocketAddr,
    dest: SocksDest<'_>,
    port: u16,
    payload: &[u8],
) {
    let mut sock = connect_dest(socks_addr, dest, port).await;

    sock.write_all(payload).await.expect("write to echo");
    let mut buf = vec![0u8; payload.len()];
    timeout(ROUNDTRIP_TIMEOUT, sock.read_exact(&mut buf))
        .await
        .expect("echo roundtrip timed out")
        .expect("read echo");
    assert_eq!(&buf, payload, "echo payload mismatch");
}

/// Run `rounds` round-trips with distinct payloads on one connection.
pub fn round_trip_burst(socks_addr: SocketAddr, echo_addr: SocketAddr, label: &str, rounds: usize) {
    let mut tunnel = connect(socks_addr, echo_addr).expect("socks5 connect");
    for i in 0..rounds {
        let payload = format!("{label} round-trip #{i}").into_bytes();
        round_trip(&mut tunnel, &payload);
    }
}

/// Echo `total_bytes` through one SOCKS connection; a writer thread pushes
/// while this thread reads back. Returns the elapsed time. No write
/// half-close: the SOCKS relay treats a client FIN as connection teardown,
/// and the reader stops at exactly `total_bytes` anyway.
pub fn stream_volume(
    socks_addr: SocketAddr,
    echo_addr: SocketAddr,
    total_bytes: usize,
) -> Duration {
    let mut tunnel = connect(socks_addr, echo_addr).expect("socks5 connect");
    tunnel
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();

    let started = std::time::Instant::now();

    let mut writer = tunnel.try_clone().expect("clone tunnel");
    let pusher = std::thread::spawn(move || {
        let chunk = vec![0xA5u8; 16 * 1024];
        let mut remaining = total_bytes;
        while remaining > 0 {
            let n = chunk.len().min(remaining);
            writer.write_all(&chunk[..n]).expect("volume write");
            remaining -= n;
        }
        // Dropping the clone keeps the connection open; no shutdown here.
    });

    let mut buf = [0u8; 32 * 1024];
    let mut received = 0usize;
    while received < total_bytes {
        // Bound the read by the remaining count: a single read may return
        // more than one echoed chunk, and overshooting would fail the
        // exact-total assertion below.
        let want = (total_bytes - received).min(buf.len());
        let n = tunnel.read(&mut buf[..want]).expect("volume read");
        assert!(n > 0, "echo closed early at {}", received);
        received += n;
    }
    assert_eq!(received, total_bytes);
    pusher.join().expect("writer thread");

    started.elapsed()
}

/// SOCKS5 UDP ASSOCIATE against `socks_addr`; returns the control stream
/// (must stay open) and the relay address to send datagrams to.
pub async fn udp_associate(socks_addr: SocketAddr) -> (TokioTcpStream, SocketAddr) {
    let mut control = TokioTcpStream::connect(socks_addr)
        .await
        .expect("connect socks");
    control
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("greeting");
    let mut method = [0u8; 2];
    control.read_exact(&mut method).await.expect("method reply");
    assert_eq!(method, [0x05, 0x00], "unexpected SOCKS5 method reply");

    // UDP ASSOCIATE, DST 0.0.0.0:0.
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .expect("associate request");
    let mut reply = [0u8; 10];
    control
        .read_exact(&mut reply)
        .await
        .expect("associate reply");
    assert_eq!(reply[1], 0x00, "SOCKS5 UDP ASSOCIATE failed: {}", reply[1]);
    assert_eq!(reply[3], 0x01, "unexpected BND.ADDR type");

    let bnd_port = u16::from_be_bytes([reply[8], reply[9]]);
    let bnd_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
        reply[4], reply[5], reply[6], reply[7],
    ));
    // BND.ADDR 0.0.0.0 means "send to the address you used to reach us".
    let relay_addr = if bnd_ip.is_unspecified() {
        SocketAddr::new(socks_addr.ip(), bnd_port)
    } else {
        SocketAddr::new(bnd_ip, bnd_port)
    };
    (control, relay_addr)
}

/// Build a SOCKS5 UDP request datagram (FRAG = 0, IPv4 destination).
pub fn udp_frame_ipv4(dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let std::net::IpAddr::V4(ip) = dst.ip() else {
        panic!("test only uses IPv4 destinations");
    };
    let mut frame = vec![0, 0, 0, 0x01];
    frame.extend_from_slice(&ip.octets());
    frame.extend_from_slice(&dst.port().to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Build a SOCKS5 UDP request datagram (FRAG = 0) with a domain destination.
pub fn udp_frame_domain(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0, 0, 0, 0x03, host.len() as u8];
    frame.extend_from_slice(host.as_bytes());
    frame.extend_from_slice(&port.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Assert one datagram round-trips through the association to `dst`.
pub async fn assert_udp_roundtrip(
    udp: &tokio::net::UdpSocket,
    relay_addr: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    budget: Duration,
) {
    udp.send_to(&udp_frame_ipv4(dst, payload), relay_addr)
        .await
        .expect("send associate datagram");

    let mut buf = vec![0u8; 65535];
    let (n, from) = timeout(budget, udp.recv_from(&mut buf))
        .await
        .expect("UDP echo roundtrip timed out")
        .expect("recv_from failed");
    assert_eq!(from, relay_addr, "unexpected datagram source");

    assert!(n >= 10, "reply too short: {n} bytes");
    assert_eq!(&buf[..3], &[0, 0, 0], "reply RSV/FRAG must be zero");
    assert_eq!(buf[3], 0x01, "reply must be IPv4-typed");
    let port = u16::from_be_bytes([buf[8], buf[9]]);
    assert_eq!(
        SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7])),
            port
        ),
        dst,
        "reply destination mismatch"
    );
    assert_eq!(&buf[10..n], payload, "echo payload mismatch");
}
