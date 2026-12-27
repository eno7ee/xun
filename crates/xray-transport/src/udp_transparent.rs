//! Transparent (TPROXY) UDP plumbing for the dokodemo-door inbound.
//!
//! Two halves:
//!
//! - [`parse_original_dest`] recovers the per-datagram original destination
//!   from the `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR` control data
//!   attached by a TPROXY-steered receive. It is pure byte parsing and
//!   compiled (and unit-tested) on every platform; the syscalls around it
//!   are Linux-only.
//! - [`TransparentUdpListener`] binds a UDP socket with `IP_TRANSPARENT`
//!   plus both receive-origdst switches and wraps it in an [`AsyncFd`] so
//!   the recvmsg path integrates with tokio; replies go out through the
//!   same fd (`sendto` under the writable guard). [`fake_udp_socket`]
//!   builds the reply socket bound to the original destination address, so
//!   the client sees the real destination as the datagram's source.

#[cfg(target_os = "linux")]
use crate::error::{TransportError, TransportResult};

use std::net::SocketAddr;

#[cfg(target_os = "linux")]
use std::os::unix::io::OwnedFd;
#[cfg(target_os = "linux")]
use tokio::io::unix::AsyncFd;

/// `cmsghdr` size on the supported Linux targets (LP64: `size_t` length +
/// two `c_int`s). The kernel pads every `cmsghdr` to this alignment.
const CMSG_HEADER_LEN: usize = std::mem::size_of::<usize>() + 2 * std::mem::size_of::<i32>();

/// `SOL_IP` socket-option level (kernel UAPI).
const SOL_IP: i32 = 0;
/// `SOL_IPV6` socket-option level (kernel UAPI).
const SOL_IPV6: i32 = 41;
/// Control-buffer size for one origdst `cmsg`: a `sockaddr_in6` payload
/// (28 B) plus the 16 B `cmsghdr` and its alignment, with room to spare.
#[cfg(target_os = "linux")]
const OOB_LEN: usize = 128;
/// `IP_RECVORIGDSTADDR`: request the original destination per datagram
/// (kernel UAPI; not exposed by every libc build).
const IP_RECVORIGDSTADDR: i32 = 20;
/// `IPV6_RECVORIGDSTADDR`: the IPv6 twin (kernel UAPI).
const IPV6_RECVORIGDSTADDR: i32 = 74;

/// Original destination of one transparently received UDP datagram, from
/// the oob control data of a `recvmsg` on a TPROXY listener socket.
///
/// Walks the `cmsghdr` chain byte by byte (LP64 layout: 8-byte length,
/// 4-byte level, 4-byte type, payload) and parses the first
/// origdst-address message: level `SOL_IP` / type 20 carries a
/// `sockaddr_in`, level `SOL_IPV6` / type 74 a `sockaddr_in6` — port
/// big-endian at offset 2, address at offset 4 (v4) / 8 (v6).
/// Malformed or absent control data yields `None`, and the caller drops the datagram.
/// Flowinfo and scope id are dropped.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_original_dest(oob: &[u8]) -> Option<SocketAddr> {
    let mut rest = oob;
    while rest.len() >= CMSG_HEADER_LEN {
        let len = usize::from_ne_bytes(rest[..std::mem::size_of::<usize>()].try_into().ok()?);
        if len < CMSG_HEADER_LEN || len > rest.len() {
            // Malformed chain: the kernel never produces this; stop instead
            // of walking out of bounds.
            return None;
        }
        let level = i32::from_ne_bytes(rest[8..12].try_into().ok()?);
        let msg_type = i32::from_ne_bytes(rest[12..16].try_into().ok()?);
        let payload = &rest[CMSG_HEADER_LEN..len];

        if level == SOL_IP && msg_type == IP_RECVORIGDSTADDR && payload.len() >= 16 {
            let port = u16::from_be_bytes(payload[2..4].try_into().ok()?);
            let ip = std::net::Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7]);
            return Some(SocketAddr::from((ip, port)));
        }
        if level == SOL_IPV6 && msg_type == IPV6_RECVORIGDSTADDR && payload.len() >= 28 {
            let port = u16::from_be_bytes(payload[2..4].try_into().ok()?);
            let octets: [u8; 16] = payload[8..24].try_into().ok()?;
            return Some(SocketAddr::from((std::net::Ipv6Addr::from(octets), port)));
        }

        // Advance to the next record, honoring the kernel's alignment.
        // `len >= CMSG_HEADER_LEN`, so every step makes progress.
        let aligned =
            (len + (std::mem::size_of::<usize>() - 1)) & !(std::mem::size_of::<usize>() - 1);
        rest = &rest[aligned..];
    }
    None
}

/// UDP listener for transparent (TPROXY) steering. Each receive carries the
/// pre-NAT destination in the control data, recovered by
/// `parse_original_dest`.
#[cfg(target_os = "linux")]
pub struct TransparentUdpListener {
    socket: AsyncFd<OwnedFd>,
}

#[cfg(target_os = "linux")]
impl TransparentUdpListener {
    /// Bind a transparent UDP listener: `IP_TRANSPARENT` (both steering
    /// modes set it, like core `applyInboundSocketOptions`) plus both
    /// receive-origdst switches. Both switches are always attempted and
    /// only a double failure is an error — the address family the steering
    /// actually delivers decides which one matters (core parity).
    pub async fn bind(addr: &str) -> TransportResult<Self> {
        let socket_addr: SocketAddr = addr.parse().map_err(|e: std::net::AddrParseError| {
            TransportError::AddressResolutionFailed(e.to_string())
        })?;

        let domain = if socket_addr.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let socket =
            socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
                .map_err(|e| TransportError::BindFailed(e.to_string()))?;

        socket
            .set_reuse_address(true)
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;
        socket
            .set_recv_buffer_size(super::udp::RECV_BUFFER_SIZE)
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;
        socket
            .set_send_buffer_size(super::udp::SEND_BUFFER_SIZE)
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;
        socket
            .set_ip_transparent(true)
            .map_err(|e| TransportError::BindFailed(format!("IP_TRANSPARENT: {e}")))?;

        use std::os::unix::io::AsRawFd;
        let fd = socket.as_raw_fd();
        let v4 = set_recv_orig_dst(fd, libc::SOL_IP, IP_RECVORIGDSTADDR);
        let v6 = set_recv_orig_dst(fd, libc::SOL_IPV6, IPV6_RECVORIGDSTADDR);
        if !v4 && !v6 {
            let e = std::io::Error::last_os_error();
            return Err(TransportError::BindFailed(format!(
                "IP_RECVORIGDSTADDR: {e}"
            )));
        }

        socket
            .bind(&socket2::SockAddr::from(socket_addr))
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;
        socket
            .set_nonblocking(true)
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;

        let std_socket: std::net::UdpSocket = socket.into();
        let listener = Self::register(std_socket.into())?;
        tracing::debug!("Transparent UDP listener bound to {}", socket_addr);
        Ok(listener)
    }

    fn register(fd: OwnedFd) -> TransportResult<Self> {
        // SAFETY: `AsyncFd` requires the fd to stay open and refer to the same
        // socket for its whole lifetime (tokio deprecated `new` for exactly
        // this, PR #8587). The `OwnedFd` is the sole owner of the socket, so
        // the guarantee holds by construction.
        let socket = unsafe { AsyncFd::register(fd) }.map_err(|e| {
            // Dropping the returned fd closes the socket instead of leaking it.
            let (_fd, cause) = e.into_parts();
            TransportError::Io(cause)
        })?;

        Ok(Self { socket })
    }

    /// Receive one datagram: `(len, sender, original destination)`. The
    /// original destination is `None` when the kernel sent no origdst
    /// control data (the datagram did not arrive via TPROXY).
    pub async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> TransportResult<(usize, SocketAddr, Option<SocketAddr>)> {
        let mut oob = [0u8; OOB_LEN];
        loop {
            let mut guard = tokio::task::coop::cooperative(self.socket.readable()).await?;
            let spare = (buf.as_mut_ptr(), buf.len());
            match guard.try_io(|inner| recvmsg_orig_dst(inner.get_ref(), spare, &mut oob)) {
                Ok(result) => return result.map_err(TransportError::Io),
                Err(_would_block) => continue,
            }
        }
    }

    /// Receive into `buf`'s spare capacity, preserving the original
    /// destination and advancing `buf` by the received length.
    pub async fn recv_buf_from<B: bytes::BufMut>(
        &self,
        buf: &mut B,
    ) -> TransportResult<(usize, SocketAddr, Option<SocketAddr>)> {
        let mut oob = [0u8; OOB_LEN];
        loop {
            let mut guard = tokio::task::coop::cooperative(self.socket.readable()).await?;
            let chunk = buf.chunk_mut();
            let spare = (chunk.as_mut_ptr(), chunk.len());
            match guard.try_io(|inner| recvmsg_orig_dst(inner.get_ref(), spare, &mut oob)) {
                Ok(result) => {
                    let (n, from, original) = result.map_err(TransportError::Io)?;
                    // SAFETY: `recvmsg_orig_dst` wrote exactly `n` bytes at
                    // the start of the returned spare-capacity pointer, and
                    // `n` never exceeds the length it was handed.
                    unsafe { buf.advance_mut(n) };
                    return Ok((n, from, original));
                }
                Err(_would_block) => continue,
            }
        }
    }

    /// Send one datagram from the listener socket (rewrite-mode replies:
    /// the inbound socket answers the client, like core's plain PacketConn
    /// write-back). Readiness comes from the same [`AsyncFd`] registration
    /// as the receive path; UDP datagrams are atomic, so a ready write
    /// sends the whole datagram or blocks.
    pub async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> TransportResult<usize> {
        loop {
            let mut guard = self.socket.writable().await.map_err(TransportError::Io)?;
            match guard.try_io(|inner| sendto_addr(inner.get_ref(), buf, addr)) {
                Ok(result) => return result.map_err(TransportError::Io),
                Err(_would_block) => continue,
            }
        }
    }
}

/// FakeUDP reply socket bound to `bind_addr`, the original destination
/// address: `IP_TRANSPARENT` + `SO_REUSEADDR` + `SO_REUSEPORT`, so concurrent
/// sessions can bind the same destination address. There is no mark knob,
/// so `SO_MARK` is never set (registered divergence). The socket is
/// send-only — it never receives.
#[cfg(target_os = "linux")]
pub fn fake_udp_socket(bind_addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    let domain = if bind_addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    socket.set_ip_transparent(true)?;
    socket.bind(&socket2::SockAddr::from(bind_addr))?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Enable one receive-origdst switch; `false` when the kernel rejects it
/// (the caller only fails when both families' switches are rejected).
#[cfg(target_os = "linux")]
fn set_recv_orig_dst(fd: std::os::unix::io::RawFd, level: libc::c_int, opt: libc::c_int) -> bool {
    let on: libc::c_int = 1;
    // SAFETY: `setsockopt` reads a correctly sized `c_int` from a live stack
    // variable on a live socket fd; a rejection only makes the bool false.
    unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    }
}

/// One `recvmsg` on a transparent listener socket: payload into `buf`,
/// control data into `oob`, sender from the message name, original
/// destination parsed out of the control data. `WouldBlock` propagates so
/// the [`AsyncFd`] guard can rearm.
#[cfg(target_os = "linux")]
fn recvmsg_orig_dst(
    socket: &OwnedFd,
    buf: (*mut u8, usize),
    oob: &mut [u8; OOB_LEN],
) -> std::io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
    use std::os::unix::io::AsRawFd;

    // Both out-parameters are written by the kernel and read back under
    // its reported length, so neither pays a zeroing memset per datagram.
    let mut name = std::mem::MaybeUninit::<libc::sockaddr_storage>::uninit();
    let mut iov = libc::iovec {
        iov_base: buf.0.cast(),
        iov_len: buf.1,
    };
    // SAFETY: msghdr contains only integers and raw pointers. Zero initializes
    // the flags and libc-specific padding before the buffer fields are set.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = name.as_mut_ptr().cast();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as _;
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = oob.as_mut_ptr().cast();
    msg.msg_controllen = oob.len() as _;
    // SAFETY: `msg` names live `buf`, `oob` and `name` buffers with their
    // lengths, and `socket` is an open fd for the duration of the call.
    let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let from = name_to_socket_addr(&name, msg.msg_namelen).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "UDP datagram with unsupported address family",
        )
    })?;
    let control = &oob[..oob.len().min(msg.msg_controllen as _)];
    let original = parse_original_dest(control);
    Ok((n as usize, from, original))
}

/// One `sendto` from the listener socket; `WouldBlock` propagates so the
/// [`AsyncFd`] guard can rearm.
#[cfg(target_os = "linux")]
fn sendto_addr(socket: &OwnedFd, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
    use std::os::unix::io::AsRawFd;

    let sa = socket2::SockAddr::from(addr);
    // SAFETY: `buf` is a live slice, `sa` owns a sockaddr valid for the call,
    // and `socket` is an open fd.
    let n = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            buf.as_ptr().cast(),
            buf.len(),
            0,
            sa.as_ptr(),
            sa.len(),
        )
    };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

/// Convert the `recvmsg` message name into a `SocketAddr`, reading only the
/// `namelen` bytes the kernel reported: the storage itself is uninitialized,
/// so `namelen` must cover a family field and the full family struct before
/// any of it is read.
#[cfg(target_os = "linux")]
fn name_to_socket_addr(
    name: &std::mem::MaybeUninit<libc::sockaddr_storage>,
    namelen: libc::socklen_t,
) -> Option<SocketAddr> {
    let namelen = usize::try_from(namelen).ok()?;
    // A connected socket reports `namelen == 0` with nothing initialized, and
    // the family field alone needs two bytes.
    if namelen < std::mem::size_of::<libc::sa_family_t>() {
        return None;
    }
    // SAFETY: `recvmsg` initialized at least the family field, and
    // `sa_family_t` has no invalid bit patterns.
    let family =
        unsafe { std::ptr::read(name.as_ptr().cast::<libc::sa_family_t>()) } as libc::c_int;
    if family == libc::AF_INET && namelen >= std::mem::size_of::<libc::sockaddr_in>() {
        // SAFETY: the kernel initialized a full `sockaddr_in` prefix.
        let addr = unsafe { std::ptr::read(name.as_ptr().cast::<libc::sockaddr_in>()) };
        return Some(SocketAddr::from((
            std::net::Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr)),
            u16::from_be(addr.sin_port),
        )));
    }
    if family == libc::AF_INET6 && namelen >= std::mem::size_of::<libc::sockaddr_in6>() {
        // SAFETY: the kernel initialized a full `sockaddr_in6` prefix.
        let addr = unsafe { std::ptr::read(name.as_ptr().cast::<libc::sockaddr_in6>()) };
        return Some(SocketAddr::from((
            std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr),
            u16::from_be(addr.sin6_port),
        )));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `AF_INET` and `AF_INET6` from the Linux UAPI; the parser keys off the
    /// cmsg level and type, so the payload's family field is informational.
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 10;

    /// Byte layout of a `cmsghdr`, as the kernel writes it: total length,
    /// level, type, then the payload padded to pointer alignment.
    fn cmsg(level: i32, msg_type: i32, payload: &[u8]) -> Vec<u8> {
        let align = std::mem::size_of::<usize>();
        let len = CMSG_HEADER_LEN + payload.len();
        let padded = (len + align - 1) & !(align - 1);
        let mut out = vec![0u8; padded];
        // `cmsg_len` is the unpadded record length; the padding only
        // advances the next record's offset.
        out[..align].copy_from_slice(&len.to_ne_bytes());
        out[align..align + 4].copy_from_slice(&level.to_ne_bytes());
        out[align + 4..align + 8].copy_from_slice(&msg_type.to_ne_bytes());
        out[CMSG_HEADER_LEN..len].copy_from_slice(payload);
        out
    }

    #[test]
    fn origdst_parses_ipv4_control_data() {
        // sockaddr_in: family (2), port be (2), addr (4), padding (8).
        let mut payload = [0u8; 16];
        payload[..2].copy_from_slice(&AF_INET.to_ne_bytes());
        payload[2..4].copy_from_slice(&443u16.to_be_bytes());
        payload[4..8].copy_from_slice(&[93, 184, 216, 34]);
        let oob = cmsg(SOL_IP, IP_RECVORIGDSTADDR, &payload);
        assert_eq!(
            parse_original_dest(&oob),
            Some("93.184.216.34:443".parse().unwrap())
        );
    }

    #[test]
    fn origdst_parses_ipv6_control_data() {
        // sockaddr_in6: family (2), port be (2), flowinfo (4), addr (16),
        // scope id (4).
        let mut payload = [0u8; 28];
        payload[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        payload[2..4].copy_from_slice(&8443u16.to_be_bytes());
        payload[8..24]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let oob = cmsg(SOL_IPV6, IPV6_RECVORIGDSTADDR, &payload);
        assert_eq!(
            parse_original_dest(&oob),
            Some("[2001:db8::1]:8443".parse().unwrap())
        );
    }

    /// The kernel may prepend unrelated control messages; the walker must
    /// skip them by their own length and alignment and still find the
    /// origdst record after it.
    #[test]
    fn origdst_skips_foreign_records() {
        let mut ipv4 = [0u8; 16];
        ipv4[2..4].copy_from_slice(&53u16.to_be_bytes());
        ipv4[4..8].copy_from_slice(&[10, 0, 0, 7]);
        let mut oob = cmsg(1, 2, &[0xAA; 20]);
        oob.extend_from_slice(&cmsg(SOL_IP, IP_RECVORIGDSTADDR, &ipv4));
        assert_eq!(
            parse_original_dest(&oob),
            Some("10.0.0.7:53".parse().unwrap())
        );
    }

    /// Truncated, misaligned and absent control data all yield `None`
    /// instead of walking out of bounds (the caller drops the datagram).
    #[test]
    fn origdst_rejects_malformed_control_data() {
        assert_eq!(parse_original_dest(&[]), None);
        assert_eq!(parse_original_dest(&[0u8; CMSG_HEADER_LEN - 1]), None);

        // Length below the header size.
        let mut short = [0u8; CMSG_HEADER_LEN];
        short[..8].copy_from_slice(&8usize.to_ne_bytes());
        assert_eq!(parse_original_dest(&short), None);

        // Length past the end of the buffer.
        let mut overlong = [0u8; CMSG_HEADER_LEN];
        overlong[..8].copy_from_slice(&4096usize.to_ne_bytes());
        assert_eq!(parse_original_dest(&overlong), None);

        let foreign = cmsg(SOL_IP, IP_RECVORIGDSTADDR + 1, &[0u8; 16]);
        assert_eq!(parse_original_dest(&foreign), None);
    }

    /// A complete control record that is one byte short of a `sockaddr_in`
    /// is rejected rather than read past.
    #[test]
    fn origdst_rejects_short_payload() {
        let oob = cmsg(SOL_IP, IP_RECVORIGDSTADDR, &[0u8; 7]);
        assert_eq!(parse_original_dest(&oob), None);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod live_tests {
    use super::*;
    use std::os::unix::io::AsRawFd;

    /// Plain loopback UDP socket, optionally with the receive-origdst
    /// switch enabled: the kernel side `recvmsg_orig_dst` reads, without
    /// the `IP_TRANSPARENT` bind privilege the full listener needs.
    fn plain_udp_socket(origdst: bool) -> (OwnedFd, SocketAddr) {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        socket
            .bind(&socket2::SockAddr::from(
                "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            ))
            .unwrap();
        let local = socket.local_addr().unwrap().as_socket().unwrap();
        if origdst {
            assert!(set_recv_orig_dst(
                socket.as_raw_fd(),
                libc::SOL_IP,
                IP_RECVORIGDSTADDR
            ));
        }
        (socket.into(), local)
    }

    #[tokio::test]
    async fn udp_transparent_exhausted_budget_leaves_ready_datagram_queued() {
        use std::time::Duration;
        use tokio::time::timeout;

        async fn assert_pending(read: impl Future) {
            let mut read = std::pin::pin!(read);
            std::future::poll_fn(|cx| {
                assert!(read.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }

        let (fd, local) = plain_udp_socket(true);
        let socket = std::net::UdpSocket::from(fd);
        socket.set_nonblocking(true).unwrap();
        let listener = TransparentUdpListener::register(socket.into()).unwrap();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.send_to(b"ping", local).unwrap();
        let limit = Duration::from_secs(2);
        timeout(limit, listener.socket.readable())
            .await
            .unwrap()
            .unwrap()
            .retain_ready();
        for _ in 0..1024 {
            if !tokio::task::coop::has_budget_remaining() {
                break;
            }
            tokio::task::consume_budget().await;
        }
        assert!(!tokio::task::coop::has_budget_remaining());
        let mut raw = [0; 16];
        assert_pending(listener.recv_from(&mut raw)).await;
        assert_eq!(raw, [0; 16]);
        let mut buf = bytes::BytesMut::with_capacity(16);
        assert_pending(listener.recv_buf_from(&mut buf)).await;
        assert!(buf.is_empty());
        let received = timeout(limit, listener.recv_buf_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, (4, peer.local_addr().unwrap(), Some(local)));
        assert_eq!(&buf[..], b"ping");
    }

    /// End-to-end through the real `recvmsg` path: the kernel fills the
    /// message name and, with the origdst switch on, attaches the
    /// destination as control data that [`parse_original_dest`] must
    /// decode into `SocketAddr`.
    #[test]
    fn recvmsg_decodes_the_kernel_sender_and_origdst() {
        let (fd, local) = plain_udp_socket(true);
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"ping", local).unwrap();

        let mut payload = [0u8; 32];
        let mut oob = [0u8; OOB_LEN];
        let (n, from, original) =
            recvmsg_orig_dst(&fd, (payload.as_mut_ptr(), payload.len()), &mut oob).unwrap();
        assert_eq!(&payload[..n], b"ping");
        assert_eq!(from, sender.local_addr().unwrap());
        assert_eq!(original, Some(local));
    }

    /// Without the switch the kernel sends no control data; the zero-length
    /// control slice must parse to `None` rather than read uninitialized
    /// buffer bytes.
    #[test]
    fn recvmsg_reports_no_origdst_without_the_switch() {
        let (fd, local) = plain_udp_socket(false);
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"ping", local).unwrap();

        let mut payload = [0u8; 32];
        let mut oob = [0u8; OOB_LEN];
        let (n, from, original) =
            recvmsg_orig_dst(&fd, (payload.as_mut_ptr(), payload.len()), &mut oob).unwrap();
        assert_eq!(&payload[..n], b"ping");
        assert_eq!(from, sender.local_addr().unwrap());
        assert_eq!(original, None);
    }
}
