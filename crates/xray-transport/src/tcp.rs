//! TCP transport implementation.
//!
//! TCP server listener and a thin stream wrapper.
//!
//! - Accepted connections get `TCP_NODELAY` and keepalive.
//! - This module does not dial. Outbound handlers create their own
//!   `tokio::net::TcpStream` and set socket options at the call site, so the
//!   kernel's buffer autotuning stays in effect.
//! - The listener applies address reuse and a fixed backlog.

use crate::error::{TransportError, TransportResult};

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream as TokioTcpStream};
use tracing::{debug, trace, warn};

/// Interval for TCP keepalive probes.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// TCP stream wrapper around `tokio::net::TcpStream`.
pub struct TcpStream {
    inner: TokioTcpStream,
}

impl TcpStream {
    /// Create a new TcpStream from a tokio TcpStream.
    pub fn new(stream: TokioTcpStream) -> Self {
        Self { inner: stream }
    }

    /// Get the local address.
    pub fn local_addr(&self) -> TransportResult<SocketAddr> {
        self.inner.local_addr().map_err(TransportError::Io)
    }

    /// Get the peer address.
    pub fn peer_addr(&self) -> TransportResult<SocketAddr> {
        self.inner.peer_addr().map_err(TransportError::Io)
    }

    /// Get a reference to the inner tokio TcpStream.
    pub fn inner(&self) -> &TokioTcpStream {
        &self.inner
    }

    /// Read data into buffer.
    pub async fn read(&mut self, buf: &mut [u8]) -> TransportResult<usize> {
        self.inner.read(buf).await.map_err(TransportError::Io)
    }

    /// Write all data from buffer.
    pub async fn write_all(&mut self, buf: &[u8]) -> TransportResult<()> {
        self.inner.write_all(buf).await.map_err(TransportError::Io)
    }
}

impl From<TokioTcpStream> for TcpStream {
    fn from(stream: TokioTcpStream) -> Self {
        Self::new(stream)
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// TCP server for accepting connections.
pub struct TcpServer {
    listener: TcpListener,
}

impl TcpServer {
    /// Bind transparently (iptables steering: TPROXY keeps the original
    /// destination on the local socket; REDIRECT relies on per-connection
    /// SO_ORIGINAL_DST). Both need the listener to claim foreign addresses,
    /// so `IP_TRANSPARENT` is set regardless of which mode feeds it.
    #[cfg(target_os = "linux")]
    pub async fn bind_transparent(addr: &str) -> TransportResult<Self> {
        Self::bind_internal(addr, true, None).await
    }

    /// Bind a listener that applies nodelay/keepalive to every accepted
    /// connection.
    ///
    /// `SO_REUSEADDR` is enabled on unix only: there it lets a listener
    /// rebind a port left in `TIME_WAIT` while a live listener still
    /// refuses the bind, whereas on Windows the same option lets a second
    /// socket bind a port that is actively listening and split its traffic.
    /// Windows listeners therefore keep the default exclusive bind, so a
    /// duplicate listen port fails startup instead of silently sharing.
    pub async fn bind(addr: &str) -> TransportResult<Self> {
        Self::bind_internal(addr, false, None).await
    }

    /// Bind an IPv6 listener with an explicit IPV6_V6ONLY setting.
    pub async fn bind_ipv6(addr: &str, v6only: bool) -> TransportResult<Self> {
        Self::bind_internal(addr, false, Some(v6only)).await
    }

    async fn bind_internal(
        addr: &str,
        #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] transparent: bool,
        v6only: Option<bool>,
    ) -> TransportResult<Self> {
        let socket_addr: SocketAddr = addr.parse().map_err(|e: std::net::AddrParseError| {
            TransportError::AddressResolutionFailed(e.to_string())
        })?;

        debug!("Binding TCP server to {}", socket_addr);

        let domain = if socket_addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };

        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;

        if let Some(only) = v6only {
            socket
                .set_only_v6(only)
                .map_err(|e| TransportError::BindFailed(format!("IPV6_V6ONLY: {e}")))?;
        }

        #[cfg(not(windows))]
        socket
            .set_reuse_address(true)
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;

        #[cfg(target_os = "linux")]
        if transparent {
            socket
                .set_ip_transparent(true)
                .map_err(|e| TransportError::BindFailed(format!("IP_TRANSPARENT: {e}")))?;
        }

        socket
            .bind(&SockAddr::from(socket_addr))
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;

        socket
            .listen(1024)
            .map_err(|e| TransportError::ListenFailed(e.to_string()))?;

        socket
            .set_nonblocking(true)
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;

        let std_listener: std::net::TcpListener = socket.into();
        let listener = TcpListener::from_std(std_listener)
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;

        debug!("TCP server bound to {}", socket_addr);

        Ok(Self { listener })
    }
}

/// Original destination of a transparently redirected connection
/// (iptables REDIRECT: conntrack rewrote the destination to our listener;
/// SO_ORIGINAL_DST reads the pre-rewrite address back; the address family
/// level follows the peer's).
#[cfg(target_os = "linux")]
pub fn original_destination(stream: &TokioTcpStream) -> io::Result<SocketAddr> {
    use std::os::unix::io::AsRawFd;

    /// Not exposed by every libc build; fixed by the Linux UAPI.
    const SO_ORIGINAL_DST: libc::c_int = 80;

    let fd = stream.as_raw_fd();
    let is_v6 = stream.peer_addr()?.is_ipv6();
    // SAFETY: `getsockopt` writes into a zeroed `sockaddr_in{,6}` whose
    // length is passed by pointer; `fd` is a live socket and the level/option
    // pair is the kernel's `SO_ORIGINAL_DST`.
    unsafe {
        if is_v6 {
            let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            let rc = libc::getsockopt(
                fd,
                libc::IPPROTO_IPV6,
                SO_ORIGINAL_DST,
                &mut addr as *mut _ as *mut libc::c_void,
                &mut len,
            );
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(SocketAddr::V6(std::net::SocketAddrV6::new(
                std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr),
                u16::from_be(addr.sin6_port),
                addr.sin6_flowinfo,
                addr.sin6_scope_id,
            )))
        } else {
            let mut addr: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let rc = libc::getsockopt(
                fd,
                libc::IPPROTO_IP,
                SO_ORIGINAL_DST,
                &mut addr as *mut _ as *mut libc::c_void,
                &mut len,
            );
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(SocketAddr::V4(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr)),
                u16::from_be(addr.sin_port),
            )))
        }
    }
}

impl TcpServer {
    /// Accept a new connection with TCP_NODELAY and keepalive enabled.
    pub async fn accept(&self) -> TransportResult<(TcpStream, SocketAddr)> {
        let (stream, addr) = self
            .listener
            .accept()
            .await
            .map_err(|e| TransportError::AcceptFailed { source: e })?;

        trace!("Accepted connection from {}", addr);

        if let Err(e) = stream.set_nodelay(true) {
            warn!("Failed to set TCP_NODELAY: {}", e);
        }

        if let Err(e) = enable_keepalive(&stream) {
            warn!("Failed to set TCP keepalive: {}", e);
        }

        Ok((TcpStream::new(stream), addr))
    }

    /// Get the local address.
    pub fn local_addr(&self) -> TransportResult<SocketAddr> {
        self.listener.local_addr().map_err(TransportError::Io)
    }
}

/// Enable TCP keepalive probes with the default interval.
fn enable_keepalive(stream: &TokioTcpStream) -> TransportResult<()> {
    let socket = socket2::SockRef::from(stream);

    let keepalive = socket2::TcpKeepalive::new()
        .with_time(KEEPALIVE_INTERVAL)
        .with_interval(KEEPALIVE_INTERVAL);

    socket
        .set_tcp_keepalive(&keepalive)
        .map_err(|e| TransportError::Io(io::Error::other(e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wildcard_listener_sets_the_requested_ipv6_policy() {
        if std::env::var_os("CI").is_none() && TcpListener::bind("[::1]:0").await.is_err() {
            return;
        }
        for only in [true, false] {
            let server = TcpServer::bind_ipv6("[::]:0", only).await.unwrap();
            let socket = socket2::SockRef::from(&server.listener);
            assert_eq!(socket.only_v6().unwrap(), only);
        }
    }

    #[tokio::test]
    async fn test_tcp_connect_and_accept() {
        let server = TcpServer::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();

        let accept_handle = tokio::spawn(async move { server.accept().await });

        let client = TcpStream::new(tokio::net::TcpStream::connect(addr).await.unwrap());
        assert!(client.peer_addr().is_ok());

        let (server_stream, client_addr) = accept_handle.await.unwrap().unwrap();
        assert_eq!(client_addr, client.local_addr().unwrap());
        assert!(server_stream.peer_addr().is_ok());
    }
}
