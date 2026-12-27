//! UDP transport implementation.
//!
//! This module provides UDP socket handling with:
//! - Sensible socket defaults (no address reuse by default, buffer sizes)
//! - Timeout-wrapped send/receive helpers
//! - An idle-timeout session registry ([`UdpSessionTable`])

use crate::error::{TransportError, TransportResult};

use bytes::BufMut;
#[cfg(target_os = "linux")]
use bytes::Bytes;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket as TokioUdpSocket;
use tracing::{debug, trace};

/// Whether a socket read failed because the datagram exceeded the buffer.
///
/// Windows reports the truncation as [`WSAEMSGSIZE`](https://learn.microsoft.com/windows/win32/winsock/windows-sockets-error-codes-2)
/// instead of returning the short count the way unix `recv` does; the
/// buffer still holds the datagram prefix, so [`UdpSocket::recv_buf`]
/// turns the error back into that short read.
fn is_message_truncated(error: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        error.raw_os_error() == Some(10040)
    }
    #[cfg(not(windows))]
    {
        let _ = error;
        false
    }
}

/// Default socket receive buffer size.
pub(crate) const RECV_BUFFER_SIZE: usize = 128 * 1024;

/// Default socket send buffer size.
pub(crate) const SEND_BUFFER_SIZE: usize = 128 * 1024;

/// UDP socket wrapper around `tokio::net::UdpSocket`.
pub struct UdpSocket {
    inner: TokioUdpSocket,
}

/// One cooperative unit covers at most four small datagrams. At 4 KiB
/// and above a datagram still costs a full unit.
#[cfg(target_os = "linux")]
fn send_units(sent: &[Bytes], header_len: usize) -> usize {
    const UNIT: usize = 4096;
    sent.iter()
        .map(|packet| (packet.len() + header_len).clamp(UNIT / 4, UNIT))
        .sum::<usize>()
        .div_ceil(UNIT)
}

/// Tokio's async_io already charges the first unit on success.
#[cfg(target_os = "linux")]
async fn charge_send_tail(sent: &[Bytes], header_len: usize) {
    for _ in 1..send_units(sent, header_len) {
        tokio::task::consume_budget().await;
    }
}

#[cfg(target_os = "linux")]
fn sendmmsg<const LIMIT: usize>(
    socket: &TokioUdpSocket,
    datagrams: &[Bytes],
    target: Option<(&[u8], &SockAddr)>,
) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;

    let count = datagrams.len().min(LIMIT);
    let iovec = |data: &[u8]| libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    let mut iovecs = [[iovec(&[]); 2]; LIMIT];
    // SAFETY: The headers contain only integers and raw pointers. Zero denotes
    // no destination or ancillary data on a connected socket.
    let mut messages: [libc::mmsghdr; LIMIT] = unsafe { std::mem::zeroed() };
    for (i, datagram) in datagrams[..count].iter().enumerate() {
        let msg = &mut messages[i].msg_hdr;
        if let Some((header, addr)) = target {
            msg.msg_name = addr.as_ptr().cast_mut().cast();
            msg.msg_namelen = addr.len();
            iovecs[i] = [iovec(header), iovec(datagram)];
            msg.msg_iovlen = 2;
        } else {
            iovecs[i][0] = iovec(datagram);
            msg.msg_iovlen = 1;
        }
        msg.msg_iov = iovecs[i].as_mut_ptr();
    }

    // SAFETY: The first count writable headers point to live iovec arrays.
    // sendmmsg only reads the borrowed address and buffers and retains no pointers.
    let sent = unsafe { libc::sendmmsg(socket.as_raw_fd(), messages.as_mut_ptr(), count as _, 0) };
    match sent {
        -1 => Err(std::io::Error::last_os_error()),
        0 => Err(std::io::ErrorKind::WriteZero.into()),
        n => Ok(n as usize),
    }
}

#[cfg(target_os = "linux")]
fn udp_source(addr: libc::sockaddr_storage, len: libc::socklen_t) -> std::io::Result<SocketAddr> {
    use std::io::ErrorKind;

    let expected = match i32::from(addr.ss_family) {
        libc::AF_INET => size_of::<libc::sockaddr_in>(),
        libc::AF_INET6 => size_of::<libc::sockaddr_in6>(),
        _ => return Err(ErrorKind::InvalidData.into()),
    };
    if len as usize != expected {
        return Err(ErrorKind::InvalidData.into());
    }
    // SAFETY: recvmmsg filled the address and its length matches the IP family.
    unsafe { SockAddr::new(addr, len) }
        .as_socket()
        .ok_or_else(|| ErrorKind::InvalidData.into())
}

impl UdpSocket {
    /// Create a new UdpSocket from a tokio UdpSocket.
    pub fn new(socket: TokioUdpSocket) -> Self {
        Self { inner: socket }
    }

    /// Bind to an address with default socket options.
    ///
    /// No `SO_REUSEADDR`: two sockets that both allow reuse can share one
    /// UDP port on Linux, and then datagrams for one session land on the
    /// other — misdelivery under concurrency (observed at 1k concurrent
    /// UDP associations; the kernel port allocator skips occupied ports
    /// once the new bind does not allow reuse). Outbound and relay sockets
    /// must use this constructor; listeners that specifically want reuse
    /// call [`UdpSocket::bind_reuse`].
    pub async fn bind(addr: &str) -> TransportResult<Self> {
        Self::bind_with_options(addr, false).await
    }

    /// Bind to an address with `SO_REUSEADDR` (plus `SO_REUSEPORT` on Apple
    /// platforms, where newer kernels require it for two UDP sockets to
    /// share an exact addr:port), for fixed-port listeners.
    pub async fn bind_reuse(addr: &str) -> TransportResult<Self> {
        Self::bind_with_options(addr, true).await
    }

    async fn bind_with_options(addr: &str, reuse: bool) -> TransportResult<Self> {
        let socket_addr: SocketAddr = addr.parse().map_err(|e: std::net::AddrParseError| {
            TransportError::AddressResolutionFailed(e.to_string())
        })?;

        debug!("Binding UDP socket to {} (reuse={reuse})", socket_addr);

        let domain = if socket_addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };

        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;

        if reuse {
            socket
                .set_reuse_address(true)
                .map_err(|e| TransportError::BindFailed(e.to_string()))?;
            // macOS 13+ requires SO_REUSEPORT (not just SO_REUSEADDR) for
            // two UDP sockets to share an exact addr:port. Linux stays
            // reuseaddr-only: reuseport would put the sockets into a
            // kernel load-balancing group whose datagram distribution this
            // crate does not model.
            #[cfg(target_vendor = "apple")]
            socket
                .set_reuse_port(true)
                .map_err(|e| TransportError::BindFailed(e.to_string()))?;
        }

        socket
            .set_recv_buffer_size(RECV_BUFFER_SIZE)
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;

        socket
            .set_send_buffer_size(SEND_BUFFER_SIZE)
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;

        socket
            .bind(&SockAddr::from(socket_addr))
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;

        socket
            .set_nonblocking(true)
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;

        let std_socket: std::net::UdpSocket = socket.into();
        let inner = TokioUdpSocket::from_std(std_socket)
            .map_err(|e| TransportError::BindFailed(e.to_string()))?;

        debug!("UDP socket bound to {}", socket_addr);

        Ok(Self { inner })
    }

    /// Connect to a remote address (for connected UDP).
    pub async fn connect(&self, addr: SocketAddr) -> TransportResult<()> {
        self.inner
            .connect(addr)
            .await
            .map_err(|e| TransportError::ConnectionFailed(e.to_string()))
    }

    /// Get the local address.
    pub fn local_addr(&self) -> TransportResult<SocketAddr> {
        self.inner.local_addr().map_err(TransportError::Io)
    }

    /// Get the peer address (for connected sockets).
    pub fn peer_addr(&self) -> TransportResult<SocketAddr> {
        self.inner.peer_addr().map_err(TransportError::Io)
    }

    /// Send data to a specific address.
    pub async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> TransportResult<usize> {
        let n = self
            .inner
            .send_to(buf, addr)
            .await
            .map_err(TransportError::Io)?;

        trace!("Sent {} bytes to {}", n, addr);

        Ok(n)
    }

    /// Receive data and get the sender's address.
    pub async fn recv_from(&self, buf: &mut [u8]) -> TransportResult<(usize, SocketAddr)> {
        let (n, addr) = self
            .inner
            .recv_from(buf)
            .await
            .map_err(TransportError::Io)?;

        trace!("Received {} bytes from {}", n, addr);

        Ok((n, addr))
    }

    /// Deliver up to eight queued datagrams in order without waiting.
    ///
    /// Returns zero if not ready, interrupted, unsupported, or called recursively
    /// on this thread. Resume with [`Self::recv_from`] instead of spinning.
    /// The caller accounts for the returned count against its cooperative budget.
    #[cfg(target_os = "linux")]
    pub fn try_recv_batch_from(
        &self,
        mut receive: impl FnMut(&[u8], SocketAddr),
    ) -> TransportResult<usize> {
        use std::cell::RefCell;
        use std::io::{Error, ErrorKind};
        use std::os::fd::AsRawFd;

        const LIMIT: usize = 8;
        const SLOT: usize = 1 << 16;
        thread_local! {
            static SCRATCH: RefCell<Vec<u8>> = RefCell::new(vec![0; LIMIT * SLOT]);
        }

        SCRATCH.with(|scratch| {
            let Ok(mut buf) = scratch.try_borrow_mut() else {
                return Ok(0);
            };
            // SAFETY: These C structs contain only integers and raw pointers.
            // Null control pointers and zero control lengths disable ancillary data.
            let (mut messages, mut addresses, mut iovecs): (
                [libc::mmsghdr; LIMIT],
                [libc::sockaddr_storage; LIMIT],
                [libc::iovec; LIMIT],
            ) = unsafe { std::mem::zeroed() };
            let (slots, _) = buf.as_chunks_mut::<SLOT>();
            for (i, slot) in slots.iter_mut().enumerate() {
                iovecs[i].iov_base = slot.as_mut_ptr().cast();
                iovecs[i].iov_len = SLOT;
                let msg = &mut messages[i].msg_hdr;
                msg.msg_name = (&raw mut addresses[i]).cast();
                msg.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
                msg.msg_iov = &raw mut iovecs[i];
                msg.msg_iovlen = 1;
            }

            let result = self.inner.try_io(tokio::io::Interest::READABLE, || {
                // SAFETY: Each header points to a separate writable address,
                // iovec and slot, all live until this synchronous call returns.
                let n = unsafe {
                    libc::recvmmsg(
                        self.inner.as_raw_fd(),
                        messages.as_mut_ptr(),
                        LIMIT as _,
                        libc::MSG_DONTWAIT as _,
                        std::ptr::null_mut(),
                    )
                };
                if n < 0 {
                    Err(Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            let count = match result {
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::Interrupted | ErrorKind::Unsupported
                    ) || matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) =>
                {
                    return Ok(0);
                }
                result => result?,
            };
            for (i, slot) in slots[..count].iter().enumerate() {
                let msg = &messages[i];
                let len = msg.msg_len as usize;
                if msg.msg_hdr.msg_flags & libc::MSG_TRUNC != 0 || len > SLOT {
                    return Err(Error::from(ErrorKind::InvalidData).into());
                }
                let from = udp_source(addresses[i], msg.msg_hdr.msg_namelen)?;
                receive(&slot[..len], from);
            }
            Ok(count)
        })
    }

    /// Receive one datagram into spare buffer capacity, appending it.
    ///
    /// `BufMut` targets read into their uninitialized capacity, so a caller
    /// that keeps one `BytesMut` per association pays neither a
    /// zero-initialized 64 KiB scratch nor a per-datagram allocation.
    ///
    /// Unlike the connected [`Self::recv_buf`], a Windows `WSAEMSGSIZE` is
    /// left as an error here: the failed call consumed the datagram, so the
    /// sender address the full-cone return path needs is gone, and delivering
    /// the prefix under a guessed source would misroute it. The XUDP downlink
    /// pump already treats such per-datagram read failures as drop-and-continue
    /// (docs/design/udp-over-mux-xudp.md §3.4).
    pub async fn recv_buf_from<B: BufMut>(
        &self,
        buf: &mut B,
    ) -> TransportResult<(usize, SocketAddr)> {
        let (n, addr) = self
            .inner
            .recv_buf_from(buf)
            .await
            .map_err(TransportError::Io)?;

        trace!("Received {} bytes from {}", n, addr);

        Ok((n, addr))
    }

    /// Receive one datagram on a connected socket into spare capacity.
    ///
    /// A datagram larger than the spare capacity is truncated to it and
    /// reported as a normal short read: unix `recv` already behaves that
    /// way, while Windows fails the call with `WSAEMSGSIZE` after filling
    /// the buffer with the datagram prefix. The transport normalizes the
    /// two so callers see one truncation contract instead of a per-platform
    /// error path.
    pub async fn recv_buf<B: BufMut>(&self, buf: &mut B) -> TransportResult<usize> {
        match self.inner.recv_buf(buf).await {
            Ok(n) => {
                trace!("Received {} bytes", n);
                Ok(n)
            }
            Err(e) if is_message_truncated(&e) => {
                let n = buf.chunk_mut().len();
                // SAFETY: `WSAEMSGSIZE` means the kernel filled the whole
                // spare capacity with the datagram prefix before failing,
                // so every byte in that region is initialized.
                unsafe { buf.advance_mut(n) };
                trace!("Received truncated datagram: {} bytes", n);
                Ok(n)
            }
            Err(e) => Err(TransportError::Io(e)),
        }
    }

    /// Receive data with a deadline.
    ///
    /// The deadline covers the whole receive, not just the socket wait.
    pub async fn recv_from_timeout(
        &self,
        buf: &mut [u8],
        timeout: Duration,
    ) -> TransportResult<(usize, SocketAddr)> {
        match tokio::time::timeout(timeout, self.recv_from(buf)).await {
            Ok(result) => result,
            Err(_) => Err(TransportError::Timeout),
        }
    }

    /// Send data on a connected socket.
    pub async fn send(&self, buf: &[u8]) -> TransportResult<usize> {
        let n = self.inner.send(buf).await.map_err(TransportError::Io)?;

        Ok(n)
    }

    /// Send datagrams in order on a connected socket. An error or cancellation
    /// may leave a prefix sent; retrying the whole batch can duplicate it.
    #[cfg(target_os = "linux")]
    pub async fn send_batch(&self, datagrams: &[Bytes]) -> TransportResult<()> {
        self.send_batch_inner(datagrams, None).await
    }

    /// Send datagrams in order to `addr`, prefixing each with `header`.
    /// As with [`Self::send_batch`], an error or cancellation may leave a prefix sent.
    #[cfg(target_os = "linux")]
    pub async fn send_batch_to(
        &self,
        header: &[u8],
        datagrams: &[Bytes],
        addr: SocketAddr,
    ) -> TransportResult<()> {
        self.send_batch_inner(datagrams, Some((header, &SockAddr::from(addr))))
            .await
    }

    #[cfg(target_os = "linux")]
    async fn send_batch_inner(
        &self,
        mut datagrams: &[Bytes],
        target: Option<(&[u8], &SockAddr)>,
    ) -> TransportResult<()> {
        while !datagrams.is_empty() {
            let result = if let (None, [single]) = (target, datagrams) {
                self.inner.send(single).await.map(|_| 1)
            } else {
                self.inner
                    .async_io(tokio::io::Interest::WRITABLE, || {
                        if datagrams.len() == 1 {
                            sendmmsg::<1>(&self.inner, datagrams, target)
                        } else {
                            sendmmsg::<32>(&self.inner, datagrams, target)
                        }
                    })
                    .await
            };
            let sent = match result {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            let (prefix, rest) = datagrams.split_at(sent);
            datagrams = rest;
            if sent > 1 {
                let header_len = target.map_or(0, |(header, _)| header.len());
                charge_send_tail(prefix, header_len).await;
            }
        }
        Ok(())
    }

    /// Receive data on a connected socket.
    pub async fn recv(&self, buf: &mut [u8]) -> TransportResult<usize> {
        let n = self.inner.recv(buf).await.map_err(TransportError::Io)?;

        Ok(n)
    }

    /// Get a reference to the inner tokio UdpSocket.
    pub fn inner(&self) -> &TokioUdpSocket {
        &self.inner
    }
}

impl From<TokioUdpSocket> for UdpSocket {
    fn from(socket: TokioUdpSocket) -> Self {
        Self::new(socket)
    }
}

impl fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpSocket")
            .field("local_addr", &self.inner.local_addr().ok())
            .finish()
    }
}

/// Activity stamp carried by a session-table value: shared with whoever
/// drives the value's traffic (routes, pumps), so activity in any
/// direction refreshes the same stamp the sweep reads.
pub trait ActivityStamped {
    /// Shared last-activity stamp (millisecond clock of [`crate::relay::now_millis`]).
    fn activity_stamp(&self) -> &Arc<AtomicU64>;
}

/// Idle-timeout session registry keyed by caller-defined session keys.
///
/// Tracks each value's shared activity stamp; the owner drives expiry by
/// calling [`UdpSessionTable::sweep`] periodically (no internal timer
/// task). Swept entries are returned to the caller so owned resources
/// (e.g. sockets) are closed by dropping them.
#[derive(Debug)]
pub struct UdpSessionTable<K, V>
where
    K: Eq + std::hash::Hash + Clone,
    V: ActivityStamped,
{
    entries: std::collections::HashMap<K, V>,
    idle_timeout: Duration,
}

impl<K, V> UdpSessionTable<K, V>
where
    K: Eq + std::hash::Hash + Clone,
    V: ActivityStamped,
{
    /// Create an empty table; entries idle longer than `idle_timeout` are
    /// removable by [`UdpSessionTable::sweep`].
    pub fn new(idle_timeout: Duration) -> Self {
        Self {
            entries: std::collections::HashMap::new(),
            idle_timeout,
        }
    }

    /// Return the entry for `key`, creating it with `create` when absent.
    /// Touches the value's activity stamp in both cases.
    pub fn entry_or_insert_with(&mut self, key: K, create: impl FnOnce() -> V) -> &mut V {
        let now = crate::relay::now_millis();
        let value = self.entries.entry(key).or_insert_with(create);
        value.activity_stamp().store(now, Ordering::Relaxed);
        value
    }

    /// Return a mutable reference to the entry for `key`, refreshing its
    /// activity stamp; `None` when absent.
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let value = self.entries.get_mut(key)?;
        value
            .activity_stamp()
            .store(crate::relay::now_millis(), Ordering::Relaxed);
        Some(value)
    }

    /// Refresh the activity stamp for `key`; returns whether it existed.
    /// Test seam for the idle-eviction assertions.
    #[cfg(test)]
    pub(crate) fn touch(&mut self, key: &K) -> bool {
        match self.entries.get_mut(key) {
            Some(value) => {
                value
                    .activity_stamp()
                    .store(crate::relay::now_millis(), Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    /// Remove and return the entry for `key`.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.entries.remove(key)
    }

    /// Remove entries idle for longer than the configured timeout and
    /// return them as `(key, value)` pairs.
    pub fn sweep(&mut self) -> Vec<(K, V)> {
        let idle_ms = u64::try_from(self.idle_timeout.as_millis()).unwrap_or(u64::MAX);
        let now = crate::relay::now_millis();
        self.entries
            .extract_if(|_, value| {
                now.saturating_sub(value.activity_stamp().load(Ordering::Relaxed)) > idle_ms
            })
            .collect()
    }

    /// Number of live sessions.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table has no sessions. Test seam for table assertions.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The configured idle timeout. Test seam for table assertions.
    #[cfg(test)]
    pub(crate) fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_request_is_within_the_association_budget() {
        const K_CAP: usize = 256 * 1024;
        const {
            assert!(
                RECV_BUFFER_SIZE <= K_CAP / 2,
                "receive buffer request must stay within half the per-association budget"
            );
            assert!(
                SEND_BUFFER_SIZE <= K_CAP / 2,
                "send buffer request must stay within half the per-association budget"
            );
        }
    }

    /// Two reuse-allowed sockets can share one UDP port, and a plain bind
    /// must refuse an occupied port instead: sharing is the misdelivery
    /// hazard under concurrency that the default constructor prevents.
    #[tokio::test]
    async fn test_bind_rejects_conflict_unless_reuse() {
        let holder = UdpSocket::bind_reuse("127.0.0.1:0").await.unwrap();
        let port = holder.local_addr().unwrap().port();
        let addr = format!("127.0.0.1:{port}");

        assert!(
            UdpSocket::bind(&addr).await.is_err(),
            "plain bind must fail on an occupied port"
        );
        let _sharer = UdpSocket::bind_reuse(&addr)
            .await
            .expect("reuse bind must share an occupied port");
    }

    #[tokio::test]
    async fn test_udp_connected() {
        let socket1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let addr1 = socket1.local_addr().unwrap();
        let addr2 = socket2.local_addr().unwrap();

        socket1.connect(addr2).await.unwrap();
        socket2.connect(addr1).await.unwrap();

        let data = b"Connected UDP!";
        socket1.send(data).await.unwrap();

        let mut buf = [0u8; 1024];
        let n = socket2.recv(&mut buf).await.unwrap();

        assert_eq!(&buf[..n], data);
    }

    #[tokio::test]
    async fn connected_truncation_preserves_the_prefix_and_next_datagram() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            receiver
                .connect(sender.local_addr().unwrap())
                .await
                .unwrap();
            sender
                .connect(receiver.local_addr().unwrap())
                .await
                .unwrap();
            sender.send(b"abcdefgh").await.unwrap();
            let mut buf = [0; 4];
            assert_eq!(receiver.recv_buf(&mut &mut buf[..]).await.unwrap(), 4);
            assert_eq!(&buf, b"abcd");
            sender.send(b"ok").await.unwrap();
            assert_eq!(receiver.recv_buf(&mut &mut buf[..]).await.unwrap(), 2);
            assert_eq!(&buf[..2], b"ok");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_udp_recv_timeout() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 1024];

        let result = socket
            .recv_from_timeout(&mut buf, Duration::from_millis(100))
            .await;

        assert!(matches!(result, Err(TransportError::Timeout)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn udp_send_units_count_header_bytes_and_bound_packet_discounts() {
        assert_eq!(send_units(&[], 0), 0);
        assert_eq!(send_units(&vec![Bytes::new(); 32], 0), 8);
        let pair = [Bytes::from(vec![0; 2048]), Bytes::from(vec![0; 2048])];
        assert_eq!(send_units(&pair, 0), 1);
        assert_eq!(send_units(&pair, 10), 2);
        let mixed = [Bytes::new(), Bytes::from(vec![0; 65507]), Bytes::new()];
        assert_eq!(send_units(&mixed, 0), 2);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_batch_budget_amortizes_small_sends_but_still_yields() {
        async fn suspensions(size: usize) -> usize {
            let batch = vec![Bytes::from(vec![1; size]); 16];
            let mut pending = 0;
            tokio::task::yield_now().await;
            for _ in 0..64 {
                let mut send = std::pin::pin!(async {
                    tokio::task::consume_budget().await;
                    charge_send_tail(&batch, 0).await;
                });
                std::future::poll_fn(|cx| {
                    let result = send.as_mut().poll(cx);
                    pending += usize::from(result.is_pending());
                    result
                })
                .await;
            }
            pending
        }

        let small = suspensions(1200).await;
        let large = suspensions(4096).await;
        println!("1024 datagrams, pending polls: 1200 B = {small}, 4096 B = {large}");
        assert!(
            small > 0 && small * 2 <= large,
            "small {small}, large {large}"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_recv_batch_can_fall_back_to_ordinary_receive() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender
            .send_to(b"x", peer.local_addr().unwrap())
            .await
            .unwrap();
        peer.inner().readable().await.unwrap();
        let mut received = None;
        let n = peer
            .try_recv_batch_from(|data, from| {
                received = Some((data.to_vec(), from));
            })
            .unwrap();
        if n == 0 {
            let mut buf = [0; 8];
            let (len, from) = peer
                .recv_from_timeout(&mut buf, Duration::from_secs(2))
                .await
                .unwrap();
            received = Some((buf[..len].to_vec(), from));
        }
        assert_eq!(
            received.unwrap(),
            (b"x".to_vec(), sender.local_addr().unwrap())
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_recv_batch_preserves_sources_and_empty_datagrams() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = peer.local_addr().unwrap();
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut expected = Vec::new();
        for i in 0..8 {
            let sender = if i % 2 == 0 { &a } else { &b };
            let data = vec![i; i as usize];
            sender.send_to(&data, addr).await.unwrap();
            expected.push((data, sender.local_addr().unwrap()));
        }
        peer.inner().readable().await.unwrap();
        let mut received = Vec::new();
        let count = peer
            .try_recv_batch_from(|data, from| received.push((data.to_vec(), from)))
            .unwrap();
        assert_eq!(count, 8);
        assert_eq!(received, expected);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_recv_batch_bounds_reentry_and_returns_zero_when_drained() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = peer.local_addr().unwrap();
        let no_data = || {
            peer.try_recv_batch_from(|_, _| panic!("unexpected datagram"))
                .unwrap()
        };
        assert_eq!(no_data(), 0);
        for i in 0..9 {
            sender.send_to(&[i], addr).await.unwrap();
        }
        peer.inner().readable().await.unwrap();
        let mut next = 0;
        let count = peer
            .try_recv_batch_from(|data, _| {
                assert_eq!(no_data(), 0);
                assert_eq!(data, [next]);
                next += 1;
            })
            .unwrap();
        assert_eq!((count, next), (8, 8));
        let tail = peer
            .try_recv_batch_from(|data, _| assert_eq!(data, [8]))
            .unwrap();
        assert_eq!(tail, 1);
        assert_eq!(no_data(), 0);
        assert_eq!(no_data(), 0);

        sender.send_to(b"next", addr).await.unwrap();
        let mut buf = [0; 4];
        let (n, from) = peer
            .recv_from_timeout(&mut buf, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(&buf[..n], b"next");
        assert_eq!(from, sender.local_addr().unwrap());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_recv_batch_preserves_maximum_ip_payloads() {
        for (bind, size) in [("127.0.0.1:0", 65_507), ("[::1]:0", 65_527)] {
            let peer = UdpSocket::bind(bind).await.unwrap();
            let sender = UdpSocket::bind(bind).await.unwrap();
            let addr = peer.local_addr().unwrap();
            let source = sender.local_addr().unwrap();
            let payload = vec![0xa5; size];
            sender.send_to(&payload, addr).await.unwrap();
            peer.inner().readable().await.unwrap();
            let mut received = None;
            let count = peer
                .try_recv_batch_from(|data, from| {
                    assert_eq!(data, payload);
                    received = Some(from);
                })
                .unwrap();
            assert_eq!(count, 1);
            assert_eq!(received, Some(source));
        }
    }

    #[cfg(target_os = "linux")]
    async fn check_udp_batch_to(bind: &str, header: &[u8], count: u8) {
        let sender = UdpSocket::bind(bind).await.unwrap();
        let peer = UdpSocket::bind(bind).await.unwrap();
        let addr = peer.local_addr().unwrap();
        let batch: Vec<_> = (0..count).map(|i| Bytes::from(vec![i])).collect();
        let sending = sender.send_batch_to(header, &batch, addr);
        assert!(std::mem::size_of_val(&sending) < 1024);
        sending.await.unwrap();
        assert!(sender.peer_addr().is_err());

        let mut buf = [0; 16];
        for i in 0..count {
            let (n, from) = peer
                .recv_from_timeout(&mut buf, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(from, sender.local_addr().unwrap());
            assert_eq!(&buf[..n], [header, &[i]].concat());
        }
        assert!(matches!(
            peer.recv_from_timeout(&mut buf, Duration::from_millis(20))
                .await,
            Err(TransportError::Timeout)
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_batch_to_prefixes_each_datagram_in_order() {
        check_udp_batch_to("127.0.0.1:0", b"header", 32).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_batch_to_handles_empty_header_and_batch_boundaries() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            check_udp_batch_to(bind, b"header", 0).await;
            check_udp_batch_to(bind, b"header", 1).await;
            check_udp_batch_to(bind, b"", 32).await;
            check_udp_batch_to(bind, b"header", 65).await;
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_batch_to_stops_at_oversized_datagram_without_replaying_prefix() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = peer.local_addr().unwrap();
        let batch = [
            Bytes::from_static(b"first"),
            Bytes::from(vec![0; 65507]),
            Bytes::from_static(b"skip"),
        ];
        let err = sender.send_batch_to(b"h", &batch, addr).await.unwrap_err();
        assert!(matches!(err, TransportError::Io(e) if e.raw_os_error() == Some(libc::EMSGSIZE)));
        sender
            .send_batch_to(b"next", &[Bytes::new()], addr)
            .await
            .unwrap();

        let mut buf = [0; 8];
        for expected in [b"hfirst".as_slice(), b"next"] {
            let (n, _) = peer
                .recv_from_timeout(&mut buf, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(&buf[..n], expected);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn connected_udp_drains_multiple_batches_and_a_single_tail() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender.connect(peer.local_addr().unwrap()).await.unwrap();
        let batch: Vec<_> = (0..65u8).map(|i| Bytes::from(vec![i])).collect();
        sender.send_batch(&[]).await.unwrap();
        let sending = sender.send_batch(&batch);
        assert!(
            std::mem::size_of_val(&sending) < 1024,
            "batch headers must not live across await"
        );
        sending.await.unwrap();

        let mut buf = [0; 2];
        for expected in batch {
            let (n, _) = peer
                .recv_from_timeout(&mut buf, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(&buf[..n], expected.as_ref());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn connected_udp_batch_stops_at_first_error_without_replaying_prefix() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender.connect(peer.local_addr().unwrap()).await.unwrap();
        let batch = [
            Bytes::from_static(b"first"),
            Bytes::from(vec![0; 65536]),
            Bytes::from_static(b"skip"),
        ];
        let err = sender.send_batch(&batch).await.unwrap_err();
        assert!(matches!(err, TransportError::Io(e) if e.raw_os_error() == Some(libc::EMSGSIZE)));
        sender
            .send_batch(&[Bytes::from_static(b"next")])
            .await
            .unwrap();

        let mut buf = [0; 8];
        for expected in [b"first".as_slice(), b"next"] {
            let (n, _) = peer
                .recv_from_timeout(&mut buf, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(&buf[..n], expected);
        }
    }

    fn key(n: u8) -> String {
        format!("session-{n}")
    }

    #[derive(Debug)]
    struct StampedValue<T> {
        value: T,
        stamp: Arc<AtomicU64>,
    }

    impl<T: PartialEq> PartialEq for StampedValue<T> {
        fn eq(&self, other: &Self) -> bool {
            self.value == other.value
        }
    }

    impl<T> StampedValue<T> {
        fn new(value: T) -> Self {
            Self {
                value,
                stamp: Arc::new(AtomicU64::new(crate::relay::now_millis())),
            }
        }
    }

    impl<T> ActivityStamped for StampedValue<T> {
        fn activity_stamp(&self) -> &Arc<AtomicU64> {
            &self.stamp
        }
    }

    #[test]
    fn session_table_keeps_its_configured_idle_timeout() {
        let table: UdpSessionTable<String, StampedValue<u32>> =
            UdpSessionTable::new(Duration::from_secs(60));
        assert_eq!(table.idle_timeout(), Duration::from_secs(60));
    }

    #[test]
    fn test_entry_or_insert_creates_once() {
        let mut table: UdpSessionTable<String, StampedValue<u32>> =
            UdpSessionTable::new(Duration::from_secs(60));
        let mut creations = 0;
        {
            let v = table.entry_or_insert_with(key(1), || {
                creations += 1;
                StampedValue::new(42)
            });
            assert_eq!(v.value, 42);
        }
        {
            let v = table.entry_or_insert_with(key(1), || {
                creations += 1;
                StampedValue::new(99)
            });
            assert_eq!(v.value, 42, "existing entry must be returned untouched");
        }
        assert_eq!(creations, 1);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn test_sweep_keeps_fresh_and_returns_expired() {
        let mut table: UdpSessionTable<String, StampedValue<u32>> =
            UdpSessionTable::new(Duration::from_millis(50));
        table.entry_or_insert_with(key(1), || StampedValue::new(1));
        table.entry_or_insert_with(key(2), || StampedValue::new(2));

        std::thread::sleep(Duration::from_millis(80));
        // Touch only session-1 so session-2 expires.
        assert!(table.touch(&key(1)));

        let swept = table.sweep();
        assert_eq!(swept.len(), 1);
        assert_eq!(swept[0].0, key(2));
        assert_eq!(swept[0].1.value, 2);
        assert_eq!(table.len(), 1);
        assert!(table.get_mut(&key(1)).is_some());
    }

    #[test]
    fn test_get_mut_touches_and_borrows_value() {
        let mut table: UdpSessionTable<String, StampedValue<Vec<u32>>> =
            UdpSessionTable::new(Duration::from_millis(50));
        table.entry_or_insert_with(key(1), || StampedValue::new(Vec::new()));

        table.get_mut(&key(1)).unwrap().value.push(7);
        std::thread::sleep(Duration::from_millis(80));
        // get_mut itself refreshes liveness, so the entry survives.
        assert_eq!(table.get_mut(&key(1)).unwrap().value.len(), 1);
        assert!(table.sweep().is_empty());
    }

    #[test]
    fn test_remove_explicit() {
        let mut table: UdpSessionTable<String, StampedValue<u32>> =
            UdpSessionTable::new(Duration::from_secs(60));
        table.entry_or_insert_with(key(1), || StampedValue::new(5));
        assert_eq!(table.remove(&key(1)).map(|v| v.value), Some(5));
        assert_eq!(table.remove(&key(1)), None);
        assert!(table.is_empty());
    }
}
