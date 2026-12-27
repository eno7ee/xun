//! Shared UDP association plumbing (datagram framing + outbound ends).
//!
//! VLESS UDP associations (request command 2) carry datagrams over the
//! stream framed as a 2-byte big-endian length prefix + payload (see
//! `xray_vless::udp`); the destination is fixed by the request header, so a
//! single association maps to a single connected UDP socket. This module
//! owns the framing/pump between a VLESS stream and a UDP socket plus the
//! [`UdpOutbound`] abstraction over freedom/VLESS/blackhole ends, shared by
//! the plain-VLESS and REALITY inbound handlers. Freedom UDP dialing
//! (resolve + connect) lives in `direct.rs`. The routed-association pipeline
//! at the bottom ([`UdpRouteHandle`], [`route_datagram`],
//! [`run_routed_udp`]) is the per-route table plumbing shared by the SOCKS5
//! UDP ASSOCIATE and dokodemo-door UDP inlets.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tracing::debug;
use xray_transport::relay::SharedIdleTimer;
use xray_transport::udp::UdpSocket as TransportUdpSocket;
use xray_transport::udp::{ActivityStamped, UdpSessionTable};
use xray_vless::udp::{encode_datagram, parse_datagram};

use crate::dispatcher::Dispatcher;
use crate::error::{ProxyError, ProxyResult};
use crate::handler::dns_outbound::DnsUdpEnd;
use crate::handler::xudp::XudpFlow;
use crate::outbound::Destination;

/// Largest UDP payload a single datagram can carry.
pub(crate) const MAX_UDP_PAYLOAD: usize = 65535;

/// Downlink datagram read size. Larger datagrams truncate here, which is the
/// documented mux/XUDP behaviour; a reused downlink scratch refills to this.
pub(crate) const UDP_DATAGRAM_READ_BUF: usize = 8192;

/// Datagrams coalesced into one stream write: the TLS/REALITY record header
/// and inner socket write are paid once per batch instead of per datagram.
const UDP_WRITE_BATCH: usize = 32;

/// Byte cap for one coalesced write, so batching never grows the
/// association's retained scratch beyond one bounded chunk.
const UDP_WRITE_BATCH_BYTES: usize = 64 * 1024;

/// Yield after crossing a batch boundary without a receive suspension.
/// A receive that already suspended the loop starts a fresh turn.
#[derive(Default)]
pub(super) struct UdpTurn(usize);

impl UdpTurn {
    pub(super) async fn receive<F: Future>(&mut self, receive: F) -> F::Output {
        let mut receive = std::pin::pin!(receive);
        std::future::poll_fn(|cx| {
            let result = receive.as_mut().poll(cx);
            if result.is_pending() {
                self.0 = 0;
            }
            result
        })
        .await
    }

    pub(super) async fn account(&mut self, count: usize) {
        self.0 += count;
        if self.0 >= UDP_WRITE_BATCH {
            self.0 = 0;
            tokio::task::yield_now().await;
        }
    }
}

fn take_datagrams(buf: &mut BytesMut, batch: &mut Vec<Bytes>) -> ProxyResult<usize> {
    batch.clear();
    let mut frames = 0;
    for _ in 0..UDP_WRITE_BATCH {
        let Some(datagram) = parse_datagram(buf)? else {
            break;
        };
        frames += 1;
        if !datagram.is_empty() {
            batch.push(datagram);
        }
    }
    Ok(frames)
}

/// Send complete VLESS datagrams before reading again, including at EOF.
async fn forward_datagrams<R: AsyncRead + Unpin>(
    mut reader: R,
    initial: &[u8],
    udp: &UdpOutbound,
    idle: &SharedIdleTimer,
) -> ProxyResult<()> {
    let mut buf = BytesMut::with_capacity(initial.len().max(8192));
    buf.extend_from_slice(initial);
    let mut turn = UdpTurn::default();
    let mut batch = Vec::with_capacity(UDP_WRITE_BATCH);
    loop {
        let frames = take_datagrams(&mut buf, &mut batch)?;
        if !batch.is_empty() {
            idle.touch();
            udp.send_batch(&batch).await?;
        }
        if frames != 0 {
            turn.account(frames).await;
            tokio::task::consume_budget().await;
            continue;
        }
        buf.reserve(8192);
        if turn.receive(reader.read_buf(&mut buf)).await? == 0 {
            return Ok(());
        }
    }
}

/// Relay one VLESS UDP association between `stream` and `udp`.
///
/// Uplink: framed datagrams read from the stream are sent on the outbound.
/// Downlink: datagrams received from the outbound are framed back onto the
/// stream. The association ends when the stream hits EOF (client closed),
/// either direction errors, or total silence (no datagram in either
/// direction) exceeds `idle_timeout` — mirroring the TCP relay's connIdle
/// semantics (see `xray_transport::relay::CONN_IDLE`).
///
/// The downlink frames into one buffer for the association's life: the
/// length prefix occupies the space the socket read never touches, so a
/// datagram reaches the wire with one kernel copy and no allocation.
pub(crate) async fn relay_vless_udp<S>(
    stream: S,
    udp: Arc<UdpOutbound>,
    initial: &[u8],
    idle_timeout: Duration,
) -> ProxyResult<()>
where
    S: AsyncRead + AsyncWrite,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let idle = SharedIdleTimer::new(idle_timeout);
    let uplink = forward_datagrams(reader, initial, &udp, &idle);

    let downlink = async {
        let mut turn = UdpTurn::default();
        let mut frame = BytesMut::with_capacity(2 + MAX_UDP_PAYLOAD);
        loop {
            frame.clear();
            frame.put_u16(0);
            let n = turn.receive(udp.recv(&mut frame)).await?;
            if n == 0 {
                turn.account(1).await;
                frame.clear();
                continue;
            }
            idle.touch();
            frame[..2].copy_from_slice(&(n as u16).to_be_bytes());

            let mut batched = 1;
            while batched < UDP_WRITE_BATCH && frame.len() < UDP_WRITE_BATCH_BYTES {
                let need = frame.len() + 2 + MAX_UDP_PAYLOAD;
                if frame.capacity() < need {
                    frame.reserve(need - frame.len());
                }
                frame.put_u16(0);
                let offset = frame.len() - 2;
                match udp.try_recv(&mut frame)? {
                    Some(0) => {
                        frame.truncate(offset);
                        break;
                    }
                    Some(m) => {
                        frame[offset..offset + 2].copy_from_slice(&(m as u16).to_be_bytes());
                        batched += 1;
                    }
                    None => {
                        frame.truncate(offset);
                        break;
                    }
                }
            }

            writer.write_all(&frame).await?;
            writer.flush().await?;
            turn.account(batched).await;
        }
    };

    let idle_arm = async {
        loop {
            let remaining = idle.remaining();
            if remaining.is_zero() {
                return Err(ProxyError::Timeout);
            }
            tokio::time::sleep(remaining).await;
        }
    };

    tokio::select! {
        r = uplink => r,
        r = downlink => r,
        r = idle_arm => r,
    }
}

/// Outbound end of a UDP association, abstracting freedom, VLESS, XUDP and
/// blackhole behind datagram send/recv so relay sites need not care which
/// outbound the router selected.
pub(crate) enum UdpOutbound {
    /// Connected freedom socket.
    Freedom(Arc<TransportUdpSocket>),
    /// Unconnected freedom socket: datagrams carry per-packet destinations
    /// (XUDP upstreams, docs/design/udp-over-mux-xudp.md).
    FreedomUnconnected(Arc<TransportUdpSocket>),
    /// VLESS UDP association over an established VLESS connection.
    Vless(UdpVlessFlow),
    /// XUDP 666 flow over an established Vision connection (docs/01a §8.5).
    Xudp(XudpFlow),
    /// DNS outbound association: uplink queries are answered
    /// locally (hijack/reject) or forwarded upstream (direct).
    Dns(DnsUdpEnd),
    /// Blackhole: uplink is swallowed, downlink never yields.
    Blackhole,
}

/// Enforce the caller's downlink watermark on an owned chunk.
///
/// The buffer-destination ends fail the read themselves when the datagram
/// does not fit; the chunk ends need this check against the same scratch.
fn check_downlink_watermark(scratch: &mut BytesMut, len: usize) -> ProxyResult<()> {
    if len > scratch.chunk_mut().len() {
        return Err(xray_vless::VlessError::DatagramTooLarge(len).into());
    }
    Ok(())
}

impl UdpOutbound {
    /// Send one datagram towards the association's destination.
    pub async fn send(&self, datagram: &[u8]) -> ProxyResult<()> {
        match self {
            Self::Freedom(udp) => {
                udp.send(datagram).await?;
                Ok(())
            }
            // Only the fixed-destination pump calls `send`; an unconnected
            // end has no fixed destination, so reaching this arm is a
            // routing bug and fails loudly instead of misdelivering.
            Self::FreedomUnconnected(_) => Err(ProxyError::Connection(
                "unconnected freedom UDP socket has no fixed destination".into(),
            )),
            Self::Vless(flow) => flow.send(datagram).await,
            Self::Xudp(flow) => flow.send(datagram).await,
            Self::Dns(end) => end.send(datagram).await,
            Self::Blackhole => Ok(()),
        }
    }

    /// Send one batch of datagrams towards the association's destination.
    ///
    /// VLESS and XUDP coalesce framed writes. Connected freedom sockets
    /// on Linux batch sends without merging datagrams.
    pub async fn send_batch(&self, datagrams: &[Bytes]) -> ProxyResult<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Freedom(udp) if datagrams.len() > 1 => Ok(udp.send_batch(datagrams).await?),
            Self::Vless(flow) => flow.send_batch(datagrams).await,
            Self::Xudp(flow) => flow.send_batch(datagrams).await,
            _ => {
                for datagram in datagrams {
                    self.send(datagram).await?;
                }
                Ok(())
            }
        }
    }

    /// Whether `send_to` needs a resolved address. Only the unconnected
    /// freedom end multiplexes destinations; every other end ignores the
    /// address, so callers must not resolve one for them.
    pub fn is_destination_multiplexed(&self) -> bool {
        matches!(self, Self::FreedomUnconnected(_))
    }

    /// Send one datagram to `addr`. Ends bound to a fixed destination
    /// (VLESS, XUDP, connected freedom) ignore the address: per-packet
    /// targeting silently degrades to the fixed destination (udp-over-mux-xudp §4 第 1 项).
    pub async fn send_to(&self, datagram: &[u8], addr: SocketAddr) -> ProxyResult<()> {
        match self {
            Self::FreedomUnconnected(udp) => {
                udp.send_to(datagram, addr).await?;
                Ok(())
            }
            Self::Freedom(udp) => {
                udp.send(datagram).await?;
                Ok(())
            }
            Self::Vless(flow) => flow.send(datagram).await,
            Self::Xudp(flow) => flow.send(datagram).await,
            Self::Dns(end) => end.send(datagram).await,
            Self::Blackhole => Ok(()),
        }
    }

    /// Receive one datagram, together with its source address when the end
    /// is destination-multiplexed (unconnected freedom). Fixed-destination
    /// ends report `None` and the caller substitutes the session
    /// destination.
    ///
    /// The datagram is appended to `buf`'s spare capacity and the length
    /// returned; the caller consumes it with `split_to`.
    pub async fn recv_from<B: BufMut>(
        &self,
        buf: &mut B,
    ) -> ProxyResult<(usize, Option<SocketAddr>)> {
        match self {
            Self::FreedomUnconnected(udp) => {
                let (n, from) = udp.recv_buf_from(buf).await?;
                Ok((n, Some(from)))
            }
            Self::Freedom(udp) => Ok((udp.recv_buf(buf).await?, udp.peer_addr().ok())),
            Self::Vless(flow) => Ok((flow.recv(buf).await?, None)),
            Self::Xudp(flow) => Ok((flow.recv(buf).await?, None)),
            Self::Dns(end) => Ok((end.recv(buf).await?, None)),
            // A blackhole never produces downlink; park forever so relay
            // loops only progress through their other arms.
            Self::Blackhole => std::future::pending().await,
        }
    }

    /// Receive one downlink datagram as an owned chunk: the stream ends hand
    /// back a zero-copy view of their framing buffer, the buffer ends copy.
    pub async fn recv_chunk(&self, scratch: &mut BytesMut) -> ProxyResult<Bytes> {
        Ok(self.recv_chunk_from(scratch).await?.0)
    }

    /// Receive one downlink datagram with its source address as an owned
    /// chunk (see [`UdpOutbound::recv_chunk`]).
    pub async fn recv_chunk_from(
        &self,
        scratch: &mut BytesMut,
    ) -> ProxyResult<(Bytes, Option<SocketAddr>)> {
        match self {
            Self::Vless(flow) => {
                let datagram = flow.recv_bytes().await?;
                check_downlink_watermark(scratch, datagram.len())?;
                Ok((datagram, None))
            }
            Self::Xudp(flow) => {
                let datagram = flow.recv_bytes().await?;
                check_downlink_watermark(scratch, datagram.len())?;
                Ok((datagram, None))
            }
            _ => {
                scratch.clear();
                // `split_to` shrinks the scratch, so refill it to one datagram.
                scratch.reserve(UDP_DATAGRAM_READ_BUF);
                let (n, from) = self.recv_from(scratch).await?;
                Ok((scratch.split_to(n).freeze(), from))
            }
        }
    }

    /// Receive one datagram from the destination, appended to `buf`'s spare
    /// capacity.
    pub async fn recv<B: BufMut>(&self, buf: &mut B) -> ProxyResult<usize> {
        match self {
            Self::Freedom(udp) => Ok(udp.recv_buf(buf).await?),
            Self::Vless(flow) => flow.recv(buf).await,
            Self::Xudp(flow) => flow.recv(buf).await,
            Self::Dns(end) => end.recv(buf).await,
            // A blackhole never produces downlink; park forever so relay
            // loops only progress through their other arms.
            Self::Blackhole => std::future::pending().await,
            // Only the fixed-destination pump calls `recv`; see `send`.
            Self::FreedomUnconnected(_) => Err(ProxyError::Connection(
                "unconnected freedom UDP socket has no fixed destination".into(),
            )),
        }
    }

    /// Non-blocking variant of [`Self::recv`]: take a datagram that is
    /// already available, appending it to `buf`.
    ///
    /// `None` means "nothing ready right now" (no datagram, or a stream end
    /// whose framing lock is held by the opposite direction); the caller
    /// then writes what it has instead of waiting. Errors are real receive
    /// failures.
    pub fn try_recv<B: BufMut>(&self, buf: &mut B) -> ProxyResult<Option<usize>> {
        match self {
            Self::Freedom(udp) => match udp.inner().try_recv_buf(buf) {
                Ok(n) => Ok(Some(n)),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e.into()),
            },
            Self::Vless(flow) => flow.try_recv(buf),
            Self::Xudp(flow) => flow.try_recv(buf),
            Self::Dns(end) => end.try_recv(buf),
            Self::Blackhole => Ok(None),
            Self::FreedomUnconnected(_) => Err(ProxyError::Connection(
                "unconnected freedom UDP socket has no fixed destination".into(),
            )),
        }
    }
}

// Routed UDP associations: per-route uplink channel, the route table
// lookup/spawn step, and the bridge between a route's uplink channel and
// its routed outbound (SOCKS5 UDP ASSOCIATE and dokodemo-door UDP inlets).

/// Sweep cadence for idle routed UDP associations.
pub(crate) const UDP_ROUTE_SWEEP_TICK: Duration = Duration::from_secs(30);

/// Capacity of the per-route uplink channel.
const UDP_ROUTE_CHANNEL_CAPACITY: usize = 64;

/// Outcome of handing one datagram to a routed UDP association.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UdpDelivery {
    /// The route accepted the datagram, not necessarily sent it upstream.
    Queued,
    /// No route could be started.
    Declined,
    /// The receiver exited. The next packet may open a new route.
    Closed,
    /// Cancellation won before first admission or during backpressure.
    Cancelled,
}

enum RouteExit {
    Drain,
    Abort(tokio::task::AbortHandle),
}

/// Uplink channel handle of one routed UDP association: dropping the sender
/// ends the route task. The stamp is shared with the route task, so a
/// downlink-only association stays alive exactly like an uplink-active one.
pub(crate) struct UdpRouteHandle {
    tx: mpsc::Sender<Bytes>,
    last_active: Arc<AtomicU64>,
    exit: RouteExit,
}

impl UdpRouteHandle {
    /// By default the task drains queued packets after the sender is dropped.
    pub(crate) fn channel() -> (Self, mpsc::Receiver<Bytes>) {
        let (tx, rx) = mpsc::channel(UDP_ROUTE_CHANNEL_CAPACITY);
        (
            Self {
                tx,
                last_active: Arc::new(AtomicU64::new(xray_transport::relay::now_millis())),
                exit: RouteExit::Drain,
            },
            rx,
        )
    }

    /// Inlet-owned tasks must release the listener even during a blocked send.
    pub(crate) fn abort_on_remove(mut self, abort: tokio::task::AbortHandle) -> Self {
        self.exit = RouteExit::Abort(abort);
        self
    }
}

impl Drop for UdpRouteHandle {
    fn drop(&mut self) {
        if let RouteExit::Abort(abort) = &self.exit {
            abort.abort();
        }
    }
}

impl ActivityStamped for UdpRouteHandle {
    fn activity_stamp(&self) -> &Arc<AtomicU64> {
        &self.last_active
    }
}

/// Hand one datagram to the route for `key`, spawning the route first via
/// `spawn` when none is live. `spawn` runs only on that miss and returns
/// `None` to decline the route: nothing is inserted and the datagram is
/// dropped (the caller logs why). Publish only after the first enqueue.
/// A closed receiver leaves no entry; never replay the failed datagram.
pub(crate) async fn route_datagram<K>(
    routes: &mut UdpSessionTable<K, UdpRouteHandle>,
    key: K,
    payload: Bytes,
    spawn: impl FnOnce(&K) -> Option<UdpRouteHandle>,
) where
    K: Eq + std::hash::Hash + Clone,
{
    let _ =
        route_datagram_cancellable(routes, key, payload, spawn, std::future::pending::<()>()).await;
}

/// [`route_datagram`] with a cancellation future for full-queue backpressure.
///
/// A full queue still waits for capacity, but `cancel` can end that wait and
/// drop the queued datagram instead of leaving an inlet stuck in shutdown.
pub(crate) async fn route_datagram_cancellable<K, C>(
    routes: &mut UdpSessionTable<K, UdpRouteHandle>,
    key: K,
    payload: Bytes,
    spawn: impl FnOnce(&K) -> Option<UdpRouteHandle>,
    cancel: C,
) -> UdpDelivery
where
    K: Eq + std::hash::Hash + Clone,
    C: Future<Output = ()>,
{
    if let Some(route) = routes.get_mut(&key) {
        match route.tx.try_send(payload) {
            Ok(()) => return UdpDelivery::Queued,
            Err(mpsc::error::TrySendError::Full(payload)) => {
                let delivered = tokio::select! {
                    biased;
                    _ = cancel => return UdpDelivery::Cancelled,
                    result = route.tx.send(payload) => result.is_ok(),
                };
                if delivered {
                    return UdpDelivery::Queued;
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
        routes.remove(&key);
        return UdpDelivery::Closed;
    }
    let Some(handle) = spawn(&key) else {
        return UdpDelivery::Declined;
    };
    tokio::select! {
        biased;
        _ = cancel => return UdpDelivery::Cancelled,
        result = handle.tx.send(payload) => if result.is_err() {
            return UdpDelivery::Closed;
        },
    }
    routes.entry_or_insert_with(key, || handle);
    UdpDelivery::Queued
}

/// Reserve a contiguous run only if every slot is already available.
/// Misses, closed routes and backpressure keep the one-packet semantics.
#[cfg(target_os = "linux")]
pub(crate) async fn route_burst<K>(
    routes: &mut UdpSessionTable<K, UdpRouteHandle>,
    first: (K, Bytes),
    tail: &mut Vec<(K, Bytes)>,
    mut spawn: impl FnMut(&K) -> Option<UdpRouteHandle>,
) where
    K: Eq + std::hash::Hash + Clone,
{
    let mut rest = tail.drain(..);
    let mut next = Some(first);
    while let Some((key, payload)) = next {
        let extra = rest
            .as_slice()
            .iter()
            .take_while(|(k, _)| k == &key)
            .count();
        if extra > 0
            && let Some(route) = routes.get_mut(&key)
            && let Ok(slots) = route.tx.try_reserve_many(extra + 1)
        {
            let packets = std::iter::once((key, payload)).chain(rest.by_ref().take(extra));
            for (slot, (_, payload)) in slots.zip(packets) {
                slot.send(payload);
            }
        } else {
            route_datagram(routes, key, payload, &mut spawn).await;
        }
        next = rest.next();
    }
}

/// Client-side downlink of a fixed-destination UDP route.
pub(crate) trait UdpRouteDownlink: Send + Sync {
    /// Task that polls both the sole producer and the route, in that order.
    fn intake_task(&self) -> Option<tokio::task::Id> {
        None
    }

    /// Socket and fixed peer for scatter/gather replies.
    #[cfg(target_os = "linux")]
    fn batch_target(&self) -> Option<(&TransportUdpSocket, SocketAddr)> {
        None
    }

    /// Reply header with spare space for the payload, if sent inline.
    fn reply_buffer(&self, _dest: &Destination, spare: usize) -> Vec<u8> {
        Vec::with_capacity(spare)
    }

    /// Deliver one complete frame, including any reply header.
    async fn deliver(&self, frame: &[u8]) -> ProxyResult<()>;

    /// Forward replies until a receive or delivery error ends the route.
    async fn forward_replies(
        &self,
        outbound: &UdpOutbound,
        dest: &Destination,
        activity: &AtomicU64,
    ) -> ProxyResult<()> {
        let mut turn = UdpTurn::default();
        #[cfg(target_os = "linux")]
        if let UdpOutbound::Vless(flow) = outbound
            && let Some((socket, peer)) = self.batch_target()
        {
            let header = self.reply_buffer(dest, 0);
            let mut batch = Vec::with_capacity(UDP_WRITE_BATCH);
            loop {
                let frames = turn.receive(flow.recv_batch(&mut batch)).await?;
                socket.send_batch_to(&header, &batch, peer).await?;
                activity.store(xray_transport::relay::now_millis(), Ordering::Relaxed);
                turn.account(frames).await;
            }
        }

        let mut frame = self.reply_buffer(dest, MAX_UDP_PAYLOAD);
        let header_len = frame.len();
        loop {
            if turn.receive(outbound.recv(&mut frame)).await? != 0 {
                self.deliver(&frame).await?;
                activity.store(xray_transport::relay::now_millis(), Ordering::Relaxed);
                frame.truncate(header_len);
            }
            turn.account(1).await;
        }
    }
}

/// An inline consumer is polled after its sole producer on every turn.
/// Once detached, it must register the new task's waker normally.
async fn forward_uplink(
    uplink: &mut mpsc::Receiver<Bytes>,
    outbound: &UdpOutbound,
    owner: Option<tokio::task::Id>,
) -> ProxyResult<()> {
    let mut batch = Vec::with_capacity(UDP_WRITE_BATCH);
    let mut turn = UdpTurn::default();
    loop {
        let receive = std::future::poll_fn(|cx| {
            if owner.is_some()
                && uplink.is_empty()
                && owner == tokio::task::try_id()
                && !uplink.is_closed()
            {
                return std::task::Poll::Pending;
            }
            uplink.poll_recv_many(cx, &mut batch, UDP_WRITE_BATCH)
        });
        let sent = turn.receive(receive).await;
        if sent == 0 {
            return Ok(());
        }
        outbound.send_batch(&batch).await?;
        batch.clear();
        turn.account(sent).await;
    }
}

/// Bridge one routed UDP association between `uplink` and the routed
/// outbound.
///
/// The first uplink datagram opens the outbound and seeds its UDP sniff
/// phase (see `Dispatcher::open_udp`); later uplink datagrams are forwarded
/// as-is. Downlink datagrams go to `downlink`. The association ends when the
/// uplink channel closes (every handle dropped) or either direction errors.
/// `label` is the log prefix of the "route established" line; `inbound_tag`
/// is the routing identity handed to `open_udp`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_routed_udp(
    dispatcher: &Dispatcher,
    inbound_tag: &str,
    label: &str,
    dest: &Destination,
    client: SocketAddr,
    uplink: &mut mpsc::Receiver<Bytes>,
    downlink: &impl UdpRouteDownlink,
    activity: &Arc<AtomicU64>,
) -> ProxyResult<()> {
    // The first datagram is the UDP sniff seed; see `Dispatcher::open_udp`.
    let Some(first) = uplink.recv().await else {
        return Ok(());
    };
    let outbound = dispatcher
        .open_udp(inbound_tag, dest, Some(client), false, Some(first.as_ref()))
        .await?;
    debug!("{label} UDP route established to {dest}");

    outbound.send(&first).await?;
    drop(first);

    let upload = forward_uplink(uplink, &outbound, downlink.intake_task());
    let download = downlink.forward_replies(&outbound, dest, activity);
    tokio::select! {
        result = upload => result,
        result = download => result,
    }
}

/// VLESS UDP association carried over the split halves of an established
/// VLESS connection (request already sent, response header consumed by the
/// reader wrapper). Datagrams are framed on the fly; partial frames are
/// buffered until complete.
pub(crate) struct UdpVlessFlow {
    writer: tokio::sync::Mutex<FlowWriter>,
    reader: tokio::sync::Mutex<FlowReader>,
}

struct FlowWriter {
    writer: Option<Box<dyn AsyncWrite + Send + Unpin>>,
    scratch: BytesMut,
}

impl FlowWriter {
    async fn write_frames(&mut self) -> ProxyResult<()> {
        let mut writer = self.writer.take().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "VLESS UDP writer closed")
        })?;
        writer.write_all(&self.scratch).await?;
        writer.flush().await?;
        self.writer = Some(writer);
        Ok(())
    }
}

struct FlowReader {
    reader: Box<dyn AsyncRead + Send + Unpin>,
    /// Framing buffer for partially received datagrams. Reads land in its
    /// spare capacity behind any partial frame.
    buf: BytesMut,
}

impl FlowReader {
    async fn read_more(&mut self) -> ProxyResult<()> {
        self.buf.reserve(8192);
        if self.reader.read_buf(&mut self.buf).await? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "VLESS UDP association closed by remote",
            )
            .into());
        }
        Ok(())
    }
}

impl UdpVlessFlow {
    /// Wrap the writer and (response-consuming) reader halves of a VLESS
    /// UDP connection.
    ///
    /// The halves carry separate locks so a concurrent uplink send never
    /// waits behind a downlink recv parked in a read (full duplex).
    pub fn new(
        writer: Box<dyn AsyncWrite + Send + Unpin>,
        reader: Box<dyn AsyncRead + Send + Unpin>,
    ) -> Self {
        Self {
            writer: tokio::sync::Mutex::new(FlowWriter {
                writer: Some(writer),
                scratch: BytesMut::new(),
            }),
            reader: tokio::sync::Mutex::new(FlowReader {
                reader,
                buf: BytesMut::with_capacity(8192),
            }),
        }
    }

    /// Frame and send one uplink datagram, reusing the flow's scratch
    /// buffer so an uplink datagram costs no allocation.
    pub async fn send(&self, datagram: &[u8]) -> ProxyResult<()> {
        let mut state = self.writer.lock().await;
        state.scratch.clear();
        encode_datagram(datagram, &mut state.scratch)?;
        state.write_frames().await
    }

    /// Frame and send a batch of uplink datagrams in one write.
    ///
    /// The caller bounds the batch in bytes, so the retained scratch stays
    /// inside one coalesced chunk. One flush per batch cuts the TLS record
    /// count and inner socket writes by the batch size.
    pub async fn send_batch(&self, datagrams: &[Bytes]) -> ProxyResult<()> {
        if datagrams.is_empty() {
            return Ok(());
        }
        let mut state = self.writer.lock().await;
        state.scratch.clear();
        for datagram in datagrams {
            encode_datagram(datagram, &mut state.scratch)?;
        }
        state.write_frames().await
    }

    /// Non-blocking downlink: extract a datagram already buffered from the
    /// stream. `None` when the framing buffer needs another read (or the
    /// opposite direction currently holds the reader lock).
    pub fn try_recv<B: BufMut>(&self, buf: &mut B) -> ProxyResult<Option<usize>> {
        let Ok(mut state) = self.reader.try_lock() else {
            return Ok(None);
        };
        let framing = &mut state.buf;
        loop {
            let Some(datagram) = parse_datagram(framing)? else {
                return Ok(None);
            };
            let n = datagram.len();
            if n == 0 {
                continue;
            }
            if n > buf.chunk_mut().len() {
                return Err(xray_vless::VlessError::DatagramTooLarge(n).into());
            }
            buf.put_slice(&datagram);
            return Ok(Some(n));
        }
    }

    /// Read the next complete downlink datagram, appended to `buf`'s spare
    /// capacity.
    pub async fn recv<B: BufMut>(&self, buf: &mut B) -> ProxyResult<usize> {
        let datagram = self.recv_bytes().await?;
        let n = datagram.len();
        if n > buf.chunk_mut().len() {
            // Explicit failure instead of a truncated copy with a
            // full-length return (debug_assert does not hold in release
            // builds).
            return Err(xray_vless::VlessError::DatagramTooLarge(n).into());
        }
        buf.put_slice(&datagram);
        Ok(n)
    }

    /// Read until at least one payload is ready, then drain only complete
    /// frames already in the reader. The returned views borrow no lock.
    #[cfg(target_os = "linux")]
    async fn recv_batch(&self, batch: &mut Vec<Bytes>) -> ProxyResult<usize> {
        let mut state = self.reader.lock().await;
        let mut turn = UdpTurn::default();
        loop {
            let frames = take_datagrams(&mut state.buf, batch)?;
            if !batch.is_empty() {
                return Ok(frames);
            }
            if frames == 0 {
                state.read_more().await?;
            } else {
                turn.account(frames).await;
            }
        }
    }

    /// Read the next complete downlink datagram as an owned chunk.
    ///
    /// The datagram is a zero-copy view of the framing buffer, so a caller
    /// that only needs the bytes (the mux writer) pays no copy at all.
    pub async fn recv_bytes(&self) -> ProxyResult<Bytes> {
        let mut state = self.reader.lock().await;
        let mut turn = UdpTurn::default();
        loop {
            if let Some(datagram) = parse_datagram(&mut state.buf)? {
                if !datagram.is_empty() {
                    return Ok(datagram);
                }
                turn.account(1).await;
                continue;
            }

            state.read_more().await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn vless_reply_batch_drains_only_ready_payloads_and_preserves_partial_tail() {
        let (mut remote, reader) = tokio::io::duplex(4096);
        let flow = UdpVlessFlow::new(Box::new(tokio::io::sink()), Box::new(reader));
        let mut wire = BytesMut::new();
        for i in 0..=UDP_WRITE_BATCH {
            encode_datagram(&[i as u8], &mut wire).unwrap();
        }
        wire.extend_from_slice(b"\0\0\0\x03a");
        remote.write_all(&wire).await.unwrap();

        let mut batch = Vec::with_capacity(UDP_WRITE_BATCH);
        tokio::time::timeout(Duration::from_secs(2), async {
            flow.recv_batch(&mut batch).await.unwrap();
            assert_eq!(batch.len(), UDP_WRITE_BATCH);
            for (i, payload) in batch.iter().enumerate() {
                assert_eq!(payload.as_ref(), &[i as u8]);
            }
            flow.recv_batch(&mut batch).await.unwrap();
            assert_eq!(batch.len(), 1);
            assert_eq!(batch[0].as_ref(), &[UDP_WRITE_BATCH as u8]);
            remote.write_all(b"bc").await.unwrap();
            flow.recv_batch(&mut batch).await.unwrap();
            assert_eq!(batch, [Bytes::from_static(b"abc")]);
        })
        .await
        .expect("do not wait for the next frame to fill a batch");

        drop(remote);
        assert!(flow.recv_batch(&mut batch).await.is_err());
        assert!(batch.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn vless_reply_batch_skips_empty_runs_and_keeps_full_size_payload() {
        let mut wire = vec![0; UDP_WRITE_BATCH * 4];
        wire.extend_from_slice(&u16::MAX.to_be_bytes());
        wire.extend(std::iter::repeat_n(123, MAX_UDP_PAYLOAD));
        let flow = UdpVlessFlow::new(
            Box::new(tokio::io::sink()),
            Box::new(std::io::Cursor::new(wire)),
        );
        let mut batch = Vec::new();
        flow.recv_batch(&mut batch).await.unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].len(), MAX_UDP_PAYLOAD);
        assert!(batch[0].iter().all(|&b| b == 123));
    }

    #[tokio::test]
    async fn freedom_batch_preserves_datagram_boundaries_and_order() {
        let peer = TransportUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = TransportUdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(peer.local_addr().unwrap()).await.unwrap();
        let outbound = UdpOutbound::Freedom(Arc::new(socket));
        let batch: Vec<_> = (0..UDP_WRITE_BATCH)
            .map(|i| Bytes::from(vec![i as u8; i]))
            .collect();
        outbound.send_batch(&batch).await.unwrap();

        let mut buf = [0; UDP_WRITE_BATCH];
        for expected in batch {
            let (n, _) = peer
                .recv_from_timeout(&mut buf, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(&buf[..n], expected.as_ref());
        }
    }

    #[tokio::test]
    async fn routed_dns_drains_replies_while_the_query_batch_is_blocked() {
        use crate::matcher::GeoAssets;
        use serde_json::json;

        struct Replies(mpsc::Sender<u16>);
        impl UdpRouteDownlink for Replies {
            async fn deliver(&self, frame: &[u8]) -> ProxyResult<()> {
                self.0
                    .send(u16::from_be_bytes([frame[0], frame[1]]))
                    .await
                    .unwrap();
                Ok(())
            }
        }

        let config = serde_json::from_value(json!({"hosts": {"echo.test": "192.0.2.1"}})).unwrap();
        let mut assets = GeoAssets::default();
        let dns = crate::dns::DnsResolver::from_config(
            &config,
            &mut assets,
            None,
            xray_tls::x509::TrustStore::new(),
        )
        .unwrap();
        let outbound = serde_json::from_value(json!({"protocol": "dns", "tag": "local"})).unwrap();
        let dispatcher = Dispatcher::build_with_dns(
            None,
            &[],
            &[outbound],
            Some(Arc::new(dns)),
            Default::default(),
            &mut assets,
        )
        .unwrap();
        let (handle, mut uplink) = UdpRouteHandle::channel();
        let activity = handle.activity_stamp().clone();
        let (answers, mut ids) = mpsc::channel(1);
        let client = "127.0.0.1:40000".parse().unwrap();
        let dest = Destination::from_socket_addr("127.0.0.1:53".parse().unwrap());
        let downlink = Replies(answers);
        let route = run_routed_udp(
            &dispatcher,
            "dns-in",
            "[test]",
            &dest,
            client,
            &mut uplink,
            &downlink,
            &activity,
        );
        let client = async move {
            let count = 2 * UDP_ROUTE_CHANNEL_CAPACITY as u16;
            let send = async {
                for id in 0..count {
                    let mut query = BytesMut::new();
                    query.put_u16(id);
                    query.extend_from_slice(b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04echo\x04test\x00\x00\x01\x00\x01");
                    handle.tx.send(query.freeze()).await.unwrap();
                }
            };
            let receive = async {
                for id in 0..count {
                    assert_eq!(ids.recv().await, Some(id));
                }
            };
            tokio::join!(send, receive);
            drop(handle);
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            let (result, ()) = tokio::join!(route, client);
            result.unwrap();
        })
        .await
        .expect("blocked sending into the route's own DNS answer queue");
    }

    #[tokio::test]
    async fn udp_ready_route_hands_off_the_last_receive_without_an_extra_turn() {
        let mut routes = UdpSessionTable::new(Duration::from_secs(1));
        let (handle, mut rx) = UdpRouteHandle::channel();
        routes.entry_or_insert_with(1, || handle);
        let data = Bytes::from_static(b"last");
        let mut send = std::pin::pin!(route_datagram(&mut routes, 1, data, |_| unreachable!()));
        for _ in 0..1024 {
            if !tokio::task::coop::has_budget_remaining() {
                break;
            }
            tokio::task::consume_budget().await;
        }
        assert!(!tokio::task::coop::has_budget_remaining());
        std::future::poll_fn(|cx| {
            assert!(send.as_mut().poll(cx).is_ready());
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(rx.try_recv().unwrap().as_ref(), b"last");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_burst_looks_up_each_contiguous_live_route_once() {
        use std::cell::Cell;

        #[derive(Clone, PartialEq, Eq)]
        struct Key<'a>(u8, &'a Cell<usize>);
        impl std::hash::Hash for Key<'_> {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                self.1.set(self.1.get() + 1);
                state.write_u8(self.0);
            }
        }

        let lookups = Cell::new(0);
        let mut routes = UdpSessionTable::new(Duration::from_secs(1));
        let (a, mut rx_a) = UdpRouteHandle::channel();
        let (b, mut rx_b) = UdpRouteHandle::channel();
        routes.entry_or_insert_with(Key(1, &lookups), || a);
        routes.entry_or_insert_with(Key(2, &lookups), || b);
        let packet = |id, value| (Key(id, &lookups), Bytes::from(vec![value]));
        let mut tail = vec![
            packet(1, 1),
            packet(1, 2),
            packet(2, 3),
            packet(2, 4),
            packet(1, 5),
        ];
        lookups.set(0);
        route_burst(&mut routes, packet(1, 0), &mut tail, |_| {
            panic!("route miss")
        })
        .await;
        assert_eq!(lookups.get(), 3);
        assert!(tail.is_empty());
        for i in [0, 1, 2, 5] {
            assert_eq!(rx_a.try_recv().unwrap().as_ref(), &[i]);
        }
        for i in [3, 4] {
            assert_eq!(rx_b.try_recv().unwrap().as_ref(), &[i]);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_burst_under_backpressure_forwards_the_prefix_before_waiting() {
        let mut routes = UdpSessionTable::new(Duration::from_secs(1));
        let (handle, mut rx) = UdpRouteHandle::channel();
        for _ in 1..UDP_ROUTE_CHANNEL_CAPACITY {
            handle.tx.try_send(Bytes::new()).unwrap();
        }
        routes.entry_or_insert_with(1, || handle);
        let packet = |n| (1, Bytes::from(vec![n]));
        let mut tail = vec![packet(2), packet(3)];
        let send = route_burst(&mut routes, packet(1), &mut tail, |_| panic!("route miss"));
        tokio::pin!(send);
        tokio::select! {
            biased;
            () = &mut send => panic!("must not bypass the queue limit"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(rx.len(), UDP_ROUTE_CHANNEL_CAPACITY);
        for _ in 1..UDP_ROUTE_CHANNEL_CAPACITY {
            assert!(rx.try_recv().unwrap().is_empty());
        }
        send.await;
        for i in 1..=3 {
            assert_eq!(rx.try_recv().unwrap().as_ref(), &[i]);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_burst_respawns_after_a_closed_route_without_replaying_the_failed_send() {
        let mut routes = UdpSessionTable::new(Duration::from_secs(1));
        let (handle, rx) = UdpRouteHandle::channel();
        routes.entry_or_insert_with(1, || handle);
        drop(rx);
        let (replacement, mut rx) = UdpRouteHandle::channel();
        let mut next = Some(replacement);
        let packet = |n| (1, Bytes::from(vec![n]));
        let mut tail = vec![packet(2), packet(3)];
        route_burst(&mut routes, packet(1), &mut tail, |_| next.take()).await;
        for i in [2, 3] {
            assert_eq!(rx.try_recv().unwrap().as_ref(), &[i]);
        }
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn routed_udp_releases_first_payload_and_drains_batches_on_close() {
        struct NoReplies;

        impl UdpRouteDownlink for NoReplies {
            async fn deliver(&self, _: &[u8]) -> ProxyResult<()> {
                panic!("unexpected downlink")
            }
        }

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = Destination::from_socket_addr(socket.local_addr().unwrap());
        let outbound = serde_json::from_value(serde_json::json!({
            "protocol": "freedom", "tag": "direct"
        }))
        .unwrap();
        let dispatcher = Dispatcher::build(None, &[], &[outbound]).unwrap();
        let (handle, mut uplink) = UdpRouteHandle::channel();
        let activity = handle.activity_stamp().clone();
        let first = Bytes::from(vec![0]);
        handle.tx.try_send(first.clone()).unwrap();
        let route = tokio::spawn(async move {
            run_routed_udp(
                &dispatcher,
                "socks-in",
                "[test]",
                &dest,
                "127.0.0.1:40000".parse().unwrap(),
                &mut uplink,
                &NoReplies,
                &activity,
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(5), async {
            let mut buf = [0; 2];
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &[0]);
            assert!(first.is_unique(), "route retained the sniff seed");

            for i in 1..=UDP_ROUTE_CHANNEL_CAPACITY {
                handle.tx.try_send(Bytes::from(vec![i as u8])).unwrap();
            }
            assert!(matches!(
                handle.tx.try_send(Bytes::new()),
                Err(mpsc::error::TrySendError::Full(_))
            ));
            drop(handle);
            for i in 1..=UDP_ROUTE_CHANNEL_CAPACITY {
                let (n, src) = socket.recv_from(&mut buf).await.unwrap();
                assert_eq!(src, from);
                assert_eq!(&buf[..n], &[i as u8]);
            }
            route.await.unwrap().unwrap();
        })
        .await
        .expect("route must drain before closing");
    }

    #[tokio::test]
    async fn udp_receive_suspension_does_not_charge_the_next_isolated_packet_twice() {
        let mut turn = UdpTurn::default();
        turn.account(UDP_WRITE_BATCH - 1).await;
        turn.receive(tokio::task::yield_now()).await;
        let mut isolated = std::pin::pin!(turn.account(1));
        std::future::poll_fn(|cx| {
            assert!(isolated.as_mut().poll(cx).is_ready());
            std::task::Poll::Ready(())
        })
        .await;
    }

    #[tokio::test]
    async fn udp_ready_upload_gives_download_a_turn_before_draining_two_batches() {
        let (handle, mut rx) = UdpRouteHandle::channel();
        for _ in 0..UDP_ROUTE_CHANNEL_CAPACITY {
            handle.tx.try_send(Bytes::from_static(b"x")).unwrap();
        }
        let remaining = handle.tx.clone();
        let outbound = UdpOutbound::Blackhole;
        let mut upload = std::pin::pin!(forward_uplink(&mut rx, &outbound, None));
        tokio::select! {
            biased;
            _ = &mut upload => panic!("live route closed"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(remaining.capacity(), UDP_WRITE_BATCH);
        drop(remaining);
        drop(handle);
        upload.await.unwrap();
    }

    #[tokio::test]
    async fn udp_ready_download_gives_upload_a_turn_before_exhausting_the_budget() {
        struct Count(AtomicU64);

        impl UdpRouteDownlink for Count {
            async fn deliver(&self, _: &[u8]) -> ProxyResult<()> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }

        let sink = Count(AtomicU64::new(0));
        let wire = b"\0\x01a".repeat(1024);
        let out = UdpOutbound::Vless(UdpVlessFlow::new(
            Box::new(tokio::io::sink()),
            Box::new(std::io::Cursor::new(wire)),
        ));
        let dest = Destination::from_socket_addr("127.0.0.1:53".parse().unwrap());
        let stamp = AtomicU64::new(0);
        tokio::select! {
            biased;
            _ = sink.forward_replies(&out, &dest, &stamp) => panic!("downlink drained to EOF"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(sink.0.load(Ordering::Relaxed), UDP_WRITE_BATCH as u64);
        assert!(tokio::task::coop::has_budget_remaining());
    }

    #[tokio::test]
    async fn udp_copolled_uplink_does_not_notify_its_own_task_on_enqueue() {
        use std::task::{Context, Wake, Waker};

        struct Count(AtomicU64);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        tokio::spawn(async {
            let owner = tokio::task::try_id();
            let (handle, mut rx) = UdpRouteHandle::channel();
            let counter = Arc::new(Count(AtomicU64::new(0)));
            let waker = Waker::from(counter.clone());
            let mut cx = Context::from_waker(&waker);
            let mut up = std::pin::pin!(forward_uplink(&mut rx, &UdpOutbound::Blackhole, owner));
            assert!(up.as_mut().poll(&mut cx).is_pending());
            handle.tx.try_send(Bytes::from_static(b"a")).unwrap();
            assert_eq!(counter.0.load(Ordering::Relaxed), 0);
            assert!(up.as_mut().poll(&mut cx).is_pending());
            assert_eq!(handle.tx.capacity(), UDP_ROUTE_CHANNEL_CAPACITY);
            drop(handle);
            assert!(up.as_mut().poll(&mut cx).is_ready());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn udp_detached_uplink_registers_its_new_waker_after_a_local_poll() {
        let transfer = tokio::spawn(async {
            let (handle, mut rx) = UdpRouteHandle::channel();
            let owner = Some(tokio::task::id());
            let mut route =
                Box::pin(
                    async move { forward_uplink(&mut rx, &UdpOutbound::Blackhole, owner).await },
                );
            std::future::poll_fn(|cx| {
                assert!(route.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            let (ready, waiting) = tokio::sync::oneshot::channel();
            let drain = tokio::spawn(async move {
                std::future::poll_fn(|cx| {
                    assert!(route.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                ready.send(()).unwrap();
                route.await.unwrap();
            });
            waiting.await.unwrap();
            handle.tx.try_send(Bytes::from_static(b"a")).unwrap();
            drop(handle);
            drain.await.unwrap();
        });
        tokio::time::timeout(Duration::from_secs(2), transfer)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn udp_empty_frames_give_the_reverse_direction_a_turn_before_exhaustion() {
        let wire = vec![0; 2 * UDP_WRITE_BATCH * 512];
        let idle = SharedIdleTimer::new(Duration::from_secs(2));
        let uplink = forward_datagrams(tokio::io::empty(), &wire, &UdpOutbound::Blackhole, &idle);
        tokio::pin!(uplink);
        std::future::poll_fn(|cx| {
            assert!(uplink.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(tokio::task::coop::has_budget_remaining());
        uplink.await.unwrap();
    }

    #[tokio::test]
    async fn eof_drains_complete_uplink_batches_in_order() {
        let (writer, mut remote) = tokio::io::duplex(4096);
        let (_hold, reader) = tokio::io::duplex(64);
        let flow = UdpVlessFlow::new(Box::new(writer), Box::new(reader));
        let mut wire = BytesMut::new();
        for i in 0..=UDP_WRITE_BATCH {
            encode_datagram(&[i as u8], &mut wire).unwrap();
        }
        let expected = wire.clone();
        wire.extend_from_slice(&[0, 0, 0, 2, 1]);
        let stream = tokio::io::join(&wire[1..], tokio::io::sink());
        relay_vless_udp(
            stream,
            Arc::new(UdpOutbound::Vless(flow)),
            &wire[..1],
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let mut received = Vec::new();
        remote.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn partial_uplink_frames_prevent_further_writes() {
        for batch in [false, true] {
            let (writer, mut peer) = tokio::io::duplex(6);
            let flow = UdpVlessFlow::new(Box::new(writer), Box::new(tokio::io::empty()));
            let mut prefix = [0; 6];
            let frames = [Bytes::from_static(b"x"), Bytes::from_static(b"abcde")];
            tokio::select! {
                biased;
                result = async {
                    if batch { flow.send_batch(&frames).await } else { flow.send(b"abcde").await }
                } => panic!("unexpected send completion: {result:?}"),
                result = peer.read_exact(&mut prefix) => result.unwrap(),
            };
            assert_eq!(
                &prefix,
                if batch {
                    b"\0\x01x\0\x05a"
                } else {
                    b"\0\x05abcd"
                }
            );
            assert!(flow.send(b"a").await.is_err());
            assert!(flow.send_batch(&[Bytes::from_static(b"b")]).await.is_err());
            drop(flow);
            assert_eq!(peer.read(&mut prefix).await.unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn encoding_errors_leave_uplink_writable() {
        let (writer, mut peer) = tokio::io::duplex(64);
        let flow = UdpVlessFlow::new(Box::new(writer), Box::new(tokio::io::empty()));
        let oversized = Bytes::from(vec![0; MAX_UDP_PAYLOAD + 1]);
        assert!(flow.send(&oversized).await.is_err());
        assert!(
            flow.send_batch(&[Bytes::from_static(b"skip"), oversized])
                .await
                .is_err()
        );
        flow.send(b"ok").await.unwrap();
        drop(flow);
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        assert_eq!(wire, b"\0\x02ok");
    }

    /// A reused downlink scratch keeps one full datagram of spare capacity.
    #[tokio::test]
    async fn repeated_downlink_reads_keep_full_spare_capacity() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });

        let socket = xray_transport::udp::UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap();
        socket.inner().connect(echo_addr).await.unwrap();
        let outbound = UdpOutbound::Freedom(Arc::new(socket));

        let mut scratch = BytesMut::with_capacity(UDP_DATAGRAM_READ_BUF);
        let payload = vec![0x5Au8; 1200];
        for _ in 0..8 {
            outbound.send(&payload).await.unwrap();
            let (chunk, _) = tokio::time::timeout(
                Duration::from_secs(2),
                outbound.recv_chunk_from(&mut scratch),
            )
            .await
            .expect("echo reply")
            .unwrap();
            assert_eq!(&chunk[..], &payload[..], "datagram was truncated");
        }
    }

    #[tokio::test]
    async fn test_udp_vless_flow_full_duplex() {
        let (uplink_wire, _uplink_peer) = tokio::io::duplex(4096);
        let (_downlink_peer, downlink_wire) = tokio::io::duplex(4096);
        let flow = std::sync::Arc::new(UdpVlessFlow::new(
            Box::new(uplink_wire),
            Box::new(downlink_wire),
        ));

        // Park a recv: it acquires the reader-side lock and blocks on read.
        let parked_flow = flow.clone();
        let parked = tokio::spawn(async move {
            let mut buf = BytesMut::with_capacity(64);
            let _ = parked_flow.recv(&mut buf).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // A send must complete while recv holds the reader lock; the old
        // single-mutex design serialised the halves (half duplex).
        let send = flow.send(b"ping");
        tokio::time::timeout(std::time::Duration::from_millis(500), send)
            .await
            .expect("send blocked behind a parked recv (not full duplex)")
            .unwrap();

        parked.abort();
    }

    /// Uplink framing reuses one scratch allocation for the life of the
    /// association: once the buffer has reached a frame size, sending that
    /// size again clears and refills it in place instead of allocating.
    #[tokio::test]
    async fn uplink_frames_reuse_one_scratch_allocation() {
        let (_downlink_peer, downlink_wire) = tokio::io::duplex(64);
        let flow = UdpVlessFlow::new(Box::new(tokio::io::sink()), Box::new(downlink_wire));

        flow.send(&[0x5Au8; 1200]).await.unwrap();
        let (ptr, cap) = {
            let state = flow.writer.lock().await;
            (state.scratch.as_ptr(), state.scratch.capacity())
        };

        for _ in 0..64 {
            flow.send(&[0x5Au8; 1200]).await.unwrap();
        }

        let state = flow.writer.lock().await;
        assert_eq!(state.scratch.as_ptr(), ptr, "scratch must not reallocate");
        assert_eq!(state.scratch.capacity(), cap);
        assert_eq!(
            state.scratch.len(),
            2 + 1200,
            "one frame, not an accumulation"
        );
    }

    #[tokio::test]
    async fn test_udp_vless_flow_recv_overflow_is_error() {
        let (mut feed, read_half) = tokio::io::duplex(4096);
        let (write_half, _sink) = tokio::io::duplex(4096);

        let datagram = vec![0xABu8; 300];
        let mut frame = BytesMut::new();
        encode_datagram(&datagram, &mut frame).unwrap();
        feed.write_all(&frame).await.unwrap();
        drop(feed); // reader sees EOF after the buffered bytes

        let flow = UdpVlessFlow::new(Box::new(write_half), Box::new(read_half));
        let mut tiny = BytesMut::with_capacity(8);
        // Oversized datagrams must error, not return a truncated length.
        assert!(flow.recv(&mut tiny).await.is_err());
    }

    /// Downlink datagrams are appended to the caller's pre-sized buffer:
    /// repeated receives reuse its allocation instead of allocating per
    /// datagram.
    #[tokio::test]
    async fn downlink_datagrams_append_without_growing_the_buffer() {
        let (mut feed, read_half) = tokio::io::duplex(8192);
        let flow = UdpVlessFlow::new(Box::new(tokio::io::sink()), Box::new(read_half));

        let mut wire = BytesMut::new();
        for _ in 0..8 {
            encode_datagram(&[0x11u8; 512], &mut wire).unwrap();
        }
        feed.write_all(&wire).await.unwrap();

        let mut buf = BytesMut::with_capacity(MAX_UDP_PAYLOAD);
        let ptr = buf.as_ptr();
        let cap = buf.capacity();
        for _ in 0..8 {
            buf.clear();
            let n = flow.recv(&mut buf).await.unwrap();
            assert_eq!(n, 512);
            assert_eq!(buf.len(), 512);
        }
        assert_eq!(buf.as_ptr(), ptr, "downlink buffer must not reallocate");
        assert_eq!(buf.capacity(), cap);
    }

    use std::time::Duration;

    /// Total silence must end the association at the idle budget instead of
    /// parking the pumps forever (blackhole downlink + a held-open silent
    /// stream).
    #[tokio::test(start_paused = true)]
    async fn association_ends_after_idle_timeout() {
        let (_client, stream) = tokio::io::duplex(1024);
        let udp = Arc::new(UdpOutbound::Blackhole);

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            relay_vless_udp(stream, udp, b"", Duration::from_millis(100)),
        )
        .await
        .expect("silent association outlived the idle budget")
        .unwrap_err();
        assert!(matches!(result, ProxyError::Timeout));
    }

    /// Uplink datagram progress pushes the deadline: a cadence shorter than
    /// the budget keeps the association alive well past one budget, and it
    /// then ends once silence sets in.
    #[tokio::test(start_paused = true)]
    async fn association_survives_on_activity_then_ends_on_silence() {
        let (mut client, stream) = tokio::io::duplex(1024);
        let udp = Arc::new(UdpOutbound::Blackhole);

        let relay = tokio::spawn(async move {
            relay_vless_udp(stream, udp, b"", Duration::from_millis(150)).await
        });

        // Six datagrams 50ms apart: 300ms of continuous uplink activity,
        // twice the budget.
        for _ in 0..6 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            client.write_all(b"\x00\x03abc").await.unwrap();
        }
        assert!(!relay.is_finished(), "active association must not idle out");

        // Silence with the stream held open: the budget expires.
        let result = tokio::time::timeout(Duration::from_secs(5), relay)
            .await
            .expect("silent association outlived the idle budget")
            .unwrap()
            .unwrap_err();
        assert!(matches!(result, ProxyError::Timeout));
    }

    #[tokio::test]
    async fn first_enqueue_is_the_route_commit_point() {
        let mut routes = UdpSessionTable::new(Duration::from_secs(1));
        let (closed, rx) = UdpRouteHandle::channel();
        drop(rx);
        let (cancelled, mut rx) = UdpRouteHandle::channel();
        let (live, mut live_rx) = UdpRouteHandle::channel();
        for (route, expected) in [
            (None, UdpDelivery::Declined),
            (Some(closed), UdpDelivery::Closed),
            (Some(cancelled), UdpDelivery::Cancelled),
            (Some(live), UdpDelivery::Queued),
        ] {
            let delivery = route_datagram_cancellable(
                &mut routes,
                1,
                Bytes::from_static(b"first"),
                |_| route,
                async {
                    if expected != UdpDelivery::Cancelled {
                        std::future::pending().await
                    }
                },
            )
            .await;
            assert_eq!(delivery, expected);
            assert_eq!(routes.len(), usize::from(expected == UdpDelivery::Queued));
        }
        assert!(rx.recv().await.is_none());
        drop(routes);
        assert_eq!(live_rx.recv().await.unwrap(), "first");
        assert!(live_rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn removing_an_inlet_owned_route_aborts_even_a_parked_task() {
        let mut routes = UdpSessionTable::new(Duration::from_secs(1));
        let (handle, rx) = UdpRouteHandle::channel();
        let task = tokio::spawn(async move {
            std::future::pending::<()>().await;
            drop(rx);
        });
        routes.entry_or_insert_with(1, || handle.abort_on_remove(task.abort_handle()));
        drop(routes.remove(&1));
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn full_queue_route_delivery_is_cancellable() {
        let mut routes = UdpSessionTable::new(Duration::from_secs(1));
        let (handle, mut rx) = UdpRouteHandle::channel();
        for _ in 0..UDP_ROUTE_CHANNEL_CAPACITY {
            handle.tx.try_send(Bytes::new()).unwrap();
        }
        routes.entry_or_insert_with(1, || handle);
        let (cancel, cancelled) = tokio::sync::oneshot::channel::<()>();
        let mut delivery = std::pin::pin!(route_datagram_cancellable(
            &mut routes,
            1,
            Bytes::from_static(b"blocked"),
            |_| unreachable!(),
            async move {
                let _ = cancelled.await;
            },
        ));
        tokio::select! {
            biased;
            result = &mut delivery => panic!("full queue must backpressure before cancellation: {result:?}"),
            () = std::future::ready(()) => {}
        }
        cancel.send(()).unwrap();
        assert_eq!(delivery.await, UdpDelivery::Cancelled);
        assert_eq!(rx.len(), UDP_ROUTE_CHANNEL_CAPACITY);
        for _ in 0..UDP_ROUTE_CHANNEL_CAPACITY {
            assert!(rx.try_recv().unwrap().is_empty());
        }
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn full_queue_route_delivery_keeps_backpressure_until_space_opens() {
        let mut routes = UdpSessionTable::new(Duration::from_secs(1));
        let (handle, mut rx) = UdpRouteHandle::channel();
        for _ in 0..UDP_ROUTE_CHANNEL_CAPACITY {
            handle.tx.try_send(Bytes::new()).unwrap();
        }
        routes.entry_or_insert_with(1, || handle);
        let mut delivery = std::pin::pin!(route_datagram(
            &mut routes,
            1,
            Bytes::from_static(b"queued"),
            |_| unreachable!(),
        ));
        tokio::select! {
            biased;
            result = &mut delivery => panic!("full queue bypassed backpressure: {result:?}"),
            () = std::future::ready(()) => {}
        }
        assert!(rx.try_recv().unwrap().is_empty());
        delivery.await;
        assert_eq!(rx.len(), UDP_ROUTE_CHANNEL_CAPACITY);
        for _ in 1..UDP_ROUTE_CHANNEL_CAPACITY {
            assert!(rx.try_recv().unwrap().is_empty());
        }
        assert_eq!(rx.try_recv().unwrap().as_ref(), b"queued");
    }
}
