//! Server-side mux.cool demultiplexing.
//!
//! One inbound VLESS connection with `command = Mux` carries many concurrent
//! TCP sessions: this module turns the mux frame stream into one upstream
//! connection per session, routed through the shared dispatcher. Frame
//! semantics follow `docs/01a-protocol-details.md` §8: the server answers
//! with Keep frames only (never New), sends End when a session closes and
//! sets the ERROR option on upstream read failures.
//! Architecture: `docs/design/mux-cool.md`.

use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tracing::{debug, warn};
use xray_vless::mux::{
    Frame, FrameMetadata, MAX_STREAM_CHUNK_LEN, MuxTarget, SessionStatus, TargetNetwork,
    parse_frame,
};

use crate::dispatcher::Dispatcher;
use crate::error::{ProxyError, ProxyResult};
use crate::handler::xudp_registry::XudpRegistry;
use crate::outbound::Destination;
use crate::sniff::SniffRoute;

use super::mux_common::{
    FrameCmd, SESSION_QUEUE_CHUNKS, ServerShared, SessionCmd, SessionLease, TunnelContext,
    WRITER_BATCH, encode_data, encode_frame, end_if_owner, idle_monitor, write_batch,
};
use super::timeouts::CONN_IDLE;
use xray_transport::relay::SharedIdleTimer;

/// Server idle-tunnel check interval: with no active sessions and no new
/// session allocations between checks, the tunnel is closed
/// (docs/01a §8.3). The client's ticker is shorter (16 s,
/// mux_outbound) — the values are deliberately different.
const SERVER_IDLE_CLOSE_INTERVAL: Duration = Duration::from_secs(60);

const UPLINK_QUEUE_CHUNKS: usize = 32;

/// Serve one inbound mux.cool tunnel (after the VLESS response header).
///
/// `buffered` holds frame bytes that arrived together with the VLESS request
/// header and must be processed before reading the socket again. When the
/// account carries the Vision flow, `allowed_network` is `Some(Udp)` and
/// every New frame towards a non-UDP target tears the tunnel down
/// (Vision accounts allow UDP only); `None` is
/// the unrestricted (non-Vision account) path. `xudp` is the handler-level
/// XUDP registry shared across tunnels. The future resolves when the tunnel
/// ends; session relays are owned by spawned tasks and unwind through the
/// shared state.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve<S>(
    socket: S,
    dispatcher: Arc<Dispatcher>,
    inbound_tag: &str,
    peer_addr: std::net::SocketAddr,
    buffered: Bytes,
    allowed_network: Option<TargetNetwork>,
    xudp: Arc<XudpRegistry>,
    sniffing: crate::sniff::Sniffing,
) -> ProxyResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_with_idle(
        socket,
        dispatcher,
        inbound_tag,
        peer_addr,
        buffered,
        SERVER_IDLE_CLOSE_INTERVAL,
        CONN_IDLE,
        allowed_network,
        xudp,
        sniffing,
    )
    .await
}

/// [`serve`] with a configurable idle interval (tests).
///
/// `idle` is the empty-tunnel teardown cadence; `session_idle` bounds how
/// long a single open session may stay silent (the policy connIdle
/// applies to every inner relay).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_with_idle<S>(
    socket: S,
    dispatcher: Arc<Dispatcher>,
    inbound_tag: &str,
    peer_addr: std::net::SocketAddr,
    buffered: Bytes,
    idle: Duration,
    session_idle: Duration,
    allowed_network: Option<TargetNetwork>,
    xudp: Arc<XudpRegistry>,
    sniffing: crate::sniff::Sniffing,
) -> ProxyResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let shared = Arc::new(ServerShared::new());
    let (frame_tx, frame_rx) = mpsc::channel(UPLINK_QUEUE_CHUNKS);

    let (reader, writer) = tokio::io::split(socket);
    let writer = tokio::spawn(writer_task(writer, frame_rx, shared.clone()));
    let idle_monitor = tokio::spawn(idle_monitor(shared.clone(), frame_tx.clone(), idle, || {
        FrameCmd::Shutdown
    }));
    let mut cleanup = ServeCleanup::new(shared.clone(), writer, idle_monitor);

    let ctx = TunnelContext {
        dispatcher,
        inbound_tag: inbound_tag.into(),
        peer_addr,
        frame_tx: frame_tx.clone(),
        shared: shared.clone(),
        session_idle,
        allowed_network,
        xudp,
        sniffing,
    };

    let result = frame_loop(reader, buffered, &ctx).await;

    shared.kill();
    // Wake the writer so it releases the socket promptly.
    let _ = frame_tx.send(FrameCmd::Shutdown).await;
    cleanup.disarm();
    result
}

struct ServeCleanup {
    shared: Arc<ServerShared>,
    writer: tokio::task::JoinHandle<()>,
    idle_monitor: tokio::task::JoinHandle<()>,
    armed: bool,
}

impl ServeCleanup {
    fn new(
        shared: Arc<ServerShared>,
        writer: tokio::task::JoinHandle<()>,
        idle_monitor: tokio::task::JoinHandle<()>,
    ) -> Self {
        Self {
            shared,
            writer,
            idle_monitor,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ServeCleanup {
    fn drop(&mut self) {
        if self.armed {
            self.shared.kill();
            self.writer.abort();
            self.idle_monitor.abort();
        }
    }
}

/// Read the client frame stream, dispatch sessions and park on the socket
/// between frames. Returns `Err` when the tunnel must die (malformed frame,
/// read error or a session dispatch failure).
async fn frame_loop<R>(mut reader: R, buffered: Bytes, ctx: &TunnelContext) -> ProxyResult<()>
where
    R: AsyncRead + Unpin,
{
    // Read straight into the parse buffer: no scratch→buffer copy per
    // read (mirrors the client `read_task`). Consumed frames split off the
    // front; `reserve` before each read keeps spare capacity positive —
    // tokio's read_buf returns Ok(0) for a full buffer, indistinguishable
    // from EOF. The frame loop is the single demux point, so its drain
    // rate bounds the whole tunnel.
    let mut buf = BytesMut::from(&buffered[..]);

    loop {
        // Level re-check of the teardown latches every iteration: sever()
        // and kill() wake the parked loop with `notify_waiters`, which only
        // reaches waiters already registered — a latch set while this loop
        // is inside `handle_frame` (Keep backpressure, UDP dials) loses the
        // wake-up, so the latches are re-read here rather than trusted to
        // the edge alone. `severed` keeps verdict priority over `dead`.
        if ctx.shared.is_severed() {
            return Err(ProxyError::Connection(
                "mux session upstream dispatch failed; closing tunnel".into(),
            ));
        }
        if ctx.shared.is_dead() {
            return Ok(());
        }

        // Drain every complete frame before blocking on the socket.
        loop {
            match parse_frame(&mut buf) {
                Ok(Some(frame)) => handle_frame(frame, ctx).await?,
                Ok(None) => break,
                // Bounded-parse discipline: any malformed frame tears down
                // the whole tunnel; there is no per-frame recovery.
                Err(e) => return Err(e.into()),
            }
        }

        buf.reserve(16 * 1024);
        tokio::select! {
            read = reader.read_buf(&mut buf) => match read {
                Ok(0) => {
                    debug!("mux tunnel closed by client");
                    return Ok(());
                }
                Ok(_) => {}
                Err(e) => return Err(e.into()),
            },
            _ = ctx.shared.sever_notified() => {
                if ctx.shared.is_severed() {
                    return Err(ProxyError::Connection(
                        "mux session upstream dispatch failed; closing tunnel".into(),
                    ));
                }
                return Ok(());
            }
        }
    }
}

/// Handle one frame from the client. Session lifecycle: New opens a
/// session (and its upstream relay), Keep feeds it, End closes it; unknown
/// sessions get an End reply and dropped payload, both rules from docs/01a
/// §8.3. UDP-target New frames open UDP sessions: an empty Global ID is a
/// plain fixed-destination session, a non-empty one mounts onto the XUDP
/// registry's upstream (docs/01a §8.5, docs/design/udp-over-mux-xudp.md).
async fn handle_frame(frame: Frame, ctx: &TunnelContext) -> ProxyResult<()> {
    let id = frame.metadata.session_id;
    match frame.metadata.status {
        SessionStatus::New => {
            // parse_frame guarantees a target on New; the check keeps this
            // function total against future parser changes.
            let Some(target) = frame.metadata.target else {
                return Err(xray_vless::VlessError::MuxMissingTarget.into());
            };

            // Vision-account tunnels only ever carry UDP sessions; a TCP
            // New breaks the whole tunnel.
            if let Some(allowed) = ctx.allowed_network
                && target.network != allowed
            {
                return Err(ProxyError::Connection(format!(
                    "mux session target network {:?} is not allowed on this tunnel",
                    target.network
                )));
            }

            if target.network == TargetNetwork::Udp {
                // An absent or all-zero ID opens a plain fixed-destination
                // session; anything else mounts onto the XUDP registry.
                let global_id = frame.metadata.global_id.filter(|gid| *gid != [0u8; 8]);
                return super::mux_udp::handle_udp_new(frame.payload, global_id, id, target, ctx)
                    .await;
            }

            let (tx, rx) = mpsc::channel(SESSION_QUEUE_CHUNKS);
            let Some(registration) = ctx.shared.register_session(id, tx.clone()) else {
                return Ok(());
            };
            if let Some(replaced) = registration.replaced {
                // Duplicate New on a live ID: the registration transitioned
                // the previous relay to `SessionOwnership::Replaced` (see
                // `mux_common`), and the ID's uniqueness is the client's
                // obligation (docs/01a §8.3). The replacement takes over
                // silently — the previous relay is detached (closes its
                // upstream and exits without a frame) instead of being left
                // streaming into the ID.
                let _ = replaced.send(SessionCmd::Detached).await;
            }
            tokio::spawn(relay_session(
                id,
                frame.payload,
                rx,
                registration.lease,
                target,
                ctx.clone(),
            ));
            Ok(())
        }

        SessionStatus::Keep => {
            let Some(chunk) = frame.payload else {
                return Ok(());
            };
            // Per-packet target (UDP-over-mux full-cone); TCP relays ignore
            // it and fixed-destination UDP relays log-and-ignore it.
            let target = frame.metadata.target.map(|t| t.destination);
            let tx = ctx.shared.session_tx(id);
            match tx {
                Some(tx) => {
                    // A full queue applies TCP backpressure through the
                    // single frame loop — the same head-of-line behavior a
                    // bounded pipe produces.
                    if tx.send(SessionCmd::Data { chunk, target }).await.is_err() {
                        // The relay is gone (session wound down); treat the
                        // session as unknown (docs/01a §8.3).
                        ctx.shared.unregister_session(id);
                        let _ = ctx.frame_tx.send(FrameCmd::End { id, error: false }).await;
                    }
                }
                None => {
                    // Unknown session: notify the peer with End and discard
                    // the payload.
                    debug!(session = id, "data for unknown mux session");
                    let _ = ctx.frame_tx.send(FrameCmd::End { id, error: false }).await;
                }
            }
            Ok(())
        }

        SessionStatus::End => {
            // The payload block, if any, was consumed by the parser and is
            // dropped with the frame. An End for an unknown session is
            // silently ignored (docs/01a §8.3).
            let tx = ctx.shared.take_session(id);
            if let Some(tx) = tx {
                let _ = tx.send(SessionCmd::ClientClosed).await;
            }
            Ok(())
        }

        // Reserved value with no sender; any payload
        // is dropped with the frame.
        SessionStatus::KeepAlive => Ok(()),
    }
}

fn tcp_dispatch<'a>(
    destination: &'a Destination,
    sniffed: Option<&'a SniffRoute>,
) -> (&'a Destination, &'a Destination, Option<&'static str>) {
    match sniffed {
        Some(hit) => (&hit.dial, &hit.route, hit.protocol_str()),
        None => (destination, destination, None),
    }
}

/// One session's upstream connection: dials through the dispatcher, feeds
/// client payload into it and streams upstream data back as Keep frames.
/// Whichever side ends first closes the whole session — both
/// directions close together, so TCP half-close is not preserved across mux.
async fn relay_session(
    id: u16,
    initial: Option<Bytes>,
    mut rx: mpsc::Receiver<SessionCmd>,
    lease: SessionLease,
    target: MuxTarget,
    ctx: TunnelContext,
) {
    let destination = target.destination;

    // Sniffing gate, seed-only: mux data arrives as frames, not a
    // peekable stream, so the gate evaluates the New frame's payload and
    // gives up when it is not conclusive (registered divergence,
    // docs/design/sniffing.md §4).
    let sniffed = {
        let seed: &[u8] = initial.as_deref().unwrap_or(&[]);
        crate::sniff::sniff_seed(seed, &ctx.sniffing, &destination)
    };
    let (dial, route, protocol) = tcp_dispatch(&destination, sniffed.as_ref());
    let (_outbound_tag, mut remote) = match ctx
        .dispatcher
        .connect_tcp_routed(
            &ctx.inbound_tag,
            dial,
            route,
            Some(ctx.peer_addr),
            protocol,
            None,
        )
        .await
    {
        Ok(routed) => routed,
        Err(e) => {
            // A session whose dispatch fails tears the whole tunnel down
            // (docs/01a §8.3).
            warn!(
                session = id,
                destination = %destination,
                "mux upstream dispatch failed: {e:#}"
            );
            ctx.shared.sever();
            return;
        }
    };
    debug!(
        session = id,
        destination = %destination,
        "mux session upstream connected"
    );

    // The New frame may carry the session's first payload (docs/01a §8.3).
    if let Some(chunk) = initial.filter(|chunk| !chunk.is_empty())
        && let Err(e) = remote.write_all(&chunk).await
    {
        warn!(session = id, "mux upstream write failed: {e}");
        end_if_owner(&ctx, id, &lease, true).await;
        ctx.shared.remove_if_owner(id, &lease);
        return;
    }

    // Downlink reads land in spare capacity and split off as zero-copy
    // `Bytes` for the frame writer (frame_loop's pattern): the per-session
    // zeroed scratch plus copy_from_slice this replaced paid a memset per
    // session and a full copy per chunk. Reserve before each read keeps
    // spare capacity positive — read_buf on a full buffer returns Ok(0),
    // indistinguishable from EOF.
    let mut buf = bytes::BytesMut::with_capacity(MAX_STREAM_CHUNK_LEN);
    // Shared idle deadline: either side's progress pushes it forward;
    // total silence for `session_idle` ends the session.
    let idle = SharedIdleTimer::new(ctx.session_idle);
    // One timer arm per session; an early fire re-reads the shared stamp.
    let mut idle_arm = std::pin::pin!(tokio::time::sleep(idle.remaining()));
    loop {
        tokio::select! {
            cmd = rx.recv() => {
                idle.touch();
                match cmd {
                    Some(SessionCmd::Data { chunk, target: _ }) => {
                        if let Err(e) = remote.write_all(&chunk).await {
                            warn!(session = id, "mux upstream write failed: {e}");
                            end_if_owner(&ctx, id, &lease, true).await;
                            break;
                        }
                    }
                    // ClientClosed (peer End): shut the upstream down and
                    // reply End. The reply in this situation carries
                    // the ERROR bit as an artifact of interrupting the
                    // upstream read; the bit is unobservable on a session the
                    // client already closed, so it is not set here.
                    Some(SessionCmd::ClientClosed) => {
                        let _ = remote.shutdown().await;
                        // Reply End only while we still own the ID: after a
                        // replacement (duplicate New, or End+New ID reuse) the
                        // frame would land on the replacement and tear a live
                        // session down client-side.
                        end_if_owner(&ctx, id, &lease, false).await;
                        break;
                    }
                    // Detached (our ID was handed to a replacement, see
                    // `register_session`): the replacement owns the ID, so
                    // replying End would be ambiguous with it — exit with the
                    // upstream closed and no frame (same contract as the XUDP
                    // relay, mux_udp.rs).
                    Some(SessionCmd::Detached) => {
                        let _ = remote.shutdown().await;
                        break;
                    }
                    // Tunnel death (`kill()` dropped the table, the only
                    // live senders): exit without a reply — the writer is
                    // winding down.
                    None => {
                        let _ = remote.shutdown().await;
                        break;
                    }
                }
            },
            read = remote.read_buf(&mut buf) => {
                idle.touch();
                match read {
                    Ok(0) => {
                        // Upstream EOF ends the session cleanly — but only
                        // while we still own the ID: a duplicate New hands
                        // the ID to its replacement, and an ungated End would
                        // tear that live session down client-side.
                        end_if_owner(&ctx, id, &lease, false).await;
                        break;
                    }
                    Ok(_) => {
                        // Gate the downlink on current ownership: between a
                        // replacement registering and this relay processing
                        // its Detached, this arm can still win the select —
                        // the old upstream's bytes must never reach the ID
                        // that now belongs to the replacement. Not ours (or
                        // no longer registered) means the session is not ours
                        // to feed: stop relaying.
                        if !ctx.shared.is_registered_owner(id, &lease) {
                            let _ = remote.shutdown().await;
                            break;
                        }
                        buf.reserve(MAX_STREAM_CHUNK_LEN);
                        let chunk = buf.split().freeze();
                        if ctx
                            .frame_tx
                            .send(FrameCmd::Keep { id, chunk, target: None })
                            .await
                            .is_err()
                        {
                            // Writer gone: the tunnel is dying.
                            break;
                        }
                    }
                    Err(e) => {
                        // Upstream read failure: End carries the ERROR bit
                        // (docs/01a §8.3) — gated like the EOF arm above.
                        debug!(session = id, "mux upstream read failed: {e}");
                        end_if_owner(&ctx, id, &lease, true).await;
                        break;
                    }
                }
            },
            _ = &mut idle_arm => {
                // Wake-up may race a touch from the arm that just returned;
                // only a genuinely expired budget closes the session.
                let remaining = idle.remaining();
                if !remaining.is_zero() {
                    idle_arm.as_mut().reset(idle.deadline_instant());
                    continue;
                }
                // Session idle: there is no per-session
                // timer — the policy connIdle lands on each inner relay,
                // which is exactly this loop. The End must go through the
                // owner-gated path: an idle fire can race a duplicate-New
                // replacement, and an ungated End would tear the replacement
                // down client-side.
                debug!(session = id, "mux session idle, closing");
                let _ = remote.shutdown().await;
                end_if_owner(&ctx, id, &lease, false).await;
                break;
            }
        }
    }

    // Clean up only while this relay is still the registered session: a
    // duplicate New or an End+New ID reuse may have replaced the entry, and
    // an unconditional remove would strand the replacement (its subsequent
    // Keep frames would fall into the unknown-session branch).
    ctx.shared.remove_if_owner(id, &lease);
}

/// Serialize outbound frames; one task owns the write half so per-session
/// frame order is guaranteed by channel FIFO order. Queued commands are
/// drained into batches: one write + flush per batch instead of per frame.
async fn writer_task<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut rx: mpsc::Receiver<FrameCmd>,
    shared: Arc<ServerShared>,
) {
    // Reused across batches: at WRITER_BATCH × 32 KiB this steadies near
    // 512 KiB instead of reallocating (and re-copying through the growth
    // chain) every batch.
    let mut buf = BytesMut::new();
    let mut commands = Vec::with_capacity(WRITER_BATCH);

    'outer: while rx.recv_many(&mut commands, WRITER_BATCH).await != 0 {
        buf.clear();

        let mut shutdown = false;
        for cmd in commands.drain(..) {
            let result = match cmd {
                FrameCmd::Keep { id, chunk, target } => match target {
                    None => encode_data(&mut buf, id, None, &chunk),
                    // Per-packet return: one datagram, one frame (downlink
                    // chunks are bounded by the 8 KiB receive buffer).
                    Some(destination) => {
                        let metadata = FrameMetadata::keep_with_target(
                            id,
                            MuxTarget {
                                network: TargetNetwork::Udp,
                                destination,
                            },
                        );
                        encode_frame(&mut buf, &Frame::data(metadata, chunk))
                    }
                },
                FrameCmd::End { id, error } => encode_frame(&mut buf, &Frame::end(id, error)),
                FrameCmd::Shutdown => {
                    // Flush what the batch already encoded, then stop.
                    shutdown = true;
                    Ok(())
                }
            };
            if let Err(e) = result {
                warn!("mux tunnel encode failed: {e}");
                break 'outer;
            }
        }

        if !write_batch(&mut writer, &mut buf).await {
            break;
        }
        if shutdown {
            break 'outer;
        }
    }

    // Release the socket for the peer: the read half lives on in the frame
    // loop, so dropping this half alone would never deliver an EOF (tokio
    // split-halves semantics).
    shared.kill();
    let _ = writer.shutdown().await;
}

/// Shared harness for the mux inbound tests. `pub(crate)`: `mux_udp`'s
/// tests spawn the same server so both modules exercise one harness.
#[cfg(test)]
pub(crate) mod test_support {
    use serde_json::json;
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    use super::*;
    use crate::outbound::Destination;

    pub(crate) fn test_dispatcher() -> Arc<Dispatcher> {
        let cfg = vec![
            serde_json::from_value::<crate::config::OutboundConfig>(
                json!({"protocol": "freedom", "tag": "direct"}),
            )
            .unwrap(),
        ];
        Arc::new(Dispatcher::build(None, &[], &cfg).unwrap())
    }

    pub(crate) fn peer() -> std::net::SocketAddr {
        "127.0.0.1:51000".parse().unwrap()
    }

    pub(crate) fn target_of(addr: std::net::SocketAddr) -> MuxTarget {
        MuxTarget::tcp(Destination::from_socket_addr(addr))
    }

    /// Persistent echo upstream: every accepted connection echoes until EOF.
    pub(crate) async fn spawn_echo() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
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
        addr
    }

    /// Accepts exactly one connection, echoes one read, then closes — the
    /// session's upstream hits EOF after the first exchange.
    pub(crate) async fn spawn_echo_once() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 8192];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let _ = sock.write_all(&buf[..n]).await;
                }
                let _ = sock.shutdown().await;
            }
        });
        addr
    }

    /// Accepts exactly one connection, echoes one read, then drops it with
    /// zero SO_LINGER — the close emits RST (never a FIN, so the session's
    /// upstream read fails with a connection reset instead of a clean EOF).
    /// socket2 is used because tokio's set_linger is deprecated in 1.49 and
    /// std's is still unstable. The echo runs before the drop so the dial is
    /// fully established when the reset lands.
    pub(crate) async fn spawn_echo_rst() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 8192];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let _ = sock.write_all(&buf[..n]).await;
                }
                let reset: socket2::Socket = sock.into_std().unwrap().into();
                let _ = reset.set_linger(Some(std::time::Duration::from_secs(0)));
                drop(reset);
            }
        });
        addr
    }

    /// Drive the client side of the tunnel over an in-memory duplex.
    pub(crate) struct MockClient {
        pub(crate) io: tokio::io::DuplexStream,
        buf: BytesMut,
    }

    impl MockClient {
        fn new(io: tokio::io::DuplexStream) -> Self {
            Self {
                io,
                buf: BytesMut::new(),
            }
        }

        pub(crate) async fn read_frame(&mut self) -> Option<Frame> {
            loop {
                match parse_frame(&mut self.buf) {
                    Ok(Some(frame)) => return Some(frame),
                    Ok(None) => {}
                    Err(e) => panic!("mock client parse error: {e}"),
                }
                let mut scratch = [0u8; 4096];
                let n = self.io.read(&mut scratch).await.expect("mock read");
                if n == 0 {
                    return None;
                }
                self.buf.extend_from_slice(&scratch[..n]);
            }
        }

        pub(crate) async fn write_frame(&mut self, frame: &Frame) {
            let bytes = frame.to_bytes().unwrap();
            self.io.write_all(&bytes).await.unwrap();
            self.io.flush().await.unwrap();
        }
    }

    /// Accepts exactly one connection, writes `first` immediately, then —
    /// once the returned gate is dropped — writes `late` and closes the
    /// write side (EOF). Lets a test feed a session's upstream data that
    /// only becomes visible after some other event has definitely happened.
    pub(crate) async fn spawn_pusher(
        first: &[u8],
        late: &'static [u8],
    ) -> (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (gate_tx, gate_rx) = tokio::sync::oneshot::channel();
        let first = first.to_vec();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                if sock.write_all(&first).await.is_err() {
                    return;
                }
                // Hold the connection open (and the gate) until the test
                // releases the late payload.
                if gate_rx.await.is_err() {
                    return;
                }
                let _ = sock.write_all(late).await;
                let _ = sock.shutdown().await;
                // Give the bytes time to reach the peer before the task is
                // dropped alongside the test.
                let mut scratch = [0u8; 512];
                let _ =
                    tokio::time::timeout(Duration::from_millis(200), sock.read(&mut scratch)).await;
            }
        });
        (addr, gate_tx)
    }

    /// Accepts exactly one connection and then holds it without reading or
    /// writing. `accepted` resolves once the peer is connected (the dial
    /// completed); `closed` resolves once the peer closed the connection —
    /// a session relay that unwinds must surface here promptly.
    pub(crate) async fn spawn_hold() -> (
        std::net::SocketAddr,
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = accepted_tx.send(());
                loop {
                    let mut scratch = [0u8; 4096];
                    match sock.read(&mut scratch).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            }
            let _ = closed_tx.send(());
        });
        (addr, accepted_rx, closed_rx)
    }

    pub(crate) fn spawn_server(
        dispatcher: Arc<Dispatcher>,
        buffered: Bytes,
    ) -> (MockClient, JoinHandle<ProxyResult<()>>) {
        spawn_server_with_idle(dispatcher, buffered, Duration::from_secs(60))
    }

    pub(crate) fn spawn_server_with_idle(
        dispatcher: Arc<Dispatcher>,
        buffered: Bytes,
        idle: Duration,
    ) -> (MockClient, JoinHandle<ProxyResult<()>>) {
        spawn_server_full(
            dispatcher,
            buffered,
            idle,
            CONN_IDLE,
            None,
            Arc::new(XudpRegistry::new()),
        )
    }

    pub(crate) fn spawn_server_with_session_idle(
        dispatcher: Arc<Dispatcher>,
        buffered: Bytes,
        session_idle: Duration,
    ) -> (MockClient, JoinHandle<ProxyResult<()>>) {
        spawn_server_full(
            dispatcher,
            buffered,
            Duration::from_secs(60), // tunnel idle: not under test
            session_idle,
            None,
            Arc::new(XudpRegistry::new()),
        )
    }

    /// Full-fidelity spawn for tests that drive the allowed-network gate or
    /// the XUDP registry directly.
    pub(crate) fn spawn_server_full(
        dispatcher: Arc<Dispatcher>,
        buffered: Bytes,
        idle: Duration,
        session_idle: Duration,
        allowed_network: Option<TargetNetwork>,
        xudp: Arc<XudpRegistry>,
    ) -> (MockClient, JoinHandle<ProxyResult<()>>) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let handle = tokio::spawn(serve_with_idle(
            server,
            dispatcher,
            "in",
            peer(),
            buffered,
            idle,
            session_idle,
            allowed_network,
            xudp,
            crate::sniff::Sniffing::disabled(),
        ));
        (MockClient::new(client), handle)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::sniff::Sniffing;
    use xray_vless::mux::SessionOptions;

    const HTTP_SEED: &[u8] = b"GET / HTTP/1.1\r\nHost: override.example\r\n\r\n";

    #[test]
    fn disabled_tcp_new_borrows_domain_without_allocating() {
        let target = MuxTarget::tcp(Destination::from_host("original.example", 80));
        let sniffing = Sniffing::disabled();
        let ((), allocations) = crate::test_alloc::allocations_during(|| {
            let destination = target.destination;
            let sniffed = crate::sniff::sniff_seed(HTTP_SEED, &sniffing, &destination);
            let (dial, route, protocol) = tcp_dispatch(&destination, sniffed.as_ref());
            assert!(std::ptr::eq(dial, &destination));
            assert!(std::ptr::eq(route, &destination));
            assert_eq!(protocol, None);
        });
        assert_eq!(allocations, 0);
    }

    #[test]
    fn tcp_new_preserves_http_metadata_and_route_only() {
        let destination = Destination::from_host("original.example", 80);
        let override_dest = Destination::from_host("override.example", 80);
        for route_only in [true, false] {
            let config = crate::config::SniffingConfig {
                enabled: true,
                dest_override: vec!["http".into()],
                route_only,
                ..Default::default()
            };
            let sniffing = Sniffing::from_config(Some(&config), None, vec![]);
            let sniffed = crate::sniff::sniff_seed(HTTP_SEED, &sniffing, &destination);
            let (dial, route, protocol) = tcp_dispatch(&destination, sniffed.as_ref());
            let expected_dial = if route_only {
                &destination
            } else {
                &override_dest
            };
            assert_eq!(dial, expected_dial);
            assert_eq!(route, &override_dest);
            assert_eq!(protocol, Some("http"));
        }
    }

    /// A mux session clones the tunnel context; every connection-independent
    /// field is a shared handle, so the clone allocates nothing.
    #[test]
    fn context_clone_allocates_nothing() {
        let shared = Arc::new(ServerShared::new());
        let (frame_tx, _frame_rx) = mpsc::channel(16);
        let ctx = TunnelContext {
            dispatcher: test_dispatcher(),
            inbound_tag: "in".into(),
            peer_addr: peer(),
            frame_tx,
            shared,
            session_idle: CONN_IDLE,
            allowed_network: None,
            xudp: Arc::new(XudpRegistry::new()),
            sniffing: crate::sniff::Sniffing::disabled(),
        };

        let (clone, allocations) = crate::test_alloc::allocations_during(|| ctx.clone());
        assert_eq!(
            allocations, 0,
            "per-session context clones must only bump refcounts"
        );
        assert_eq!(&*clone.inbound_tag, "in");
        assert!(Arc::ptr_eq(&clone.shared, &ctx.shared));
    }

    #[test]
    fn uplink_queue_is_within_one_mib_per_session() {
        const {
            assert!(
                UPLINK_QUEUE_CHUNKS * xray_vless::mux::MAX_STREAM_CHUNK_LEN <= 1024 * 1024,
                "one uplink queue must stay at or below the 1 MiB byte budget"
            );
        }
    }

    /// A session that opens (meta-only New) and then goes silent must be
    /// closed by the session idle: End without the error bit, through the
    /// owner-gated path.
    #[tokio::test]
    async fn test_idle_session_is_closed_with_gated_end() {
        let echo = spawn_echo().await;
        let (mut client, _handle) = spawn_server_with_session_idle(
            test_dispatcher(),
            Bytes::new(),
            Duration::from_millis(100),
        );

        client
            .write_frame(&Frame::metadata_only(FrameMetadata::new_session(
                1,
                target_of(echo),
            )))
            .await;

        let frame = tokio::time::timeout(Duration::from_secs(2), client.read_frame())
            .await
            .expect("idle session not closed in time")
            .expect("tunnel closed before the idle End");
        assert_eq!(frame.metadata.session_id, 1);
        assert_eq!(frame.metadata.status, SessionStatus::End);
    }

    #[tokio::test]
    async fn test_new_with_payload_relays_bidirectionally() {
        let echo = spawn_echo().await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::data(
                FrameMetadata::new_session(1, target_of(echo)),
                Bytes::from_static(b"ping"),
            ))
            .await;

        let frame = client.read_frame().await.expect("echo frame");
        assert_eq!(frame.metadata.session_id, 1);
        // The server answers with Keep, even for the first frame (docs/01a §8.3).
        assert_eq!(frame.metadata.status, SessionStatus::Keep);
        assert_eq!(frame.payload.as_deref(), Some(b"ping".as_slice()));

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_meta_only_new_opens_session_then_keep_relays() {
        let echo = spawn_echo().await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::metadata_only(FrameMetadata::new_session(
                1,
                target_of(echo),
            )))
            .await;
        client
            .write_frame(&Frame::data(
                FrameMetadata::keep(1),
                Bytes::from_static(b"hi"),
            ))
            .await;

        let frame = client.read_frame().await.expect("echo frame");
        assert_eq!(frame.metadata.status, SessionStatus::Keep);
        assert_eq!(frame.payload.as_deref(), Some(b"hi".as_slice()));

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// Drain frames until the echo of `payload` arrives, asserting no End
    /// frame for `id` shows up on the way (the old relay's cleanup must stay
    /// silent once the ID has been re-registered). Times out — instead of
    /// failing an assert — when only End frames ever arrive, which is the
    /// pre-fix behavior.
    async fn expect_echo_keep(client: &mut MockClient, id: u16, payload: &[u8]) -> Frame {
        let deadline = Duration::from_secs(5);
        loop {
            let frame = tokio::time::timeout(deadline, client.read_frame())
                .await
                .expect("timed out waiting for the replacement session's echo")
                .expect("tunnel closed before the echo arrived");
            assert_eq!(frame.metadata.session_id, id);
            if frame.metadata.status == SessionStatus::Keep {
                assert_eq!(frame.payload.as_deref(), Some(payload));
                return frame;
            }
            assert_ne!(
                frame.metadata.status,
                SessionStatus::End,
                "phantom End for the replacement session"
            );
        }
    }

    /// End(id) immediately followed by New(id) (client ID reuse): the old
    /// relay's exit cleanup must neither remove the replacement nor send a
    /// phantom End, or every subsequent Keep would hit the unknown-session
    /// branch and the payload would be dropped.
    #[tokio::test]
    async fn test_end_then_new_id_reuse_keeps_replacement_alive() {
        let echo = spawn_echo().await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::metadata_only(FrameMetadata::new_session(
                1,
                target_of(echo),
            )))
            .await;
        client.write_frame(&Frame::end(1, false)).await;
        client
            .write_frame(&Frame::metadata_only(FrameMetadata::new_session(
                1,
                target_of(echo),
            )))
            .await;
        client
            .write_frame(&Frame::data(
                FrameMetadata::keep(1),
                Bytes::from_static(b"alive"),
            ))
            .await;

        expect_echo_keep(&mut client, 1, b"alive").await;

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// A duplicate New replaces the session: the replaced relay must exit
    /// silently so the replacement keeps relaying.
    #[tokio::test]
    async fn test_duplicate_new_replacement_survives_old_relay_exit() {
        let echo = spawn_echo().await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::metadata_only(FrameMetadata::new_session(
                1,
                target_of(echo),
            )))
            .await;
        client
            .write_frame(&Frame::metadata_only(FrameMetadata::new_session(
                1,
                target_of(echo),
            )))
            .await;
        client
            .write_frame(&Frame::data(
                FrameMetadata::keep(1),
                Bytes::from_static(b"alive"),
            ))
            .await;

        expect_echo_keep(&mut client, 1, b"alive").await;

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// A duplicate New replaces the session: the replacement owns the ID
    /// from that moment, and the replaced relay's upstream — still feeding
    /// data, then hitting EOF — must never surface on the ID again: no
    /// polluted Keep, no teardown End (docs/01a §8.3: ID uniqueness is the
    /// client's obligation, so the server hands the ID over silently).
    #[tokio::test]
    async fn test_duplicate_new_old_upstream_never_reaches_the_replacement() {
        let (pusher, gate_tx) = spawn_pusher(b"first", b"pollute").await;
        let echo = spawn_echo().await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::metadata_only(FrameMetadata::new_session(
                1,
                target_of(pusher),
            )))
            .await;

        // The replaced session is live and streaming.
        let frame = tokio::time::timeout(Duration::from_secs(2), client.read_frame())
            .await
            .expect("first push within budget")
            .expect("frame");
        assert_eq!(frame.metadata.session_id, 1);
        assert_eq!(frame.payload.as_deref(), Some(b"first".as_slice()));

        // The duplicate New claims the ID; the replacement echoes.
        client
            .write_frame(&Frame::metadata_only(FrameMetadata::new_session(
                1,
                target_of(echo),
            )))
            .await;
        client
            .write_frame(&Frame::data(
                FrameMetadata::keep(1),
                Bytes::from_static(b"alive"),
            ))
            .await;
        let frame = tokio::time::timeout(Duration::from_secs(2), client.read_frame())
            .await
            .expect("replacement echo within budget")
            .expect("frame");
        assert_eq!(frame.metadata.session_id, 1);
        assert_eq!(frame.payload.as_deref(), Some(b"alive".as_slice()));

        // Now the old upstream pushes again and hits EOF: both must be
        // contained to the detached relay.
        drop(gate_tx);
        let mut stray = Vec::new();
        let _ = tokio::time::timeout(Duration::from_millis(500), async {
            while let Some(frame) = client.read_frame().await {
                stray.push(frame);
            }
        })
        .await;
        assert!(
            !stray
                .iter()
                .any(|f| f.payload.as_deref() == Some(b"pollute".as_slice())),
            "the replaced relay's downstream data must not reach the ID"
        );
        assert!(
            !stray.iter().any(|f| f.is_end()),
            "the replaced relay's EOF must not end the replacement"
        );

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// A client disconnect kills the tunnel, and the kill must actually
    /// unwind the session relays: each upstream closes promptly instead of
    /// lingering until the session idle budget (300 s here).
    #[tokio::test]
    async fn test_client_disconnect_unwinds_session_upstreams_promptly() {
        let (hold, accepted_rx, closed_rx) = spawn_hold().await;
        let (mut client, handle) = spawn_server_with_session_idle(
            test_dispatcher(),
            Bytes::new(),
            Duration::from_secs(300),
        );

        client
            .write_frame(&Frame::metadata_only(FrameMetadata::new_session(
                1,
                target_of(hold),
            )))
            .await;
        tokio::time::timeout(Duration::from_secs(2), accepted_rx)
            .await
            .expect("dial within budget")
            .expect("accept signal");

        client.io.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), closed_rx)
            .await
            .expect("session upstream must close promptly after the client disconnects")
            .expect("close signal");
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_cancelled_serve_delivers_peer_eof() {
        let echo = spawn_echo().await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::data(
                FrameMetadata::new_session(1, target_of(echo)),
                Bytes::from_static(b"ping"),
            ))
            .await;
        let frame = tokio::time::timeout(Duration::from_secs(2), client.read_frame())
            .await
            .expect("echo frame before cancellation")
            .expect("tunnel closed before the echo");
        assert_eq!(frame.metadata.session_id, 1);
        assert_eq!(frame.metadata.status, SessionStatus::Keep);
        assert_eq!(frame.payload.as_deref(), Some(b"ping".as_slice()));

        handle.abort();
        let _ = handle.await;

        let frame = tokio::time::timeout(Duration::from_secs(2), client.read_frame())
            .await
            .expect("cancelled serve must close the peer promptly");
        assert!(
            frame.is_none(),
            "expected EOF after cancellation, got {frame:?}"
        );
    }

    /// The severed latch is level, not edge: a sever fired while the frame
    /// loop is inside `handle_frame` (or before it ever parks) must still
    /// end the loop, instead of serving sessions on a doomed tunnel. The
    /// wake is a stored permit (`notify_one`), so a sever that lands
    /// between the drain and the park is not lost either.
    #[tokio::test]
    async fn test_severed_latch_stops_the_frame_loop_without_a_wake() {
        let echo = spawn_echo().await;
        let shared = Arc::new(ServerShared::new());
        shared.sever();
        let (frame_tx, _frame_rx) = mpsc::channel(16);
        let ctx = TunnelContext {
            dispatcher: test_dispatcher(),
            inbound_tag: "in".into(),
            peer_addr: peer(),
            frame_tx,
            shared,
            session_idle: CONN_IDLE,
            allowed_network: None,
            xudp: Arc::new(XudpRegistry::new()),
            sniffing: crate::sniff::Sniffing::disabled(),
        };
        // The reader end holds one live New frame and never EOFs.
        let (mut mine, reader) = tokio::io::duplex(64 * 1024);
        let frame = Frame::metadata_only(FrameMetadata::new_session(1, target_of(echo)));
        mine.write_all(&frame.to_bytes().unwrap()).await.unwrap();

        let result = tokio::time::timeout(
            Duration::from_secs(2),
            frame_loop(reader, Bytes::new(), &ctx),
        )
        .await
        .expect("a severed frame loop must not linger");
        assert!(
            result.is_err(),
            "severed must end the tunnel with the dispatch-failure verdict"
        );
    }

    #[tokio::test]
    async fn test_upstream_eof_sends_end_without_error() {
        let echo = spawn_echo_once().await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::data(
                FrameMetadata::new_session(1, target_of(echo)),
                Bytes::from_static(b"only"),
            ))
            .await;

        let frame = client.read_frame().await.expect("echo frame");
        assert_eq!(frame.payload.as_deref(), Some(b"only".as_slice()));

        let frame = client.read_frame().await.expect("End after upstream EOF");
        assert!(frame.is_end());
        assert_eq!(frame.metadata.session_id, 1);
        assert!(
            !frame.metadata.options.contains(SessionOptions::ERROR),
            "upstream EOF must not set the error bit"
        );

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// An upstream that resets (RST) mid-session sends End with the error
    /// bit for that session only; the tunnel stays alive (read/write
    /// failures are contained to the session).
    /// The RST may surface as a read or a write failure inside the session
    /// relay — both map to the same End{error} outcome, so no echo frame is
    /// expected on this session.
    #[tokio::test]
    async fn test_upstream_reset_sends_end_with_error_bit_and_tunnel_survives() {
        let rst_addr = spawn_echo_rst().await;
        let echo = spawn_echo().await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::data(
                FrameMetadata::new_session(1, target_of(rst_addr)),
                Bytes::from_static(b"hello"),
            ))
            .await;

        // Read frames until the session's End; the echo Keep may or may not
        // arrive before the RST lands, depending on kernel timing.
        let deadline = Duration::from_secs(2);
        let end = tokio::time::timeout(deadline, async {
            loop {
                let frame = client.read_frame().await.expect("frames until End");
                if frame.is_end() {
                    break frame;
                }
            }
        })
        .await
        .expect("End within deadline");
        assert_eq!(end.metadata.session_id, 1);
        assert!(
            end.metadata.options.contains(SessionOptions::ERROR),
            "upstream reset must set the error bit"
        );

        // The tunnel is still usable for a fresh session.
        client
            .write_frame(&Frame::data(
                FrameMetadata::new_session(2, target_of(echo)),
                Bytes::from_static(b"ping"),
            ))
            .await;
        let frame = client.read_frame().await.expect("echo after reset");
        assert_eq!(frame.metadata.session_id, 2);
        assert_eq!(frame.payload.as_deref(), Some(b"ping".as_slice()));

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_client_end_closes_upstream_and_replies_end() {
        let echo = spawn_echo().await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::data(
                FrameMetadata::new_session(1, target_of(echo)),
                Bytes::from_static(b"x"),
            ))
            .await;
        let _ = client.read_frame().await.unwrap(); // echo

        client.write_frame(&Frame::end(1, false)).await;

        let frame = client.read_frame().await.expect("End reply");
        assert!(frame.is_end());
        assert_eq!(frame.metadata.session_id, 1);

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_unknown_session_keep_replies_end_and_tunnel_survives() {
        let echo = spawn_echo().await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::data(
                FrameMetadata::keep(999),
                Bytes::from_static(b"ghost"),
            ))
            .await;

        let frame = client.read_frame().await.expect("End for unknown session");
        assert!(frame.is_end());
        assert_eq!(frame.metadata.session_id, 999);

        // The tunnel is still usable for real sessions.
        client
            .write_frame(&Frame::data(
                FrameMetadata::new_session(1, target_of(echo)),
                Bytes::from_static(b"ping"),
            ))
            .await;
        let frame = client
            .read_frame()
            .await
            .expect("echo after unknown session");
        assert_eq!(frame.metadata.session_id, 1);
        assert_eq!(frame.payload.as_deref(), Some(b"ping".as_slice()));

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_unknown_session_end_is_silent() {
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client.write_frame(&Frame::end(999, false)).await;

        let frame = tokio::time::timeout(Duration::from_millis(200), client.read_frame()).await;
        assert!(frame.is_err(), "End for unknown session must be ignored");

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_keepalive_with_payload_is_tolerated_and_dropped() {
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::data(
                FrameMetadata::keep_alive(7),
                Bytes::from_static(b"ignored"),
            ))
            .await;

        let frame = tokio::time::timeout(Duration::from_millis(200), client.read_frame()).await;
        assert!(frame.is_err(), "KeepAlive must not produce a reply");

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_two_sessions_are_independent() {
        let echo1 = spawn_echo().await;
        let echo2 = spawn_echo().await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::data(
                FrameMetadata::new_session(1, target_of(echo1)),
                Bytes::from_static(b"one"),
            ))
            .await;
        client
            .write_frame(&Frame::data(
                FrameMetadata::new_session(2, target_of(echo2)),
                Bytes::from_static(b"two"),
            ))
            .await;

        let mut seen = Vec::new();
        while seen.len() < 2 {
            let frame = client.read_frame().await.unwrap();
            seen.push((
                frame.metadata.session_id,
                frame.payload.as_deref().unwrap_or(&[]).to_vec(),
            ));
        }
        seen.sort_by_key(|(id, _)| *id);
        assert_eq!(seen, vec![(1, b"one".to_vec()), (2, b"two".to_vec())]);

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_large_payload_streams_in_chunk_boundary_frames() {
        let echo = spawn_echo().await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        let big = vec![0xCDu8; 3 * MAX_STREAM_CHUNK_LEN + 100];
        client
            .write_frame(&Frame::metadata_only(FrameMetadata::new_session(
                1,
                target_of(echo),
            )))
            .await;
        for part in big.chunks(MAX_STREAM_CHUNK_LEN) {
            client
                .write_frame(&Frame::data(
                    FrameMetadata::keep(1),
                    Bytes::copy_from_slice(part),
                ))
                .await;
        }

        let mut received = Vec::new();
        while received.len() < big.len() {
            let frame = client.read_frame().await.unwrap();
            assert_eq!(frame.metadata.session_id, 1);
            let chunk = frame.payload.expect("data frame");
            assert!(chunk.len() <= MAX_STREAM_CHUNK_LEN);
            received.extend_from_slice(&chunk);
        }
        assert_eq!(received, big);

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_dispatch_failure_severs_whole_tunnel() {
        let dead_addr: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();

        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::metadata_only(FrameMetadata::new_session(
                1,
                target_of(dead_addr),
            )))
            .await;

        // Dispatch failure tears down the whole tunnel.
        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("tunnel must end after dispatch failure")
            .unwrap();
        assert!(result.is_err(), "serve must fail after dispatch failure");

        // The client side sees EOF once the writer task exits.
        let frame = client.read_frame().await;
        assert!(frame.is_none(), "tunnel must be closed for the client");
    }

    #[tokio::test]
    async fn test_idle_tunnel_closes_when_no_sessions() {
        let (mut client, handle) =
            spawn_server_with_idle(test_dispatcher(), Bytes::new(), Duration::from_millis(60));

        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("idle tunnel must close")
            .unwrap();
        result.unwrap();

        let frame = client.read_frame().await;
        assert!(frame.is_none(), "idle close must reach the client as EOF");
    }

    #[tokio::test]
    async fn test_target_carries_destination() {
        use xray_vless::protocol::Address;

        // A mux New frame carries the same destination type the routing
        // path uses, so there is nothing to convert (and no string form to
        // re-classify): the address kind survives the wire.
        let target = MuxTarget::tcp(Destination::domain("example.com", 443));
        assert_eq!(target.destination.to_string(), "example.com:443");

        let target = MuxTarget::tcp(Destination::new(Address::IPv4([127, 0, 0, 1]), 8080));
        assert_eq!(target.destination.to_string(), "127.0.0.1:8080");
        assert!(target.destination.address.as_ip().is_some());

        let target = MuxTarget::tcp(Destination::new(Address::IPv6([0u8; 16]), 1));
        assert_eq!(target.destination.to_string(), "[::]:1");
    }

    /// Full rs↔rs loopback: the client tunnel manager on one end, this
    /// module's demux loop on the other, real echo upstreams behind the
    /// dispatcher (docs/design/mux-cool.md, behavior nails).
    #[tokio::test]
    async fn test_client_tunnel_to_server_demux_multi_stream() {
        use crate::handler::mux_outbound::MuxTunnel;

        let echo1 = spawn_echo().await;
        let echo2 = spawn_echo().await;

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (client_read, client_write) = tokio::io::split(client_io);
        tokio::spawn(serve_with_idle(
            server_io,
            test_dispatcher(),
            "in",
            peer(),
            Bytes::new(),
            Duration::from_secs(60),
            CONN_IDLE,
            None,
            Arc::new(XudpRegistry::new()),
            crate::sniff::Sniffing::disabled(),
        ));
        let tunnel =
            MuxTunnel::spawn_with_idle(client_read, client_write, 8, Duration::from_secs(60));

        let mut s1 = tunnel.open(target_of(echo1)).await.unwrap();
        let mut s2 = tunnel.open(target_of(echo2)).await.unwrap();

        s1.write_all(b"alpha").await.unwrap();
        s2.write_all(b"beta").await.unwrap();

        let mut buf = [0u8; 16];
        let n = timeout(Duration::from_secs(2), s1.read(&mut buf))
            .await
            .expect("s1 echo")
            .unwrap();
        assert_eq!(&buf[..n], b"alpha");
        let n = timeout(Duration::from_secs(2), s2.read(&mut buf))
            .await
            .expect("s2 echo")
            .unwrap();
        assert_eq!(&buf[..n], b"beta");

        // Both sessions close cleanly through End exchange.
        s1.shutdown().await.unwrap();
        let n = timeout(Duration::from_secs(2), s1.read(&mut buf))
            .await
            .expect("s1 EOF after shutdown")
            .unwrap();
        assert_eq!(n, 0);
    }

    /// On a Vision-account tunnel (allowed network = UDP) a TCP New breaks
    /// the whole connection.
    #[tokio::test]
    async fn udp_only_tunnel_breaks_on_tcp_new() {
        let echo = spawn_echo().await;
        let (mut client, handle) = spawn_server_full(
            test_dispatcher(),
            Bytes::new(),
            Duration::from_secs(60),
            CONN_IDLE,
            Some(TargetNetwork::Udp),
            Arc::new(XudpRegistry::new()),
        );

        client
            .write_frame(&Frame::data(
                FrameMetadata::new_session(1, target_of(echo)),
                Bytes::from_static(b"hi"),
            ))
            .await;

        let result = timeout(Duration::from_secs(2), handle)
            .await
            .expect("tunnel not torn down in time")
            .unwrap();
        assert!(result.is_err(), "TCP New must tear the tunnel down");
        // The client sees the tunnel die, not a per-session reply.
        let frame = timeout(Duration::from_secs(2), client.read_frame())
            .await
            .expect("read after teardown");
        assert!(frame.is_none(), "expected EOF, got {frame:?}");
    }

    use tokio::time::timeout;
}
