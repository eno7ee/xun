//! Server-side mux.cool UDP sessions (docs/01a §8.5, docs/design/udp-over-mux-xudp.md).
//!
//! A UDP-target New frame opens one of two session shapes: an empty (or
//! all-zero) Global ID opens a plain fixed-destination association, a
//! non-empty one mounts onto the XUDP registry's reusable upstream with
//! per-packet targets (full cone). Session semantics:
//! dispatch failure
//! tears the whole tunnel down, mount races get an End without tearing,
//! and a closed session returns its upstream to the registry (Expiring).
//! A mount whose registry placeholder was removed or re-claimed while it
//! was dispatching never mounts: its session ends and the tunnel severs
//! with the dispatch-failure semantics.

use bytes::{Bytes, BytesMut};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::sync::mpsc;
use tracing::{debug, warn};
use xray_transport::relay::SharedIdleTimer;
use xray_vless::VlessError;
use xray_vless::mux::{MAX_PACKET_DATAGRAM_LEN, MuxTarget};

use crate::error::{LayerError, ProxyError, ProxyResult};
use crate::handler::udp_datagram::{UDP_DATAGRAM_READ_BUF, UdpOutbound};
use crate::handler::xudp_registry::{
    XudpActivate, XudpMount, XudpMountGuard, XudpRegistry, XudpRoute, instant_from_millis,
};

use super::mux_common::{
    FrameCmd, SESSION_QUEUE_CHUNKS, ServerShared, SessionCmd, SessionLease, TunnelContext,
    end_if_owner,
};

/// Open a UDP session for a UDP-target New frame (udp-over-mux-xudp §3.4 第 3 项).
///
/// `global_id` is `None` for an empty ID (or all-zero, "MUST ignore
/// empty Global ID"): the session gets a plain fixed-destination upstream.
/// A non-empty ID mounts onto the XUDP registry — a hit reuses the recorded
/// upstream and evicts the previous mux session with an End; a miss
/// dispatches a new one. Dispatch failures tear down the whole tunnel.
pub(crate) async fn handle_udp_new(
    initial: Option<Bytes>,
    global_id: Option<[u8; 8]>,
    id: u16,
    target: MuxTarget,
    ctx: &TunnelContext,
) -> ProxyResult<()> {
    let destination = target.destination.clone();
    let (tx, rx) = mpsc::channel(SESSION_QUEUE_CHUNKS);
    let Some(registration) = ctx.shared.register_session(id, tx.clone()) else {
        return Ok(());
    };
    if let Some(replaced) = registration.replaced {
        // Duplicate New on a live ID: the previous relay is now
        // `SessionOwnership::Replaced` (see `mux_common`) and is detached
        // silently, same as the TCP path in mux_inbound.rs — the replacement
        // owns the ID.
        let _ = replaced.send(SessionCmd::Detached).await;
    }

    let Some(global_id) = global_id else {
        return match ctx
            .dispatcher
            .open_udp(
                &ctx.inbound_tag,
                &destination,
                Some(ctx.peer_addr),
                false,
                initial.as_deref(),
            )
            .await
        {
            Ok(udp) => {
                tokio::spawn(relay_udp_session(
                    id,
                    initial,
                    rx,
                    registration.lease,
                    destination,
                    udp,
                    ctx.clone(),
                ));
                Ok(())
            }
            Err(e) => Err(sever_dispatch_failed(&ctx.shared, id, &destination, e)),
        };
    };

    ctx.xudp.spawn_sweeper();
    let (mount, previous, reused, retiring) = match ctx.xudp.begin_mount(global_id) {
        XudpMount::New { mount } => (mount, None, None, None),
        XudpMount::Initializing => {
            // A concurrent mount is still dispatching: drop the datagram
            // and end the session.
            debug!(session = id, "XUDP mount raced an initializing entry");
            ctx.shared.unregister_session(id);
            let _ = ctx.frame_tx.send(FrameCmd::End { id, error: false }).await;
            return Ok(());
        }
        XudpMount::Rejected => {
            debug!(
                session = id,
                "XUDP registry at capacity; refusing association"
            );
            ctx.shared.unregister_session(id);
            let _ = ctx.frame_tx.send(FrameCmd::End { id, error: true }).await;
            return Ok(());
        }
        XudpMount::Hit {
            mount,
            route,
            upstream,
            retiring,
        }
        | XudpMount::Revive {
            mount,
            route,
            upstream,
            retiring,
        } => (mount, route, Some(upstream), retiring),
    };
    let guard = XudpMountGuard::claim(Arc::clone(&ctx.xudp), global_id, mount);
    if let Some(old) = previous {
        old.end_if_owner(false).await;
        if let Some(old_tx) = old.uplink() {
            let _ = old_tx.try_send(SessionCmd::Detached);
        }
    }

    if let Some(pump) = retiring {
        let _ = pump.await;
    }

    let mut upstream = reused;
    let udp = loop {
        let retry = upstream.is_some();
        let udp = match upstream.take() {
            Some(udp) => udp,
            None => ctx
                .dispatcher
                .open_udp(
                    &ctx.inbound_tag,
                    &destination,
                    Some(ctx.peer_addr),
                    true,
                    initial.as_deref(),
                )
                .await
                .map_err(|e| sever_dispatch_failed(&ctx.shared, id, &destination, e))?,
        };
        let result = deliver_first_datagram(&udp, &destination, initial.as_ref()).await;
        match classify_uplink(&udp, result) {
            Uplink::WriterLost => {
                guard.remove();
                end_if_owner(ctx, id, &registration.lease, true).await;
                ctx.shared.remove_if_owner(id, &registration.lease);
                return Ok(());
            }
            Uplink::Dropped if retry => {
                warn!(session = id, "XUDP reused upstream failed; re-dispatching")
            }
            _ => break udp,
        }
    };
    let route = ctx.xudp.registered_route(
        id,
        ctx.frame_tx.clone(),
        tx,
        &ctx.shared,
        registration.lease.clone(),
    );
    spawn_mounted_xudp(
        ctx,
        XudpRelay {
            global_id,
            id,
            destination,
            route,
            udp,
            rx,
            lease: registration.lease,
            guard,
        },
    )
    .await
}

/// A `New`-mounted XUDP session whose relay halves still have to be spawned
/// once the registry accepts the mount.
struct XudpRelay {
    global_id: [u8; 8],
    id: u16,
    destination: crate::outbound::Destination,
    route: XudpRoute,
    udp: Arc<UdpOutbound>,
    rx: mpsc::Receiver<SessionCmd>,
    lease: SessionLease,
    guard: XudpMountGuard,
}

/// Activate the mount and spawn the downlink and uplink halves; a rejected
/// activation, whose placeholder was removed or re-claimed while dispatching,
/// severs the tunnel without spawning anything.
async fn spawn_mounted_xudp(ctx: &TunnelContext, relay: XudpRelay) -> ProxyResult<()> {
    let XudpRelay {
        global_id,
        id,
        destination,
        route,
        udp,
        rx,
        lease,
        guard,
    } = relay;
    match guard.activate(Arc::clone(&udp), route.clone()) {
        XudpActivate::Activated => {
            spawn_xudp_downlink(
                &ctx.xudp,
                global_id,
                destination.clone(),
                route.generation(),
            );
            tokio::spawn(relay_xudp_uplink(
                global_id,
                rx,
                lease,
                destination,
                udp,
                ctx.clone(),
                route,
            ));
            Ok(())
        }
        XudpActivate::Rejected => {
            Err(sever_mount_rejected(&ctx.shared, &ctx.frame_tx, id, &destination).await)
        }
    }
}

/// Send the New frame's first datagram into the upstream, dropping it when
/// it falls outside the size watermark (docs/design/udp-over-mux-xudp.md).
async fn deliver_first_datagram(
    udp: &UdpOutbound,
    destination: &crate::outbound::Destination,
    initial: Option<&Bytes>,
) -> ProxyResult<()> {
    let Some(chunk) = initial.filter(|chunk| !chunk.is_empty()) else {
        return Ok(());
    };
    if chunk.len() > MAX_PACKET_DATAGRAM_LEN {
        debug!(
            len = chunk.len(),
            "dropping XUDP first datagram outside the size watermark"
        );
        return Ok(());
    }
    if let UdpOutbound::Dns(end) = udp {
        return end.send_on_mount(chunk).await;
    }
    if !udp.is_destination_multiplexed() {
        return udp.send(chunk).await;
    }
    let addr = super::direct::resolve_dest(destination).await?;
    udp.send_to(chunk, addr).await
}

/// Record a dispatch failure and tear the whole tunnel down.
fn sever_dispatch_failed(
    shared: &Arc<ServerShared>,
    id: u16,
    destination: &crate::outbound::Destination,
    error: ProxyError,
) -> ProxyError {
    warn!(
        session = id,
        destination = %destination,
        "mux UDP upstream dispatch failed: {error:#}"
    );
    shared.sever();
    ProxyError::Connection(format!(
        "mux UDP session upstream dispatch failed: {error:#}"
    ))
}

/// A mount whose activation was rejected — its placeholder was removed or
/// re-claimed by a newer mount while it was dispatching — never mounted: end
/// the session and sever the tunnel with the dispatch-failure semantics.
/// The registry is deliberately not touched; the rejection already decided
/// the entry's fate.
async fn sever_mount_rejected(
    shared: &Arc<ServerShared>,
    frame_tx: &mpsc::Sender<FrameCmd>,
    id: u16,
    destination: &crate::outbound::Destination,
) -> ProxyError {
    shared.unregister_session(id);
    let _ = frame_tx.send(FrameCmd::End { id, error: true }).await;
    let error = ProxyError::Connection(
        "XUDP mount placeholder was removed or claimed by another mount".to_string(),
    );
    sever_dispatch_failed(shared, id, destination, error)
}

/// One plain UDP session (empty Global ID): fixed-destination upstream.
/// Uplink datagrams ride in on Keep/New frames, downlink datagrams go out
/// as Keep frames without a per-packet target (the association's
/// destination is fixed; per-packet targets are logged and ignored).
/// Either side ending — or total silence for `session_idle` — closes the
/// session with an owner-gated End.
async fn relay_udp_session(
    id: u16,
    initial: Option<Bytes>,
    mut rx: mpsc::Receiver<SessionCmd>,
    lease: SessionLease,
    destination: crate::outbound::Destination,
    udp: Arc<UdpOutbound>,
    ctx: TunnelContext,
) {
    let mut cache = ResolveCache::default();
    if let Some(chunk) = initial
        && send_udp_uplink(&udp, &destination, &chunk, &mut cache).await == Uplink::WriterLost
    {
        end_if_owner(&ctx, id, &lease, true).await;
        ctx.shared.remove_if_owner(id, &lease);
        return;
    }

    // Downlink watermark: any datagram larger than 8 KiB is truncated by
    // the socket read (docs/design/udp-over-mux-xudp.md). Pinned to
    // 8 KiB — not MAX_STREAM_CHUNK_LEN, whose 32 KiB value is a
    // stream-frames-only behavior difference and must not change UDP wire
    // behavior.
    let mut buf = BytesMut::with_capacity(UDP_DATAGRAM_READ_BUF);
    // Shared idle deadline: uplink or downlink progress pushes it forward.
    // The arm is armed once; an early fire re-reads the shared stamp and
    // re-arms, so the packet path itself never touches the clock.
    let idle = SharedIdleTimer::new(ctx.session_idle);
    let mut idle_arm = std::pin::pin!(tokio::time::sleep(idle.remaining()));
    let mut batch = Vec::with_capacity(UDP_UPLINK_BATCH);
    let mut chunks = Vec::with_capacity(UDP_UPLINK_BATCH);
    let mut pending = None;
    loop {
        tokio::select! {
            cmd = next_cmd(&mut rx, &mut pending) => {
                idle.touch();
                match cmd {
                    Some(SessionCmd::Data { chunk, target }) => {
                        if let Some(target) = target.filter(|t| *t != destination) {
                            debug!(session = id, target = %target,
                                   "ignoring per-packet target on a fixed-destination UDP session");
                        }
                        let mut batched_bytes = chunk.len();
                        batch.push((chunk, None));
                        drain_uplink_batch(&mut rx, &mut batch, &mut batched_bytes, &mut pending);
                        if send_uplink_batch(
                            &udp, &destination, &mut batch, &mut chunks, &mut cache,
                        ).await == Uplink::WriterLost {
                            end_if_owner(&ctx, id, &lease, true).await;
                            break;
                        }
                    }
                    // Client End: close and reply End while we still own
                    // the ID (same reasoning as the TCP relay).
                    Some(SessionCmd::ClientClosed) => {
                        end_if_owner(&ctx, id, &lease, false).await;
                        break;
                    }
                    // Detached (our ID was handed to a replacement, or —
                    // never in practice today — an XUDP remount): the ID
                    // belongs to the replacement, so exit with no frame.
                    // Tunnel death (`None`, the table was dropped) is also
                    // frameless: the writer is winding down.
                    Some(SessionCmd::Detached) | None => break,
                }
            }
            received = udp.recv_chunk(&mut buf) => {
                idle.touch();
                match received {
                    Ok(chunk) if chunk.is_empty() => continue,
                    Ok(chunk) => {
                        // Gate the downlink on current ownership: between a
                        // duplicate-New replacement registering and this
                        // relay processing its Detached, this arm can still
                        // win the select — the old association's datagrams
                        // must never reach the ID that now belongs to the
                        // replacement.
                        if !ctx.shared.is_registered_owner(id, &lease) {
                            break;
                        }
                        if ctx
                            .frame_tx
                            .send(FrameCmd::Keep { id, chunk, target: None })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(e) => {
                        debug!(session = id, "mux UDP upstream recv failed: {e}");
                        end_if_owner(&ctx, id, &lease, true).await;
                        break;
                    }
                }
            }
            _ = &mut idle_arm => {
                // Only a genuinely expired budget closes the session (an arm
                // may have touched the deadline before the select re-armed).
                if idle.remaining().is_zero() {
                    debug!(session = id, "mux UDP session idle, closing");
                    end_if_owner(&ctx, id, &lease, false).await;
                    break;
                }
                idle_arm.as_mut().reset(idle.deadline_instant());
            }
        }
    }

    ctx.shared.remove_if_owner(id, &lease);
}

/// Uplink datagrams coalesced into one stream write.
const UDP_UPLINK_BATCH: usize = 32;

/// Byte cap for one coalesced uplink write, matching the plain-VLESS relay so
/// the association's retained scratch stays within one bounded chunk.
const UDP_UPLINK_BATCH_BYTES: usize = 64 * 1024;

/// The next session command, preferring one left over from a batch drain.
async fn next_cmd(
    rx: &mut mpsc::Receiver<SessionCmd>,
    pending: &mut Option<SessionCmd>,
) -> Option<SessionCmd> {
    match pending.take() {
        Some(cmd) => Some(cmd),
        None => rx.recv().await,
    }
}

/// Top up `batch` with the payloads already queued behind the one just
/// received.
///
/// Only payloads inside the size watermark are kept: an oversized or empty
/// datagram carries nothing forwardable and is dropped here. A terminal
/// command stops the drain and is handed back through `pending` — it must be
/// untouched by the batch that precedes it, and the channel is FIFO so it
/// arrived after every payload already queued.
fn drain_uplink_batch(
    rx: &mut mpsc::Receiver<SessionCmd>,
    batch: &mut Vec<(Bytes, Option<crate::outbound::Destination>)>,
    batched_bytes: &mut usize,
    pending: &mut Option<SessionCmd>,
) {
    while batch.len() < UDP_UPLINK_BATCH && *batched_bytes < UDP_UPLINK_BATCH_BYTES {
        match rx.try_recv() {
            Ok(SessionCmd::Data { chunk, target }) => {
                if chunk.is_empty() || chunk.len() > MAX_PACKET_DATAGRAM_LEN {
                    debug!(
                        len = chunk.len(),
                        "dropping mux UDP uplink datagram outside the size watermark"
                    );
                } else {
                    *batched_bytes += chunk.len();
                    batch.push((chunk, target));
                }
            }
            Ok(cmd) => {
                *pending = Some(cmd);
                return;
            }
            Err(_) => return,
        }
    }
}

#[derive(PartialEq, Eq)]
enum Uplink {
    Sent,
    Dropped,
    WriterLost,
}

/// Only stream I/O can leave a partially written frame. Never replay it.
fn classify_uplink(udp: &UdpOutbound, result: ProxyResult<()>) -> Uplink {
    let Err(error) = result else {
        return Uplink::Sent;
    };
    debug!("mux UDP uplink send failed: {error}");
    if matches!(udp, UdpOutbound::Vless(_) | UdpOutbound::Xudp(_))
        && matches!(error, ProxyError::Io(_))
    {
        Uplink::WriterLost
    } else {
        Uplink::Dropped
    }
}

/// Send one drained uplink batch.
///
/// A stream-carried upstream takes the whole batch as one framed write, so
/// the per-record cost is paid once per batch instead of once per datagram. A
/// destination-multiplexed upstream needs one resolved address per datagram
/// and keeps its one-syscall-per-datagram path.
async fn send_uplink_batch(
    udp: &UdpOutbound,
    destination: &crate::outbound::Destination,
    batch: &mut Vec<(Bytes, Option<crate::outbound::Destination>)>,
    chunks: &mut Vec<Bytes>,
    cache: &mut ResolveCache,
) -> Uplink {
    if batch.is_empty() {
        return Uplink::Sent;
    }
    if udp.is_destination_multiplexed() {
        for (chunk, target) in batch.drain(..) {
            let dest = target.as_ref().unwrap_or(destination);
            send_udp_uplink(udp, dest, &chunk, cache).await;
        }
        return Uplink::Sent;
    }
    chunks.clear();
    chunks.extend(batch.drain(..).map(|(chunk, _)| chunk));
    classify_uplink(udp, udp.send_batch(chunks).await)
}

/// Send one uplink datagram, enforcing the uplink size watermark
/// (datagrams above 7526 bytes are dropped).
///
/// Only a destination-multiplexed upstream consumes the resolved address.
/// A fixed-destination upstream ignores it, so `cache` is left untouched and
/// no resolution runs: a domain target on such an upstream is dialled once
/// when the association opens, not re-resolved per datagram. A multiplexed
/// upstream resolves the target and remembers the last success, keyed by the
/// destination it came from, so a repeated per-packet target costs no walk
/// through the system resolver; a failed resolve is retried on the next
/// datagram.
async fn send_udp_uplink(
    udp: &UdpOutbound,
    destination: &crate::outbound::Destination,
    chunk: &[u8],
    cache: &mut ResolveCache,
) -> Uplink {
    if chunk.is_empty() || chunk.len() > MAX_PACKET_DATAGRAM_LEN {
        debug!(
            len = chunk.len(),
            "dropping mux UDP uplink datagram outside the size watermark"
        );
        return Uplink::Dropped;
    }
    if !udp.is_destination_multiplexed() {
        return classify_uplink(udp, udp.send(chunk).await);
    }
    let result = match cache.get_or_resolve(destination).await {
        Ok(addr) => udp.send_to(chunk, addr).await,
        Err(error) => Err(error),
    };
    classify_uplink(udp, result)
}

/// One session's last successful host resolution.
///
/// A full-cone upstream sends every datagram to the target named on its
/// frame, and most sessions repeat one target: remembering only the latest
/// `(source, address)` pair keeps the common case to a comparison while
/// bounding the allocation to one `Destination` regardless of how many
/// per-packet targets a session names.
#[derive(Default)]
struct ResolveCache(Option<(crate::outbound::Destination, SocketAddr)>);

impl ResolveCache {
    /// The cached address for `destination`, resolving and remembering it on
    /// a miss. A failed resolve keeps the previous entry: it may still serve
    /// a different target.
    async fn get_or_resolve(
        &mut self,
        destination: &crate::outbound::Destination,
    ) -> ProxyResult<SocketAddr> {
        if let Some((cached, addr)) = &self.0
            && cached == destination
        {
            return Ok(*addr);
        }
        let addr = super::direct::resolve_dest(destination).await?;
        self.0 = Some((destination.clone(), addr));
        Ok(addr)
    }
}

/// Uplink half of an XUDP session: feeds Keep/New payloads into the
/// upstream with per-packet targets, enforces the session idle deadline
/// (shared with the downlink pump through the route's activity stamp) and
/// returns the upstream to the registry on close (Expiring,
/// docs/design/udp-over-mux-xudp.md). The mount already attempted delivery
/// of the New frame's first datagram.
async fn relay_xudp_uplink(
    global_id: [u8; 8],
    mut rx: mpsc::Receiver<SessionCmd>,
    lease: SessionLease,
    destination: crate::outbound::Destination,
    udp: Arc<UdpOutbound>,
    ctx: TunnelContext,
    route: XudpRoute,
) {
    let mut cache = ResolveCache::default();
    let xudp_deadline = |route: &XudpRoute| {
        instant_from_millis(route.last_active.load(Ordering::Relaxed)) + ctx.session_idle
    };
    // The downlink pump advances the shared stamp without waking this relay,
    // so an early fire re-reads the stamp and re-arms instead of closing.
    let mut idle_arm = std::pin::pin!(tokio::time::sleep_until(xudp_deadline(&route)));
    let mut batch = Vec::with_capacity(UDP_UPLINK_BATCH);
    let mut chunks = Vec::with_capacity(UDP_UPLINK_BATCH);
    let mut pending = None;
    loop {
        if !route.mounted() {
            break;
        }
        tokio::select! {
            cmd = next_cmd(&mut rx, &mut pending) => {
                route.touch();
                match cmd {
                    Some(SessionCmd::Data { chunk, target }) => {
                        let mut batched_bytes = chunk.len();
                        batch.push((chunk, target));
                        drain_uplink_batch(&mut rx, &mut batch, &mut batched_bytes, &mut pending);
                        if send_uplink_batch(
                            &udp, &destination, &mut batch, &mut chunks, &mut cache,
                        ).await == Uplink::WriterLost {
                            if ctx.xudp.discard_if_owner(global_id, route.generation()) {
                                end_if_owner(&ctx, route.session_id, &lease, true).await;
                            }
                            break;
                        }
                    }
                    // Client End: release the upstream back to the registry
                    // (Expiring) and reply End while owner.
                    Some(SessionCmd::ClientClosed) => {
                        let owner_detached = ctx.xudp.detach_if_owner(
                            global_id,
                            route.generation(),
                            tokio::time::Instant::now(),
                        );
                        if owner_detached {
                            end_if_owner(&ctx, route.session_id, &lease, false).await;
                        }
                        break;
                    }
                    Some(SessionCmd::Detached) | None => {
                        ctx.xudp.detach_if_owner(
                            global_id,
                            route.generation(),
                            tokio::time::Instant::now(),
                        );
                        break;
                    }
                }
            }
            _ = &mut idle_arm => {
                // A downlink pump can refresh `last_active` without waking
                // this relay. Re-read the shared stamp before treating the
                // original sleep deadline as an idle timeout.
                let current_deadline = xudp_deadline(&route);
                if tokio::time::Instant::now() >= current_deadline {
                    debug!(session = route.session_id, "XUDP session idle, closing");
                    let owner_detached = ctx.xudp.detach_if_owner(
                        global_id,
                        route.generation(),
                        tokio::time::Instant::now(),
                    );
                    if owner_detached {
                        end_if_owner(&ctx, route.session_id, &lease, false).await;
                    }
                    break;
                }
                idle_arm.as_mut().reset(current_deadline);
            }
        }
    }

    ctx.shared.remove_if_owner(route.session_id, &lease);
}

/// Spawn the downlink pump for `global_id` and hand its handle to the
/// registry, which keeps at most one pump per Global ID and stops the evicted
/// session's pump when a re-mount replaces it.
fn spawn_xudp_downlink(
    registry: &Arc<XudpRegistry>,
    global_id: [u8; 8],
    session_destination: crate::outbound::Destination,
    generation: u64,
) {
    registry.replace_downlink(global_id, generation, |udp, route| {
        tokio::spawn(relay_xudp_downlink(
            Arc::downgrade(registry),
            global_id,
            session_destination,
            udp,
            route,
        ))
    });
}

/// Whether a downlink read error means the upstream association itself is gone,
/// as opposed to one datagram being unusable.
///
/// Stream-backed upstreams (`Vless`, `Xudp`) cannot resynchronise: their flows
/// report an I/O failure as `UnexpectedEof`, and a frame the parser rejects
/// stays in the framing buffer, so the next read fails the same way. The one
/// per-datagram failure they produce is an over-buffer datagram, whose frame
/// was already consumed. Datagram-backed upstreams (`FreedomUnconnected`,
/// `Dns`) report per-destination and per-query failures, so only a closed
/// association is terminal for them.
fn link_is_gone(upstream: &UdpOutbound, error: &ProxyError) -> bool {
    if matches!(
        error,
        ProxyError::Layer(LayerError::Vless(VlessError::DatagramTooLarge(_)))
    ) {
        return false;
    }
    match upstream {
        UdpOutbound::Vless(_) | UdpOutbound::Xudp(_) => true,
        _ => matches!(error, ProxyError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof),
    }
}

/// Downlink half of an XUDP entry: drains the upstream socket and forwards
/// every datagram to the currently mounted session as a Keep frame carrying
/// the source as its per-packet target (full-cone return path). Without a
/// mounted session (Expiring) datagrams are drained and dropped.
///
/// The registry owns this task ([`XudpRegistry::replace_downlink`]): a
/// re-mount replaces it and removing the entry aborts it. Its upstream
/// and route are bound before spawning, even if its first poll is delayed.
async fn relay_xudp_downlink(
    registry: std::sync::Weak<XudpRegistry>,
    global_id: [u8; 8],
    session_destination: crate::outbound::Destination,
    udp: Arc<UdpOutbound>,
    route: XudpRoute,
) {
    let mut buf = BytesMut::with_capacity(UDP_DATAGRAM_READ_BUF);
    loop {
        // The source address must accompany the datagram for the per-packet
        // target, so this read keeps the address-returning call; the
        // payload still reaches the writer without a second copy.
        match udp.recv_chunk_from(&mut buf).await {
            Ok((chunk, _)) if chunk.is_empty() => continue,
            Ok((chunk, from)) => {
                if !route.is_active() {
                    // The entry is Expiring: keep draining the upstream in
                    // the reuse window, but no session may receive.
                    continue;
                }
                route.touch();
                // Full-cone return: the datagram's source is the
                // per-packet target; fixed ends report none and the
                // session destination substitutes (docs/design/udp-over-mux-xudp.md).
                let target = from
                    .map(crate::outbound::Destination::from_socket_addr)
                    .unwrap_or_else(|| session_destination.clone());
                if let Ok(permit) = route.frame_tx.reserve().await {
                    if route.is_active() {
                        permit.send(FrameCmd::Keep {
                            id: route.session_id,
                            chunk,
                            target: Some(target),
                        });
                    }
                } else {
                    // The mounted session's tunnel died: detach so the
                    // upstream goes Expiring and stays reusable.
                    let Some(xudp) = registry.upgrade() else {
                        return;
                    };
                    xudp.detach_if_owner(
                        global_id,
                        route.generation(),
                        tokio::time::Instant::now(),
                    );
                }
            }
            Err(e) => {
                if link_is_gone(&udp, &e) {
                    // The upstream cannot produce another datagram: end the
                    // mounted session with an error (a plain UDP session
                    // reports a failed read the same way) and release the
                    // upstream, which is then swept or replaced like any
                    // detached entry.
                    debug!("XUDP upstream link closed: {e}");
                    drop(udp);
                    let owner_detached = registry.upgrade().is_some_and(|xudp| {
                        xudp.finish_downlink(
                            global_id,
                            route.generation(),
                            tokio::time::Instant::now(),
                        )
                    });
                    if owner_detached {
                        route.end_if_owner(true).await;
                    }
                    return;
                }
                // A per-datagram failure (an over-buffer datagram, a DNS `Fail`
                // answer, a socket error for one destination): keep draining
                // while the entry still exists.
                debug!("mux XUDP downlink read failed: {e}");
                let Some((current, owner)) = registry.upgrade().and_then(|r| r.snapshot(global_id))
                else {
                    return;
                };
                if !Arc::ptr_eq(&current, &udp)
                    || owner.is_some_and(|r| r.generation() != route.generation())
                {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::AsyncWriteExt;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;
    use xray_vless::mux::{Frame, FrameMetadata, SessionOptions, SessionStatus, TargetNetwork};

    use super::*;
    use crate::handler::mux_inbound::test_support::*;
    use crate::handler::timeouts::CONN_IDLE;
    use crate::handler::udp_datagram::UdpVlessFlow;
    use crate::handler::xudp_registry::XUDP_EXPIRE;
    use crate::outbound::Destination;

    fn udp_target_of(addr: std::net::SocketAddr) -> MuxTarget {
        MuxTarget {
            network: TargetNetwork::Udp,
            destination: Destination::from_socket_addr(addr),
        }
    }

    fn udp_context() -> (TunnelContext, mpsc::Receiver<FrameCmd>) {
        let (frame_tx, frames) = mpsc::channel(8);
        let ctx = TunnelContext {
            dispatcher: test_dispatcher(),
            inbound_tag: "in".into(),
            peer_addr: peer(),
            frame_tx,
            shared: Arc::new(ServerShared::new()),
            session_idle: CONN_IDLE,
            allowed_network: None,
            xudp: Arc::new(XudpRegistry::new()),
            sniffing: crate::sniff::Sniffing::disabled(),
        };
        (ctx, frames)
    }

    fn assert_failed_session(ctx: &TunnelContext, frames: &mut mpsc::Receiver<FrameCmd>) {
        assert!(matches!(
            frames.try_recv(),
            Ok(FrameCmd::End { id: 1, error: true })
        ));
        assert!(frames.try_recv().is_err());
        assert_eq!(ctx.shared.active_sessions(), 0);
        assert!(!ctx.shared.is_dead());
    }

    #[tokio::test(start_paused = true)]
    async fn plain_udp_failed_first_stream_write_ends_only_its_session() {
        let (ctx, mut frames) = udp_context();
        let (tx, rx) = mpsc::channel(1);
        let lease = ctx.shared.register_session(1, tx).unwrap().lease;
        let (writer, peer_writer) = tokio::io::duplex(1);
        drop(peer_writer);
        let (reader, _peer_reader) = tokio::io::duplex(1);
        let udp = Arc::new(UdpOutbound::Vless(UdpVlessFlow::new(
            Box::new(writer),
            Box::new(reader),
        )));
        timeout(
            Duration::from_secs(1),
            relay_udp_session(
                1,
                Some("ping".into()),
                rx,
                lease,
                Destination::from_socket_addr(peer()),
                udp,
                ctx.clone(),
            ),
        )
        .await
        .unwrap();
        assert_failed_session(&ctx, &mut frames);
    }

    #[tokio::test(start_paused = true)]
    async fn xudp_partial_stream_write_is_never_replayed_or_returned_for_reuse() {
        use tokio::io::AsyncReadExt;
        for first in [true, false] {
            let (ctx, mut frames) = udp_context();
            let gid = [3; 8];
            let XudpMount::New { mount } = ctx.xudp.begin_mount(gid) else {
                panic!()
            };
            let (tx, rx) = mpsc::channel(2);
            let route = ctx.xudp.route(1, ctx.frame_tx.clone(), tx.clone());
            let destination = Destination::from_socket_addr(peer());
            let (writer, mut remote) = tokio::io::duplex(1);
            let (reader, _reader_peer) = tokio::io::duplex(1);
            let udp = Arc::new(UdpOutbound::Xudp(crate::handler::xudp::XudpFlow::new(
                Box::new(writer),
                Box::new(reader),
                destination.clone(),
                gid,
            )));
            assert!(matches!(
                ctx.xudp.activate(gid, mount, udp.clone(), route.clone()),
                XudpActivate::Activated
            ));
            let send = async {
                if first {
                    assert!(ctx.xudp.detach_if_owner(
                        gid,
                        route.generation(),
                        tokio::time::Instant::now()
                    ));
                    handle_udp_new(
                        Some("ping".into()),
                        Some(gid),
                        1,
                        udp_target_of(peer()),
                        &ctx,
                    )
                    .await
                    .unwrap();
                } else {
                    let lease = ctx.shared.register_session(1, tx.clone()).unwrap().lease;
                    for chunk in ["ping", "pong"] {
                        tx.try_send(SessionCmd::Data {
                            chunk: chunk.into(),
                            target: None,
                        })
                        .unwrap();
                    }
                    relay_xudp_uplink(gid, rx, lease, destination, udp, ctx.clone(), route).await;
                }
            };
            let fail_after_prefix = async move {
                remote.read_u8().await.unwrap();
                drop(remote);
            };
            timeout(Duration::from_secs(1), async {
                tokio::join!(send, fail_after_prefix);
            })
            .await
            .unwrap();
            assert_failed_session(&ctx, &mut frames);
            assert!(ctx.xudp.is_empty());
            assert_eq!(ctx.xudp.downlink_count(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn remount_waits_for_the_parked_reader_before_writing_the_first_datagram() {
        use tokio::io::AsyncReadExt;

        for revive in [false, true] {
            let (ctx, mut frames) = udp_context();
            let gid = [4; 8];
            let XudpMount::New { mount } = ctx.xudp.begin_mount(gid) else {
                panic!()
            };
            let (local, mut remote) = tokio::io::duplex(64);
            let (reader, writer) = tokio::io::split(local);
            let udp = Arc::new(UdpOutbound::Vless(UdpVlessFlow::new(
                Box::new(writer),
                Box::new(reader),
            )));
            let (tx, _rx) = mpsc::channel(1);
            let route = ctx.xudp.route(1, ctx.frame_tx.clone(), tx);
            let generation = route.generation();
            assert!(matches!(
                ctx.xudp.activate(gid, mount, udp, route),
                XudpActivate::Activated
            ));
            spawn_xudp_downlink(
                &ctx.xudp,
                gid,
                Destination::from_socket_addr(peer()),
                generation,
            );
            remote.write_all(b"\0\x01a").await.unwrap();
            assert!(matches!(
                timeout(Duration::from_secs(1), frames.recv())
                    .await
                    .unwrap(),
                Some(FrameCmd::Keep { id: 1, .. })
            ));
            if revive {
                assert!(
                    ctx.xudp
                        .detach_if_owner(gid, generation, tokio::time::Instant::now())
                );
            }

            let mut mounting = std::pin::pin!(handle_udp_new(
                Some("ping".into()),
                Some(gid),
                2,
                udp_target_of(peer()),
                &ctx,
            ));
            tokio::select! {
                biased;
                result = &mut mounting => panic!("mount did not join the old reader: {result:?}"),
                () = std::future::ready(()) => {}
            }
            assert_eq!(ctx.xudp.downlink_count(), 0);
            assert!(matches!(ctx.xudp.begin_mount(gid), XudpMount::Initializing));
            tokio::select! {
                biased;
                result = remote.read_u8() => panic!("first write raced the parked reader: {result:?}"),
                () = std::future::ready(()) => {}
            }
            timeout(Duration::from_secs(1), mounting)
                .await
                .unwrap()
                .unwrap();
            if !revive {
                assert!(matches!(
                    frames.try_recv(),
                    Ok(FrameCmd::End {
                        id: 1,
                        error: false
                    })
                ));
            }
            let mut wire = [0; 6];
            timeout(Duration::from_secs(1), remote.read_exact(&mut wire))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&wire, b"\0\x04ping");
            remote.write_all(b"\0\x04pong").await.unwrap();
            assert!(
                matches!(timeout(Duration::from_secs(1), frames.recv()).await.unwrap(),
                Some(FrameCmd::Keep { id: 2, chunk, .. }) if &chunk[..] == b"pong")
            );
            ctx.shared.kill();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn consecutive_dns_mounts_submit_the_first_query_even_with_a_full_answer_queue() {
        let (ctx, mut frames) = udp_context();
        let gid = [7; 8];
        let target = udp_target_of(peer());
        let (end, query) =
            crate::handler::dns_outbound::tests::full_answer_queue(target.destination.clone())
                .await;
        let XudpMount::New { mount } = ctx.xudp.begin_mount(gid) else {
            panic!()
        };
        let (tx, _rx) = mpsc::channel(1);
        let route = ctx.xudp.route(1, ctx.frame_tx.clone(), tx);
        let generation = route.generation();
        assert_eq!(
            ctx.xudp
                .activate(gid, mount, Arc::new(UdpOutbound::Dns(end)), route),
            XudpActivate::Activated
        );
        assert!(
            ctx.xudp
                .detach_if_owner(gid, generation, tokio::time::Instant::now())
        );
        timeout(Duration::from_secs(1), async {
            handle_udp_new(Some(query), Some(gid), 2, target.clone(), &ctx)
                .await
                .unwrap();
            handle_udp_new(None, Some(gid), 3, target, &ctx)
                .await
                .unwrap();
            assert!(matches!(
                frames.recv().await,
                Some(FrameCmd::End {
                    id: 2,
                    error: false
                })
            ));
            loop {
                let Some(FrameCmd::Keep { id: 3, chunk, .. }) = frames.recv().await else {
                    panic!()
                };
                if chunk.starts_with(&2u16.to_be_bytes()) {
                    break;
                }
            }
        })
        .await
        .unwrap();
        ctx.shared.kill();
    }

    #[tokio::test]
    async fn duplicate_new_on_the_same_tunnel_and_global_id_never_ends_the_replacement() {
        let (ctx, mut frames) = udp_context();
        let gid = [8; 8];
        let echo = spawn_udp_echo(None).await;
        for payload in ["first", "second"] {
            handle_udp_new(
                Some(payload.into()),
                Some(gid),
                1,
                udp_target_of(echo.addr),
                &ctx,
            )
            .await
            .unwrap();
            let frame = timeout(Duration::from_secs(2), frames.recv())
                .await
                .unwrap();
            assert!(matches!(frame, Some(FrameCmd::Keep {id: 1, chunk, ..}) if chunk == payload));
        }
        ctx.shared.kill();
    }

    #[tokio::test(start_paused = true)]
    async fn reviving_after_eof_does_not_cancel_another_tunnels_parked_error_end() {
        let (mut ctx, _) = udp_context();
        let (writer, mut frames) = mpsc::channel(1);
        ctx.frame_tx = writer.clone();
        let held = writer.reserve().await.unwrap();
        let gid = [9; 8];
        let XudpMount::New { mount } = ctx.xudp.begin_mount(gid) else {
            panic!()
        };
        let (io, remote) = tokio::io::duplex(64);
        drop(remote);
        let (reader, writer) = tokio::io::split(io);
        let udp = Arc::new(UdpOutbound::Vless(UdpVlessFlow::new(
            Box::new(writer),
            Box::new(reader),
        )));
        let (tx, _rx) = mpsc::channel(1);
        let lease = ctx.shared.register_session(1, tx.clone()).unwrap().lease;
        let route = ctx
            .xudp
            .registered_route(1, ctx.frame_tx.clone(), tx, &ctx.shared, lease);
        let generation = route.generation();
        assert_eq!(
            ctx.xudp.activate(gid, mount, udp, route),
            XudpActivate::Activated
        );
        spawn_xudp_downlink(
            &ctx.xudp,
            gid,
            Destination::from_socket_addr(peer()),
            generation,
        );
        let (mut next, _new_frames) = udp_context();
        next.xudp = ctx.xudp.clone();
        timeout(Duration::from_secs(1), async {
            while ctx.xudp.snapshot(gid).unwrap().1.is_some() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            handle_udp_new(None, Some(gid), 1, udp_target_of(peer()), &next)
                .await
                .unwrap();
            drop(held);
            assert!(matches!(
                frames.recv().await,
                Some(FrameCmd::End { id: 1, error: true })
            ));
        })
        .await
        .unwrap();
        ctx.shared.kill();
        next.shared.kill();
    }

    #[tokio::test(start_paused = true)]
    async fn parked_keep_and_end_recheck_the_session_lease_after_writer_backpressure() {
        let (mut ctx, _) = udp_context();
        let (writer, mut frames) = mpsc::channel(1);
        ctx.frame_tx = writer.clone();
        let held = writer.reserve().await.unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let old = ctx.shared.register_session(1, tx.clone()).unwrap();
        let route = ctx
            .xudp
            .registered_route(1, writer.clone(), tx, &ctx.shared, old.lease);
        let (io, mut peer_io) = tokio::io::duplex(32);
        let (reader, writer) = tokio::io::split(io);
        let udp = Arc::new(UdpOutbound::Vless(UdpVlessFlow::new(
            Box::new(writer),
            Box::new(reader),
        )));
        peer_io.write_all(b"\0\x03old").await.unwrap();
        let mut pump = std::pin::pin!(relay_xudp_downlink(
            Arc::downgrade(&ctx.xudp),
            [1; 8],
            Destination::from_socket_addr(peer()),
            udp,
            route.clone(),
        ));
        let mut end = std::pin::pin!(route.end_if_owner(false));
        tokio::select! {
            biased;
            () = &mut pump => panic!("pump stopped"),
            () = &mut end => panic!("writer not blocked"),
            () = std::future::ready(()) => {}
        }
        let (tx, _replacement) = mpsc::channel(1);
        ctx.shared.register_session(1, tx).unwrap();
        drop(held);
        tokio::select! {
            biased;
            () = &mut pump => panic!("pump stopped"),
            () = &mut end => {}
            _ = tokio::time::sleep(Duration::from_secs(1)) => panic!("writer still blocked"),
        }
        assert!(frames.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn duplicate_session_id_detaches_only_the_previous_global_id() {
        let (ctx, mut frames) = udp_context();
        let (tx, rx) = mpsc::channel(1);
        let old = ctx.shared.register_session(1, tx.clone()).unwrap();
        let gid = [1; 8];
        let XudpMount::New { mount } = ctx.xudp.begin_mount(gid) else {
            panic!()
        };
        let route = ctx.xudp.route(1, ctx.frame_tx.clone(), tx);
        let udp = Arc::new(UdpOutbound::Blackhole);
        assert!(matches!(
            ctx.xudp.activate(gid, mount, udp.clone(), route.clone()),
            XudpActivate::Activated
        ));
        let (tx, _rx) = mpsc::channel(1);
        let new = ctx.shared.register_session(1, tx.clone()).unwrap();
        let other = [2; 8];
        let XudpMount::New { mount } = ctx.xudp.begin_mount(other) else {
            panic!()
        };
        let replacement = ctx.xudp.route(1, ctx.frame_tx.clone(), tx);
        assert!(matches!(
            ctx.xudp
                .activate(other, mount, Arc::new(UdpOutbound::Blackhole), replacement),
            XudpActivate::Activated
        ));
        new.replaced
            .unwrap()
            .send(SessionCmd::Detached)
            .await
            .unwrap();
        relay_xudp_uplink(
            gid,
            rx,
            old.lease,
            Destination::from_socket_addr(peer()),
            udp,
            ctx.clone(),
            route,
        )
        .await;
        assert!(frames.try_recv().is_err());
        assert!(ctx.shared.is_registered_owner(1, &new.lease));
        assert!(matches!(ctx.xudp.snapshot(gid), Some((_, None))));
        assert_eq!(ctx.xudp.sweep(tokio::time::Instant::now() + XUDP_EXPIRE), 1);
        assert!(matches!(ctx.xudp.snapshot(other), Some((_, Some(_)))));
    }

    #[tokio::test(start_paused = true)]
    async fn xudp_downlink_activity_resets_idle_deadline() {
        let gid = [6u8; 8];
        let idle = Duration::from_secs(10);
        let registry = Arc::new(XudpRegistry::new());
        let shared = Arc::new(crate::handler::mux_common::ServerShared::new());
        let (frame_tx, mut frame_rx) = mpsc::channel(8);
        let (session_tx, session_rx) = mpsc::channel(8);
        let registration = shared
            .register_session(1, session_tx.clone())
            .expect("alive tunnel");
        let ctx = TunnelContext {
            dispatcher: test_dispatcher(),
            inbound_tag: "in".into(),
            peer_addr: peer(),
            frame_tx: frame_tx.clone(),
            shared,
            session_idle: idle,
            allowed_network: None,
            xudp: Arc::clone(&registry),
            sniffing: crate::sniff::Sniffing::disabled(),
        };

        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        let route = registry.route(1, frame_tx, session_tx.clone());
        assert!(matches!(
            registry.activate(gid, mount, Arc::new(UdpOutbound::Blackhole), route.clone(),),
            XudpActivate::Activated
        ));

        let relay = tokio::spawn(relay_xudp_uplink(
            gid,
            session_rx,
            registration.lease,
            Destination::from_socket_addr("127.0.0.1:1".parse().unwrap()),
            Arc::new(UdpOutbound::Blackhole),
            ctx,
            route.clone(),
        ));
        tokio::task::yield_now().await;

        // The uplink relay is waiting on the original ten-second deadline.
        tokio::time::advance(idle - Duration::from_secs(1)).await;
        route.touch(); // Same stamp updated by the downlink pump.
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;

        let (_, active_route) = registry.snapshot(gid).expect("entry remains registered");
        assert!(
            active_route.is_some(),
            "downlink activity must extend the XUDP session's idle deadline"
        );
        assert!(frame_rx.try_recv().is_err(), "no premature End frame");

        session_tx.send(SessionCmd::Detached).await.unwrap();
        relay.await.unwrap();
    }

    /// A UDP New whose dispatch fails (VLESS outbound to a closed port:
    /// establishing the outbound connection is refused) severs the whole
    /// tunnel — same as the TCP dispatch failure path.
    #[tokio::test]
    async fn test_udp_dispatch_failure_severs_whole_tunnel() {
        // An unspecified port refuses the dial on every platform. A freshly
        // released port is not dependable: Windows may keep accepting the SYN
        // until the closed socket's RST propagates, turning this into a
        // timing race.
        let dead_port = 0;

        let outbounds = vec![serde_json::from_value::<crate::config::OutboundConfig>(
            serde_json::json!({
                "protocol": "vless",
                "tag": "dead",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1",
                        "port": dead_port,
                        "users": [{"id": "12345678-1234-1234-1234-123456789abc", "encryption": "none"}]
                    }]
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }),
        )
        .unwrap()];
        let dispatcher =
            Arc::new(crate::dispatcher::Dispatcher::build(None, &[], &outbounds).unwrap());
        let (mut client, handle) = spawn_server(dispatcher, Bytes::new());

        client
            .write_frame(&Frame::metadata_only(FrameMetadata::new_session(
                1,
                udp_target_of("127.0.0.1:5353".parse().unwrap()),
            )))
            .await;

        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("tunnel must end after UDP dispatch failure")
            .unwrap();
        assert!(
            result.is_err(),
            "serve must fail after UDP dispatch failure"
        );

        let frame = client.read_frame().await;
        assert!(frame.is_none(), "tunnel must be closed for the client");
    }

    /// Recorded datagrams: (source, payload) in arrival order.
    type DatagramLog = Arc<std::sync::Mutex<Vec<(std::net::SocketAddr, Vec<u8>)>>>;

    /// UDP echo upstream recording every datagram with its source. With
    /// `fixed_reply`, every datagram is answered with that payload instead
    /// of the echo (downlink truncation test). `wait_ready` resolves once
    /// the echo task has spawned and is about to enter its recv loop, so
    /// tests await a positive readiness condition instead of relying on
    /// kernel buffering of early datagrams.
    struct UdpEcho {
        addr: std::net::SocketAddr,
        received: DatagramLog,
        ready: Arc<tokio::sync::Notify>,
    }

    impl UdpEcho {
        /// Wait until the echo task is running and about to recv.
        async fn wait_ready(&self) {
            self.ready.notified().await;
        }
    }

    async fn spawn_udp_echo(fixed_reply: Option<Vec<u8>>) -> UdpEcho {
        spawn_udp_echo_on("127.0.0.1:0", fixed_reply).await
    }

    /// Echo on an explicit bind address (the family-mismatch re-dispatch
    /// test binds the IPv6 loopback).
    async fn spawn_udp_echo_on(bind: &str, fixed_reply: Option<Vec<u8>>) -> UdpEcho {
        let socket = UdpSocket::bind(bind).await.unwrap();
        let addr = socket.local_addr().unwrap();
        let received = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&received);
        let ready = Arc::new(tokio::sync::Notify::new());
        let ready_tx = Arc::clone(&ready);
        tokio::spawn(async move {
            ready_tx.notify_one();
            let mut buf = vec![0u8; 65536];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                log.lock().unwrap().push((from, buf[..n].to_vec()));
                let reply = fixed_reply.as_deref().unwrap_or(&buf[..n]);
                let _ = socket.send_to(reply, from).await;
            }
        });
        UdpEcho {
            addr,
            received,
            ready,
        }
    }

    /// Wait until the echo has received exactly `count` datagrams.
    async fn wait_for_datagrams(echo: &UdpEcho, count: usize) {
        // Generous under full-suite load: tests run in starved single-thread
        // runtimes where wall-clock deadlines lapse for scheduling reasons,
        // not because the loopback datagram was lost.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if echo.received.lock().unwrap().len() >= count {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "echo never received {count} datagrams"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A plain UDP session (empty Global ID) loops datagrams through a
    /// fixed-destination upstream; downlink Keep frames carry no target.
    #[tokio::test]
    async fn plain_udp_session_loops_back() {
        let echo = spawn_udp_echo(None).await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::data(
                FrameMetadata::new_session(1, udp_target_of(echo.addr)),
                Bytes::from_static(b"ping"),
            ))
            .await;

        let frame = timeout(Duration::from_secs(2), client.read_frame())
            .await
            .expect("echo frame")
            .expect("tunnel closed early");
        assert_eq!(frame.metadata.session_id, 1);
        assert_eq!(frame.metadata.status, SessionStatus::Keep);
        assert_eq!(frame.payload.as_deref(), Some(b"ping".as_slice()));
        assert!(frame.metadata.target.is_none());

        client.write_frame(&Frame::end(1, false)).await;
        let frame = timeout(Duration::from_secs(2), client.read_frame())
            .await
            .expect("End reply")
            .expect("tunnel closed early");
        assert_eq!(frame.metadata.status, SessionStatus::End);
        assert!(!frame.metadata.options.contains(SessionOptions::ERROR));

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// An all-zero Global ID is a plain session, not an XUDP mount.
    #[tokio::test]
    async fn all_zero_global_id_is_a_plain_session() {
        let echo = spawn_udp_echo(None).await;
        let registry = Arc::new(XudpRegistry::new());
        let (mut client, handle) = spawn_server_full(
            test_dispatcher(),
            Bytes::new(),
            Duration::from_secs(60),
            CONN_IDLE,
            None,
            Arc::clone(&registry),
        );

        let mut meta = FrameMetadata::new_session(1, udp_target_of(echo.addr));
        meta.global_id = Some([0u8; 8]);
        client
            .write_frame(&Frame::data(meta, Bytes::from_static(b"ping")))
            .await;

        let frame = timeout(Duration::from_secs(2), client.read_frame())
            .await
            .expect("echo frame")
            .expect("tunnel closed early");
        assert_eq!(frame.payload.as_deref(), Some(b"ping".as_slice()));
        // Nothing was mounted on the registry.
        assert!(registry.is_empty());

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// Re-mounting a Global ID reuses the recorded upstream, evicts the old
    /// session with an End and still delivers the new session's first
    /// datagram. The shared server-side port proves the upstream was
    /// reused instead of re-dispatched.
    #[tokio::test]
    async fn xudp_global_id_reuse_remounts_and_ends_old_session() {
        let echo = spawn_udp_echo(None).await;
        let registry = Arc::new(XudpRegistry::new());
        let (mut a, a_handle) = spawn_server_full(
            test_dispatcher(),
            Bytes::new(),
            Duration::from_secs(60),
            CONN_IDLE,
            None,
            Arc::clone(&registry),
        );
        let (mut b, b_handle) = spawn_server_full(
            test_dispatcher(),
            Bytes::new(),
            Duration::from_secs(60),
            CONN_IDLE,
            None,
            Arc::clone(&registry),
        );

        // Tunnel A mounts the association.
        let mut meta_a = FrameMetadata::new_session(1, udp_target_of(echo.addr));
        meta_a.global_id = Some([7u8; 8]);
        a.write_frame(&Frame::data(meta_a, Bytes::from_static(b"ping")))
            .await;
        let frame = timeout(Duration::from_secs(2), a.read_frame())
            .await
            .expect("echo for A")
            .expect("tunnel closed early");
        assert_eq!(frame.payload.as_deref(), Some(b"ping".as_slice()));
        assert_eq!(
            registry.downlink_count(),
            1,
            "an Active entry owns exactly one downlink pump"
        );

        // Tunnel B remounts the same Global ID.
        let mut meta_b = FrameMetadata::new_session(2, udp_target_of(echo.addr));
        meta_b.global_id = Some([7u8; 8]);
        b.write_frame(&Frame::data(meta_b, Bytes::from_static(b"ping2")))
            .await;

        // The old session is evicted with a clean End before the mount.
        let frame = timeout(Duration::from_secs(2), a.read_frame())
            .await
            .expect("eviction End for A")
            .expect("tunnel closed early");
        assert_eq!(frame.metadata.session_id, 1);
        assert_eq!(frame.metadata.status, SessionStatus::End);
        assert!(!frame.metadata.options.contains(SessionOptions::ERROR));

        // B's first datagram reached the reused upstream and the echo came
        // back through B's route.
        let frame = timeout(Duration::from_secs(2), b.read_frame())
            .await
            .expect("echo for B")
            .expect("tunnel closed early");
        assert_eq!(frame.metadata.session_id, 2);
        assert_eq!(frame.payload.as_deref(), Some(b"ping2".as_slice()));
        // Full-cone return: the downlink Keep carries the datagram source.
        assert!(frame.metadata.target.is_some());
        assert_eq!(
            registry.downlink_count(),
            1,
            "a remount must replace the evicted session's pump, not add one"
        );

        wait_for_datagrams(&echo, 2).await;
        {
            let log = echo.received.lock().unwrap();
            assert_eq!(log[1].1, b"ping2");
            // Same source port on both uplinks: one shared upstream socket.
            assert_eq!(log[0].0, log[1].0, "XUDP reuse must not re-dispatch");
        }

        a.io.shutdown().await.unwrap();
        b.io.shutdown().await.unwrap();
        a_handle.await.unwrap().unwrap();
        b_handle.await.unwrap().unwrap();
    }

    /// A Hit mount whose first delivery into the reused upstream fails must
    /// keep the session alive: the entry keeps this mount's Initializing
    /// placeholder across the re-dial (a concurrent New is refused as
    /// usual), the re-dialed upstream activates under the same token, and
    /// both relays serve the session. The
    /// failure is deterministic: the pre-seeded upstream is an IPv4 socket
    /// while the New frame targets the IPv6 loopback, so the kernel rejects
    /// the first send_to.
    #[tokio::test]
    async fn xudp_hit_redispatch_keeps_session_alive_after_failed_first_delivery() {
        let echo = spawn_udp_echo_on("[::1]:0", None).await;
        // The echo task is spawned but may not be scheduled yet: wait for it
        // to reach its recv loop before driving the mount.
        echo.wait_ready().await;
        let registry = Arc::new(XudpRegistry::new());

        // Pre-seed: the Global ID is Active with an IPv4 upstream (its
        // send_to to an IPv6 target is refused by the kernel).
        let ipv4_upstream = Arc::new(UdpOutbound::FreedomUnconnected(Arc::new(
            UdpSocket::bind("127.0.0.1:0").await.unwrap().into(),
        )));
        let XudpMount::New { mount } = registry.begin_mount([11u8; 8]) else {
            panic!("first mount is a miss");
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(90, frame_tx, uplink);
        assert!(matches!(
            registry.activate([11u8; 8], mount, ipv4_upstream, route),
            XudpActivate::Activated
        ));

        let (mut client, handle) = spawn_server_full(
            test_dispatcher(),
            Bytes::new(),
            Duration::from_secs(60),
            CONN_IDLE,
            None,
            Arc::clone(&registry),
        );

        // The New frame's first delivery fails; the mount re-dispatches and
        // must complete instead of severing the tunnel.
        let mut meta = FrameMetadata::new_session(1, udp_target_of(echo.addr));
        meta.global_id = Some([11u8; 8]);
        client
            .write_frame(&Frame::data(meta, Bytes::from_static(b"ping")))
            .await;

        // The re-dialed upstream received the first datagram and echoed it.
        // The margin covers full-suite load: a starved single-thread test
        // runtime lets wall-clock deadlines lapse without losing loopback
        // datagrams (session/conn idles are 60s, so 10s masks nothing).
        let frame = timeout(Duration::from_secs(10), client.read_frame())
            .await
            .expect("session must survive a failed first delivery")
            .expect("tunnel severed; the mount must complete instead");
        assert_eq!(frame.metadata.status, SessionStatus::Keep);
        assert_eq!(frame.payload.as_deref(), Some(b"ping".as_slice()));

        // The session keeps working: a follow-up datagram flows through the
        // same re-dialed upstream.
        client
            .write_frame(&Frame::data(
                FrameMetadata::keep(1),
                Bytes::from_static(b"pong"),
            ))
            .await;
        let frame = timeout(Duration::from_secs(10), client.read_frame())
            .await
            .expect("echo after re-dispatch")
            .expect("tunnel closed early");
        assert_eq!(frame.payload.as_deref(), Some(b"pong".as_slice()));

        // The registry entry survived the re-dispatch, Active with the
        // new session's route.
        let Some((_, snap_route)) = registry.snapshot([11u8; 8]) else {
            panic!("entry missing after re-dispatch");
        };
        assert_eq!(snap_route.expect("active entry has a route").session_id, 1);

        wait_for_datagrams(&echo, 2).await;
        {
            let log = echo.received.lock().unwrap();
            assert_eq!(log[0].1, b"ping");
            assert_eq!(log[1].1, b"pong");
            // One re-dialed upstream: same source port on both uplinks.
            assert_eq!(log[0].0, log[1].0);
        }

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// Closing a session returns its upstream to the registry (Expiring) and
    /// the sweep that expires the entry also stops its downlink pump: the pump
    /// parks in `recv_from` and cannot notice the removal itself, so without
    /// the abort the upstream socket would outlive the entry.
    #[tokio::test]
    async fn expired_xudp_entry_stops_its_downlink_pump() {
        let echo = spawn_udp_echo(None).await;
        let registry = Arc::new(XudpRegistry::new());
        let (mut client, handle) = spawn_server_full(
            test_dispatcher(),
            Bytes::new(),
            Duration::from_secs(60),
            CONN_IDLE,
            None,
            Arc::clone(&registry),
        );
        let gid = [13u8; 8];

        let mut meta = FrameMetadata::new_session(1, udp_target_of(echo.addr));
        meta.global_id = Some(gid);
        client
            .write_frame(&Frame::data(meta, Bytes::from_static(b"ping")))
            .await;
        let frame = timeout(Duration::from_secs(2), client.read_frame())
            .await
            .expect("echo frame")
            .expect("tunnel closed early");
        assert_eq!(frame.payload.as_deref(), Some(b"ping".as_slice()));
        assert_eq!(registry.downlink_count(), 1);

        // Client End: the uplink relay detaches the upstream before replying,
        // so the End frame means the entry is already Expiring.
        client.write_frame(&Frame::end(1, false)).await;
        let frame = timeout(Duration::from_secs(2), client.read_frame())
            .await
            .expect("End reply")
            .expect("tunnel closed early");
        assert_eq!(frame.metadata.status, SessionStatus::End);
        let (_, snap_route) = registry
            .snapshot(gid)
            .expect("a closed session leaves an Expiring entry");
        assert!(snap_route.is_none(), "the entry must be Expiring");
        assert_eq!(
            registry.downlink_count(),
            1,
            "the reuse window keeps the pump draining"
        );

        assert_eq!(registry.sweep(tokio::time::Instant::now() + XUDP_EXPIRE), 0);
        assert_eq!(registry.downlink_count(), 0);
        assert!(registry.is_empty());

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// A downlink pump parked on an upstream that never yields (blackhole)
    /// must still release that upstream when its entry is swept. The pump holds
    /// its own handle, so an entry removal alone does not close the socket;
    /// only aborting the pump does.
    #[tokio::test]
    async fn blackhole_upstream_socket_is_released_when_the_entry_expires() {
        let registry = Arc::new(XudpRegistry::new());
        let gid = [14u8; 8];
        let upstream = Arc::new(UdpOutbound::Blackhole);
        let socket = Arc::downgrade(&upstream);

        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        let generation = route.generation();
        assert!(matches!(
            registry.activate(gid, mount, Arc::clone(&upstream), route.clone()),
            XudpActivate::Activated
        ));
        spawn_xudp_downlink(
            &registry,
            gid,
            Destination::from_socket_addr("127.0.0.1:1".parse().unwrap()),
            generation,
        );
        drop(upstream);

        // Let the pump snapshot the upstream and park in `recv_from`, where a
        // blackhole never yields.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        let now = tokio::time::Instant::now();
        assert!(registry.detach_if_owner(gid, generation, now));
        assert_eq!(Arc::strong_count(&registry), 1);
        assert_eq!(registry.sweep(now + XUDP_EXPIRE), 0, "the entry expires");

        // The socket outlives the entry until the pump is aborted and drops
        // its snapshot: the abort is what releases it.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while socket.strong_count() > 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the blackhole upstream outlived its registry entry"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(registry.downlink_count(), 0);
    }

    /// A downlink read error that reports the association itself is gone ends
    /// the mounted session — the way a plain UDP session reports a failed read
    /// — and releases the upstream, instead of leaving the pump to re-read a
    /// closed link forever with the entry still Active.
    ///
    /// Multi-threaded on purpose: a pump that spins without yielding would
    /// starve the assertions (and hang) on a current-thread runtime instead of
    /// failing them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closed_upstream_link_ends_the_pump_session() {
        let registry = Arc::new(XudpRegistry::new());
        let gid = [15u8; 8];

        // A VLESS association whose peer already closed: every read is EOF.
        let (writer, _writer_peer) = tokio::io::duplex(64);
        let (reader, reader_peer) = tokio::io::duplex(64);
        drop(reader_peer);
        let upstream = Arc::new(UdpOutbound::Vless(UdpVlessFlow::new(
            Box::new(writer),
            Box::new(reader),
        )));

        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        let (frame_tx, mut frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        assert!(matches!(
            registry.activate(gid, mount, Arc::clone(&upstream), route.clone()),
            XudpActivate::Activated
        ));

        let pump = tokio::spawn(relay_xudp_downlink(
            Arc::downgrade(&registry),
            gid,
            Destination::from_socket_addr("127.0.0.1:1".parse().unwrap()),
            upstream,
            route,
        ));

        // The session learns the association died.
        let frame = timeout(Duration::from_secs(2), frame_rx.recv())
            .await
            .expect("the pump must report the dead link instead of re-reading it")
            .expect("frame channel closed");
        assert!(
            matches!(frame, FrameCmd::End { id: 1, error: true }),
            "a dead upstream ends the session with an error End"
        );

        // The pump stops instead of spinning on the closed link.
        timeout(Duration::from_secs(2), pump)
            .await
            .expect("the pump must exit instead of spinning on the closed link")
            .unwrap();

        // The upstream is released for reuse.
        let (_, snap_route) = registry.snapshot(gid).expect("the entry stays for reuse");
        assert!(snap_route.is_none(), "a dead upstream detaches to Expiring");
    }

    /// A per-datagram downlink failure is not a dead link: an over-buffer
    /// datagram is dropped and the pump forwards the next one.
    #[tokio::test]
    async fn oversized_downlink_datagram_does_not_end_the_pump() {
        let registry = Arc::new(XudpRegistry::new());
        let gid = [16u8; 8];

        // Framed VLESS datagrams: one above the 8 KiB pump buffer, then a
        // small one that must still be forwarded.
        let (writer, _writer_peer) = tokio::io::duplex(64);
        let (reader, mut reader_peer) = tokio::io::duplex(UDP_DATAGRAM_READ_BUF * 2);
        let oversized = vec![0x41u8; UDP_DATAGRAM_READ_BUF + 1];
        reader_peer
            .write_all(&xray_vless::udp::datagram_to_bytes(&oversized).unwrap())
            .await
            .unwrap();
        reader_peer
            .write_all(&xray_vless::udp::datagram_to_bytes(b"ok").unwrap())
            .await
            .unwrap();
        let upstream = Arc::new(UdpOutbound::Vless(UdpVlessFlow::new(
            Box::new(writer),
            Box::new(reader),
        )));

        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        let (frame_tx, mut frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        let generation = route.generation();
        assert!(matches!(
            registry.activate(gid, mount, Arc::clone(&upstream), route.clone()),
            XudpActivate::Activated
        ));

        spawn_xudp_downlink(
            &registry,
            gid,
            Destination::from_socket_addr("127.0.0.1:1".parse().unwrap()),
            generation,
        );

        let frame = timeout(Duration::from_secs(2), frame_rx.recv())
            .await
            .expect("the pump must keep reading after a per-datagram failure")
            .expect("frame channel closed");
        match frame {
            FrameCmd::Keep { id, chunk, .. } => {
                assert_eq!(id, 1);
                assert_eq!(&chunk[..], b"ok");
            }
            _ => panic!("expected the small datagram to be forwarded"),
        }
    }

    /// A New frame racing an Initializing entry gets an End, and the tunnel
    /// itself survives.
    #[tokio::test]
    async fn initializing_entry_ends_new_session_without_tearing_tunnel() {
        let echo = spawn_udp_echo(None).await;
        let registry = Arc::new(XudpRegistry::new());
        assert!(matches!(
            registry.begin_mount([9u8; 8]),
            XudpMount::New { .. }
        ));

        let (mut client, handle) = spawn_server_full(
            test_dispatcher(),
            Bytes::new(),
            Duration::from_secs(60),
            CONN_IDLE,
            None,
            registry,
        );

        let mut meta = FrameMetadata::new_session(1, udp_target_of(echo.addr));
        meta.global_id = Some([9u8; 8]);
        client
            .write_frame(&Frame::data(meta, Bytes::from_static(b"dropped")))
            .await;

        let frame = timeout(Duration::from_secs(2), client.read_frame())
            .await
            .expect("End for the raced mount")
            .expect("tunnel closed early");
        assert_eq!(frame.metadata.session_id, 1);
        assert_eq!(frame.metadata.status, SessionStatus::End);

        // The tunnel stays alive: a plain TCP session still loops back.
        let tcp = spawn_echo().await;
        client
            .write_frame(&Frame::data(
                FrameMetadata::new_session(2, target_of(tcp)),
                Bytes::from_static(b"hi"),
            ))
            .await;
        let frame = timeout(Duration::from_secs(2), client.read_frame())
            .await
            .expect("TCP echo after the raced UDP mount")
            .expect("tunnel closed early");
        assert_eq!(frame.payload.as_deref(), Some(b"hi".as_slice()));

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// Uplink datagrams above the size watermark are silently dropped;
    /// smaller ones behind them still flow.
    #[tokio::test]
    async fn oversized_uplink_datagram_is_dropped() {
        let echo = spawn_udp_echo(None).await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        let meta = FrameMetadata::new_session(1, udp_target_of(echo.addr));
        client
            .write_frame(&Frame::data(
                meta,
                Bytes::from(vec![0x41u8; MAX_PACKET_DATAGRAM_LEN + 1]),
            ))
            .await;
        client
            .write_frame(&Frame::data(
                FrameMetadata::keep(1),
                Bytes::from_static(b"small"),
            ))
            .await;

        wait_for_datagrams(&echo, 1).await;
        {
            let log = echo.received.lock().unwrap();
            assert_eq!(log.len(), 1, "only the in-watermark datagram flows");
            assert_eq!(log[0].1, b"small");
        }

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// A downlink datagram is delivered truncated to 8 KiB
    /// (docs/design/udp-over-mux-xudp.md).
    #[tokio::test]
    async fn downlink_datagram_is_truncated_to_eight_kib() {
        let echo = spawn_udp_echo(Some(vec![0x42u8; 9000])).await;
        let (mut client, handle) = spawn_server(test_dispatcher(), Bytes::new());

        client
            .write_frame(&Frame::data(
                FrameMetadata::new_session(1, udp_target_of(echo.addr)),
                Bytes::from_static(b"ping"),
            ))
            .await;

        let frame = timeout(Duration::from_secs(2), client.read_frame())
            .await
            .expect("downlink frame")
            .expect("tunnel closed early");
        assert_eq!(frame.metadata.status, SessionStatus::Keep);
        let payload = frame.payload.expect("downlink chunk");
        assert_eq!(payload.len(), 8192);
        assert!(payload.iter().all(|&b| b == 0x42));

        client.io.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// A fixed-destination upstream never needs a resolved address: the
    /// cache must report that as the no-lookup path, while the
    /// destination-multiplexed end does consume one (the per-datagram
    /// regression this guards: an XUDP uplink that re-resolved a domain
    /// target on every datagram).
    #[test]
    fn only_a_multiplexed_end_needs_a_resolved_target() {
        let connected = UdpOutbound::Blackhole;
        assert!(!connected.is_destination_multiplexed());

        let socket = tokio::runtime::Runtime::new().unwrap();
        let multiplexed = socket.block_on(async {
            UdpOutbound::FreedomUnconnected(Arc::new(
                xray_transport::udp::UdpSocket::bind("127.0.0.1:0")
                    .await
                    .unwrap(),
            ))
        });
        assert!(multiplexed.is_destination_multiplexed());
    }

    /// A fixed-destination upstream sends the trigger datagram without a
    /// local resolution: the destination is a name only the fixed end could
    /// use, and resolving it here would fail a mount the remote can serve.
    #[tokio::test]
    async fn fixed_destination_first_datagram_needs_no_resolution() {
        let udp = UdpOutbound::Blackhole;
        let unresolvable = Destination::from_host("mount.invalid", 53);
        deliver_first_datagram(&udp, &unresolvable, Some(&Bytes::from_static(b"query")))
            .await
            .expect("a fixed end must not consult the system resolver");
    }

    /// The session cache answers a repeated target without another walk
    /// through the resolver and keys on the whole destination, so a second
    /// per-packet target is not served the first one's address.
    #[tokio::test]
    async fn resolve_cache_reuses_only_the_same_destination() {
        let mut cache = ResolveCache::default();
        let a = Destination::from_host("127.0.0.1", 53);
        let b = Destination::from_host("127.0.0.1", 54);

        let first = cache.get_or_resolve(&a).await.unwrap();
        assert_eq!(first, "127.0.0.1:53".parse().unwrap());
        let again = cache.get_or_resolve(&a).await.unwrap();
        assert_eq!(again, first);

        let other = cache.get_or_resolve(&b).await.unwrap();
        assert_eq!(other, "127.0.0.1:54".parse().unwrap());
        assert_eq!(cache.0.as_ref().unwrap().0, b);
    }
}
