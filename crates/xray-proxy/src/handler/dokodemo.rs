//! dokodemo-door inbound handler (TCP and UDP).
//!
//! Gateway inlet: with `followRedirect`, connections steered in by iptables
//! (TPROXY keeps the original destination on the local address; REDIRECT
//! hides it in conntrack, recovered per connection with `SO_ORIGINAL_DST`)
//! are forwarded to that original destination. Without it, every connection
//! is rewritten to the configured `rewriteAddress`/`rewritePort`, falling
//! back to the listener address for missing parts.
//!
//! UDP rides the same two modes: a TPROXY listener recovers the
//! per-datagram original destination from the kernel control data, while
//! the plain listener keeps the rewrite destination fixed. Sessions are
//! keyed by (client, destination) — one UDP "connection" each — and each session owns one
//! route task plus, in transparent mode, the FakeUDP reply socket bound to
//! the original destination.

use crate::config::{DokodemoSettings, InboundConfig, TproxyMode};
use crate::dispatcher::{Dispatcher, MitmContext};
use crate::error::{ProxyError, ProxyResult};
use crate::handler::udp_datagram::{
    MAX_UDP_PAYLOAD, UDP_ROUTE_SWEEP_TICK, UdpDelivery, UdpRouteDownlink, UdpRouteHandle,
    route_datagram_cancellable, run_routed_udp,
};
use crate::inbound::{InboundConnection, InboundHandler, TlsHandshakeInfo};
use crate::outbound::Destination;
use crate::stats::StatsRegistry;
use bytes::Bytes;
use xray_transport::udp::{ActivityStamped, UdpSessionTable, UdpSocket as TransportUdpSocket};

use super::timeouts::CONN_IDLE;

use async_trait::async_trait;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};
use tokio_util::task::TaskTracker;
use tracing::{debug, error, info, warn};

/// dokodemo-door inbound handler.
pub(crate) struct DokodemoInbound {
    /// Router plus outbound table; selects the outbound per connection.
    dispatcher: Arc<Dispatcher>,
    /// Inbound tag.
    tag: String,
    /// Compiled traffic-sniffing gate (`sniffing`) — the gateway
    /// path recovers SNI/Host domains exactly like the SOCKS/HTTP inlets.
    sniffing: crate::sniff::Sniffing,
    /// Stats registry for inbound/outbound traffic counters.
    stats: Arc<StatsRegistry>,
    /// Validated settings (compile_dokodemo guarantees the shape).
    settings: DokodemoSettings,
    /// The bind target, for the loopback guard.
    listen_addr: SocketAddr,
    /// Local interface addresses sampled once at construction (the
    /// loopback guard: the interface-address set); the snapshot
    /// here refreshes only on restart, which is enough to break proxy
    /// self-dialing loops.
    local_ips: Vec<IpAddr>,
}

impl DokodemoInbound {
    /// Create a handler from the inbound configuration, its compiled
    /// dokodemo settings and the dispatcher.
    ///
    /// `settings` comes from `compile`; the handler never re-reads
    /// `InboundConfig::settings`.
    pub fn new(
        inbound: &InboundConfig,
        settings: DokodemoSettings,
        dispatcher: Arc<Dispatcher>,
        stats: Arc<StatsRegistry>,
    ) -> ProxyResult<Self> {
        // Loopback guard reference (see is_loopback): a unix socket
        // inbound has no address — the unspecified placeholder never
        // matches a real destination.
        let listen_addr: SocketAddr = if inbound.is_unix_socket() {
            SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 0)
        } else {
            inbound.socket_addr()?
        };
        let sniffing = dispatcher.sniffing_for(inbound);
        Ok(Self {
            dispatcher,
            tag: inbound.tag.clone(),
            sniffing,
            stats,
            settings,
            listen_addr,
            local_ips: local_interface_ips(),
        })
    }

    /// Resolve the forwarding destination plus the MITM context.
    ///
    /// Transparent mode forwards to the original destination; rewrite mode
    /// composes from the configured address/port over the listener address
    /// fallbacks; the MITM mode (followRedirect
    /// without steering) re-targets at the terminated ClientHello
    /// SNI and returns the context the
    /// outbound re-encrypts with.
    fn resolve_destination(
        &self,
        original_dest: Option<SocketAddr>,
        local_addr: Option<SocketAddr>,
        tls_info: Option<&TlsHandshakeInfo>,
    ) -> ProxyResult<(Destination, Option<MitmContext>)> {
        if self.settings.follow_redirect {
            // TPROXY keeps the original destination on the accepted
            // connection's local address; REDIRECT relies on the accept
            // layer's SO_ORIGINAL_DST extraction. A miss leaves the
            // destination unset and the TLS arm (below) decides. This is
            // the MITM mode too (tproxy off): no steering at all.
            let steered = match self.settings.tproxy {
                TproxyMode::Tproxy => local_addr,
                TproxyMode::Redirect => original_dest,
                TproxyMode::Off => None,
            };
            if let Some(original) = steered {
                if self.is_loopback(original) {
                    error!(
                        "[{}] dokodemo-door: loopback connection to {original} dropped",
                        self.tag
                    );
                    return Err(ProxyError::Connection(format!(
                        "dokodemo-door: loopback connection detected ({original})"
                    )));
                }
                return Ok((Destination::from_socket_addr(original), None));
            }
            // MITM arm: a TLS-terminated
            // connection re-targets at its ClientHello SNI with the
            // configured port, and the outbound re-encrypts toward the
            // same name. `HandshakeContextServerName` empty (no TLS or no
            // SNI) is an error.
            let info = tls_info.ok_or_else(|| {
                ProxyError::Connection(
                    "dokodemo-door: unable to get destination (no steered original destination, and the inbound does not terminate TLS)"
                        .to_string(),
                )
            })?;
            let server_name = info
                .server_name
                .as_deref()
                .filter(|name| !name.is_empty())
                .ok_or_else(|| {
                    ProxyError::Connection(
                        "dokodemo-door: unable to get destination (the TLS handshake carried no SNI)"
                            .to_string(),
                    )
                })?;
            // Unset ALPN counts as 1.1 (anything but h2).
            let alpn11 = info.alpn.as_deref() != Some("h2");
            let destination = Destination::from_host(server_name, self.settings.rewrite_port);
            debug!(
                "[{}] dokodemo-door MITM: {destination} (alpn11={alpn11})",
                self.tag
            );
            return Ok((
                destination,
                Some(MitmContext {
                    server_name: server_name.to_string(),
                    alpn11,
                }),
            ));
        }
        let local = local_addr;
        let mut host = self.settings.rewrite_address.clone().unwrap_or_else(|| {
            // Missing address falls back to the loopback of the listener's
            // own family. A unix socket listener has no address at all and
            // defaults to "localhost".
            match local {
                Some(local) => match local.ip() {
                    IpAddr::V4(_) => "127.0.0.1".to_string(),
                    IpAddr::V6(_) => "::1".to_string(),
                },
                None => "localhost".to_string(),
            }
        });
        let mut port = match (self.settings.rewrite_port != 0, local) {
            (true, _) => self.settings.rewrite_port,
            (false, Some(local)) => local.port(),
            // Unix socket listener: no local port fallback (the
            // configured rewrite port is required at compile time).
            (false, None) => self.settings.rewrite_port,
        };
        // portMap: keyed on the
        // local (listener) port string, applied after the composed
        // defaults so it overrides both sides independently. Only the
        // rewrite path consults it — followRedirect skips this whole
        // branch, and a unix socket listener (no local port) skips it
        // too. Values are compile-checked; a failure here is defensive
        // (the handler is also constructible in tests).
        if let Some(local) = local
            && let Some(value) = self.settings.port_map.get(&local.port().to_string())
        {
            let (mapped_host, mapped_port) =
                crate::config::split_host_port(value).map_err(|e| {
                    ProxyError::Connection(format!("dokodemo-door: invalid portMap value {e}"))
                })?;
            if !mapped_host.is_empty() {
                host = mapped_host.to_string();
            }
            if !mapped_port.is_empty() {
                port = mapped_port.parse().map_err(|_| {
                    ProxyError::Connection(format!(
                        "dokodemo-door: invalid portMap port \"{mapped_port}\""
                    ))
                })?;
            }
        }
        Ok((Destination::from_host(&host, port), None))
    }

    /// Whether `dest` points back at this inbound itself — proxying it
    /// would create a forwarding loop.
    fn is_loopback(&self, dest: SocketAddr) -> bool {
        if self.listen_addr.ip().is_unspecified() {
            dest.port() == self.listen_addr.port()
                && (dest.ip().is_loopback() || self.local_ips.contains(&dest.ip()))
        } else {
            dest == self.listen_addr
        }
    }

    /// Handle a single dokodemo-door connection end to end.
    async fn handle_connection(
        &self,
        stream: Box<dyn crate::inbound::AsyncStream>,
        peer_addr: SocketAddr,
        original_dest: Option<SocketAddr>,
        local_addr: Option<SocketAddr>,
        tls_info: Option<TlsHandshakeInfo>,
    ) -> ProxyResult<()> {
        let (destination, mitm) =
            self.resolve_destination(original_dest, local_addr, tls_info.as_ref())?;

        debug!(
            "[{}] dokodemo-door request: {destination} from {peer_addr}",
            self.tag
        );

        // Sniffing gate: the transparent path has no protocol
        // header of its own, so the sniffed SNI/Host is the only domain
        // signal routing ever sees.
        let (sniffed, client) =
            crate::sniff::sniff_tcp(stream, Bytes::new(), &self.sniffing, &destination).await;

        let (outbound_tag, remote) = self
            .dispatcher
            .connect_tcp_routed(
                &self.tag,
                &sniffed.dial,
                &sniffed.route,
                Some(peer_addr),
                sniffed.protocol_str(),
                mitm,
            )
            .await
            .map_err(|e| e.context(format!("[dokodemo-door] route to {destination} failed")))?;

        let relay_stats = super::traffic::relay_and_attribute(
            &self.stats,
            super::traffic::Attribution {
                inbound: &self.tag,
                outbound: Some(&outbound_tag),
                user: None,
            },
            client,
            remote,
        )
        .await?;
        debug!(
            "[{}] dokodemo-door relay closed: up={} down={} on route {destination}",
            self.tag, relay_stats.bytes_up, relay_stats.bytes_down
        );

        Ok(())
    }

    /// Serve the UDP datagram inlet of a dokodemo-door inbound until the
    /// shutdown signal fires. Each inbound datagram maps to (or creates) a
    /// session in the table; sessions own their route task and expire after
    /// the idle budget (socks UDP parity).
    pub(crate) async fn serve_udp(
        self: Arc<Self>,
        listener: DokodemoUdpListener,
        shutdown: broadcast::Receiver<()>,
        udp_tasks: TaskTracker,
    ) -> ProxyResult<()> {
        self.serve_udp_with_idle(
            listener,
            shutdown,
            CONN_IDLE,
            UDP_ROUTE_SWEEP_TICK,
            udp_tasks,
        )
        .await
    }

    /// serve_udp with a configurable session idle budget
    /// and sweep cadence (tests).
    pub(crate) async fn serve_udp_with_idle(
        self: Arc<Self>,
        listener: DokodemoUdpListener,
        mut shutdown: broadcast::Receiver<()>,
        idle: Duration,
        sweep_tick: Duration,
        udp_tasks: TaskTracker,
    ) -> ProxyResult<()> {
        // Rewrite mode fixes the destination once for the whole inlet: the
        // composition over the listener address matches the TCP rewrite
        // path. Transparent mode resolves per datagram instead.
        let fixed_destination = match &listener {
            DokodemoUdpListener::Plain(socket) => {
                let local = socket.local_addr()?;
                Some(self.resolve_destination(None, Some(local), None)?.0)
            }
            #[cfg(target_os = "linux")]
            DokodemoUdpListener::Transparent(_) => None,
        };

        let mut sessions: UdpSessionTable<(SocketAddr, Destination), UdpRouteHandle> =
            UdpSessionTable::new(idle);
        let ctx = UdpInletContext {
            listener: listener.clone(),
            dispatcher: Arc::clone(&self.dispatcher),
            tag: self.tag.clone(),
            settings: self.settings.clone(),
            udp_tasks,
        };
        let mut recv_buf = bytes::BytesMut::with_capacity(MAX_UDP_PAYLOAD);
        let mut sweep =
            tokio::time::interval_at(tokio::time::Instant::now() + sweep_tick, sweep_tick);
        let mut route_tasks = tokio::task::JoinSet::new();

        info!("[{}] dokodemo-door UDP inlet ready", self.tag);
        loop {
            recv_buf.clear();
            tokio::select! {
                _ = shutdown.recv() => {
                    close_udp_inlet(sessions, route_tasks, &self.tag).await;
                    return Ok(());
                }
                _ = sweep.tick() => {
                    drop(sessions.sweep());
                    reap_udp_routes(&mut route_tasks, &self.tag);
                }
                r = listener.recv_buf_from(&mut recv_buf) => {
                    let (n, from, original) = match r {
                        Ok(received) => received,
                        Err(e) => {
                            close_udp_inlet(sessions, route_tasks, &self.tag).await;
                            return Err(e);
                        }
                    };
                    if n == 0 {
                        continue;
                    }
                    let Some(destination) =
                        self.udp_destination(original, fixed_destination.as_ref(), from)
                    else {
                        continue;
                    };
                    let delivery = route_datagram_cancellable(
                        &mut sessions,
                        (from, destination),
                        Bytes::copy_from_slice(&recv_buf[..n]),
                        |(_, destination)| match ctx.reply_end(destination) {
                            Ok(reply) => Some(ctx.spawn_route(
                                &mut route_tasks,
                                destination.clone(),
                                from,
                                reply,
                            )),
                            Err(e) => {
                                debug!(
                                    "[{}] dokodemo-door: UDP session to {destination} not started: {e}",
                                    ctx.tag
                                );
                                None
                            }
                        },
                        async {
                            let _ = shutdown.recv().await;
                        },
                    )
                    .await;
                    if delivery == UdpDelivery::Cancelled {
                        close_udp_inlet(sessions, route_tasks, &self.tag).await;
                        return Ok(());
                    }
                    reap_udp_routes(&mut route_tasks, &self.tag);
                }
            }
        }
    }

    /// Destination of one inbound datagram. Transparent mode forwards to
    /// the per-datagram original destination under the loopback guard;
    /// rewrite mode uses the fixed composed destination. `None` means the
    /// datagram is dropped (missing control data or a loopback hit).
    fn udp_destination(
        &self,
        original: Option<SocketAddr>,
        fixed: Option<&Destination>,
        from: SocketAddr,
    ) -> Option<Destination> {
        if self.settings.follow_redirect {
            // Transparent UDP rides per-datagram TPROXY control data
            // (compile rejects every other udp combination under
            // followRedirect). Datagrams never carry a TLS handshake, so
            // there is no MITM arm: a missing original destination drops
            // the datagram instead of dialing a guess.
            let Some(original) = original else {
                debug!(
                    "[{}] dokodemo-door: dropping UDP datagram from {from}: no original destination in the control data",
                    self.tag
                );
                return None;
            };
            if self.is_loopback(original) {
                debug!(
                    "[{}] dokodemo-door: dropping UDP datagram from {from}: loopback hit",
                    self.tag
                );
                return None;
            }
            return Some(Destination::from_socket_addr(original));
        }
        fixed.cloned()
    }
}

/// UDP inlet of a dokodemo-door inbound: the transparent (TPROXY) listener
/// reports each datagram's original destination, the plain listener serves
/// the rewrite destination. Both wrap the same address:port as the TCP
/// listener.
#[derive(Clone)]
pub(crate) enum DokodemoUdpListener {
    /// TPROXY listener (Linux only; compile rejects the redirect+UDP
    /// combination and transparent configs off Linux).
    #[cfg(target_os = "linux")]
    Transparent(Arc<xray_transport::TransparentUdpListener>),
    /// Plain listener (rewrite mode, cross-platform).
    Plain(Arc<TransportUdpSocket>),
}

impl DokodemoUdpListener {
    /// Receive one datagram into `buf`'s spare capacity, advancing it by the
    /// received length: `(len, sender, original destination)`; the original
    /// destination is `Some` only on the transparent path.
    async fn recv_buf_from<B: bytes::BufMut>(
        &self,
        buf: &mut B,
    ) -> ProxyResult<(usize, SocketAddr, Option<SocketAddr>)> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Transparent(listener) => Ok(listener.recv_buf_from(buf).await?),
            Self::Plain(listener) => {
                let (n, from) = listener.recv_buf_from(buf).await?;
                Ok((n, from, None))
            }
        }
    }

    /// Send one datagram from the inbound listener socket.
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> ProxyResult<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Transparent(listener) => {
                listener.send_to(buf, addr).await?;
                Ok(())
            }
            Self::Plain(listener) => {
                listener.send_to(buf, addr).await?;
                Ok(())
            }
        }
    }
}

/// Everything a new UDP session spawn needs beyond the datagram itself,
/// bundled once per inlet so the spawn path stays within the
/// argument-count lint budget (see [`AcceptLoopParams`][server] for the TCP
/// precedent).
///
/// [server]: crate::server::AcceptLoopParams
struct UdpInletContext {
    listener: DokodemoUdpListener,
    dispatcher: Arc<Dispatcher>,
    tag: String,
    settings: DokodemoSettings,
    udp_tasks: TaskTracker,
}

impl UdpInletContext {
    /// Build the reply end for a new session. Called once per session, so
    /// the FakeUDP socket — one per session — drops with it; the
    /// observable behavior is identical since every FakeUDP socket binds
    /// the same original destination address (registered divergence,
    /// docs/design/dokodemo-tproxy.md §4).
    fn reply_end(&self, destination: &Destination) -> ProxyResult<ReplyEnd> {
        let transparent =
            self.settings.follow_redirect && self.settings.tproxy == TproxyMode::Tproxy;
        if !transparent {
            return Ok(ReplyEnd::Inbound(self.listener.clone()));
        }

        // Transparent destinations always come from per-packet control
        // data, i.e. they are IPs; a domain here would mean a routing bug.
        let Some(dest_ip) = destination.address.as_ip() else {
            return Err(ProxyError::Connection(format!(
                "dokodemo-door: transparent UDP reply needs an IP destination, got {destination}"
            )));
        };
        let dest = SocketAddr::new(dest_ip, destination.port);

        #[cfg(target_os = "linux")]
        {
            let std_socket = xray_transport::fake_udp_socket(dest).map_err(|e| {
                ProxyError::Connection(format!("dokodemo-door: FakeUDP socket for {dest}: {e}"))
            })?;
            let fake = tokio::net::UdpSocket::from_std(std_socket).map_err(|e| {
                ProxyError::Connection(format!("dokodemo-door: FakeUDP socket for {dest}: {e}"))
            })?;
            Ok(ReplyEnd::Fake(fake))
        }
        #[cfg(not(target_os = "linux"))]
        {
            // Unreachable: compile rejects transparent dokodemo off Linux.
            let _ = dest;
            Err(ProxyError::Connection(
                "dokodemo-door: transparent UDP requires Linux".into(),
            ))
        }
    }

    /// Spawn the route task for one (client, destination) session.
    fn spawn_route(
        &self,
        routes: &mut tokio::task::JoinSet<()>,
        destination: Destination,
        client: SocketAddr,
        reply: ReplyEnd,
    ) -> UdpRouteHandle {
        let (handle, uplink) = UdpRouteHandle::channel();
        let activity = handle.activity_stamp().clone();
        let udp_tasks = self.udp_tasks.clone();
        let abort = routes.spawn(udp_tasks.track_future(run_udp_route(
            Arc::clone(&self.dispatcher),
            self.tag.clone(),
            destination,
            client,
            reply,
            uplink,
            activity,
        )));
        handle.abort_on_remove(abort)
    }
}

fn reap_udp_routes(routes: &mut tokio::task::JoinSet<()>, tag: &str) {
    while let Some(result) = routes.try_join_next() {
        if let Err(error) = result
            && !error.is_cancelled()
        {
            warn!("[{tag}] dokodemo-door UDP route task failed: {error}");
        }
    }
}

async fn close_udp_inlet(
    sessions: UdpSessionTable<(SocketAddr, Destination), UdpRouteHandle>,
    mut routes: tokio::task::JoinSet<()>,
    tag: &str,
) {
    let remaining = sessions.len();
    drop(sessions);
    routes.abort_all();
    while let Some(result) = routes.join_next().await {
        if let Err(error) = result
            && !error.is_cancelled()
        {
            warn!("[{tag}] dokodemo-door UDP route task failed: {error}");
        }
    }
    info!("[{tag}] dokodemo-door UDP inlet closed ({remaining} session(s) at close)");
}

/// Downlink end of one UDP session: where replies to the client go.
enum ReplyEnd {
    /// Rewrite mode: the inbound listener socket answers the client (plain
    /// packet write-back).
    Inbound(DokodemoUdpListener),
    /// Transparent TPROXY mode: a FakeUDP socket bound to the original
    /// destination answers, so the client sees the real destination as the
    /// datagram's source.
    #[cfg(target_os = "linux")]
    Fake(tokio::net::UdpSocket),
}

impl ReplyEnd {
    async fn send_reply(&self, payload: &[u8], client: SocketAddr) -> ProxyResult<()> {
        match self {
            ReplyEnd::Inbound(listener) => listener.send_to(payload, client).await,
            #[cfg(target_os = "linux")]
            ReplyEnd::Fake(socket) => {
                socket.send_to(payload, client).await?;
                Ok(())
            }
        }
    }
}

/// Dokodemo UDP downlink: replies go to the session's fixed client, via the
/// inbound listener or the FakeUDP socket.
struct DokodemoUdpDownlink {
    reply: ReplyEnd,
    client: SocketAddr,
}

impl UdpRouteDownlink for DokodemoUdpDownlink {
    async fn deliver(&self, payload: &[u8]) -> ProxyResult<()> {
        self.reply.send_reply(payload, self.client).await
    }
}

/// Route task: opens the routed outbound for this session, then bridges
/// the uplink channel and the outbound's datagram flow (socks UDP parity).
async fn run_udp_route(
    dispatcher: Arc<Dispatcher>,
    tag: String,
    destination: Destination,
    client: SocketAddr,
    reply: ReplyEnd,
    uplink: mpsc::Receiver<Bytes>,
    activity: Arc<std::sync::atomic::AtomicU64>,
) {
    let downlink = DokodemoUdpDownlink { reply, client };
    let label = format!("[{tag}] dokodemo-door");
    let mut uplink = uplink;
    let result = run_routed_udp(
        &dispatcher,
        &tag,
        &label,
        &destination,
        client,
        &mut uplink,
        &downlink,
        &activity,
    )
    .await;
    if let Err(e) = result {
        warn!("[{tag}] dokodemo-door UDP route to {destination} ended: {e:#}");
    }
}

#[async_trait]
impl InboundHandler for DokodemoInbound {
    async fn handle(&self, conn: InboundConnection) -> ProxyResult<()> {
        let InboundConnection {
            source,
            stream,
            original_dest,
            local_addr,
            tls_info,
            ..
        } = conn;
        self.handle_connection(stream, source, original_dest, local_addr, tls_info)
            .await
    }

    fn tag(&self) -> &str {
        &self.tag
    }
}

/// Local interface addresses for the loopback guard. Failure yields an
/// empty set: the guard then only catches loopback-source destinations,
/// which is the common self-dialing case (127.0.0.1 / ::1).
#[cfg(target_os = "linux")]
fn local_interface_ips() -> Vec<IpAddr> {
    let mut ips = Vec::new();
    // SAFETY: `getifaddrs` returns a NULL-terminated list owned by libc;
    // `ifap` is checked, each `ifa_addr` is checked for null, and
    // `sa_family` selects the concrete sockaddr layout before the cast. The
    // list is released with `freeifaddrs` before returning.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return ips;
        }
        let mut cursor = ifap;
        while !cursor.is_null() {
            let entry = &*cursor;
            if !entry.ifa_addr.is_null() {
                let family = (*entry.ifa_addr).sa_family as libc::c_int;
                if family == libc::AF_INET {
                    let addr = &*(entry.ifa_addr as *const libc::sockaddr_in);
                    ips.push(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(
                        addr.sin_addr.s_addr,
                    ))));
                } else if family == libc::AF_INET6 {
                    let addr = &*(entry.ifa_addr as *const libc::sockaddr_in6);
                    ips.push(IpAddr::V6(std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr)));
                }
            }
            cursor = entry.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    ips
}

#[cfg(not(target_os = "linux"))]
fn local_interface_ips() -> Vec<IpAddr> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn start_udp_recorder() -> (
        SocketAddr,
        mpsc::Receiver<(SocketAddr, String)>,
        Arc<tokio::net::UdpSocket>,
    ) {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let (tx, rx) = mpsc::channel(1024);
        let recorder_socket = Arc::clone(&socket);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                let payload = String::from_utf8_lossy(&buf[..n]).into_owned();
                if tx.send((from, payload)).await.is_err() {
                    break;
                }
            }
        });
        (addr, rx, recorder_socket)
    }

    async fn next_recorder_payload(
        rx: &mut mpsc::Receiver<(SocketAddr, String)>,
        payload: &str,
    ) -> SocketAddr {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let entry = tokio::time::timeout_at(deadline, rx.recv())
                .await
                .expect("recorder timed out")
                .expect("recorder closed");
            if entry.1 == payload {
                return entry.0;
            }
        }
    }

    fn freedom_dispatcher() -> Arc<Dispatcher> {
        let outbound: crate::config::OutboundConfig =
            serde_json::from_value(serde_json::json!({"protocol": "freedom", "tag": "direct"}))
                .unwrap();
        Arc::new(Dispatcher::build(None, &[], &[outbound]).unwrap())
    }

    #[tokio::test]
    async fn udp_session_expires_while_other_client_stays_active() {
        let (dest, mut rx, _) = start_udp_recorder().await;
        let settings = DokodemoSettings {
            rewrite_address: Some("127.0.0.1".to_string()),
            rewrite_port: dest.port(),
            ..Default::default()
        };
        let inbound = InboundConfig {
            listen: "127.0.0.1".to_string(),
            port: 0,
            protocol: "dokodemo-door".to_string(),
            settings: serde_json::json!({}),
            stream_settings: None,
            sniffing: None,
            tag: "doko-in".to_string(),
        };
        let handler = DokodemoInbound::new(
            &inbound,
            settings,
            freedom_dispatcher(),
            Arc::new(StatsRegistry::new()),
        )
        .unwrap();
        let listener_socket = Arc::new(TransportUdpSocket::bind("127.0.0.1:0").await.unwrap());
        let listener_addr = listener_socket.local_addr().unwrap();
        let listener = DokodemoUdpListener::Plain(listener_socket);
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let handler = Arc::new(handler);
        let udp_tasks = TaskTracker::new();
        let task_udp_tasks = udp_tasks.clone();
        let task = tokio::spawn(async move {
            handler
                .serve_udp_with_idle(
                    listener,
                    shutdown_rx,
                    Duration::from_millis(300),
                    Duration::from_millis(80),
                    task_udp_tasks,
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let active = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        silent.send_to(b"s1", listener_addr).await.unwrap();
        let src_s1 = next_recorder_payload(&mut rx, "s1").await;
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_millis(1000) {
            active.send_to(b"a", listener_addr).await.unwrap();
            let _ = next_recorder_payload(&mut rx, "a").await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        silent.send_to(b"s2", listener_addr).await.unwrap();
        let src_s2 = next_recorder_payload(&mut rx, "s2").await;
        assert_ne!(
            src_s2, src_s1,
            "silent session must be swept and respawned while other traffic continues"
        );
        let _ = shutdown_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("serve_udp must stop on shutdown")
            .unwrap()
            .unwrap();
        tokio::net::UdpSocket::bind(listener_addr).await.unwrap();
    }

    #[tokio::test]
    async fn closing_inlet_aborts_routes_holding_the_listener_socket() {
        let socket = Arc::new(TransportUdpSocket::bind_reuse("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let held = Arc::clone(&socket);
        let udp_tasks = TaskTracker::new();
        let mut routes = tokio::task::JoinSet::new();
        let tracked_tasks = udp_tasks.clone();
        let abort = routes.spawn(tracked_tasks.track_future(async move {
            let _held = held;
            std::future::pending::<()>().await;
        }));
        let (handle, _uplink) = UdpRouteHandle::channel();
        let handle = handle.abort_on_remove(abort);
        let mut sessions = UdpSessionTable::new(Duration::from_secs(1));
        let key = (
            SocketAddr::from(([127, 0, 0, 1], 40000)),
            Destination::from_host("127.0.0.1", 53),
        );
        sessions.entry_or_insert_with(key, || handle);
        drop(socket);
        assert!(tokio::net::UdpSocket::bind(addr).await.is_err());
        close_udp_inlet(sessions, routes, "udp-in").await;
        udp_tasks.close();
        udp_tasks.wait().await;
        tokio::net::UdpSocket::bind(addr).await.unwrap();
    }

    #[tokio::test]
    async fn zero_budget_abort_with_active_session_releases_listener_port_immediately() {
        let (dest, mut rx, _) = start_udp_recorder().await;
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let listen_loc = probe.local_addr().unwrap();
        drop(probe);
        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "inbounds": [{
                "protocol": "dokodemo-door",
                "tag": "doko-udp",
                "listen": "127.0.0.1",
                "port": listen_loc.port(),
                "settings": {
                    "network": "udp",
                    "rewriteAddress": "127.0.0.1",
                    "rewritePort": dest.port()
                }
            }],
            "outbounds": [{"protocol": "freedom", "tag": "direct"}]
        }))
        .unwrap();
        let server = crate::ProxyServer::new(config);
        server.start().await.unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"first", listen_loc).await.unwrap();
        let _ = next_recorder_payload(&mut rx, "first").await;
        server.stop_with_grace(Duration::ZERO).await.unwrap();
        assert_eq!(server.state().await, crate::server::ServerState::Stopped);
        tokio::net::UdpSocket::bind(listen_loc).await.unwrap();
    }

    #[tokio::test]
    async fn udp_shutdown_cancels_outbound_wait_and_releases_the_listener_port() {
        let hanging = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hanging_addr = hanging.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let double = tokio::spawn(async move {
            let (stream, _) = hanging.accept().await.unwrap();
            let _stream = stream;
            let _ = accepted_tx.send(());
            std::future::pending::<()>().await;
        });
        let outbound: crate::config::OutboundConfig = serde_json::from_value(serde_json::json!({
            "protocol": "vless",
            "tag": "hang",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": hanging_addr.port(),
                    "users": [{
                        "id": "12345678-1234-1234-1234-123456789abc",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {"serverName": "localhost"}
            }
        }))
        .unwrap();
        let dispatcher = Arc::new(Dispatcher::build(None, &[], &[outbound]).unwrap());
        let settings = DokodemoSettings {
            rewrite_address: Some("127.0.0.1".to_string()),
            rewrite_port: 53,
            ..Default::default()
        };
        let inbound = InboundConfig {
            listen: "127.0.0.1".to_string(),
            port: 0,
            protocol: "dokodemo-door".to_string(),
            settings: serde_json::json!({}),
            stream_settings: None,
            sniffing: None,
            tag: "doko-udp".to_string(),
        };
        let handler = Arc::new(
            DokodemoInbound::new(
                &inbound,
                settings,
                dispatcher,
                Arc::new(StatsRegistry::new()),
            )
            .unwrap(),
        );
        let listener_socket =
            Arc::new(TransportUdpSocket::bind_reuse("127.0.0.1:0").await.unwrap());
        let listener_addr = listener_socket.local_addr().unwrap();
        let listener = DokodemoUdpListener::Plain(listener_socket);
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let udp_tasks = TaskTracker::new();
        let task_udp_tasks = udp_tasks.clone();
        let task = tokio::spawn(async move {
            handler
                .serve_udp_with_idle(
                    listener,
                    shutdown_rx,
                    Duration::from_secs(60),
                    Duration::from_secs(60),
                    task_udp_tasks,
                )
                .await
        });
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"first", listener_addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), accepted_rx)
            .await
            .expect("route must reach the outbound")
            .unwrap();
        for _ in 0..128 {
            client.send_to(b"fill", listener_addr).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = shutdown_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("serve_udp must stop without the outbound returning")
            .unwrap()
            .unwrap();
        tokio::net::UdpSocket::bind(listener_addr).await.unwrap();
        double.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn udp_session_downlink_only_keeps_session_alive() {
        let (dest, mut rx, recorder) = start_udp_recorder().await;
        let settings = DokodemoSettings {
            rewrite_address: Some("127.0.0.1".to_string()),
            rewrite_port: dest.port(),
            ..Default::default()
        };
        let inbound = InboundConfig {
            listen: "127.0.0.1".to_string(),
            port: 0,
            protocol: "dokodemo-door".to_string(),
            settings: serde_json::json!({}),
            stream_settings: None,
            sniffing: None,
            tag: "doko-in".to_string(),
        };
        let handler = DokodemoInbound::new(
            &inbound,
            settings,
            freedom_dispatcher(),
            Arc::new(StatsRegistry::new()),
        )
        .unwrap();
        let listener_socket = Arc::new(TransportUdpSocket::bind("127.0.0.1:0").await.unwrap());
        let listener_addr = listener_socket.local_addr().unwrap();
        let listener = DokodemoUdpListener::Plain(listener_socket);
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let handler = Arc::new(handler);
        let udp_tasks = TaskTracker::new();
        let task_udp_tasks = udp_tasks.clone();
        let task = tokio::spawn(async move {
            handler
                .serve_udp_with_idle(
                    listener,
                    shutdown_rx,
                    Duration::from_millis(300),
                    Duration::from_millis(80),
                    task_udp_tasks,
                )
                .await
        });
        let (resume, hold) = std::sync::mpsc::channel();
        let clock_guard =
            tokio::task::spawn_blocking(move || hold.recv_timeout(Duration::from_secs(5)));
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"first", listener_addr).await.unwrap();
        let src_first = next_recorder_payload(&mut rx, "first").await;
        let mut buf = [0u8; 16];
        for seq in 0..10u8 {
            tokio::time::advance(Duration::from_millis(100)).await;
            recorder.send_to(&[seq], src_first).await.unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut buf))
                    .await
                    .unwrap_or_else(|_| panic!("missing downlink datagram {seq}"))
                    .unwrap();
            assert_eq!(from, listener_addr);
            assert_eq!(&buf[..n], &[seq]);
        }
        client.send_to(b"probe", listener_addr).await.unwrap();
        let src_probe = next_recorder_payload(&mut rx, "probe").await;
        resume.send(()).unwrap();
        clock_guard.await.unwrap().unwrap();
        assert_eq!(
            src_probe, src_first,
            "downlink-only traffic must keep the UDP session alive past the idle budget"
        );
        let _ = shutdown_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
}
