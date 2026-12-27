//! SOCKS5 inbound handler.
//!
//! SOCKS5 and HTTP share the listener's account policy. CONNECT uses the
//! dispatcher for outbound selection.
//!
//! When enabled, UDP ASSOCIATE binds an ephemeral relay socket and keeps
//! per-destination routes in an idle-timeout session table. Fragmented
//! datagrams (FRAG != 0) are dropped.

use crate::config::InboundConfig;
use crate::dispatcher::Dispatcher;
use crate::error::{ProxyError, ProxyResult};
use crate::inbound::{InboundConnection, InboundHandler};
use crate::outbound::Destination;
use crate::stats::StatsRegistry;
use bytes::{Buf, Bytes, BytesMut};
use xray_vless::protocol::Address;

use async_trait::async_trait;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use xray_transport::udp::{ActivityStamped, UdpSessionTable, UdpSocket as TransportUdpSocket};
use zeroize::Zeroize;

use super::timeouts::{CONN_IDLE, HANDSHAKE_TIMEOUT};
#[cfg(target_os = "linux")]
use super::udp_datagram::route_burst;
use super::udp_datagram::{
    MAX_UDP_PAYLOAD, UDP_ROUTE_SWEEP_TICK, UdpRouteDownlink, UdpRouteHandle, UdpTurn,
    route_datagram, run_routed_udp,
};

/// Wire maximum of a SOCKS5 request: VER CMD RSV ATYP + domain-length byte +
/// longest domain + port (RFC 1928 §5, ATYP=domain).
const SOCKS5_REQUEST_MAX_LEN: usize = 4 + 1 + u8::MAX as usize + 2;

/// SOCKS5 wire constants of the auth negotiation (RFC 1928 §5 / RFC 1929).
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_AUTH_PASSWORD: u8 = 0x02;
const SOCKS5_AUTH_NO_MATCHING_METHOD: u8 = 0xFF;
const SOCKS5_USER_PASS_VERSION: u8 = 0x01;

/// Compiled SOCKS5 authentication for one inbound (`settings.auth` +
/// `settings.accounts`; validated by `compile_socks_auth`). Empty accounts
/// mean no-auth; non-empty accounts require username/password auth.
#[derive(Clone, Default)]
pub(crate) struct SocksAuth {
    accounts: HashMap<String, String>,
}

impl SocksAuth {
    /// Build from accounts validated by `compile_socks_auth`.
    pub(crate) fn with_accounts(accounts: HashMap<String, String>) -> Self {
        Self { accounts }
    }

    fn is_required(&self) -> bool {
        !self.accounts.is_empty()
    }
}

/// Redacted `Debug`: account passwords must never reach a log line through
/// `{:?}` (same rule as `RealitySettings`).
impl fmt::Debug for SocksAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocksAuth")
            .field("accounts", &self.accounts.len())
            .finish()
    }
}

/// The SOCKS5 inbound's compiled settings: everything `SocksInbound` needs
/// from `settings`, parsed and validated once at startup.
#[derive(Clone, Debug, Default)]
pub(crate) struct SocksSettings {
    pub(crate) udp_enabled: bool,
    pub(crate) ip: Option<std::net::IpAddr>,
}

/// SOCKS5 inbound handler.
pub(crate) struct SocksInbound {
    /// Router plus outbound table; selects the outbound per connection.
    dispatcher: Arc<Dispatcher>,
    /// Inbound tag.
    tag: String,
    settings: SocksSettings,
    http: super::HttpInbound,
    /// Compiled authentication (`settings.auth` + `settings.accounts`).
    auth: SocksAuth,
    /// Compiled traffic-sniffing gate (`sniffing`).
    sniffing: crate::sniff::Sniffing,
    /// Stats registry for inbound/outbound traffic counters.
    stats: Arc<StatsRegistry>,
}

impl SocksInbound {
    /// Create a handler from the inbound configuration and its compiled
    /// settings.
    ///
    /// `settings` comes from [`crate::compile::compile_socks_settings`]; the
    /// handler never reads `InboundConfig::settings` itself.
    pub(crate) fn new(
        inbound: &InboundConfig,
        settings: SocksSettings,
        auth: SocksAuth,
        dispatcher: Arc<Dispatcher>,
        stats: Arc<StatsRegistry>,
    ) -> Self {
        let http = super::HttpInbound::new(
            inbound,
            super::HttpSettings {
                auth: super::HttpAuth::with_accounts(auth.accounts.clone()),
                allow_transparent: false,
            },
            dispatcher.clone(),
            stats.clone(),
        );
        let sniffing = dispatcher.sniffing_for(inbound);
        Self {
            dispatcher,
            tag: inbound.tag.clone(),
            settings,
            http,
            auth,
            sniffing,
            stats,
        }
    }

    async fn handle_connection(
        &self,
        mut conn: InboundConnection,
        handshake_timeout: Duration,
    ) -> ProxyResult<()> {
        let deadline = tokio::time::Instant::now() + handshake_timeout;
        let first = tokio::time::timeout_at(deadline, conn.stream.read_u8())
            .await
            .map_err(|_| ProxyError::Timeout)??;
        let mut socket = xray_transport::Prefixed::new(vec![first], conn.stream);
        if !matches!(first, 4 | 5) {
            conn.stream = Box::new(socket);
            return self.http.handle(conn).await;
        }
        let req = tokio::time::timeout_at(deadline, async {
            read_socks5_greeting(&mut socket, self.auth.is_required()).await?;
            if self.auth.is_required() {
                read_socks5_user_pass(&mut socket, &self.auth.accounts).await?;
            }
            read_socks5_request(&mut socket, self.settings.udp_enabled).await
        })
        .await
        .map_err(|_| ProxyError::Timeout)??;

        if req[1] == 1 {
            return self.handle_connect(socket, conn.source, &req).await;
        }
        let request = parse_socks5_destination(&req)?;
        let peer = conn.source.ip().to_canonical();
        let expected = SocketAddr::new(peer, request.port);
        let ip = conn
            .local_addr
            .map(|addr| addr.ip().to_canonical())
            .filter(|ip| !ip.is_unspecified())
            .unwrap_or_else(|| {
                if peer.is_ipv6() {
                    std::net::Ipv6Addr::LOCALHOST.into()
                } else {
                    std::net::Ipv4Addr::LOCALHOST.into()
                }
            });
        self.handle_udp_associate_with_idle(socket, ip, expected, CONN_IDLE, UDP_ROUTE_SWEEP_TICK)
            .await
    }

    /// Handle a CONNECT request (TCP relay), the pre-UDP behavior.
    async fn handle_connect<S>(
        &self,
        mut socket: S,
        peer_addr: std::net::SocketAddr,
        req: &[u8],
    ) -> ProxyResult<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        if req[1] != 0x01 {
            return Err(ProxyError::Protocol("Invalid SOCKS5 request".into()));
        }

        let destination = parse_socks5_destination(req)?;

        debug!("SOCKS5 request: {destination}");

        if self.sniffing.enabled() {
            write_reply(&mut socket, 0).await?;
        }

        // Sniffing gate: probes the client's first payload and, on
        // a hit, routes (and unless routeOnly, dials) by the sniffed domain.
        let (sniffed, mut client) =
            crate::sniff::sniff_tcp(socket, Bytes::new(), &self.sniffing, &destination).await;

        // Route through the dispatcher: routing rules select freedom,
        // blackhole or the VLESS+REALITY outbound.
        let (outbound_tag, remote) = match self
            .dispatcher
            .connect_tcp_routed(
                &self.tag,
                &sniffed.dial,
                &sniffed.route,
                Some(peer_addr),
                sniffed.protocol_str(),
                None,
            )
            .await
        {
            Ok(routed) => routed,
            Err(e) => {
                if !self.sniffing.enabled() {
                    let _ = write_reply(&mut client, dial_reply(&e)).await;
                }
                return Err(e.context(format!("[SOCKS5] route to {destination} failed")));
            }
        };

        if !self.sniffing.enabled() {
            write_reply(&mut client, 0).await?;
        }

        // Relay data bidirectionally; totals aggregate into the inbound and
        // outbound traffic counters once, when the relay finishes.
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
            "[SOCKS5] Relay closed: up={} down={} on route {:?}",
            relay_stats.bytes_up, relay_stats.bytes_down, destination
        );

        Ok(())
    }

    async fn handle_udp_associate_with_idle<S>(
        &self,
        mut socket: S,
        ip: std::net::IpAddr,
        expected: SocketAddr,
        idle: Duration,
        sweep_tick: Duration,
    ) -> ProxyResult<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let advertised = self
            .settings
            .ip
            .filter(|ip| !ip.is_unspecified())
            .unwrap_or(ip);
        if advertised.is_ipv4() != ip.is_ipv4() {
            write_reply(&mut socket, 8).await?;
            return Err(ProxyError::Protocol(
                "SOCKS5 UDP relay address family differs from control connection".into(),
            ));
        }
        let bind = SocketAddr::new(ip, 0);
        let client_udp = Arc::new(TransportUdpSocket::bind(&bind.to_string()).await?);
        let relay_port = client_udp.local_addr()?.port();
        let addr = match advertised {
            std::net::IpAddr::V4(ip) => Address::IPv4(ip.octets()),
            std::net::IpAddr::V6(ip) => Address::IPv6(ip.octets()),
        };
        let mut reply = socks_udp_reply_buffer(&addr, relay_port, 0);
        reply[0] = 5;
        socket.write_all(&reply).await?;
        socket.flush().await?;
        info!("[SOCKS5] UDP associate for {expected}, relay on port {relay_port}");

        let mut routes = UdpSessionTable::new(idle);
        self.pump_udp_association(&mut socket, &client_udp, &mut routes, expected, sweep_tick)
            .await?;

        // Dropping the table drops every route sender, ending the tasks.
        let remaining = routes.len();
        drop(routes);
        info!(
            "[SOCKS5] UDP associate closed for {} ({} route(s) at close)",
            expected, remaining
        );
        Ok(())
    }

    async fn pump_udp_association(
        &self,
        socket: &mut (impl tokio::io::AsyncRead + Unpin),
        client_udp: &Arc<TransportUdpSocket>,
        routes: &mut UdpSessionTable<Destination, UdpRouteHandle>,
        mut expected: SocketAddr,
        sweep_tick: Duration,
    ) -> ProxyResult<()> {
        #[cfg(target_os = "linux")]
        let mut tail = Vec::new();
        let mut recv_buf = BytesMut::with_capacity(SOCKS_UDP_SCRATCH);
        let mut ctrl_buf = [0u8; 256];
        let mut sweep =
            tokio::time::interval_at(tokio::time::Instant::now() + sweep_tick, sweep_tick);

        let (start, primary) = tokio::sync::oneshot::channel();
        let mut first_route = Some(start);
        let forward = async {
            let mut turn = UdpTurn::default();
            loop {
                recv_buf.clear();
                let _ = recv_buf.try_reclaim(SOCKS_UDP_SCRATCH);
                let (n, from, immediate) = tokio::select! {
                    r = recv_socks_udp(client_udp, &mut recv_buf) => r?,
                    _ = sweep.tick() => {
                        routes.sweep();
                        continue;
                    }
                };
                if !immediate {
                    turn = UdpTurn::default();
                }
                if n == 0 {
                    turn.account(1).await;
                    continue;
                }
                let Some(first) = take_udp_request(&mut recv_buf) else {
                    turn.account(1).await;
                    continue;
                };
                let Some(client) = accept_udp_source(&mut expected, from) else {
                    turn.account(1).await;
                    continue;
                };
                let spawn = |dest: &Destination| {
                    Some(start_udp_route(
                        &mut first_route,
                        client_udp.clone(),
                        dest.clone(),
                        self.dispatcher.clone(),
                        self.tag.clone(),
                        client,
                    ))
                };
                #[cfg(target_os = "linux")]
                if immediate {
                    let drained = ready_udp_tail(client_udp, client, &mut recv_buf, &mut tail);
                    route_burst(routes, first, &mut tail, spawn).await;
                    let drained = drained?;
                    for _ in 0..drained {
                        tokio::task::consume_budget().await;
                    }
                    turn.account(1 + drained).await;
                    continue;
                }
                route_datagram(routes, first.0, first.1, spawn).await;
                turn.account(1).await;
            }
        };
        let control = async {
            while socket.read(&mut ctrl_buf).await? != 0 {
                tokio::task::yield_now().await;
            }
            Ok(())
        };
        let intake = async {
            tokio::select! {
                result = forward => result,
                result = control => result,
            }
        };
        tokio::pin!(intake);
        tokio::select! {
            biased;
            result = &mut intake => result,
            () = PrimaryRoute::drive(primary) => intake.await,
        }
    }
}

/// Read exactly `buf.len()` bytes.
///
/// TCP has no message boundaries, so handshake stages must read to their
/// declared length instead of assuming one `read` returns one message. Bytes
/// beyond the requested length (e.g. a pipelined request after the greeting,
/// or early payload after a request) are left in the stream untouched.
async fn read_socks5_exact<S>(socket: &mut S, buf: &mut [u8]) -> ProxyResult<()>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut filled = 0;
    while filled < buf.len() {
        let n = socket.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Err(ProxyError::Protocol(
                "SOCKS5 connection closed mid-handshake".into(),
            ));
        }
        filled += n;
    }
    Ok(())
}

/// Drive the greeting stage (RFC 1928 §5): read VER + NMETHODS + methods and
/// reply with the selected method. With accounts configured only
/// username/password (0x02) is acceptable; otherwise only no-auth (0x00).
/// A client offering neither gets 0xFF and the connection is dropped.
async fn read_socks5_greeting<S>(socket: &mut S, auth_required: bool) -> ProxyResult<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut head = [0u8; 2];
    read_socks5_exact(socket, &mut head).await?;
    if head[0] != 0x05 {
        return Err(ProxyError::Protocol("Invalid SOCKS5 greeting".into()));
    }
    // NMETHODS bounds the list at 255 (u8), so the allocation is bounded.
    let mut methods = vec![0u8; head[1] as usize];
    read_socks5_exact(socket, &mut methods).await?;
    let expected = if auth_required {
        SOCKS5_AUTH_PASSWORD
    } else {
        SOCKS5_AUTH_NONE
    };
    if !methods.contains(&expected) {
        socket
            .write_all(&[0x05, SOCKS5_AUTH_NO_MATCHING_METHOD])
            .await?;
        return Err(ProxyError::Protocol(
            "no matching SOCKS5 authentication method".into(),
        ));
    }
    socket.write_all(&[0x05, expected]).await?;
    socket.flush().await?;
    Ok(())
}

/// Drive the username/password subnegotiation (RFC 1929): read ULEN, uname,
/// PLEN and passwd, verify against the configured accounts, reply status
/// 0x00/0xFF under the auth version byte 0x01. Both length bytes bound the
/// fields at 255, so the reads are bounded. Fails the connection on mismatch
/// like the auth-negotiation contract (mismatch closes the connection).
async fn read_socks5_user_pass<S>(
    socket: &mut S,
    accounts: &HashMap<String, String>,
) -> ProxyResult<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut head = [0u8; 2];
    read_socks5_exact(socket, &mut head).await?;
    if head[0] != SOCKS5_USER_PASS_VERSION {
        return Err(ProxyError::Protocol(
            "Invalid SOCKS5 username/password version".into(),
        ));
    }
    let mut user = vec![0u8; head[1] as usize];
    read_socks5_exact(socket, &mut user).await?;
    let mut plen = [0u8; 1];
    read_socks5_exact(socket, &mut plen).await?;
    let mut pass = vec![0u8; plen[0] as usize];
    read_socks5_exact(socket, &mut pass).await?;

    let ok = account_matches(accounts, &user, &pass);
    user.zeroize();
    pass.zeroize();

    // Status byte: 0x00 success, 0xFF failure (RFC 1929 §2).
    let status: u8 = if ok { 0x00 } else { 0xFF };
    socket
        .write_all(&[SOCKS5_USER_PASS_VERSION, status])
        .await?;
    socket.flush().await?;
    if !ok {
        return Err(ProxyError::Protocol(
            "invalid SOCKS5 username or password".into(),
        ));
    }
    Ok(())
}

/// Check credentials against the configured accounts. The password is
/// compared constant-time against the stored password or, for unknown
/// users, against a fixed dummy, so timing depends only on whether the
/// user exists and not on how much of a password matched. Credentials are
/// never logged.
///
/// Single authority for username/password account matching: the SOCKS5
/// user-pass subnegotiation and the HTTP `Proxy-Authorization: Basic` check
/// both route through here (AGENTS.md 密钥卫生: 比较走 constant-time).
pub(crate) fn account_matches(
    accounts: &HashMap<String, String>,
    user: &[u8],
    pass: &[u8],
) -> bool {
    let stored = std::str::from_utf8(user)
        .ok()
        .and_then(|name| accounts.get(name));
    const DUMMY: &str = "xray-rs auth dummy";
    let expected = stored.map(String::as_bytes).unwrap_or(DUMMY.as_bytes());
    bool::from(pass.ct_eq(expected)) && stored.is_some()
}

async fn write_reply(
    socket: &mut (impl tokio::io::AsyncWrite + Unpin),
    rep: u8,
) -> ProxyResult<()> {
    socket.write_all(&[5, rep, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    socket.flush().await?;
    Ok(())
}

fn dial_reply(error: &ProxyError) -> u8 {
    use crate::error::LayerError;
    use std::io::ErrorKind;
    use xray_transport::TransportError;
    match error {
        ProxyError::Context { source, .. } => dial_reply(source),
        ProxyError::SocksReply(code @ 1..=8) => *code,
        ProxyError::Timeout | ProxyError::Layer(LayerError::Transport(TransportError::Timeout)) => {
            6
        }
        ProxyError::Layer(LayerError::Transport(TransportError::AddressResolutionFailed(_))) => 4,
        ProxyError::Io(err) | ProxyError::Layer(LayerError::Transport(TransportError::Io(err))) => {
            match err.kind() {
                ErrorKind::PermissionDenied => 2,
                ErrorKind::NetworkUnreachable => 3,
                ErrorKind::HostUnreachable | ErrorKind::NotFound | ErrorKind::AddrNotAvailable => 4,
                ErrorKind::ConnectionRefused => 5,
                ErrorKind::TimedOut => 6,
                _ => 1,
            }
        }
        ProxyError::Connection(message) => {
            let message = message.to_ascii_lowercase();
            if message.contains("connection refused") {
                5
            } else if message.contains("network is unreachable") {
                3
            } else if message.contains("no route to host")
                || message.contains("failed to lookup address")
                || message.contains("resolve")
            {
                4
            } else if message.contains("permission denied") {
                2
            } else if message.contains("timed out") {
                6
            } else {
                1
            }
        }
        _ => 1,
    }
}

/// Read the request stage incrementally to its declared length (see
/// [`socks5_request_needed_len`]). Returns the request bytes; anything after
/// them (early payload) stays in the stream for the relay.
async fn read_socks5_request<S>(socket: &mut S, udp_enabled: bool) -> ProxyResult<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; SOCKS5_REQUEST_MAX_LEN];
    read_socks5_exact(socket, &mut buf[..3]).await?;
    if buf[0] != 0x05 {
        return Err(ProxyError::Protocol("Invalid SOCKS5 request".into()));
    }
    match buf[1] {
        1 => {}
        3 if udp_enabled => {}
        cmd => {
            write_reply(socket, 7).await?;
            return Err(ProxyError::Protocol(if cmd == 3 {
                "UDP association disabled by configuration".into()
            } else {
                format!("Unsupported SOCKS5 command: {cmd}")
            }));
        }
    }
    read_socks5_exact(socket, &mut buf[3..4]).await?;
    if !matches!(buf[3], 1 | 3 | 4) {
        write_reply(socket, 8).await?;
        return Err(ProxyError::Protocol("Invalid address type".into()));
    }
    read_socks5_exact(socket, &mut buf[4..5]).await?;
    let needed = socks5_request_needed_len(&buf)?;
    read_socks5_exact(socket, &mut buf[5..needed]).await?;
    buf.truncate(needed);
    Ok(buf)
}

/// A borrowed burst must always leave room for the next full datagram.
const SOCKS_UDP_SCRATCH: usize = MAX_UDP_PAYLOAD + 16 * 1024;

fn take_udp_payload(buf: &mut BytesMut, offset: usize) -> Bytes {
    if offset == buf.len() {
        Bytes::new()
    } else if buf.capacity() - buf.len() >= MAX_UDP_PAYLOAD {
        buf.advance(offset);
        buf.split().freeze()
    } else {
        Bytes::copy_from_slice(&buf[offset..])
    }
}

async fn recv_socks_udp(
    socket: &TransportUdpSocket,
    buf: &mut BytesMut,
) -> ProxyResult<(usize, SocketAddr, bool)> {
    let mut immediate = true;
    let mut receive = std::pin::pin!(socket.recv_buf_from(buf));
    let (len, from) = std::future::poll_fn(|cx| {
        let result = receive.as_mut().poll(cx);
        if result.is_pending() {
            immediate = false;
        }
        result
    })
    .await?;
    Ok((len, from, immediate))
}

fn take_udp_request(buf: &mut BytesMut) -> Option<(Destination, Bytes)> {
    match parse_socks_udp_request(buf) {
        SocksUdpParse::Ok {
            dest,
            payload_offset,
        } => Some((dest, take_udp_payload(buf, payload_offset))),
        SocksUdpParse::Fragmented => {
            debug!("[SOCKS5] dropped fragmented UDP datagram");
            None
        }
        SocksUdpParse::Malformed => {
            debug!("[SOCKS5] dropped malformed UDP datagram");
            None
        }
    }
}

/// Drain only after an immediately ready receive, never on the idle path.
/// Only the first receive in the association loop may establish the peer.
#[cfg(target_os = "linux")]
fn ready_udp_tail(
    socket: &TransportUdpSocket,
    client: SocketAddr,
    scratch: &mut BytesMut,
    tail: &mut Vec<(Destination, Bytes)>,
) -> ProxyResult<usize> {
    let received = socket.try_recv_batch_from(|frame, from| {
        if from != client || frame.is_empty() {
            return;
        }
        let SocksUdpParse::Ok {
            dest,
            payload_offset,
        } = parse_socks_udp_request(frame)
        else {
            return;
        };
        let payload = &frame[payload_offset..];
        scratch.clear();
        let owned = if scratch.capacity() >= MAX_UDP_PAYLOAD + payload.len() {
            scratch.extend_from_slice(payload);
            take_udp_payload(scratch, 0)
        } else {
            Bytes::copy_from_slice(payload)
        };
        tail.push((dest, owned));
    })?;
    Ok(received)
}

fn accept_udp_source(expected: &mut SocketAddr, from: SocketAddr) -> Option<SocketAddr> {
    if expected.ip().to_canonical() != from.ip().to_canonical()
        || (expected.port() != 0 && expected.port() != from.port())
    {
        return None;
    }
    *expected = from;
    Some(from)
}

/// SOCKS UDP replies go to the source locked by the association.
struct SocksUdpDownlink {
    client_udp: Arc<TransportUdpSocket>,
    client_addr: SocketAddr,
    intake_task: Option<tokio::task::Id>,
}

impl UdpRouteDownlink for SocksUdpDownlink {
    fn intake_task(&self) -> Option<tokio::task::Id> {
        self.intake_task
    }

    #[cfg(target_os = "linux")]
    fn batch_target(&self) -> Option<(&TransportUdpSocket, SocketAddr)> {
        Some((&self.client_udp, self.client_addr))
    }

    fn reply_buffer(&self, dest: &Destination, spare: usize) -> Vec<u8> {
        socks_udp_reply_buffer(&dest.address, dest.port, spare)
    }

    async fn deliver(&self, frame: &[u8]) -> ProxyResult<()> {
        self.client_udp.send_to(frame, self.client_addr).await?;
        Ok(())
    }
}

/// The first destination runs in the association task. On shutdown it
/// continues independently to drain the same bounded queue as other routes.
struct PrimaryRoute {
    task: Option<std::pin::Pin<Box<dyn Future<Output = ()> + Send>>>,
    runtime: tokio::runtime::Handle,
}

impl PrimaryRoute {
    fn start(
        first: &mut Option<tokio::sync::oneshot::Sender<Self>>,
        task: impl Future<Output = ()> + Send + 'static,
    ) {
        if let Some(first) = first.take() {
            let _ = first.send(Self {
                task: Some(Box::pin(task)),
                runtime: tokio::runtime::Handle::current(),
            });
        } else {
            tokio::spawn(task);
        }
    }

    async fn drive(rx: tokio::sync::oneshot::Receiver<Self>) {
        if let Ok(mut route) = rx.await {
            if let Some(task) = route.task.as_mut() {
                task.await;
            }
            route.task = None;
        }
    }
}

impl Drop for PrimaryRoute {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            self.runtime.spawn(task);
        }
    }
}

fn start_udp_route(
    first: &mut Option<tokio::sync::oneshot::Sender<PrimaryRoute>>,
    client_udp: Arc<TransportUdpSocket>,
    dest: Destination,
    dispatcher: Arc<Dispatcher>,
    inbound_tag: String,
    client_addr: SocketAddr,
) -> UdpRouteHandle {
    let (handle, uplink) = UdpRouteHandle::channel();
    let activity = handle.activity_stamp().clone();
    let downlink = SocksUdpDownlink {
        client_udp,
        client_addr,
        intake_task: first.as_ref().and_then(|_| tokio::task::try_id()),
    };
    PrimaryRoute::start(
        first,
        run_udp_route(downlink, dest, dispatcher, inbound_tag, uplink, activity),
    );
    handle
}

/// Route task: opens the routed outbound for this destination, then bridges
/// the associate's uplink channel and the outbound's datagram flow.
async fn run_udp_route(
    downlink: SocksUdpDownlink,
    dest: Destination,
    dispatcher: Arc<Dispatcher>,
    inbound_tag: String,
    uplink: mpsc::Receiver<Bytes>,
    activity: Arc<std::sync::atomic::AtomicU64>,
) {
    let mut uplink = uplink;
    let result = run_routed_udp(
        &dispatcher,
        &inbound_tag,
        "[SOCKS5]",
        &dest,
        downlink.client_addr,
        &mut uplink,
        &downlink,
        &activity,
    )
    .await;
    if let Err(e) = result {
        warn!("[SOCKS5] UDP route to {} ended: {e:#}", dest);
    }
}

/// Parse a SOCKS5 UDP request header (RFC 1928 §7).
/// `Ok` yields the destination and payload; `Fragmented` covers FRAG != 0,
/// which this parser does not support; `Malformed` covers truncation and
/// reserved bytes.
fn parse_socks_udp_request(buf: &[u8]) -> SocksUdpParse {
    if buf.len() < 4 || buf[0] != 0 || buf[1] != 0 {
        return SocksUdpParse::Malformed;
    }
    if buf[2] != 0 {
        return SocksUdpParse::Fragmented;
    }
    let mut offset = 4usize;
    let (address, port) = match buf[3] {
        0x01 => {
            if buf.len() < offset + 6 {
                return SocksUdpParse::Malformed;
            }
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&buf[4..8]);
            offset += 4;
            let port = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
            offset += 2;
            (Address::IPv4(octets), port)
        }
        0x03 => {
            let Some(&length_byte) = buf.get(offset) else {
                return SocksUdpParse::Malformed;
            };
            let len = usize::from(length_byte);
            if buf.len() < offset + 1 + len + 2 {
                return SocksUdpParse::Malformed;
            }
            offset += 1;
            let domain = String::from_utf8_lossy(&buf[offset..offset + len]).into_owned();
            offset += len;
            let port = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
            offset += 2;
            (Address::Domain(domain), port)
        }
        0x04 => {
            if buf.len() < offset + 18 {
                return SocksUdpParse::Malformed;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[4..20]);
            offset += 16;
            let port = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
            offset += 2;
            (Address::IPv6(octets), port)
        }
        _ => return SocksUdpParse::Malformed,
    };

    SocksUdpParse::Ok {
        dest: Destination::new(address, port),
        payload_offset: offset,
    }
}

/// Outcome of parsing a SOCKS5 UDP request header.
enum SocksUdpParse {
    /// Complete header: the destination and where its payload starts.
    Ok {
        dest: Destination,
        payload_offset: usize,
    },
    /// Fragmented datagram (FRAG != 0): unsupported, drop.
    Fragmented,
    /// Truncated or reserved bytes wrong: drop.
    Malformed,
}

/// SOCKS5 UDP reply header (FRAG = 0).
fn socks_udp_reply_buffer(address: &Address, port: u16, spare: usize) -> Vec<u8> {
    let (atyp, bytes): (u8, &[u8]) = match address {
        Address::IPv4(octets) => (0x01, octets),
        Address::IPv6(octets) => (0x04, octets),
        Address::Domain(domain) => (0x03, domain.as_bytes()),
    };
    let header_len = 4 + usize::from(atyp == 0x03) + bytes.len() + 2;
    let mut out = Vec::with_capacity(header_len + spare);
    out.extend_from_slice(&[0, 0, 0, atyp]);
    if atyp == 0x03 {
        out.push(bytes.len() as u8);
    }
    out.extend_from_slice(bytes);
    out.extend_from_slice(&port.to_be_bytes());
    out
}

/// Parse a CONNECT request into its destination, validating the declared
/// length first: a short read is client-controlled input and must be
/// rejected with an error instead of an out-of-bounds panic.
pub(crate) fn parse_socks5_destination(req: &[u8]) -> ProxyResult<Destination> {
    let needed = socks5_request_needed_len(req)?;
    if req.len() < needed {
        return Err(ProxyError::Protocol(format!(
            "Truncated SOCKS5 request: need {needed} bytes, got {}",
            req.len()
        )));
    }
    let (address, port) = match req[3] {
        0x01 => {
            // IPv4
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&req[4..8]);
            (Address::IPv4(octets), u16::from_be_bytes([req[8], req[9]]))
        }
        0x03 => {
            // Domain
            let len = req[4] as usize;
            let domain = String::from_utf8_lossy(&req[5..5 + len]).to_string();
            (
                Address::Domain(domain),
                u16::from_be_bytes([req[5 + len], req[6 + len]]),
            )
        }
        0x04 => {
            // IPv6
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&req[4..20]);
            (
                Address::IPv6(octets),
                u16::from_be_bytes([req[20], req[21]]),
            )
        }
        _ => return Err(ProxyError::Protocol("Invalid address type".into())),
    };
    Ok(Destination::new(address, port))
}

/// Required total byte length of a SOCKS5 request (VER CMD RSV ATYP +
/// addr + port) given its ATYP byte, so truncated client input is rejected
/// with an error instead of an out-of-bounds panic.
pub(crate) fn socks5_request_needed_len(req: &[u8]) -> ProxyResult<usize> {
    let addr_type = req
        .get(3)
        .copied()
        .ok_or_else(|| ProxyError::Protocol("Truncated SOCKS5 request".into()))?;
    Ok(match addr_type {
        0x01 => 4 + 4 + 2,
        0x04 => 4 + 16 + 2,
        0x03 => {
            let len = req
                .get(4)
                .copied()
                .ok_or_else(|| ProxyError::Protocol("Truncated SOCKS5 request".into()))?;
            4 + 1 + len as usize + 2
        }
        _ => return Err(ProxyError::Protocol("Invalid address type".into())),
    })
}

#[async_trait]
impl InboundHandler for SocksInbound {
    async fn handle(&self, conn: InboundConnection) -> ProxyResult<()> {
        self.handle_connection(conn, HANDSHAKE_TIMEOUT)
            .await
            .map_err(|e| ProxyError::Protocol(format!("{e:#}")))
    }

    fn tag(&self) -> &str {
        &self.tag
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn build_socks_udp_reply(address: &Address, port: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = socks_udp_reply_buffer(address, port, payload.len());
        frame.extend_from_slice(payload);
        frame
    }

    fn arb_udp_address() -> impl Strategy<Value = Address> {
        prop_oneof![
            any::<[u8; 4]>().prop_map(Address::IPv4),
            any::<[u8; 16]>().prop_map(Address::IPv6),
            "[a-z0-9.-]{1,63}".prop_map(Address::Domain),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn socks_udp_reply_roundtrips(
            address in arb_udp_address(),
            port in any::<u16>(),
            payload in prop::collection::vec(any::<u8>(), 0..1024),
        ) {
            let frame = build_socks_udp_reply(&address, port, &payload);
            match parse_socks_udp_request(&frame) {
                SocksUdpParse::Ok {
                    dest,
                    payload_offset,
                } => {
                    prop_assert_eq!(dest, Destination::new(address, port));
                    prop_assert_eq!(&frame[payload_offset..], &payload[..]);
                }
                _ => prop_assert!(false, "a built reply must parse"),
            }
        }

        #[test]
        fn socks_udp_classification_follows_the_header_fields(
            frame in prop::collection::vec(any::<u8>(), 0..300),
        ) {
            let expected = if frame.len() < 4 || frame[0] != 0 || frame[1] != 0 {
                "malformed"
            } else if frame[2] != 0 {
                "fragmented"
            } else {
                let address_len = match frame[3] {
                    0x01 => Some(4),
                    0x04 => Some(16),
                    0x03 => frame.get(4).map(|len| 1 + usize::from(*len)),
                    _ => None,
                };
                match address_len {
                    Some(len) if frame.len() >= 4 + len + 2 => "ok",
                    _ => "malformed",
                }
            };
            let verdict = parse_socks_udp_request(&frame);
            match (expected, &verdict) {
                ("malformed", SocksUdpParse::Malformed)
                | ("fragmented", SocksUdpParse::Fragmented)
                | ("ok", SocksUdpParse::Ok { .. }) => {}
                _ => prop_assert!(false, "frame {frame:02x?} classified wrongly"),
            }
            if let SocksUdpParse::Ok { payload_offset, .. } = verdict {
                let header_len = match frame[3] {
                    0x01 => 10,
                    0x04 => 22,
                    _ => 4 + 1 + usize::from(frame[4]) + 2,
                };
                prop_assert_eq!(payload_offset, header_len);
            }
        }

        #[test]
        fn socks_udp_truncated_header_is_never_accepted(
            address in arb_udp_address(),
            port in any::<u16>(),
            payload in prop::collection::vec(any::<u8>(), 0..64),
            cut in 0usize..64,
        ) {
            let frame = build_socks_udp_reply(&address, port, &payload);
            let header_len = frame.len() - payload.len();
            let cut = cut % (header_len + 1);
            let parsed = parse_socks_udp_request(&frame[..cut]);
            if cut < header_len {
                prop_assert!(matches!(parsed, SocksUdpParse::Malformed));
            } else {
                match parsed {
                    SocksUdpParse::Ok { payload_offset, .. } => {
                        prop_assert_eq!(payload_offset, header_len);
                        prop_assert_eq!(&frame[payload_offset..cut], &frame[header_len..cut]);
                    }
                    _ => prop_assert!(false, "a complete header must parse"),
                }
            }
        }
    }

    #[test]
    fn test_request_needed_len_rejects_truncated_ipv4() {
        let req = [0x05, 0x01, 0x00, 0x01, 10, 0, 0];
        let needed = socks5_request_needed_len(&req).unwrap();
        assert_eq!(needed, 10);
        assert!(req.len() < needed);
    }

    #[test]
    fn test_request_needed_len_domain_ipv6_and_invalid() {
        let domain = [0x05, 0x01, 0x00, 0x03, 9];
        assert_eq!(socks5_request_needed_len(&domain).unwrap(), 4 + 1 + 9 + 2);
        assert_eq!(
            socks5_request_needed_len(&[0x05, 0x01, 0x00, 0x04]).unwrap(),
            22
        );
        assert!(socks5_request_needed_len(&[0x05, 0x01, 0x00]).is_err());
        assert!(socks5_request_needed_len(&[0x05, 0x01, 0x00, 0x03]).is_err());
        assert!(socks5_request_needed_len(&[0x05, 0x01, 0x00, 0x7f]).is_err());
    }

    /// Greeting and request arrive in arbitrary fragments; the handshake
    /// must read incrementally instead of assuming one read per message.
    #[tokio::test]
    async fn test_handshake_reads_fragmented_greeting_and_request() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let task = tokio::spawn(async move {
            read_socks5_greeting(&mut server, false).await.unwrap();
            read_socks5_request(&mut server, true).await.unwrap()
        });

        // Greeting split byte-by-byte.
        client.write_all(&[0x05]).await.unwrap();
        client.flush().await.unwrap();
        client.write_all(&[0x01, 0x00]).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [0x05, 0x00]);

        // Request split mid-header and mid-domain.
        client.write_all(&[0x05, 0x01]).await.unwrap();
        client.write_all(&[0x00, 0x03, 9]).await.unwrap();
        client.write_all(b"localhos").await.unwrap();
        client.write_all(b"t").await.unwrap();
        client.write_all(&1080u16.to_be_bytes()).await.unwrap();

        let req = task.await.unwrap();
        assert_eq!(
            parse_socks5_destination(&req).unwrap(),
            Destination::domain("localhost", 1080)
        );
    }

    /// A handler with accounts compiled in (`auth: "password"`).
    fn a_socks_handler_with_accounts(accounts: &[(&str, &str)]) -> SocksInbound {
        let inbound = InboundConfig {
            listen: "127.0.0.1".to_string(),
            port: 1080,
            protocol: "socks".to_string(),
            settings: serde_json::json!({}),
            stream_settings: None,
            sniffing: None,
            tag: "socks-in".to_string(),
        };
        SocksInbound::new(
            &inbound,
            SocksSettings::default(),
            SocksAuth {
                accounts: accounts
                    .iter()
                    .map(|(user, pass)| (user.to_string(), pass.to_string()))
                    .collect(),
            },
            Arc::new(Dispatcher::empty()),
            Arc::new(StatsRegistry::new()),
        )
    }

    fn connection(stream: impl crate::inbound::AsyncStream + 'static) -> InboundConnection {
        InboundConnection {
            source: "127.0.0.1:9999".parse().unwrap(),
            local_addr: Some("127.0.0.1:1080".parse().unwrap()),
            original_dest: None,
            tls_info: None,
            stream: Box::new(stream),
        }
    }

    #[test]
    fn socks_auth_users_alias_requires_password_and_accounts_take_precedence() {
        let mut inbound: InboundConfig = serde_json::from_value(serde_json::json!({
            "protocol":"socks", "settings":{"users":[{"user":"a","pass":"b"}]}
        }))
        .unwrap();
        let compile = crate::compile::compile_socks_auth;
        assert!(compile(&inbound).is_err());
        inbound.settings["auth"] = "password".into();
        assert_eq!(compile(&inbound).unwrap().accounts["a"], "b");
        inbound.settings["accounts"] = serde_json::json!({"a":"c"});
        assert_eq!(compile(&inbound).unwrap().accounts["a"], "c");
        inbound.settings["accounts"] = serde_json::json!([]);
        assert!(compile(&inbound).is_err());
    }

    #[test]
    fn udp_requires_opt_in_and_ip_literal() {
        let mut inbound: InboundConfig = serde_json::from_value(serde_json::json!({
            "protocol":"socks","settings":{}
        }))
        .unwrap();
        let compile = crate::compile::compile_socks_settings;
        assert!(!compile(&inbound).unwrap().udp_enabled);
        inbound.settings["ip"] = "invalid".into();
        assert!(compile(&inbound).is_err());
    }

    #[tokio::test]
    async fn unsupported_command_and_address_reply_without_waiting_for_body() {
        for (cmd, atyp, rep) in [(2, 1, 7), (99, 1, 7), (1, 99, 8)] {
            let handler = a_socks_handler_with_accounts(&[]);
            let (mut client, server) = tokio::io::duplex(128);
            client.write_all(&[5, 1, 0, 5, cmd, 0, atyp]).await.unwrap();
            client.shutdown().await.unwrap();
            handler.handle(connection(server)).await.unwrap_err();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 0, 5, rep, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
    }

    #[tokio::test]
    async fn sniffing_flushes_success_before_payload_and_never_replies_twice() {
        let mut handler = a_socks_handler_with_accounts(&[]);
        handler.sniffing = crate::sniff::Sniffing::from_config(
            Some(&serde_json::from_value(serde_json::json!({"enabled":true})).unwrap()),
            None,
            vec![],
        );
        let (mut client, server) = tokio::io::duplex(128);
        client
            .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let task = tokio::spawn(async move {
            handler
                .handle(connection(tokio::io::BufWriter::new(server)))
                .await
        });
        let mut reply = [0; 12];
        tokio::time::timeout(Duration::from_millis(100), client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, [5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        client.shutdown().await.unwrap();
        task.await.unwrap().unwrap_err();
        assert_eq!(client.read(&mut reply).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn mixed_http_port_uses_socks_credentials() {
        for (auth, status) in [("", "407"), ("Proxy-Authorization: Basic YTpi\r\n", "503")] {
            let handler = a_socks_handler_with_accounts(&[("a", "b")]);
            let (mut client, server) = tokio::io::duplex(512);
            client
                .write_all(
                    format!("GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n{auth}\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            client.shutdown().await.unwrap();
            let _ = handler.handle(connection(server)).await;
            let mut reply = String::new();
            client.read_to_string(&mut reply).await.unwrap();
            assert!(reply.starts_with(&format!("HTTP/1.1 {status}")), "{reply}");
        }
    }

    #[test]
    fn udp_advertised_address_must_match_single_family_listener() {
        for (listen, ip) in [
            ("127.0.0.1", "::1"),
            ("0.0.0.0", "2001:db8::1"),
            ("[::1]", "192.0.2.1"),
        ] {
            let inbound = serde_json::from_value(serde_json::json!({
                "protocol":"socks","listen":listen,"settings":{"udp":true,"ip":ip}
            }))
            .unwrap();
            let error = crate::compile::compile_socks_settings(&inbound).unwrap_err();
            assert!(error.to_string().contains("settings.ip"));
        }
    }

    async fn udp_control_reply(local: &str, advertised: &str) -> Vec<u8> {
        let inbound = serde_json::from_value(serde_json::json!({
            "protocol":"socks","listen":"::","settings":{"udp":true,"ip":advertised}
        }))
        .unwrap();
        let handler = SocksInbound::new(
            &inbound,
            crate::compile::compile_socks_settings(&inbound).unwrap(),
            SocksAuth::default(),
            Arc::new(Dispatcher::empty()),
            Arc::new(StatsRegistry::new()),
        );
        let (mut client, server) = tokio::io::duplex(128);
        client
            .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let mut conn = connection(server);
        conn.local_addr = Some(local.parse().unwrap());
        conn.source = SocketAddr::new(conn.local_addr.unwrap().ip(), 9999);
        let result = handler.handle(conn).await;
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(result.is_ok(), reply[3] == 0);
        reply
    }

    #[tokio::test]
    async fn dual_stack_rejects_cross_family_udp_before_success() {
        for (local, ip) in [
            ("127.0.0.1:1080", "::1"),
            ("[::1]:1080", "192.0.2.1"),
            ("[::ffff:127.0.0.1]:1080", "2001:db8::1"),
        ] {
            assert_eq!(
                udp_control_reply(local, ip).await,
                [5, 0, 5, 8, 0, 1, 0, 0, 0, 0, 0, 0]
            );
        }
    }

    #[tokio::test]
    async fn udp_reply_advertises_same_family_ip_but_binds_locally() {
        let v4 = udp_control_reply("127.0.0.1:1080", "192.0.2.1").await;
        assert_eq!(&v4[..10], &[5, 0, 5, 0, 0, 1, 192, 0, 2, 1]);
        assert_ne!(&v4[10..], &[0, 0]);
        if std::env::var_os("CI").is_none() && tokio::net::UdpSocket::bind("[::1]:0").await.is_err()
        {
            return;
        }
        for (configured, expected) in [("2001:db8::1", "2001:db8::1"), ("::", "::1")] {
            let reply = udp_control_reply("[::1]:1080", configured).await;
            assert_eq!(&reply[..6], &[5, 0, 5, 0, 0, 4]);
            assert_eq!(
                &reply[6..22],
                &expected.parse::<std::net::Ipv6Addr>().unwrap().octets()
            );
            assert_ne!(&reply[22..], &[0, 0]);
        }
    }

    #[test]
    fn dial_failures_preserve_socks_reply_codes_through_context() {
        use std::io::ErrorKind;
        for (kind, rep) in [
            (ErrorKind::PermissionDenied, 2),
            (ErrorKind::NetworkUnreachable, 3),
            (ErrorKind::HostUnreachable, 4),
            (ErrorKind::ConnectionRefused, 5),
            (ErrorKind::TimedOut, 6),
            (ErrorKind::Other, 1),
        ] {
            assert_eq!(
                dial_reply(&ProxyError::Io(kind.into()).context("dial")),
                rep
            );
        }
        assert_eq!(
            dial_reply(&ProxyError::Connection(
                "I/O error: Connection refused (os error 111)".into()
            )),
            5
        );
        assert_eq!(dial_reply(&ProxyError::Timeout), 6);
    }

    #[tokio::test]
    async fn disabled_sniffing_reports_dispatch_failure_instead_of_success() {
        let handler = a_socks_handler_with_accounts(&[]);
        let (mut client, server) = tokio::io::duplex(128);
        client
            .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        handler.handle(connection(server)).await.unwrap_err();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0, 5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[tokio::test(start_paused = true)]
    async fn http_and_socks_share_the_initial_handshake_deadline() {
        let handler = a_socks_handler_with_accounts(&[]);
        for byte in [b'G', 5] {
            let (mut client, server) = tokio::io::duplex(128);
            client.write_all(&[byte]).await.unwrap();
            let start = tokio::time::Instant::now();
            let result = handler
                .handle_connection(connection(server), HANDSHAKE_TIMEOUT)
                .await;
            assert!(start.elapsed().abs_diff(HANDSHAKE_TIMEOUT) < Duration::from_millis(20));
            assert!(matches!(result, Err(ProxyError::Timeout)));
        }
    }

    #[tokio::test]
    async fn udp_wildcard_advertises_control_ip_and_request_cannot_redirect_source() {
        let outbound =
            serde_json::from_value(serde_json::json!({"protocol":"freedom","tag":"direct"}))
                .unwrap();
        let mut handler = a_socks_handler_with_accounts(&[]);
        handler.dispatcher = Arc::new(Dispatcher::build(None, &[], &[outbound]).unwrap());
        handler.settings.udp_enabled = true;
        handler.settings.ip = Some("0.0.0.0".parse().unwrap());
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (dest, mut rx, _) = start_udp_recorder().await;
        let (mut control, server) = tokio::io::duplex(128);
        let task = tokio::spawn(async move { handler.handle(connection(server)).await });
        control
            .write_all(&[5, 1, 0, 5, 3, 0, 1, 192, 0, 2, 1])
            .await
            .unwrap();
        control
            .write_u16(client.local_addr().unwrap().port())
            .await
            .unwrap();
        let mut reply = [0; 12];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..10], &[5, 0, 5, 0, 0, 1, 127, 0, 0, 1]);
        let relay = SocketAddr::new(
            client.local_addr().unwrap().ip(),
            u16::from_be_bytes([reply[10], reply[11]]),
        );
        other
            .send_to(&socks_udp_frame(dest, "other"), relay)
            .await
            .unwrap();
        client
            .send_to(&socks_udp_frame(dest, "client"), relay)
            .await
            .unwrap();
        let (_, payload) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload, "client");
        drop(control);
        task.await.unwrap().unwrap();
    }

    /// The open-proxy bug this module once had: with accounts configured, a
    /// client offering only no-auth must get 0xFF, not a free session.
    #[tokio::test]
    async fn auth_required_greeting_rejects_a_no_auth_client() {
        let handler = a_socks_handler_with_accounts(&[("user", "pass")]);
        let (mut client, server) = tokio::io::duplex(64);
        let task = tokio::spawn(async move {
            handler
                .handle_connection(connection(server), HANDSHAKE_TIMEOUT)
                .await
        });

        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [0x05, 0xFF]);

        let err = task.await.unwrap().unwrap_err().to_string();
        assert!(
            err.contains("no matching SOCKS5 authentication method"),
            "{err}"
        );
    }

    /// With accounts configured the server picks username/password and the
    /// subnegotiation (fragmented like a real stream) gates the request read.
    #[tokio::test]
    async fn user_pass_auth_with_valid_credentials_reaches_the_request() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let accounts = HashMap::from([("user".to_string(), "pass".to_string())]);
        let task = tokio::spawn(async move {
            read_socks5_greeting(&mut server, true).await.unwrap();
            read_socks5_user_pass(&mut server, &accounts).await.unwrap();
            read_socks5_request(&mut server, true).await.unwrap()
        });

        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [0x05, 0x02]);

        client.write_all(&[0x01, 0x04]).await.unwrap();
        client.write_all(b"user").await.unwrap();
        client.write_all(&[0x04]).await.unwrap();
        client.write_all(b"pass").await.unwrap();
        let mut auth = [0u8; 2];
        client.read_exact(&mut auth).await.unwrap();
        assert_eq!(auth, [0x01, 0x00]);

        client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 10, 0, 0, 1])
            .await
            .unwrap();
        client.write_all(&80u16.to_be_bytes()).await.unwrap();

        let req = task.await.unwrap();
        assert_eq!(req, vec![0x05, 0x01, 0x00, 0x01, 10, 0, 0, 1, 0, 80]);
    }

    /// Wrong password and unknown user both get the 0xFF status and kill the
    /// connection; a non-UTF-8 username can never match a configured one.
    #[tokio::test]
    async fn user_pass_auth_rejects_bad_credentials() {
        for (user, pass) in [
            (&b"user"[..], &b"hack"[..]),
            (&b"nobody"[..], &b"pass"[..]),
            (&[0xffu8, 0xfe][..], &b"pass"[..]),
        ] {
            let (mut client, mut server) = tokio::io::duplex(64);
            let accounts = HashMap::from([("user".to_string(), "pass".to_string())]);
            let task = tokio::spawn(async move {
                read_socks5_greeting(&mut server, true).await.unwrap();
                read_socks5_user_pass(&mut server, &accounts).await
            });

            client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut method = [0u8; 2];
            client.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [0x05, 0x02]);

            client.write_all(&[0x01, user.len() as u8]).await.unwrap();
            client.write_all(user).await.unwrap();
            client.write_all(&[pass.len() as u8]).await.unwrap();
            client.write_all(pass).await.unwrap();

            let mut auth = [0u8; 2];
            client.read_exact(&mut auth).await.unwrap();
            assert_eq!(auth, [0x01, 0xFF], "{user:?}: {pass:?}");
            assert!(task.await.unwrap().is_err());
        }
    }

    /// The account check accepts exactly the configured pair and nothing
    /// else (wrong password, unknown user, empty password, non-UTF-8 user).
    #[test]
    fn account_matches_pins_exact_credential_sets() {
        let accounts = HashMap::from([("user".to_string(), "pass".to_string())]);
        assert!(account_matches(&accounts, b"user", b"pass"));
        assert!(!account_matches(&accounts, b"user", b"hack"));
        assert!(!account_matches(&accounts, b"user", b""));
        assert!(!account_matches(&accounts, b"nobody", b"pass"));
        assert!(!account_matches(&accounts, &[0xff, 0xfe], b"pass"));
    }

    /// Payload that arrives together with (or after) the request must stay
    /// in the stream for the relay, not be swallowed by the handshake.
    #[tokio::test]
    async fn test_request_read_leaves_early_payload_in_stream() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let mut bytes = vec![0x05, 0x01, 0x00, 0x01, 10, 0, 0, 1];
        bytes.extend_from_slice(&443u16.to_be_bytes());
        bytes.extend_from_slice(b"early");
        client.write_all(&bytes).await.unwrap();

        let req = read_socks5_request(&mut server, true).await.unwrap();
        assert_eq!(req.len(), 10);

        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"early");
    }

    /// EOF in the middle of any handshake stage is an error, not a hang.
    #[tokio::test]
    async fn test_greeting_eof_mid_handshake_is_error() {
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&[0x05, 0x02]).await.unwrap(); // claims 2 methods, sends none
        drop(client);
        assert!(read_socks5_greeting(&mut server, false).await.is_err());
    }

    #[test]
    fn test_parse_destination_ipv6_canonical_and_truncated_rejected() {
        let mut req = vec![0x05, 0x01, 0x00, 0x04];
        req.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
        ]);
        req.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(
            parse_socks5_destination(&req).unwrap(),
            Destination::new(
                Address::IPv6([
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01
                ]),
                443
            )
        );
        // Truncated: header claims IPv6 but the 16 address bytes are short.
        let short = [0x05, 0x01, 0x00, 0x04, 0x20, 0x01, 0x0d, 0xb8, 0, 0];
        assert!(parse_socks5_destination(&short).is_err());
    }

    #[test]
    fn socks_udp_handoff_shares_a_burst_and_keeps_space_for_a_maximum_packet() {
        let mut buf = BytesMut::with_capacity(SOCKS_UDP_SCRATCH);
        let start = buf.as_ptr();
        let mut queued = Vec::with_capacity(12);
        let (_, allocations) = crate::test_alloc::allocations_during(|| {
            for i in 0..12 {
                buf.clear();
                let _ = buf.try_reclaim(SOCKS_UDP_SCRATCH);
                buf.resize(1210, i);
                queued.push(take_udp_payload(&mut buf, 10));
            }
        });
        assert!(allocations <= 1, "{allocations} allocations for 12 packets");
        buf.clear();
        assert!(buf.capacity() >= MAX_UDP_PAYLOAD);
        buf.resize(MAX_UDP_PAYLOAD, 255);
        let large = take_udp_payload(&mut buf, 10);
        assert_eq!(large.len(), MAX_UDP_PAYLOAD - 10);
        assert!(large.iter().all(|&b| b == 255));
        for (i, packet) in queued.iter().enumerate() {
            assert_eq!(packet.len(), 1200);
            assert!(packet.iter().all(|&b| b == i as u8));
        }

        drop(queued);
        buf.clear();
        assert!(buf.try_reclaim(SOCKS_UDP_SCRATCH));
        assert_eq!(buf.as_ptr(), start);
    }

    #[test]
    fn test_parse_socks_udp_request_ipv4() {
        let mut buf = vec![0, 0, 0, 0x01, 10, 0, 0, 1];
        buf.extend_from_slice(&53u16.to_be_bytes());
        buf.extend_from_slice(b"ping");

        match parse_socks_udp_request(&buf) {
            SocksUdpParse::Ok {
                dest,
                payload_offset,
            } => {
                assert_eq!(dest, Destination::new(Address::IPv4([10, 0, 0, 1]), 53));
                assert_eq!(&buf[payload_offset..], b"ping");
            }
            _ => panic!("expected Ok"),
        }
    }

    #[test]
    fn test_parse_socks_udp_request_domain() {
        let mut buf = vec![0, 0, 0, 0x03, 9];
        buf.extend_from_slice(b"localhost");
        buf.extend_from_slice(&5353u16.to_be_bytes());
        buf.extend_from_slice(b"x");

        match parse_socks_udp_request(&buf) {
            SocksUdpParse::Ok {
                dest,
                payload_offset,
            } => {
                assert_eq!(dest, Destination::domain("localhost", 5353));
                assert_eq!(&buf[payload_offset..], b"x");
            }
            _ => panic!("expected Ok"),
        }
    }

    #[test]
    fn test_parse_socks_udp_request_fragmented_dropped() {
        let buf = vec![0, 0, 2, 0x01, 10, 0, 0, 1, 0, 53];
        assert!(matches!(
            parse_socks_udp_request(&buf),
            SocksUdpParse::Fragmented
        ));
    }

    #[test]
    fn test_parse_socks_udp_request_malformed() {
        assert!(matches!(
            parse_socks_udp_request(&[0, 0, 0]),
            SocksUdpParse::Malformed
        ));
        assert!(matches!(
            parse_socks_udp_request(&[1, 0, 0, 0x01, 10, 0, 0, 1, 0, 53]),
            SocksUdpParse::Malformed
        ));
        // Truncated IPv4 header.
        assert!(matches!(
            parse_socks_udp_request(&[0, 0, 0, 0x01, 10, 0]),
            SocksUdpParse::Malformed
        ));
    }

    /// The minimal truncated header for every ATYP must stay malformed; the
    /// domain case used to read its length byte out of bounds.
    #[test]
    fn a_four_byte_udp_header_is_malformed_for_every_atyp() {
        for atyp in [0x01, 0x03, 0x04] {
            let buf = [0, 0, 0, atyp];
            assert!(
                matches!(parse_socks_udp_request(&buf), SocksUdpParse::Malformed),
                "ATYP {atyp:#04x} without an address must be malformed"
            );
        }

        // The caller drops one malformed datagram and keeps serving the same
        // UDP association.
        let mut valid = vec![0, 0, 0, 0x03, 3];
        valid.extend_from_slice(b"abc");
        valid.extend_from_slice(&53u16.to_be_bytes());
        assert!(matches!(
            parse_socks_udp_request(&valid),
            SocksUdpParse::Ok { .. }
        ));
    }

    #[test]
    fn test_build_socks_udp_reply_roundtrip() {
        let frame = build_socks_udp_reply(&Address::IPv4([10, 0, 0, 1]), 53, b"pong");
        match parse_socks_udp_request(&frame) {
            SocksUdpParse::Ok {
                dest,
                payload_offset,
            } => {
                assert_eq!(dest, Destination::new(Address::IPv4([10, 0, 0, 1]), 53));
                assert_eq!(&frame[payload_offset..], b"pong");
            }
            _ => panic!("expected Ok"),
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn socks_vless_batch_returns_each_payload_with_the_route_header_to_the_locked_peer() {
        use super::super::udp_datagram::{UdpOutbound, UdpVlessFlow};
        use std::sync::atomic::{AtomicU64, Ordering};

        let client = TransportUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let downlink = SocksUdpDownlink {
            client_udp: Arc::new(TransportUdpSocket::bind("127.0.0.1:0").await.unwrap()),
            client_addr: client.local_addr().unwrap(),
            intake_task: None,
        };
        let dest = Destination::new(Address::Domain("example.com".into()), 53);
        let (mut remote, reader) = tokio::io::duplex(256);
        remote.write_all(b"\0\x03abc\0\0\0\x02de\0").await.unwrap();
        let outbound = UdpOutbound::Vless(UdpVlessFlow::new(
            Box::new(tokio::io::sink()),
            Box::new(reader),
        ));
        let activity = AtomicU64::new(u64::MAX);
        let receive = async {
            let mut frame = [0u8; 64];
            for payload in [b"abc".as_slice(), b"de"] {
                let (n, from) = client
                    .recv_from_timeout(&mut frame, Duration::from_secs(2))
                    .await
                    .unwrap();
                assert_eq!(from, downlink.client_udp.local_addr().unwrap());
                let SocksUdpParse::Ok {
                    dest: source,
                    payload_offset,
                } = parse_socks_udp_request(&frame[..n])
                else {
                    panic!("missing SOCKS reply header");
                };
                assert_eq!(source, dest);
                assert_eq!(&frame[payload_offset..n], payload);
            }
        };
        tokio::select! {
            result = downlink.forward_replies(&outbound, &dest, &activity) => panic!("unexpected stop: {result:?}"),
            () = receive => {}
        }
        assert_ne!(activity.load(Ordering::Relaxed), u64::MAX);
    }

    #[tokio::test]
    async fn socks_udp_replies_reuse_header_and_full_payload_capacity() {
        use super::super::udp_datagram::UdpVlessFlow;

        let address = Address::Domain("a".repeat(255));
        let mut frame = socks_udp_reply_buffer(&address, 53, MAX_UDP_PAYLOAD);
        let header_len = frame.len();
        let ptr = frame.as_ptr();
        let capacity = frame.capacity();
        assert_eq!(header_len, 262);
        assert_eq!(capacity - header_len, MAX_UDP_PAYLOAD);

        let mut wire = Vec::new();
        for n in [1200, MAX_UDP_PAYLOAD, 1] {
            wire.extend_from_slice(&(n as u16).to_be_bytes());
            wire.extend(std::iter::repeat_n(n as u8, n));
        }
        let flow = UdpVlessFlow::new(
            Box::new(tokio::io::sink()),
            Box::new(std::io::Cursor::new(wire)),
        );
        for n in [1200, MAX_UDP_PAYLOAD, 1] {
            frame.truncate(header_len);
            assert_eq!(flow.recv(&mut frame).await.unwrap(), n);
            assert_eq!(frame.as_ptr(), ptr);
            assert_eq!(frame.capacity(), capacity);
            assert_eq!(frame.len(), header_len + n);
            let SocksUdpParse::Ok {
                dest,
                payload_offset,
            } = parse_socks_udp_request(&frame)
            else {
                panic!("invalid reply header");
            };
            assert_eq!(dest, Destination::new(address.clone(), 53));
            assert_eq!(payload_offset, header_len);
            assert!(frame[header_len..].iter().all(|&b| b == n as u8));
        }
    }

    #[test]
    fn test_build_socks_udp_reply_domain_roundtrip() {
        let frame = build_socks_udp_reply(&Address::Domain("example.com".into()), 443, b"abc");
        match parse_socks_udp_request(&frame) {
            SocksUdpParse::Ok {
                dest,
                payload_offset,
            } => {
                assert_eq!(dest, Destination::domain("example.com", 443));
                assert_eq!(&frame[payload_offset..], b"abc");
            }
            _ => panic!("expected Ok"),
        }
    }

    /// The relay locks onto the first datagram's source; every other source
    /// is dropped and cannot rewrite the return address (review M-4).
    #[test]
    fn test_udp_source_lock_first_source_wins() {
        let client: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let impostor: SocketAddr = "10.0.0.2:6666".parse().unwrap();

        let mut locked = SocketAddr::new(client.ip(), 0);
        assert_eq!(accept_udp_source(&mut locked, impostor), None);
        assert_eq!(accept_udp_source(&mut locked, client), Some(client));
        assert_eq!(accept_udp_source(&mut locked, client), Some(client));
        assert_eq!(accept_udp_source(&mut locked, impostor), None);
        assert_eq!(accept_udp_source(&mut locked, impostor), None);
        // Still locked to the legitimate client after impostor traffic.
        assert_eq!(accept_udp_source(&mut locked, client), Some(client));
    }

    /// `settings.udp: false` must refuse UDP ASSOCIATE on the wire: the
    /// method negotiation still succeeds, but cmd 0x03 is answered with
    /// 0x07 (command not supported) and the connection fails. Parsing of
    /// the flag itself is pinned at compile level
    /// (`socks_udp_flag_compiles_and_rejects_non_bool`).
    #[tokio::test]
    async fn udp_associate_disabled_replies_command_not_supported() {
        let inbound = InboundConfig {
            listen: "127.0.0.1".to_string(),
            port: 1080,
            protocol: "socks".to_string(),
            settings: serde_json::json!({}),
            stream_settings: None,
            sniffing: None,
            tag: "socks-in".to_string(),
        };
        let handler = SocksInbound::new(
            &inbound,
            SocksSettings::default(),
            SocksAuth::default(),
            Arc::new(Dispatcher::empty()),
            Arc::new(StatsRegistry::new()),
        );
        let (mut client, server) = tokio::io::duplex(64);
        let task = tokio::spawn(async move {
            handler
                .handle_connection(connection(server), HANDSHAKE_TIMEOUT)
                .await
        });

        // Method negotiation: no-auth accepted.
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [0x05, 0x00]);

        // UDP ASSOCIATE (cmd 0x03, wildcard address/port) -> 0x07 reply.
        client
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);

        let err = task.await.unwrap().unwrap_err().to_string();
        assert!(err.contains("UDP association disabled"), "{err}");
    }

    /// A silent client must not hold the SOCKS5 handshake past the
    /// injected budget (both phases share one wall-clock deadline).
    #[tokio::test]
    async fn silent_socks5_handshake_times_out() {
        use std::time::Duration;

        let inbound = InboundConfig {
            listen: "127.0.0.1".to_string(),
            port: 1080,
            protocol: "socks".to_string(),
            settings: serde_json::json!({}),
            stream_settings: None,
            sniffing: None,
            tag: "socks-in".to_string(),
        };
        let handler = SocksInbound::new(
            &inbound,
            SocksSettings::default(),
            SocksAuth::default(),
            Arc::new(Dispatcher::empty()),
            Arc::new(StatsRegistry::new()),
        );
        let (_client, server) = tokio::io::duplex(64);

        let result = tokio::time::timeout(
            Duration::from_secs(2),
            handler.handle_connection(connection(server), Duration::from_millis(50)),
        )
        .await
        .expect("handshake timeout not enforced")
        .unwrap_err();

        assert!(matches!(result, ProxyError::Timeout));
    }

    #[test]
    fn test_build_socks_udp_reply_encodes_address_kind() {
        // The address kind is a property of the type now: an IPv6 address
        // always encodes as ATYP 4 and a domain always as ATYP 3.
        let v6 = Address::IPv6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(build_socks_udp_reply(&v6, 443, b"payload")[3], 0x04);
        let domain = Address::Domain("[not-an-ip]".into());
        assert_eq!(build_socks_udp_reply(&domain, 443, b"payload")[3], 0x03);
    }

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

    fn socks_udp_frame(dest: SocketAddr, payload: &str) -> Vec<u8> {
        let mut frame = vec![0, 0, 0, 1, 127, 0, 0, 1];
        frame.extend_from_slice(&dest.port().to_be_bytes());
        frame.extend_from_slice(payload.as_bytes());
        frame
    }

    #[tokio::test]
    async fn socks_udp_first_route_shares_the_association_task_but_not_other_destinations() {
        tokio::spawn(async {
            let parent = tokio::task::id();
            let (tx, rx) = tokio::sync::oneshot::channel();
            let mut first = Some(tx);
            let (done, last) = tokio::sync::oneshot::channel();
            PrimaryRoute::start(&mut first, async move {
                assert_eq!(tokio::task::id(), parent);
                assert_ne!(last.await.unwrap(), parent);
            });
            PrimaryRoute::start(&mut first, async move {
                done.send(tokio::task::id()).unwrap();
            });
            tokio::time::timeout(Duration::from_secs(2), PrimaryRoute::drive(rx))
                .await
                .unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn socks_udp_primary_cancellation_keeps_the_accepted_prefix_in_order() {
        for started in [false, true] {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let (gate, wait) = tokio::sync::oneshot::channel();
            let (done, drained) = tokio::sync::oneshot::channel();
            let (queue, mut packets) = mpsc::channel(2);
            queue.try_send(1).unwrap();
            queue.try_send(2).unwrap();
            PrimaryRoute::start(&mut Some(tx), async move {
                let head = packets.recv().await;
                wait.await.unwrap();
                done.send((head, packets.recv().await, packets.recv().await))
                    .unwrap();
            });
            {
                let mut route = std::pin::pin!(PrimaryRoute::drive(rx));
                if started {
                    tokio::select! {
                        biased;
                        () = &mut route => panic!("route passed the gate"),
                        () = std::future::ready(()) => {}
                    }
                    assert_eq!(queue.capacity(), 1);
                }
            }
            drop(queue);
            gate.send(()).unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), drained)
                    .await
                    .unwrap()
                    .unwrap(),
                (Some(1), Some(2), None)
            );
        }
    }

    #[tokio::test]
    async fn socks_udp_control_eof_cancels_a_saturated_route() {
        let handler = a_socks_handler_with_accounts(&[]);
        let relay = Arc::new(TransportUdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = TransportUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = "127.0.0.1:53".parse().unwrap();
        let key = Destination::from_socket_addr(dest);
        let mut routes = UdpSessionTable::new(CONN_IDLE);
        let (handle, rx) = UdpRouteHandle::channel();
        routes.entry_or_insert_with(key.clone(), || handle);
        for _ in 0..rx.max_capacity() {
            route_datagram(&mut routes, key.clone(), Bytes::new(), |_| unreachable!()).await;
        }
        let (control, mut reader) = tokio::io::duplex(32);
        for payload in ["one", "two"] {
            client
                .send_to(&socks_udp_frame(dest, payload), relay.local_addr().unwrap())
                .await
                .unwrap();
        }
        relay.inner().readable().await.unwrap();
        let mut pump = std::pin::pin!(handler.pump_udp_association(
            &mut reader,
            &relay,
            &mut routes,
            client.local_addr().unwrap(),
            UDP_ROUTE_SWEEP_TICK,
        ));
        tokio::select! {
            biased;
            r = &mut pump => panic!("unexpected pump exit: {r:?}"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(rx.capacity(), 0);
        drop(control);
        tokio::time::timeout(Duration::from_millis(500), pump)
            .await
            .expect("a full route must not mask control EOF")
            .unwrap();
    }

    #[tokio::test]
    async fn socks_udp_only_an_immediate_receive_can_start_a_batch() {
        let relay = TransportUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = relay.local_addr().unwrap();
        let client = TransportUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut scratch = BytesMut::with_capacity(SOCKS_UDP_SCRATCH);
        {
            let mut first = std::pin::pin!(recv_socks_udp(&relay, &mut scratch));
            tokio::select! {
                biased;
                _ = &mut first => panic!("no packets queued"),
                () = std::future::ready(()) => {}
            }
            client.send_to(b"a", addr).await.unwrap();
            client.send_to(b"b", addr).await.unwrap();
            assert!(!first.await.unwrap().2);
        }
        assert_eq!(&scratch[..], b"a");
        scratch.clear();
        assert!(recv_socks_udp(&relay, &mut scratch).await.unwrap().2);
        assert_eq!(&scratch[..], b"b");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn socks_udp_ready_tail_checks_every_source_and_header_without_truncating() {
        let relay = TransportUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = relay.local_addr().unwrap();
        let client = TransportUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other = TransportUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = client.local_addr().unwrap();
        let a = "127.0.0.1:1234".parse().unwrap();
        let b = "127.0.0.1:5678".parse().unwrap();
        let mut fragment = socks_udp_frame(a, "discard");
        fragment[2] = 1;
        let mut large = socks_udp_frame(b, "");
        large.resize(65507, 0x5a);
        let packets = [
            (&other, socks_udp_frame(a, "wrong peer")),
            (&client, socks_udp_frame(a, "first")),
            (&other, socks_udp_frame(b, "injected")),
            (&client, fragment),
            (&client, vec![0, 0]),
            (&client, vec![]),
            (&client, large),
            (&client, socks_udp_frame(a, "last")),
        ];
        for (sender, frame) in packets {
            sender.send_to(&frame, addr).await.unwrap();
        }
        relay.inner().readable().await.unwrap();
        let mut scratch = BytesMut::with_capacity(SOCKS_UDP_SCRATCH);
        let mut tail = Vec::new();
        assert_eq!(
            ready_udp_tail(&relay, peer, &mut scratch, &mut tail).unwrap(),
            8
        );
        assert_eq!(tail.len(), 3);
        let to_a = Destination::from_socket_addr(a);
        assert_eq!(tail[0], (to_a.clone(), Bytes::from_static(b"first")));
        assert_eq!(tail[1].0, Destination::from_socket_addr(b));
        assert_eq!(tail[1].1.len(), 65507 - 10);
        assert!(tail[1].1.iter().all(|&v| v == 0x5a));
        assert_eq!(tail[2], (to_a, Bytes::from_static(b"last")));
        assert!(scratch.capacity() >= MAX_UDP_PAYLOAD);
        tail.clear();
        assert_eq!(
            ready_udp_tail(&relay, peer, &mut scratch, &mut tail).unwrap(),
            0
        );
        assert!(tail.is_empty());
    }

    #[tokio::test]
    async fn udp_route_expires_while_other_destination_stays_active() {
        let outbound: crate::config::OutboundConfig =
            serde_json::from_value(serde_json::json!({"protocol": "freedom", "tag": "direct"}))
                .unwrap();
        let dispatcher = Arc::new(Dispatcher::build(None, &[], &[outbound]).unwrap());
        let inbound = InboundConfig {
            listen: "127.0.0.1".to_string(),
            port: 1080,
            protocol: "socks".to_string(),
            settings: serde_json::json!({}),
            stream_settings: None,
            sniffing: None,
            tag: "socks-in".to_string(),
        };
        let handler = SocksInbound::new(
            &inbound,
            SocksSettings::default(),
            SocksAuth::default(),
            dispatcher,
            Arc::new(StatsRegistry::new()),
        );
        let (dest_a, mut rx_a, _) = start_udp_recorder().await;
        let (dest_b, mut rx_b, _) = start_udp_recorder().await;
        let (mut ctrl_client, ctrl_server) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move {
            handler
                .handle_udp_associate_with_idle(
                    ctrl_server,
                    "127.0.0.1".parse().unwrap(),
                    "127.0.0.1:0".parse().unwrap(),
                    Duration::from_millis(300),
                    Duration::from_millis(80),
                )
                .await
        });
        let mut reply = [0u8; 10];
        ctrl_client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x05);
        let relay: SocketAddr = format!("127.0.0.1:{}", u16::from_be_bytes([reply[8], reply[9]]))
            .parse()
            .unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&socks_udp_frame(dest_a, "a1"), relay)
            .await
            .unwrap();
        let src_a1 = next_recorder_payload(&mut rx_a, "a1").await;
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_millis(1000) {
            client
                .send_to(&socks_udp_frame(dest_b, "b"), relay)
                .await
                .unwrap();
            let _ = next_recorder_payload(&mut rx_b, "b").await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        client
            .send_to(&socks_udp_frame(dest_a, "a2"), relay)
            .await
            .unwrap();
        let src_a2 = next_recorder_payload(&mut rx_a, "a2").await;
        assert_ne!(
            src_a2, src_a1,
            "silent destination route must be swept and respawned while other traffic continues"
        );
        drop(ctrl_client);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn udp_route_downlink_only_keeps_route_alive() {
        let outbound: crate::config::OutboundConfig =
            serde_json::from_value(serde_json::json!({"protocol": "freedom", "tag": "direct"}))
                .unwrap();
        let dispatcher = Arc::new(Dispatcher::build(None, &[], &[outbound]).unwrap());
        let inbound = InboundConfig {
            listen: "127.0.0.1".to_string(),
            port: 1080,
            protocol: "socks".to_string(),
            settings: serde_json::json!({}),
            stream_settings: None,
            sniffing: None,
            tag: "socks-in".to_string(),
        };
        let handler = SocksInbound::new(
            &inbound,
            SocksSettings::default(),
            SocksAuth::default(),
            dispatcher,
            Arc::new(StatsRegistry::new()),
        );
        let (dest_a, mut rx_a, recorder) = start_udp_recorder().await;
        let (mut ctrl_client, ctrl_server) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move {
            handler
                .handle_udp_associate_with_idle(
                    ctrl_server,
                    "127.0.0.1".parse().unwrap(),
                    "127.0.0.1:0".parse().unwrap(),
                    Duration::from_millis(300),
                    Duration::from_millis(80),
                )
                .await
        });
        let mut reply = [0u8; 10];
        ctrl_client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x05);
        let relay: SocketAddr = format!("127.0.0.1:{}", u16::from_be_bytes([reply[8], reply[9]]))
            .parse()
            .unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&socks_udp_frame(dest_a, "a1"), relay)
            .await
            .unwrap();
        let src_a1 = next_recorder_payload(&mut rx_a, "a1").await;
        let push = tokio::spawn({
            let recorder = Arc::clone(&recorder);
            async move {
                loop {
                    let _ = recorder.send_to(b"push", src_a1).await;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        });
        let started = std::time::Instant::now();
        let mut buf = [0u8; 2048];
        let mut saw_push = false;
        while started.elapsed() < Duration::from_millis(1000) {
            let got =
                tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut buf)).await;
            if let Ok(Ok((n, _))) = got
                && let SocksUdpParse::Ok { payload_offset, .. } = parse_socks_udp_request(&buf[..n])
            {
                assert_eq!(&buf[payload_offset..n], b"push");
                saw_push = true;
            }
        }
        push.abort();
        assert!(
            saw_push,
            "downlink pushes must reach the client during the silent window"
        );
        client
            .send_to(&socks_udp_frame(dest_a, "probe"), relay)
            .await
            .unwrap();
        let src_probe = next_recorder_payload(&mut rx_a, "probe").await;
        assert_eq!(
            src_probe, src_a1,
            "downlink-only traffic must keep the UDP route alive past the idle budget"
        );
        drop(ctrl_client);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
}
