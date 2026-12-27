//! DNS outbound (the `"protocol": "dns"` handler):
//! terminates DNS traffic locally instead of forwarding it. Every query is
//! parsed, matched against the configured rules (`hijack` / `return` /
//! `drop` / `direct`, first match wins; the default sends A/AAAA to the
//! local resolver and rejects the rest) and answered on the client side.
//! The client-side carrier decides the framing: a TCP connection carries
//! 2-byte big-endian length-prefixed messages ([`DnsStream`]), a UDP
//! association carries bare datagrams ([`DnsUdpEnd`]).
//!
//! `direct` rules forward the raw message to the rewrite target (default:
//! the original destination), dialed lazily while a live pipe is unavailable.
//! See `docs/design/dns-hijack.md` for the behavioral contract
//! and registered divergences.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;
use tokio_util::task::AbortOnDropHandle;
use xray_vless::protocol::Address;

use crate::config::{DnsOutboundSettings, OutboundConfig, QTypeSpec};
use crate::dns::{DnsResolver, Families, build_answer, parse_query};
use crate::error::{ProxyError, ProxyResult};
use crate::matcher::{DomainMatcher, GeoAssets, compile_domain_matcher};
use crate::outbound::Destination;
use crate::router::{Network, parse_port_list};

use super::timeouts::OUTBOUND_ESTABLISH_TIMEOUT;

/// Question type A.
const TYPE_A: u16 = 1;
/// Question type AAAA.
const TYPE_AAAA: u16 = 28;

/// Largest TCP-framed DNS message: 2-byte length prefix + payload.
/// Depth of the relay's bounded queues, both directions (queries from the
/// client into the worker, answers back). Capacity is the outbound's
/// backpressure surface: a client that pipelines queries faster than the
/// worker serves them parks in `poll_write` instead of growing memory
/// without bound. Matches the mux session queue convention.
const DNS_RELAY_QUEUE_DEPTH: usize = 32;

/// A compiled rule action.
#[derive(Debug, Clone)]
enum DnsAction {
    /// Answer A/AAAA from the local resolver; other types reject with the
    /// carried rcode, i.e. the rule's `rCode`.
    Hijack(u16),
    /// Reject with the rule's rcode, question echoed, no answers.
    Return(u16),
    /// Drop silently; the connection stays alive.
    Drop,
    /// Forward the raw message upstream.
    Direct,
}

/// One compiled rule: dimensions are ANDed; an empty dimension matches
/// everything.
#[derive(Debug)]
struct CompiledDnsRule {
    qtypes: Vec<crate::router::PortRange>,
    domains: Vec<DomainMatcher>,
    action: DnsAction,
}

/// The rewrite target: each dimension overrides the original destination
/// piecewise.
#[derive(Debug, Default)]
struct Rewrite {
    network: Option<Network>,
    address: Option<String>,
    port: Option<u16>,
}

/// The compiled DNS outbound, shared by every relay routed to its tag.
pub(crate) struct DnsOutbound {
    tag: String,
    resolver: Arc<DnsResolver>,
    rules: Vec<CompiledDnsRule>,
    rewrite: Rewrite,
}

impl fmt::Debug for DnsOutbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsOutbound")
            .field("tag", &self.tag)
            .field("rules", &self.rules.len())
            .field("rewrite", &self.rewrite)
            .finish_non_exhaustive()
    }
}

/// One processed query handed from the processing path to the client-side
/// reader: an answer frame, or a failure that ends the relay (TCP) or the
/// upstream dial (UDP).
#[derive(Debug)]
pub(crate) enum DnsAnswer {
    Frame(Vec<u8>),
    Fail(ProxyError),
}

impl DnsOutbound {
    /// Build from the outbound's `settings` object. Requires the compiled
    /// DNS module (checked by the dispatcher build). Legacy
    /// `nonIPQuery`/`blockTypes` and the `dotless:`/`ext:` domain prefixes
    /// fail the config with the key named.
    pub(crate) fn from_config(
        tag: impl Into<String>,
        config: &OutboundConfig,
        geo: &mut GeoAssets,
        dns: Option<Arc<DnsResolver>>,
    ) -> ProxyResult<Self> {
        let resolver = dns.ok_or_else(|| {
            ProxyError::Config("dns outbound requires a configured dns module".into())
        })?;
        let settings: DnsOutboundSettings = if config.settings.is_null() {
            Default::default()
        } else {
            serde_json::from_value(config.settings.clone())
                .map_err(|e| ProxyError::Config(format!("dns outbound settings: {e}")))?
        };
        if settings.non_ip_query.is_some() || settings.block_types.is_some() {
            return Err(ProxyError::Config(
                "dns outbound settings: legacy \"nonIPQuery\" and \"blockTypes\" are not \
                 supported; express the policy with \"rules\""
                    .into(),
            ));
        }

        let mut rules = Vec::with_capacity(settings.rules.len());
        for rule in &settings.rules {
            rules.push(compile_rule(rule, geo)?);
        }

        // Compile precedence: the legacy spellings override the explicit
        // rewrite keys.
        let network = match (
            settings.network.as_deref().filter(|n| !n.is_empty()),
            settings
                .rewrite_network
                .as_deref()
                .filter(|n| !n.is_empty()),
        ) {
            (Some(raw), _) | (None, Some(raw)) => parse_network(raw)?,
            (None, None) => None,
        };
        let address = settings
            .address
            .as_deref()
            .filter(|a| !a.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                settings
                    .rewrite_address
                    .as_deref()
                    .filter(|a| !a.is_empty())
                    .map(str::to_owned)
            });
        // Port 0 counts as unset.
        let port = settings.port.filter(|p| *p != 0).or(settings.rewrite_port);

        Ok(Self {
            tag: tag.into(),
            resolver,
            rules,
            rewrite: Rewrite {
                network,
                address,
                port,
            },
        })
    }

    /// Match a query against the rules in order (first match wins,
    /// `qType` AND `domains` inside a rule); the default sends A/AAAA to
    /// the local resolver and rejects the rest with RCODE 0.
    fn apply_rules(&self, qtype: u16, domain: &str) -> DnsAction {
        for rule in &self.rules {
            let qtype_hit = rule.qtypes.is_empty() || rule.qtypes.iter().any(|r| r.contains(qtype));
            let domain_hit =
                rule.domains.is_empty() || rule.domains.iter().any(|m| m.matches(domain));
            if qtype_hit && domain_hit {
                return rule.action.clone();
            }
        }
        if qtype == TYPE_A || qtype == TYPE_AAAA {
            DnsAction::Hijack(0)
        } else {
            DnsAction::Return(0)
        }
    }

    /// Process one raw client message. Local answers and upstream
    /// forwards land in `sink`; every failure becomes a `Fail` there so
    /// the caller's relay ends the same way the error would. A malformed
    /// message is dropped and the connection survives. `source_network` is
    /// the client side's transport; the rewrite network overrides it for
    /// the upstream dial.
    async fn handle_query(
        &self,
        message: &[u8],
        upstream: &mut Option<Upstream>,
        destination: &Destination,
        source_network: Network,
        sink: &mpsc::Sender<DnsAnswer>,
    ) {
        let Some(query) = parse_query(message) else {
            return;
        };
        match self.apply_rules(query.qtype, &query.domain) {
            DnsAction::Drop => {}
            DnsAction::Return(rcode) => {
                send_answer(
                    sink,
                    build_answer(query.id, query.qtype, &query.domain, rcode, &[], 0),
                )
                .await;
            }
            DnsAction::Hijack(rcode) => {
                if query.qtype != TYPE_A && query.qtype != TYPE_AAAA {
                    // Reject with the rule's
                    // rcode.
                    send_answer(
                        sink,
                        build_answer(query.id, query.qtype, &query.domain, rcode, &[], 0),
                    )
                    .await;
                    return;
                }
                let families = if query.qtype == TYPE_A {
                    Families::IP4
                } else {
                    Families::IP6
                };
                // Resolver failure and empty behave the same: an RCODE 0
                // answer without records.
                let (ips, ttl) = self
                    .resolver
                    .query_with_ttl(&query.domain, families)
                    .await
                    .unwrap_or_default();
                send_answer(
                    sink,
                    build_answer(query.id, query.qtype, &query.domain, 0, &ips, ttl),
                )
                .await;
            }
            DnsAction::Direct => {
                let mut pipe = match upstream.take().filter(|pipe| !pipe.pump.is_finished()) {
                    Some(live) => live,
                    None => match self.dial_upstream(destination, source_network, sink).await {
                        Ok(dialed) => dialed,
                        Err(e) => {
                            let _ = sink.send(DnsAnswer::Fail(e)).await;
                            return;
                        }
                    },
                };
                match pipe.forward(message).await {
                    Ok(()) => *upstream = Some(pipe),
                    Err(e) => {
                        drop(pipe);
                        let _ = sink.send(DnsAnswer::Fail(e)).await;
                    }
                }
            }
        }
    }

    /// The upstream target: each rewrite dimension overrides the original
    /// destination; a domain target resolves through the DNS module at
    /// dial time.
    async fn upstream_destination(
        &self,
        destination: &Destination,
        source_network: Network,
    ) -> ProxyResult<(Network, SocketAddr)> {
        let port = self.rewrite.port.unwrap_or(destination.port);
        let host = match (self.rewrite.address.as_deref(), &destination.address) {
            (Some(host), _) => host,
            (None, Address::IPv4(octets)) => {
                return Ok((
                    self.rewrite.network.unwrap_or(source_network),
                    SocketAddr::from((Ipv4Addr::from(*octets), port)),
                ));
            }
            (None, Address::IPv6(octets)) => {
                return Ok((
                    self.rewrite.network.unwrap_or(source_network),
                    SocketAddr::from((Ipv6Addr::from(*octets), port)),
                ));
            }
            (None, Address::Domain(domain)) => domain,
        };
        // An IP-literal rewrite dials directly; anything else resolves
        // through the DNS module at dial time.
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok((
                self.rewrite.network.unwrap_or(source_network),
                SocketAddr::new(ip, port),
            ));
        }
        let ip = self
            .resolver
            .query(host, Families::BOTH)
            .await
            .iter()
            .next()
            .copied()
            .ok_or_else(|| {
                ProxyError::Connection(format!("dns outbound: cannot resolve upstream {host:?}"))
            })?;
        Ok((
            self.rewrite.network.unwrap_or(source_network),
            SocketAddr::new(ip, port),
        ))
    }

    /// Dial a fresh upstream and pump its answers into `sink`.
    async fn dial_upstream(
        &self,
        destination: &Destination,
        source_network: Network,
        sink: &mpsc::Sender<DnsAnswer>,
    ) -> ProxyResult<Upstream> {
        let (network, addr) = self
            .upstream_destination(destination, source_network)
            .await?;
        Upstream::connect(network, addr, sink).await
    }
}

/// Compile one settings rule.
fn compile_rule(
    rule: &crate::config::DnsOutboundRuleConfig,
    geo: &mut GeoAssets,
) -> ProxyResult<CompiledDnsRule> {
    if rule.r_code > u32::from(u16::MAX) {
        return Err(ProxyError::Config(format!(
            "dns outbound rules: rCode out of range: {}",
            rule.r_code
        )));
    }
    let action = match rule.action.to_ascii_lowercase().as_str() {
        "hijack" => DnsAction::Hijack(rule.r_code as u16),
        "return" => DnsAction::Return(rule.r_code as u16),
        "drop" => DnsAction::Drop,
        "direct" => DnsAction::Direct,
        other => {
            return Err(ProxyError::Config(format!(
                "dns outbound rules: unknown action {other:?} (hijack, return, drop or direct)"
            )));
        }
    };

    let qtypes = match &rule.q_type {
        None => Vec::new(),
        Some(QTypeSpec::Number(n)) => {
            let port = u16::try_from(*n).map_err(|_| {
                ProxyError::Config(format!("dns outbound rules: qType {n} out of range"))
            })?;
            vec![crate::router::PortRange::single(port)]
        }
        Some(QTypeSpec::Text(spec)) => parse_port_list(spec)?,
    };

    let mut domains = Vec::with_capacity(rule.domain.len());
    for pattern in &rule.domain {
        for banned in ["dotless:", "ext:"] {
            if pattern.starts_with(banned) {
                return Err(ProxyError::Config(format!(
                    "dns outbound rules: domain prefix {banned:?} is not supported ({pattern:?})"
                )));
            }
        }
        // Bare patterns are substrings here (unlike routing's suffix
        // semantics).
        domains.push(compile_domain_matcher(
            pattern,
            geo,
            "dns outbound rules",
            false,
        )?);
    }

    Ok(CompiledDnsRule {
        qtypes,
        domains,
        action,
    })
}

/// Parse the rewrite transport spelling.
fn parse_network(raw: &str) -> ProxyResult<Option<Network>> {
    Network::parse(raw).map(Some).ok_or_else(|| {
        ProxyError::Config(format!(
            "dns outbound settings: rewriteNetwork {raw:?} is not supported (tcp or udp)"
        ))
    })
}

/// The lazily dialed upstream pipe: one connection
/// per relay, answers pumped into the client sink. Dropping it tears the
/// upstream down: the pump task is aborted and the socket closed with it.
struct Upstream {
    pump: AbortOnDropHandle<()>,
    writer: UpstreamWriter,
}

enum UpstreamWriter {
    Tcp(tokio::net::tcp::OwnedWriteHalf),
    Udp {
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
    },
}

impl Upstream {
    async fn connect(
        network: Network,
        addr: SocketAddr,
        sink: &mpsc::Sender<DnsAnswer>,
    ) -> ProxyResult<Self> {
        match network {
            Network::Tcp => {
                let conn =
                    tokio::time::timeout(OUTBOUND_ESTABLISH_TIMEOUT, TcpStream::connect(addr))
                        .await
                        .map_err(|_| ProxyError::Timeout)?
                        .map_err(ProxyError::from)?;
                // DNS queries are one small request/response per connection;
                // Nagle would delay the write behind the delayed ACK.
                conn.set_nodelay(true).map_err(ProxyError::from)?;
                let (mut reader, writer) = conn.into_split();
                let pump_sink = sink.clone();
                let pump = tokio::spawn(async move {
                    loop {
                        match read_framed_message(&mut reader).await {
                            Ok(Some(message)) => {
                                if pump_sink.send(DnsAnswer::Frame(message)).await.is_err() {
                                    return; // client gone
                                }
                            }
                            Ok(None) => return, // upstream closed
                            Err(e) => {
                                let _ = pump_sink.send(DnsAnswer::Fail(e)).await;
                                return;
                            }
                        }
                    }
                });
                Ok(Self {
                    writer: UpstreamWriter::Tcp(writer),
                    pump: AbortOnDropHandle::new(pump),
                })
            }
            Network::Udp => {
                let bind = SocketAddr::new(
                    if addr.is_ipv4() {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    } else {
                        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                    },
                    0,
                );
                let socket = Arc::new(UdpSocket::bind(bind).await.map_err(ProxyError::from)?);
                let pump_socket = socket.clone();
                let pump_sink = sink.clone();
                let pump = tokio::spawn(async move {
                    let mut buf = BytesMut::with_capacity(u16::MAX as usize);
                    loop {
                        buf.clear();
                        match pump_socket.recv_buf_from(&mut buf).await {
                            // Only the dialed peer feeds the sink; anything
                            // else is background noise on the wildcard port.
                            Ok((0, _)) => continue,
                            Ok((n, from)) if from == addr => {
                                if pump_sink
                                    .send(DnsAnswer::Frame(buf[..n].to_vec()))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            Ok(_) => continue,
                            Err(e) => {
                                let _ = pump_sink.send(DnsAnswer::Fail(ProxyError::from(e))).await;
                                return;
                            }
                        }
                    }
                });
                Ok(Self {
                    writer: UpstreamWriter::Udp { socket, peer: addr },
                    pump: AbortOnDropHandle::new(pump),
                })
            }
        }
    }

    /// Forward one raw message upstream, framed per the upstream
    /// transport.
    async fn forward(&mut self, message: &[u8]) -> ProxyResult<()> {
        match &mut self.writer {
            UpstreamWriter::Tcp(writer) => {
                let mut frame = Vec::with_capacity(2 + message.len());
                frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
                frame.extend_from_slice(message);
                writer.write_all(&frame).await.map_err(ProxyError::from)?;
                writer.flush().await.map_err(ProxyError::from)
            }
            UpstreamWriter::Udp { socket, peer } => {
                socket
                    .send_to(message, *peer)
                    .await
                    .map_err(ProxyError::from)?;
                Ok(())
            }
        }
    }
}

/// Read one length-prefixed message; `None` on a clean EOF at the frame
/// boundary.
async fn read_framed_message(
    reader: &mut tokio::net::tcp::OwnedReadHalf,
) -> ProxyResult<Option<Vec<u8>>> {
    let mut prefix = [0u8; 2];
    match reader.read_exact(&mut prefix).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(ProxyError::from(e)),
    }
    let len = u16::from_be_bytes(prefix) as usize;
    let mut message = vec![0u8; len];
    reader
        .read_exact(&mut message)
        .await
        .map_err(ProxyError::from)?;
    Ok(Some(message))
}

/// Client side of a TCP DNS relay: a plain async stream to the relay
/// machinery. `poll_write` extracts framed messages and feeds the worker;
/// the worker answers (locally or via the upstream pipe) into the read
/// side.
pub(crate) struct DnsStream {
    /// Client bytes not yet complete as a frame. Invariant: it holds at
    /// most one in-progress frame (≤ `2 + u16::MAX` bytes) — `poll_write`
    /// appends exactly the bytes each queued frame needs and the caller
    /// retries with the remainder.
    input: BytesMut,
    queries_tx: PollSender<Vec<u8>>,
    answers_rx: mpsc::Receiver<DnsAnswer>,
    /// Answer bytes not yet handed to the relay buffer.
    pending: BytesMut,
    _worker: AbortOnDropHandle<()>,
}

impl DnsStream {
    /// Spawn the processing worker for one TCP connection. The client
    /// side's transport is TCP; the upstream transport follows the rewrite
    /// settings (`rewriteNetwork`, default inherited).
    pub(crate) fn new(outbound: Arc<DnsOutbound>, destination: Destination) -> Self {
        let (queries_tx, mut queries_rx) = mpsc::channel::<Vec<u8>>(DNS_RELAY_QUEUE_DEPTH);
        let (answers_tx, answers_rx) = mpsc::channel::<DnsAnswer>(DNS_RELAY_QUEUE_DEPTH);
        let worker = tokio::spawn(async move {
            let mut upstream = None;
            while let Some(message) = queries_rx.recv().await {
                outbound
                    .handle_query(
                        &message,
                        &mut upstream,
                        &destination,
                        Network::Tcp,
                        &answers_tx,
                    )
                    .await;
            }
        });
        Self {
            input: BytesMut::new(),
            queries_tx: PollSender::new(queries_tx),
            answers_rx,
            pending: BytesMut::new(),
            _worker: AbortOnDropHandle::new(worker),
        }
    }
}

/// Send a built answer (or the build failure) into the bounded sink. A
/// full sink parks here: the queue is the outbound's backpressure surface.
async fn send_answer(sink: &mpsc::Sender<DnsAnswer>, built: ProxyResult<Vec<u8>>) {
    match built {
        Ok(frame) => {
            let _ = sink.send(DnsAnswer::Frame(frame)).await;
        }
        // The question came from a parsed wire name, so building cannot
        // fail; an internal bug surfaces as a dropped answer rather than a
        // relay error.
        Err(e) => {
            let _ = sink.send(DnsAnswer::Fail(e)).await;
        }
    }
}

/// Length prefix of the first frame in `input`, if the 2-byte header has
/// arrived.
fn frame_prefix_len(input: &BytesMut) -> Option<u16> {
    if input.len() < 2 {
        return None;
    }
    Some(u16::from_be_bytes([input[0], input[1]]))
}

/// The relay ended without its client: every queue send reports it as a
/// broken pipe to the poll surface.
fn broken_pipe(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::BrokenPipe, message)
}

/// The next complete framed message, or `None` while the buffer holds less
/// than one frame.
fn next_frame(input: &mut BytesMut) -> Option<Vec<u8>> {
    let len = usize::from(frame_prefix_len(input)?);
    if input.len() < 2 + len {
        return None;
    }
    Some(input.split_to(2 + len)[2..].to_vec())
}

impl AsyncWrite for DnsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let mut consumed = 0usize;
        loop {
            // One reserved permit per queued frame; capacity is the
            // outbound backpressure surface (same idiom as
            // `MuxStream::poll_write`). The permit is taken before any
            // bytes of this frame are consumed, so a `Pending` here always
            // leaves `buf` untouched — the caller retries it verbatim.
            match this.queries_tx.poll_reserve(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(_)) => {
                    return Poll::Ready(Err(broken_pipe("dns outbound worker is gone")));
                }
                // A pending frame stays in `input` until the next write; the
                // held permit guarantees it is the next one queued.
                Poll::Pending => {
                    return if consumed == 0 {
                        Poll::Pending
                    } else {
                        Poll::Ready(Ok(consumed))
                    };
                }
            }

            // Complete the 2-byte length prefix, then the body, from the
            // caller's bytes. Only the bytes this frame needs are consumed;
            // the rest stays with the caller (`write_all` re-offers the
            // remainder), so bytes never queue without a permit behind
            // them.
            while this.input.len() < 2 {
                if consumed >= buf.len() {
                    return Poll::Ready(Ok(consumed));
                }
                let take = (2 - this.input.len()).min(buf.len() - consumed);
                this.input
                    .extend_from_slice(&buf[consumed..consumed + take]);
                consumed += take;
            }
            let needed = 2 + usize::from(frame_prefix_len(&this.input).unwrap_or(0));
            while this.input.len() < needed {
                if consumed >= buf.len() {
                    return Poll::Ready(Ok(consumed));
                }
                let take = (needed - this.input.len()).min(buf.len() - consumed);
                this.input
                    .extend_from_slice(&buf[consumed..consumed + take]);
                consumed += take;
            }

            let message = next_frame(&mut this.input).expect("frame completed above");
            if this.queries_tx.send_item(message).is_err() {
                return Poll::Ready(Err(broken_pipe("dns outbound worker is gone")));
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // poll_write queues every accepted byte synchronously behind a
        // permit; nothing lingers outside the channel between writes.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for DnsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.pending.is_empty() {
                let n = buf.remaining().min(this.pending.len());
                buf.put_slice(&this.pending.split_to(n));
                return Poll::Ready(Ok(()));
            }
            match this.answers_rx.poll_recv(cx) {
                Poll::Ready(Some(DnsAnswer::Frame(answer))) => {
                    // The relay sees the same framed format the client
                    // speaks: every message carries its 2-byte big-endian
                    // length prefix.
                    let mut framed = Vec::with_capacity(2 + answer.len());
                    framed.extend_from_slice(&(answer.len() as u16).to_be_bytes());
                    framed.extend_from_slice(&answer);
                    this.pending.extend_from_slice(&framed);
                }
                Poll::Ready(Some(DnsAnswer::Fail(e))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        e.to_string(),
                    )));
                }
                // Worker gone: the relay drained, EOF.
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Client side of a UDP DNS association: `send` processes the query, the
/// answers (local or upstream) come back through `recv`.
pub(crate) struct DnsUdpEnd {
    outbound: Arc<DnsOutbound>,
    destination: Destination,
    answers_tx: mpsc::Sender<DnsAnswer>,
    answers_rx: tokio::sync::Mutex<mpsc::Receiver<DnsAnswer>>,
    upstream: tokio::sync::Mutex<Option<Upstream>>,
}

impl DnsUdpEnd {
    pub(crate) fn new(outbound: Arc<DnsOutbound>, destination: Destination) -> Self {
        let (answers_tx, answers_rx) = mpsc::channel(DNS_RELAY_QUEUE_DEPTH);
        Self {
            outbound,
            destination,
            answers_tx,
            answers_rx: tokio::sync::Mutex::new(answers_rx),
            upstream: tokio::sync::Mutex::new(None),
        }
    }

    /// Process one query datagram. Failures surface as `Fail` answers on
    /// the receive side, ending the association; a dead upstream is
    /// cleared so the next `direct` query dials again.
    pub(crate) async fn send(&self, datagram: &[u8]) -> ProxyResult<()> {
        let mut upstream = self.upstream.lock().await;
        self.outbound
            .handle_query(
                datagram,
                &mut upstream,
                &self.destination,
                Network::Udp,
                &self.answers_tx,
            )
            .await;
        Ok(())
    }

    /// Submit the first query before publishing a new XUDP route. While no
    /// reader owns the association, drain prior answers that could block a
    /// sender. A completed submission takes priority over reading its reply.
    pub(crate) async fn send_on_mount(&self, datagram: &[u8]) -> ProxyResult<()> {
        let mut answers = self.answers_rx.lock().await;
        let mut send = std::pin::pin!(self.send(datagram));
        loop {
            tokio::select! {
                biased;
                result = &mut send => return result,
                Some(_) = answers.recv() => {}
            }
        }
    }

    /// Receive the next answer datagram, appended to `buf`'s spare capacity.
    /// Never returns 0: a closed upstream parks forever and the association
    /// ends through the relay's other arms (idle budget).
    pub(crate) async fn recv<B: BufMut>(&self, buf: &mut B) -> ProxyResult<usize> {
        let mut answers = self.answers_rx.lock().await;
        loop {
            match answers.recv().await {
                Some(DnsAnswer::Frame(answer)) => {
                    if answer.len() > buf.chunk_mut().len() {
                        return Err(ProxyError::Connection(format!(
                            "dns answer of {} bytes exceeds the relay buffer",
                            answer.len()
                        )));
                    }
                    buf.put_slice(&answer);
                    return Ok(answer.len());
                }
                Some(DnsAnswer::Fail(e)) => return Err(e),
                None => std::future::pending::<()>().await,
            }
        }
    }

    /// Non-blocking variant of [`Self::recv`]: take an answer already
    /// queued. `None` when none is ready or the opposite direction holds
    /// the queue lock.
    pub(crate) fn try_recv<B: BufMut>(&self, buf: &mut B) -> ProxyResult<Option<usize>> {
        let Ok(mut answers) = self.answers_rx.try_lock() else {
            return Ok(None);
        };
        match answers.try_recv() {
            Ok(DnsAnswer::Frame(answer)) => {
                if answer.len() > buf.chunk_mut().len() {
                    return Err(ProxyError::Connection(format!(
                        "dns answer of {} bytes exceeds the relay buffer",
                        answer.len()
                    )));
                }
                buf.put_slice(&answer);
                Ok(Some(answer.len()))
            }
            Ok(DnsAnswer::Fail(e)) => Err(e),
            Err(_) => Ok(None),
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A DnsOutbound resolving from static hosts (no network).
    fn hosts_outbound() -> Arc<DnsOutbound> {
        let dns: crate::config::DnsConfig = serde_json::from_value(serde_json::json!({
            "hosts": {"hijack.test": "198.18.0.1"}
        }))
        .unwrap();
        let resolver = Arc::new(
            DnsResolver::from_config(
                &dns,
                &mut GeoAssets::with_dir(None),
                None,
                xray_tls::x509::TrustStore::new(),
            )
            .unwrap(),
        );
        let config: OutboundConfig = serde_json::from_value(serde_json::json!({
            "protocol": "dns", "tag": "dns-out"
        }))
        .unwrap();
        Arc::new(
            DnsOutbound::from_config(
                "dns-out",
                &config,
                &mut GeoAssets::with_dir(None),
                Some(resolver),
            )
            .unwrap(),
        )
    }

    fn framed_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(&id.to_be_bytes());
        message.extend_from_slice(&0x0100u16.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        message.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.push(0);
        message.extend_from_slice(&qtype.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        let mut frame = (message.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&message);
        frame
    }

    /// The relay path: framed query in, framed answer out, through the
    /// AsyncRead/AsyncWrite surface the relay machinery sees.
    #[tokio::test]
    async fn dns_stream_answers_framed_queries() {
        let stream = DnsStream::new(hosts_outbound(), Destination::from_host("10.9.9.9", 53));
        let (mut read_half, mut write_half) = tokio::io::split(stream);

        write_half
            .write_all(&framed_query(0x0A01, "hijack.test", 1))
            .await
            .unwrap();
        let mut prefix = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(2), read_half.read_exact(&mut prefix))
            .await
            .expect("answer within budget")
            .expect("read prefix");
        let len = u16::from_be_bytes(prefix) as usize;
        let mut answer = vec![0u8; len];
        read_half.read_exact(&mut answer).await.unwrap();
        let parsed = parse_query(&answer).unwrap();
        assert_eq!(parsed.id, 0x0A01);
        assert_eq!(parsed.domain, "hijack.test");
    }

    /// Frames split mid-prefix and mid-body across writes must survive the
    /// exact-byte consumption of the bounded `poll_write`: no lost or
    /// duplicated bytes.
    #[tokio::test]
    async fn dns_stream_accepts_frames_split_across_writes() {
        let stream = DnsStream::new(hosts_outbound(), Destination::from_host("10.9.9.9", 53));
        let (mut read_half, mut write_half) = tokio::io::split(stream);

        let frame = framed_query(0x0A02, "hijack.test", 1);
        let (head, tail) = frame.split_at(3);
        write_half.write_all(head).await.unwrap();
        write_half.flush().await.unwrap();
        write_half.write_all(tail).await.unwrap();
        write_half.flush().await.unwrap();

        let mut prefix = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(2), read_half.read_exact(&mut prefix))
            .await
            .expect("answer within budget")
            .expect("read prefix");
        let len = u16::from_be_bytes(prefix) as usize;
        let mut answer = vec![0u8; len];
        read_half.read_exact(&mut answer).await.unwrap();
        assert_eq!(parse_query(&answer).unwrap().id, 0x0A02);
    }

    /// Pipelining more queries than the queue depth must still deliver
    /// every answer in order: the bounded queues backpressure the writer
    /// instead of dropping frames or growing without bound (liveness half
    /// of the bounded-queue contract). Reads run concurrently with the
    /// writes, mirroring the relay's two copy directions.
    #[tokio::test]
    async fn dns_stream_pipelines_beyond_the_queue_depth() {
        let stream = DnsStream::new(hosts_outbound(), Destination::from_host("10.9.9.9", 53));
        let (mut read_half, mut write_half) = tokio::io::split(stream);

        const N: usize = DNS_RELAY_QUEUE_DEPTH * 2 + 5;
        let reader = tokio::spawn(async move {
            for i in 0..N {
                let mut prefix = [0u8; 2];
                tokio::time::timeout(Duration::from_secs(5), read_half.read_exact(&mut prefix))
                    .await
                    .expect("answer within budget")
                    .expect("read prefix");
                let len = u16::from_be_bytes(prefix) as usize;
                let mut answer = vec![0u8; len];
                read_half.read_exact(&mut answer).await.unwrap();
                assert_eq!(
                    parse_query(&answer).unwrap().id,
                    0x4000 + i as u16,
                    "no answer lost or reordered"
                );
            }
        });
        for i in 0..N {
            let id = 0x4000 + i as u16;
            write_half
                .write_all(&framed_query(id, "hijack.test", 1))
                .await
                .unwrap();
        }
        write_half.flush().await.unwrap();
        reader.await.unwrap();
    }

    fn udp_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(&id.to_be_bytes());
        message.extend_from_slice(&0x0100u16.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        message.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.push(0);
        message.extend_from_slice(&qtype.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        message
    }

    pub(crate) async fn full_answer_queue(destination: Destination) -> (DnsUdpEnd, bytes::Bytes) {
        let end = DnsUdpEnd::new(hosts_outbound(), destination);
        let query = udp_query(1, "hijack.test", TYPE_A);
        for _ in 0..DNS_RELAY_QUEUE_DEPTH {
            end.send(&query).await.unwrap();
        }
        assert_eq!(end.answers_tx.capacity(), 0);
        (end, udp_query(2, "hijack.test", TYPE_A).into())
    }

    /// A DnsOutbound compiled with the given `rules` JSON array.
    fn ruled_outbound(rules: serde_json::Value) -> Arc<DnsOutbound> {
        let dns: crate::config::DnsConfig = serde_json::from_value(serde_json::json!({
            "hosts": {"hijack.test": "198.18.0.1"}
        }))
        .unwrap();
        let resolver = Arc::new(
            DnsResolver::from_config(
                &dns,
                &mut GeoAssets::with_dir(None),
                None,
                xray_tls::x509::TrustStore::new(),
            )
            .unwrap(),
        );
        let config: OutboundConfig = serde_json::from_value(serde_json::json!({
            "protocol": "dns", "tag": "dns-out",
            "settings": {"rules": rules}
        }))
        .unwrap();
        Arc::new(
            DnsOutbound::from_config(
                "dns-out",
                &config,
                &mut GeoAssets::with_dir(None),
                Some(resolver),
            )
            .unwrap(),
        )
    }

    /// A hijack rule matching a non-A/AAAA type rejects with the rule's
    /// `rCode`, not a hardcoded success.
    #[tokio::test]
    async fn udp_hijack_rejects_non_ip_types_with_the_rule_rcode() {
        let outbound =
            ruled_outbound(serde_json::json!([{ "action": "hijack", "qType": 16, "rCode": 3 }]));
        let end = DnsUdpEnd::new(outbound, Destination::from_host("10.9.9.9", 53));
        end.send(&udp_query(0x1234, "any.test", 16)).await.unwrap();
        let mut buf = BytesMut::with_capacity(512);
        let n = tokio::time::timeout(Duration::from_secs(2), end.recv(&mut buf))
            .await
            .expect("answer within budget")
            .expect("recv answer");
        let message = &buf[..n];
        assert_eq!(message[3] & 0x0F, 3, "rCode comes from the rule");
        assert_eq!(
            u16::from_be_bytes([message[4], message[5]]),
            1,
            "question echoed"
        );
        assert_eq!(
            u16::from_be_bytes([message[6], message[7]]),
            0,
            "no answers"
        );
    }

    #[tokio::test]
    async fn direct_reuses_live_tcp_then_redials_after_pump_eof_without_replay() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut outbound = ruled_outbound(serde_json::json!([{ "action": "direct" }]));
            Arc::get_mut(&mut outbound).unwrap().rewrite.network = Some(Network::Tcp);
            let mut end = DnsUdpEnd::new(
                outbound,
                Destination::from_socket_addr(listener.local_addr().unwrap()),
            );
            let query = |id| udp_query(id, "direct.test", 1);
            end.send(&query(1)).await.unwrap();
            let (first, _) = listener.accept().await.unwrap();
            let (mut read, mut write) = first.into_split();
            assert_eq!(
                read_framed_message(&mut read).await.unwrap(),
                Some(query(1))
            );
            end.send(&query(2)).await.unwrap();
            assert_eq!(
                read_framed_message(&mut read).await.unwrap(),
                Some(query(2))
            );
            write.shutdown().await.unwrap();
            let pipe = end.upstream.get_mut().as_mut().unwrap();
            (&mut pipe.pump).await.unwrap();

            end.send(&query(3)).await.unwrap();
            assert_eq!(read_framed_message(&mut read).await.unwrap(), None);
            let (second, _) = listener.accept().await.unwrap();
            let (mut read, mut write) = second.into_split();
            assert_eq!(
                read_framed_message(&mut read).await.unwrap(),
                Some(query(3))
            );
            write
                .write_all(&framed_query(3, "direct.test", 1))
                .await
                .unwrap();
            let mut reply = BytesMut::with_capacity(512);
            end.recv(&mut reply).await.unwrap();
            assert_eq!(reply.as_ref(), query(3));
            drop(end);
            assert_eq!(read_framed_message(&mut read).await.unwrap(), None);
        })
        .await
        .unwrap();
    }

    /// The `direct` upstream's answer pump dies with the association: it
    /// parks on the upstream socket (a DNS peer only ever answers, so the
    /// socket stays silent) while holding its own clones of the sink and
    /// socket — dropping the association must abort it instead of leaking
    /// one task plus a wildcard socket per association churn.
    #[tokio::test]
    async fn udp_direct_upstream_pump_dies_with_the_association() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let outbound = ruled_outbound(serde_json::json!([{ "action": "direct" }]));
        let end = DnsUdpEnd::new(
            outbound,
            crate::outbound::Destination::from_socket_addr(upstream_addr),
        );

        let baseline = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        end.send(&udp_query(0x2345, "hijack.test", 1))
            .await
            .unwrap();
        let with_pump = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        assert!(
            with_pump > baseline,
            "the direct upstream dial must have spawned the answer pump"
        );

        drop(end);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
            > baseline
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the upstream pump must be torn down with the association"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
