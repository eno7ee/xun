//! Inbound traffic sniffing (`sniffing`).
//!
//! The inbound link is wrapped in a cached reader at dispatch time and
//! probes the first payload for an HTTP Host, a TLS SNI, a BitTorrent
//! handshake or, on UDP, a QUIC Initial ClientHello. A hit inside the
//! budget replaces the destination address with the sniffed domain — the
//! dial target too, unless the inbound is configured `routeOnly`, in which
//! case only the routing view changes. BitTorrent/uTP hits carry no domain:
//! the destination never changes, only the routing protocol metadata
//! surfaces. Everything else (no hit, budget spent, read error) relays
//! untouched with the consumed bytes replayed ahead of the stream.
//!
//! The FakeDNS phases:
//! a destination whose IP maps back to a pool domain relays under that
//! domain with zero payload consumed, and an in-pool destination whose
//! lookup missed falls back to payload sniffing with the `destOverride`
//! filter bypassed (the "fake DNS missed" rule). `domainsExcluded`
//! vetoes the whole application for an excluded domain.
//!
//! Wire expectations are recorded in `docs/01a-protocol-details.md`.

use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

mod quic;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tracing::debug;
use xray_transport::http_head::{find_head_end_from, parse_http_head};
use xray_transport::prefixed::Prefixed;

use crate::config::SniffingConfig;
use crate::fakedns::FakeDnsEngine;
use crate::matcher::DomainMatcher;
use crate::outbound::Destination;

/// Total time the sniff gate may hold the connection (a 200 ms cache
/// deadline shared by the probe loop).
const SNIFF_BUDGET: Duration = Duration::from_millis(200);

/// Total bytes the sniff gate may consume (the 32767-byte payload
/// buffer).
const SNIFF_CAP: usize = 32 * 1024;

/// Protocol a sniff hit came from (the routing `protocol` values
/// normalized: `http1` answers `destOverride: http`, `tls` answers `tls`,
/// the FakeDNS phases answer `fakedns` / `fakedns+others`, the BitTorrent
/// sniffers answer `bittorrent` — the uTP sniffer reports the same
/// protocol name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SniffProtocol {
    /// HTTP/1.x request Host header.
    Http,
    /// TLS ClientHello server name.
    Tls,
    /// BitTorrent peer protocol handshake (TCP) or uTP ST_SYN datagram
    /// (UDP). No domain: the destination is never replaced.
    Bittorrent,
    /// QUIC Initial ClientHello server name (UDP): a decrypted
    /// TLS ClientHello inside an Initial packet.
    Quic,
    /// FakeDNS metadata reverse lookup hit.
    Fakedns,
    /// FakeDNS in-pool fallback onto a payload sniffer.
    FakednsOthers,
}

impl SniffProtocol {
    /// Wire name feeding the routing `protocol` dimension.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tls => "tls",
            Self::Bittorrent => "bittorrent",
            Self::Quic => "quic",
            Self::Fakedns => "fakedns",
            Self::FakednsOthers => "fakedns+others",
        }
    }
}

/// One `destOverride` entry resolved to the sniffer it enables.
///
/// Single authority for the accepted `destOverride` spellings: compile-time
/// validation and the runtime gate
/// both resolve through [`DestOverride::parse`], so a spelling that compile
/// accepts cannot silently fail to enable its sniffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DestOverride {
    /// TLS ClientHello SNI (`tls`, `https`, `ssl`).
    Tls,
    /// HTTP/1.x Host header (`http`).
    Http,
    /// QUIC Initial ClientHello SNI (`quic`).
    Quic,
    /// FakeDNS (`fakedns`, `fakedns+others`).
    FakeDns,
}

/// Accepted spellings (case-insensitive) and the sniffer each enables, in the
/// order diagnostics list them.
const DEST_OVERRIDE_TABLE: &[(&str, DestOverride)] = &[
    ("tls", DestOverride::Tls),
    ("https", DestOverride::Tls),
    ("ssl", DestOverride::Tls),
    ("http", DestOverride::Http),
    ("quic", DestOverride::Quic),
    ("fakedns", DestOverride::FakeDns),
    ("fakedns+others", DestOverride::FakeDns),
];

impl DestOverride {
    /// Resolve one `destOverride` entry; `None` for an unknown spelling.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        DEST_OVERRIDE_TABLE
            .iter()
            .find(|(spelling, _)| value.eq_ignore_ascii_case(spelling))
            .map(|&(_, kind)| kind)
    }

    /// Every accepted spelling, comma separated, for rejection messages.
    pub(crate) fn supported_spellings() -> String {
        DEST_OVERRIDE_TABLE
            .iter()
            .map(|(spelling, _)| *spelling)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Compiled per-inbound sniffing settings.
#[derive(Debug, Clone, Default)]
pub(crate) struct Sniffing {
    /// The sniffing gate runs at all: an
    /// enabled inbound sniffs protocol metadata even with an empty
    /// `destOverride` — the list only gates destination replacement, not
    /// sniffer execution or metadata.
    enabled: bool,
    /// Override destinations with a sniffed TLS SNI.
    tls: bool,
    /// Override destinations with a sniffed HTTP Host.
    http: bool,
    /// Override destinations with a sniffed QUIC ClientHello SNI (UDP;
    /// the `quic` destOverride spelling).
    quic: bool,
    /// The sniffed domain is routing-only; the outbound keeps the original
    /// destination (`routeOnly`). FakeDNS results ignore this
    /// flag (the FakeDNS phases decide before the override).
    route_only: bool,
    /// A `destOverride` fakedns spelling is configured: the FakeDNS phases
    /// are active (the fake sniffers attach whenever the engine exists,
    /// but only a fakedns entry makes `shouldOverride` apply their results).
    fakedns: bool,
    /// `domainsExcluded` matchers: a sniffed or reverse-looked domain
    /// matching any of them vetoes the whole application (route and dial
    /// keep the original destination). Shared so a per-connection clone
    /// stays a refcount bump.
    domains_excluded: Arc<[DomainMatcher]>,
    /// The shared FakeDNS engine. Compile-time validation keeps this `Some`
    /// whenever `fakedns` is set.
    fake: Option<Arc<FakeDnsEngine>>,
}

impl Sniffing {
    /// Compile the schema entry; `None` (key absent) is fully disabled. The
    /// engine and the `domainsExcluded` matchers arrive pre-compiled from
    /// [`crate::compile`].
    pub(crate) fn from_config(
        config: Option<&SniffingConfig>,
        fake: Option<Arc<FakeDnsEngine>>,
        domains_excluded: Vec<DomainMatcher>,
    ) -> Self {
        let Some(config) = config else {
            return Self::disabled();
        };
        let mut sniffing = Self {
            enabled: config.enabled,
            tls: false,
            http: false,
            quic: false,
            route_only: config.route_only,
            fakedns: false,
            domains_excluded: domains_excluded.into(),
            fake,
        };
        // Compile validates against the same spelling table, so every entry
        // reaching this loop resolves to a sniffer.
        for protocol in &config.dest_override {
            match DestOverride::parse(protocol) {
                Some(DestOverride::Tls) => sniffing.tls = true,
                Some(DestOverride::Http) => sniffing.http = true,
                Some(DestOverride::Quic) => sniffing.quic = true,
                Some(DestOverride::FakeDns) => sniffing.fakedns = true,
                // Unreachable through `compile`; an unknown spelling enables
                // nothing.
                None => {}
            }
        }
        sniffing
    }

    /// The all-off setting (the `enabled: false` / key-absent compile).
    /// An `enabled: true` inbound never compiles to this: the
    /// gate runs and protocol metadata surfaces even with an empty
    /// `destOverride`.
    pub(crate) fn disabled() -> Self {
        Self::default()
    }

    /// Whether the gate can be skipped without reading a byte.
    pub(crate) fn is_disabled(&self) -> bool {
        !self.enabled
    }

    /// Whether the gate runs at all (explain premise).
    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }

    /// Whether a sniffed domain is routing-only (explain premise).
    pub(crate) fn route_only(&self) -> bool {
        self.route_only
    }

    /// The `destOverride` protocol names that gate destination replacement,
    /// in config order (tls/http/quic, then fakedns when configured).
    pub(crate) fn dest_override_names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.tls {
            names.push("tls");
        }
        if self.http {
            names.push("http");
        }
        if self.quic {
            names.push("quic");
        }
        if self.fakedns {
            names.push("fakedns");
        }
        names
    }

    /// Whether a hit from `protocol` may replace the destination.
    fn wants(&self, protocol: SniffProtocol) -> bool {
        match protocol {
            SniffProtocol::Http => self.http,
            SniffProtocol::Tls => self.tls,
            SniffProtocol::Quic => self.quic,
            // "bittorrent" is not a `destOverride` spelling and a
            // BitTorrent result carries no domain;
            // the destination is never replaced.
            SniffProtocol::Bittorrent => false,
            // The fake phases handle their own application rules.
            SniffProtocol::Fakedns | SniffProtocol::FakednsOthers => true,
        }
    }

    /// Whether a sniffed domain is excluded from the override
    /// (`shouldOverride`'s `domainsExcluded` check):
    /// matched lowercase like the routing domain dimension.
    fn excluded(&self, domain: &str) -> bool {
        let domain = domain.to_lowercase();
        self.domains_excluded.iter().any(|m| m.matches(&domain))
    }

    /// The FakeDNS metadata phase for a destination (reverse lookup plus
    /// the `shouldOverride` pool checks). Decided
    /// before any byte is consumed: the reverse lookup needs no payload.
    pub(crate) fn fake_phase(&self, destination: &Destination) -> FakePhase {
        if !self.fakedns {
            return FakePhase::No;
        }
        let Some(ip) = destination.address.as_ip() else {
            return FakePhase::No;
        };
        let Some(fake) = self.fake.as_ref() else {
            return FakePhase::No;
        };
        if !fake.is_ip_in_pool(ip) {
            return FakePhase::No;
        }
        match fake.get_domain_from_fake_dns(ip) {
            Some(domain) if self.excluded(&domain) => FakePhase::Excluded,
            Some(domain) => FakePhase::Hit(domain),
            None => FakePhase::InPool,
        }
    }

    /// The `InPool` payload decision shared by the tcp/seed/udp entries: a
    /// probe hit bypasses the `wants()` filter — a non-excluded domain hit
    /// swaps route and dial (`fakedns+others`; the fake phases ignore
    /// `routeOnly`), a protocol-only hit keeps the fake IP as the dial
    /// target, `domainsExcluded` vetoes the whole application.
    /// `on_sniffed` runs when a non-excluded domain hit is applied.
    fn inpool_route(
        &self,
        hit: Option<&SniffHit>,
        destination: &Destination,
        on_sniffed: impl FnOnce(&str),
    ) -> (Destination, Destination, Option<SniffProtocol>) {
        match hit {
            Some(SniffHit {
                domain: Some(domain),
                ..
            }) if self.excluded(domain) => (destination.clone(), destination.clone(), None),
            Some(SniffHit {
                domain: Some(domain),
                ..
            }) => {
                on_sniffed(domain);
                let route = Destination::from_host(domain, destination.port);
                (route.clone(), route, Some(SniffProtocol::FakednsOthers))
            }
            Some(_) => (
                destination.clone(),
                destination.clone(),
                Some(SniffProtocol::FakednsOthers),
            ),
            None => (destination.clone(), destination.clone(), None),
        }
    }

    /// The plain payload-gate decision shared by the tcp/seed/udp entries: a
    /// domain hit inside `destOverride` and not excluded swaps the route
    /// (and the dial unless `routeOnly`); protocol metadata is unconditional
    /// for any conclusive hit; otherwise the original destination stands.
    /// `on_sniffed` runs when a replacement domain is applied.
    fn payload_route(
        &self,
        hit: Option<&SniffHit>,
        destination: &Destination,
        on_sniffed: impl FnOnce(&str, SniffProtocol),
    ) -> (Destination, Destination, Option<SniffProtocol>) {
        match hit {
            Some(SniffHit {
                domain: Some(domain),
                protocol,
            }) if self.wants(*protocol) && !self.excluded(domain) => {
                on_sniffed(domain, *protocol);
                let route = Destination::from_host(domain, destination.port);
                let dial = if self.route_only {
                    destination.clone()
                } else {
                    route.clone()
                };
                (route, dial, Some(*protocol))
            }
            Some(hit) => (destination.clone(), destination.clone(), Some(hit.protocol)),
            None => (destination.clone(), destination.clone(), None),
        }
    }

    /// The UDP relay sniff phase (`DispatchLink` + `shouldOverride`).
    /// The FakeDNS reverse hit swaps the destination
    /// (protocol `fakedns`); otherwise the handler-provided first datagram
    /// feeds the UDP sniffers (quic,
    /// utp): a QUIC domain hit swaps route and dial under `destOverride:
    /// "quic"` (dial stays original under `routeOnly`), a protocol-only
    /// hit surfaces metadata with the original destination. rs consumes
    /// only the datagram already in the handler's hands; further datagrams
    /// are not read within the sniff budget (registered divergence,
    /// docs/design/sniffing.md §4).
    /// Returns `(route, dial, protocol)`: `route` feeds the routing
    /// context, `dial` the outbound (the FakeDNS phases swap both).
    pub(crate) fn udp_route(
        &self,
        destination: &Destination,
        first_datagram: Option<&[u8]>,
    ) -> (Destination, Destination, Option<SniffProtocol>) {
        if self.is_disabled() {
            return (destination.clone(), destination.clone(), None);
        }
        match self.fake_phase(destination) {
            FakePhase::Hit(domain) => {
                let route = Destination::from_host(&domain, destination.port);
                (route.clone(), route, Some(SniffProtocol::Fakedns))
            }
            FakePhase::Excluded => (destination.clone(), destination.clone(), None),
            FakePhase::InPool => {
                let hit = first_datagram.and_then(|data| probe_udp(data).hit());
                self.inpool_route(hit.as_ref(), destination, |_| {})
            }
            FakePhase::No => {
                let hit = first_datagram.and_then(|data| probe_udp(data).hit());
                self.payload_route(hit.as_ref(), destination, |domain, protocol| {
                    debug!(
                        "sniffed domain {domain} via {} (udp) for {destination}",
                        protocol.as_str()
                    );
                })
            }
        }
    }
}

/// Outcome of the FakeDNS metadata phase for one relay hand-off.
#[derive(Debug)]
pub(crate) enum FakePhase {
    /// The destination IP maps back to a domain: route and dial under it,
    /// with no payload consumed (protocol `fakedns`). `routeOnly` does not
    /// keep the original dial target.
    Hit(String),
    /// The IP is inside a pool but unmapped: payload sniffing applies with
    /// the `destOverride` filter bypassed (the "fake DNS missed" rule);
    /// the protocol reports `fakedns+others`.
    InPool,
    /// The reverse-looked domain matched `domainsExcluded`: the whole
    /// application is vetoed (registered delta: veto applies per result and
    /// keeps sniffing; rs stops at the first exclusion).
    Excluded,
    /// Not in a pool (or fakedns off): the gate behaves as the base payload gate.
    No,
}

/// Outcome of probing the buffered bytes (a need-more outcome keeps
/// reading, a miss makes this sniffer give up).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Probe {
    /// A sniff result: a domain when the protocol extracted one
    /// (http/tls/quic), `None` for protocol-only hits (bittorrent).
    Hit(Option<String>, SniffProtocol),
    /// Not decidable yet; more bytes may change that.
    NeedMore,
    /// No sniffer can succeed on this traffic.
    None,
}

impl Probe {
    /// The hit, for callers that only consume results.
    fn hit(self) -> Option<SniffHit> {
        match self {
            Self::Hit(domain, protocol) => Some(SniffHit { domain, protocol }),
            _ => None,
        }
    }
}

/// One conclusive sniff result: the protocol always
/// feeds the routing `protocol` dimension; the domain additionally drives
/// destination replacement when it exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SniffHit {
    pub(crate) domain: Option<String>,
    pub(crate) protocol: SniffProtocol,
}

/// Probe the buffer with `sniffers` in order: the first hit wins; otherwise
/// any need-more keeps the gate reading. The gate runs every sniffer
/// whenever sniffing is enabled — `destOverride` only gates the
/// replacement decision, not sniffer execution or protocol metadata.
fn probe_with(sniffers: &[fn(&[u8]) -> Probe], buffer: &[u8]) -> Probe {
    let mut need_more = false;
    for sniff in sniffers {
        match sniff(buffer) {
            hit @ Probe::Hit(..) => return hit,
            Probe::NeedMore => need_more = true,
            Probe::None => {}
        }
    }
    if need_more {
        Probe::NeedMore
    } else {
        Probe::None
    }
}

/// Probe the buffer with the TCP sniffers in order (http, tls,
/// bittorrent), resuming the HTTP terminator scan at `http_from`.
fn probe_tcp(buffer: &[u8], http_from: usize) -> Probe {
    let mut need_more = false;
    match sniff_http_from(buffer, http_from) {
        hit @ Probe::Hit(..) => return hit,
        Probe::NeedMore => need_more = true,
        Probe::None => {}
    }
    for sniff in [sniff_tls as fn(&[u8]) -> Probe, sniff_bittorrent] {
        match sniff(buffer) {
            hit @ Probe::Hit(..) => return hit,
            Probe::NeedMore => need_more = true,
            Probe::None => {}
        }
    }
    if need_more {
        Probe::NeedMore
    } else {
        Probe::None
    }
}

/// Probe the buffer with the TCP sniffers from the start.
fn probe(buffer: &[u8]) -> Probe {
    probe_tcp(buffer, 0)
}

/// Probe the buffer with the UDP sniffers in order (quic, utp).
fn probe_udp(buffer: &[u8]) -> Probe {
    probe_with(
        &[
            quic::sniff_quic as fn(&[u8]) -> Probe,
            sniff_utp as fn(&[u8]) -> Probe,
        ],
        buffer,
    )
}

/// Bytes the gate consumed and must replay ahead of the stream.
pub(crate) struct Peeked {
    /// The sniff result, when one was found inside the budget.
    pub hit: Option<SniffHit>,
    /// Consumed bytes: the caller-provided seed plus anything read.
    pub consumed: Vec<u8>,
}

/// Read the connection's first bytes and probe them until a hit, a
/// definitive miss, the budget or the cap. Never fails: a read error or
/// timeout ends the gate and the relay continues with whatever arrived
/// (a sniff failure dispatches with the original destination).
pub(crate) async fn peek<S: AsyncRead + Unpin>(stream: &mut S, seed: &[u8]) -> Peeked {
    let mut consumed = Vec::with_capacity(seed.len() + 64);
    consumed.extend_from_slice(seed);

    let start = Instant::now();
    let mut http_scanned = 0usize;
    loop {
        match probe_tcp(&consumed, http_scanned.saturating_sub(3)) {
            Probe::Hit(domain, protocol) => {
                return Peeked {
                    hit: Some(SniffHit { domain, protocol }),
                    consumed,
                };
            }
            Probe::None => {
                return Peeked {
                    hit: None,
                    consumed,
                };
            }
            Probe::NeedMore if consumed.len() >= SNIFF_CAP => {
                return Peeked {
                    hit: None,
                    consumed,
                };
            }
            Probe::NeedMore => {}
        }

        let elapsed = start.elapsed();
        if elapsed >= SNIFF_BUDGET {
            return Peeked {
                hit: None,
                consumed,
            };
        }
        http_scanned = consumed.len();
        let mut chunk = [0u8; 4096];
        match tokio::time::timeout(SNIFF_BUDGET - elapsed, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => {
                // EOF or budget spent: give up, replay what arrived.
                return Peeked {
                    hit: None,
                    consumed,
                };
            }
            Ok(Err(_)) => {
                return Peeked {
                    hit: None,
                    consumed,
                };
            }
            Ok(Ok(n)) => consumed.extend_from_slice(&chunk[..n]),
        }
    }
}

/// Routing/dial destinations for one sniffed relay hand-off. `route` is
/// what the router evaluates (the sniffed domain under `destOverride`);
/// `dial` is what the outbound connects to (the original destination under
/// `routeOnly`, otherwise the same domain).
pub(crate) struct SniffRoute {
    pub route: Destination,
    pub dial: Destination,
    /// Protocol of the hit that produced `route` (`None` when sniffing is
    /// disabled, missed, or the hit was not in `destOverride`). Feeds the
    /// routing `protocol` dimension; it is also set under `routeOnly`
    /// (protocol metadata precedes the override decision).
    pub protocol: Option<SniffProtocol>,
}

impl SniffRoute {
    /// No-override view: routing and dialing both see `destination`.
    pub fn unchanged(destination: &Destination) -> Self {
        Self {
            route: destination.clone(),
            dial: destination.clone(),
            protocol: None,
        }
    }

    /// The protocol as the routing context sees it (a `None` protocol
    /// never matches a protocol rule).
    pub(crate) fn protocol_str(&self) -> Option<&'static str> {
        self.protocol.map(SniffProtocol::as_str)
    }
}

/// A client stream that either passed through the gate untouched (`Raw`,
/// the zero-cost disabled path) or replays the bytes the gate consumed
/// before its first real read.
pub(crate) enum SniffedStream<S> {
    Raw(S),
    Replayed(Prefixed<S>),
}

impl<S: AsyncRead + Unpin> AsyncRead for SniffedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            SniffedStream::Raw(stream) => Pin::new(stream).poll_read(cx, buf),
            SniffedStream::Replayed(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SniffedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            SniffedStream::Raw(stream) => Pin::new(stream).poll_write(cx, buf),
            SniffedStream::Replayed(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            SniffedStream::Raw(stream) => Pin::new(stream).poll_flush(cx),
            SniffedStream::Replayed(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            SniffedStream::Raw(stream) => Pin::new(stream).poll_shutdown(cx),
            SniffedStream::Replayed(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// The sniff gate for one TCP relay hand-off: runs the FakeDNS metadata
/// phase first (a pool reverse hit needs no payload), then probes `seed`
/// plus the stream, computes the routing/dial destinations and hands back a
/// stream that replays the seed and any additional bytes read, even when
/// sniffing is disabled and the route is unchanged.
pub(crate) async fn sniff_tcp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    mut seed: Bytes,
    sniffing: &Sniffing,
    destination: &Destination,
) -> (SniffRoute, SniffedStream<S>) {
    if sniffing.is_disabled() {
        let client = if seed.is_empty() {
            SniffedStream::Raw(stream)
        } else {
            SniffedStream::Replayed(Prefixed::from_bytes(seed, stream))
        };
        return (SniffRoute::unchanged(destination), client);
    }

    if seed.is_empty() {
        seed = Bytes::new();
    }

    // FakeDNS metadata phase: decided before any byte is consumed;
    // the seed still replays because the caller counts it as gate-owned.
    match sniffing.fake_phase(destination) {
        FakePhase::Hit(domain) => {
            debug!("fake dns resolved {destination} -> {domain}");
            let route = Destination::from_host(&domain, destination.port);
            return (
                // routeOnly never keeps the original dial target for a fake
                // destination.
                SniffRoute {
                    dial: route.clone(),
                    route,
                    protocol: Some(SniffProtocol::Fakedns),
                },
                SniffedStream::Replayed(Prefixed::from_bytes(seed, stream)),
            );
        }
        // An excluded pool domain vetoes the whole application — no
        // payload phase, no protocol metadata (registered divergence,
        // docs/design/sniffing.md §4).
        FakePhase::Excluded => {
            return (
                SniffRoute::unchanged(destination),
                SniffedStream::Replayed(Prefixed::from_bytes(seed, stream)),
            );
        }
        // In-pool miss: payload sniffing without the destOverride filter.
        FakePhase::InPool => {
            let mut stream = stream;
            let peeked = peek(&mut stream, &seed).await;
            let (route, dial, protocol) =
                sniffing.inpool_route(peeked.hit.as_ref(), destination, |domain| {
                    debug!("fake dns missed, sniffed domain {domain} for {destination}")
                });
            return (
                SniffRoute {
                    route,
                    dial,
                    protocol,
                },
                SniffedStream::Replayed(Prefixed::new(peeked.consumed, stream)),
            );
        }
        FakePhase::No => {}
    }

    // Payload gate: probes the client's first payload and, on a
    // domain hit in destOverride, routes (and unless routeOnly, dials) by
    // the sniffed domain. Protocol metadata is unconditional for any
    // conclusive hit. The gate replays everything it consumed.
    let mut stream = stream;
    let peeked = peek(&mut stream, &seed).await;
    let (route, dial, protocol) =
        sniffing.payload_route(peeked.hit.as_ref(), destination, |domain, protocol| {
            debug!(
                "sniffed domain {domain} via {} for {destination}",
                protocol.as_str()
            );
        });

    (
        SniffRoute {
            route,
            dial,
            protocol,
        },
        SniffedStream::Replayed(Prefixed::new(peeked.consumed, stream)),
    )
}

/// Seed-only evaluation for relays that cannot hold the stream while the
/// gate reads (mux sessions: data arrives as frames, not a peekable
/// stream). Conclusive on the first frame only; later frames do not
/// extend the verdict (registered divergence, docs/design/sniffing.md §4).
/// The FakeDNS phases apply the same way as in [`sniff_tcp`]. Returns
/// `None` when disabled so the caller can borrow the original destination.
pub(crate) fn sniff_seed(
    seed: &[u8],
    sniffing: &Sniffing,
    destination: &Destination,
) -> Option<SniffRoute> {
    if sniffing.is_disabled() {
        return None;
    }
    Some(match sniffing.fake_phase(destination) {
        FakePhase::Hit(domain) => {
            debug!("fake dns resolved {destination} -> {domain} (seed)");
            let route = Destination::from_host(&domain, destination.port);
            SniffRoute {
                dial: route.clone(),
                route,
                protocol: Some(SniffProtocol::Fakedns),
            }
        }
        FakePhase::Excluded => SniffRoute::unchanged(destination),
        FakePhase::InPool => {
            let hit = probe(seed).hit();
            let (route, dial, protocol) =
                sniffing.inpool_route(hit.as_ref(), destination, |domain| {
                    debug!("fake dns missed, sniffed domain {domain} (seed) for {destination}");
                });
            SniffRoute {
                route,
                dial,
                protocol,
            }
        }
        FakePhase::No => {
            let hit = probe(seed).hit();
            let (route, dial, protocol) =
                sniffing.payload_route(hit.as_ref(), destination, |domain, _protocol| {
                    debug!("sniffed domain {domain} (seed) for {destination}");
                });
            SniffRoute {
                route,
                dial,
                protocol,
            }
        }
    })
}

/// BitTorrent peer-protocol handshake over TCP, byte-for-byte:
/// reserved
/// first byte 19 followed by the literal "BitTorrent protocol". A shorter
/// buffer waits; a mismatch is a definitive miss.
fn sniff_bittorrent(buffer: &[u8]) -> Probe {
    if buffer.len() < 20 {
        return Probe::NeedMore;
    }
    if buffer[0] == 19 && &buffer[1..20] == b"BitTorrent protocol" {
        Probe::Hit(None, SniffProtocol::Bittorrent)
    } else {
        Probe::None
    }
}

/// uTP over UDP, byte-for-byte:
/// an ST_SYN packet (type 4,
/// version 1, header byte 0x41), zero timestamp difference, and an
/// extension chain (selective ack, extension bits) that consumes the whole
/// datagram exactly. Reports the `bittorrent` protocol.
fn sniff_utp(buffer: &[u8]) -> Probe {
    if buffer.len() < 20 {
        return Probe::NeedMore;
    }
    if buffer[0] != 0x41 {
        return Probe::None;
    }
    // timestamp_difference is always 0 in new connections.
    if u32::from_be_bytes([buffer[8], buffer[9], buffer[10], buffer[11]]) != 0 {
        return Probe::None;
    }
    // Walk the extension chain: selective ack (1) and extension bits (2).
    let mut extension = buffer[1];
    let mut offset = 20usize;
    while extension != 0 {
        if buffer.len() < offset + 2 {
            return Probe::None;
        }
        let length = buffer[offset + 1] as usize;
        match extension {
            // Selective ack: a bitmask of whole bytes.
            1 if length < 4 || !length.is_multiple_of(4) => return Probe::None,
            // Extension bits: fixed 8 bytes, sent in ST_SYN by µTorrent.
            2 if length != 8 => return Probe::None,
            1 | 2 => {}
            _ => return Probe::None,
        }
        if buffer.len() < offset + 2 + length {
            return Probe::None;
        }
        extension = buffer[offset];
        offset += 2 + length;
    }
    // The extensions must consume the whole ST_SYN payload.
    if buffer.len() != offset {
        return Probe::None;
    }
    Probe::Hit(None, SniffProtocol::Bittorrent)
}

/// TLS ClientHello SNI extraction, error-for-error:
/// a
/// complete ClientHello whose extensions never include a usable SNI is a
/// definitive miss; truncated structures wait for more bytes.
fn sniff_tls(buffer: &[u8]) -> Probe {
    if buffer.len() < 5 {
        return Probe::NeedMore;
    }
    // Record header: handshake (0x16), TLS major version 3.
    if buffer[0] != 0x16 || buffer[1] != 3 {
        return Probe::None;
    }
    let record_len = u16::from_be_bytes([buffer[3], buffer[4]]) as usize;
    if 5 + record_len > buffer.len() {
        return Probe::NeedMore;
    }
    read_client_hello(&buffer[5..5 + record_len], SniffProtocol::Tls)
}

/// ClientHello parse entry: `data` starts at the handshake header. The
/// `protocol` tags the hit — the TLS record path reports `tls`, the QUIC
/// CRYPTO reassembly reports `quic`.
fn read_client_hello(data: &[u8], protocol: SniffProtocol) -> Probe {
    // 4-byte handshake header + version (2) + random (32); a shorter
    // complete record still waits for more.
    if data.len() < 42 {
        return Probe::NeedMore;
    }
    let session_len = data[38] as usize;
    if session_len > 32 || data.len() < 39 + session_len {
        return Probe::NeedMore;
    }
    let data = &data[39 + session_len..];
    if data.len() < 2 {
        return Probe::NeedMore;
    }
    let cipher_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if cipher_len % 2 == 1 || data.len() < 2 + cipher_len {
        return Probe::None;
    }
    let data = &data[2 + cipher_len..];
    if data.is_empty() {
        return Probe::NeedMore;
    }
    let compression_len = data[0] as usize;
    if data.len() < 1 + compression_len {
        return Probe::NeedMore;
    }
    let data = &data[1 + compression_len..];
    if data.len() < 2 {
        return Probe::None;
    }
    let extensions_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let data = &data[2..];
    // The extension block must fill the remainder exactly.
    if extensions_len != data.len() {
        return Probe::None;
    }

    for (extension_type, body) in extensions(data) {
        if extension_type != 0x0000 {
            continue;
        }
        // server_name: u16 list length, then name_type(1) + len(2) entries.
        if body.len() < 2 {
            return Probe::None;
        }
        let names_len = u16::from_be_bytes([body[0], body[1]]) as usize;
        let names = &body[2..];
        if names.len() != names_len {
            return Probe::None;
        }
        let mut names = names;
        while !names.is_empty() {
            if names.len() < 3 {
                return Probe::None;
            }
            let name_type = names[0];
            let name_len = u16::from_be_bytes([names[1], names[2]]) as usize;
            let rest = &names[3..];
            if rest.len() < name_len {
                return Probe::None;
            }
            let name = &rest[..name_len];
            if name_type == 0 {
                // A control character inside the name is a
                // packet split (QUIC) and waits for more data; a trailing
                // dot is a definitive miss (RFC 6066 §3).
                if name.last().is_some_and(|&b| b == b'.') {
                    return Probe::None;
                }
                if name.iter().any(|&b| b <= b' ') {
                    return Probe::NeedMore;
                }
                return match std::str::from_utf8(name) {
                    // Non-UTF-8 SNI has no usable form in rs (Address::Domain
                    // is a String), so it is a definitive miss (registered
                    // divergence, docs/design/sniffing.md §4).
                    Ok(host) if !host.is_empty() => Probe::Hit(Some(host.to_string()), protocol),
                    _ => Probe::None,
                };
            }
            names = &rest[name_len..];
        }
    }
    // Complete ClientHello without a server_name extension.
    Probe::None
}

/// Walk a `u16`-prefixed extension block; `None` once it stops parsing.
fn extensions(data: &[u8]) -> ExtensionIter<'_> {
    ExtensionIter(data)
}

struct ExtensionIter<'a>(&'a [u8]);

impl<'a> Iterator for ExtensionIter<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.len() < 4 {
            return None;
        }
        let extension_type = u16::from_be_bytes([self.0[0], self.0[1]]);
        let length = u16::from_be_bytes([self.0[2], self.0[3]]) as usize;
        let rest = &self.0[4..];
        if rest.len() < length {
            return None;
        }
        let (body, tail) = rest.split_at(length);
        self.0 = tail;
        Some((extension_type, body))
    }
}

/// [`sniff_http`] with the terminator scan resumed at `from` (the caller's
/// previous buffer length minus the three bytes a straddling terminator can
/// occupy).
fn sniff_http_from(buffer: &[u8], from: usize) -> Probe {
    match http_method_prefix(buffer) {
        MethodPrefix::Matched => {}
        MethodPrefix::Maybe => return Probe::NeedMore,
        MethodPrefix::None => return Probe::None,
    }

    let Some(head_end) = find_head_end_from(buffer, from) else {
        return Probe::NeedMore;
    };
    // The head slice includes its \r\n\r\n terminator.
    let head = match parse_http_head(&buffer[..head_end + 4], head_end + 4) {
        Ok(Some(head)) => head,
        // Malformed head: definitive miss for this sniffer.
        _ => return Probe::None,
    };
    let Some(host) = head.get("host") else {
        // Keep reading until the budget when no Host has arrived.
        return Probe::NeedMore;
    };
    match strip_host_port(host) {
        Some(host) if !host.is_empty() => {
            Probe::Hit(Some(host.to_lowercase()), SniffProtocol::Http)
        }
        _ => Probe::None,
    }
}

enum MethodPrefix {
    Matched,
    Maybe,
    None,
}

/// Case-insensitive match against the known
/// methods; a buffer that is a proper prefix of one waits for more bytes.
/// Only the first seven bytes (the longest method) can ever decide the
/// result, so the comparison lowercases a small stack buffer instead of a
/// heap copy of the whole probe window (up to the 32 KiB cap) per round.
fn http_method_prefix(buffer: &[u8]) -> MethodPrefix {
    const METHODS: [&str; 7] = ["get", "post", "head", "put", "delete", "options", "connect"];
    const LONGEST_METHOD: usize = 7;
    let head = &buffer[..buffer.len().min(LONGEST_METHOD)];
    let mut lower = [0u8; LONGEST_METHOD];
    let lower = &mut lower[..head.len()];
    for (out, byte) in lower.iter_mut().zip(head) {
        *out = byte.to_ascii_lowercase();
    }
    let mut maybe = false;
    for method in METHODS {
        let method = method.as_bytes();
        if lower.len() >= method.len() {
            if lower.starts_with(method) {
                return MethodPrefix::Matched;
            }
        } else if method.starts_with(lower) {
            maybe = true;
        }
    }
    if maybe {
        MethodPrefix::Maybe
    } else {
        MethodPrefix::None
    }
}

/// Split an authority into its host part (the address only; the original
/// destination keeps its port): strips `:port`
/// after a domain and the brackets of `[v6]:port`.
fn strip_host_port(authority: &str) -> Option<&str> {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        // Bracketed IPv6: everything up to `]` is the host.
        let end = rest.find(']')?;
        return Some(&rest[..end]);
    }
    // One colon that is not part of an unbracketed IPv6 (which cannot
    // appear here unbracketed) separates the port.
    match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            Some(host)
        }
        _ => Some(authority),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_alloc::AllocationCounter;

    #[tokio::test]
    async fn disabled_sniff_tcp_replays_seed_once_without_allocating() {
        let destination = Destination::from_socket_addr("127.0.0.1:443".parse().unwrap());
        let sniffing = Sniffing::disabled();
        let seed = Bytes::from(vec![0xab; 1024]);
        let stream = std::io::Cursor::new(b"tail".to_vec());
        let counter = AllocationCounter::start();
        let (_, mut client) = sniff_tcp(stream, seed, &sniffing, &destination).await;
        assert_eq!(counter.finish(), (0, 0));

        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(&received[..1024], &[0xab; 1024]);
        assert_eq!(&received[1024..], b"tail");
    }
}
