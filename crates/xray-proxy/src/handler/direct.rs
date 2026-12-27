//! Direct outbound handler.
//!
//! This handler connects directly to the destination without any proxy.
//! Before dialing it evaluates the freedom final rules (user `finalRules`
//! plus the inbound-type default rule, see [`crate::final_rule`]): a blocked
//! destination is blackholed instead of dialed (the freedom default rule).

use crate::config::{FreedomSettings, OutboundConfig, Transport};
use crate::dispatcher::MitmContext;
use crate::dns::{DNS_QUERY_TIMEOUT, DnsResolver, Families};
use crate::error::{ErrorClass, ProxyError, ProxyResult, Stage};
use crate::final_rule::{FinalRule, FreedomBlockedStream};
use crate::handler::tls::expand_mitm_alpn;
use crate::handler::tls::expand_mitm_verify_names;
use crate::handler::tls::is_from_mitm;
use crate::inbound::AsyncStream;
use crate::matcher::GeoAssets;
use crate::outbound::Destination;
use crate::router::Network;

use rand::Rng;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tracing::{debug, info, trace, warn};
use xray_tls::tls_client::TlsClient;
use xray_tls::tls_client::TlsClientConfig;
use xray_tls::x509::TrustStore;
use xray_transport::udp::UdpSocket as TransportUdpSocket;

use super::timeouts::OUTBOUND_ESTABLISH_TIMEOUT;

/// Direct outbound handler configuration.
#[derive(Debug)]
pub(crate) struct DirectConfig {
    /// Handler tag.
    pub tag: String,
    /// Connection timeout.
    pub timeout: Duration,
    /// User-defined egress rules (`finalRules`), evaluated
    /// before the inbound-type default rule; first match wins.
    pub(crate) final_rules: Vec<FinalRule>,
    /// Address-family policy for domain targets (freedom
    /// `domainStrategy`/`targetStrategy`); `None` (AsIs) dials through the
    /// system resolver.
    pub(crate) domain_strategy: Option<DialDomainStrategy>,
    /// The compiled DNS module backing `domain_strategy`. Absent with a
    /// `Use*` strategy degrades to the system resolver; with `Force*` it
    /// fails the dial.
    pub(crate) dns: Option<Arc<DnsResolver>>,
    /// The compiled `streamSettings.tls` face of the freedom outbound:
    /// when set, every TCP dial is wrapped in the TLS client,
    /// with frommitm semantics driven by the connection's mitm context.
    pub(crate) tls: Option<FreedomTls>,
}

/// The TLS re-encryption face of the freedom outbound.
#[derive(Debug)]
pub(crate) struct FreedomTls {
    /// The configured `serverName`; the literal `frommitm` swaps in the
    /// connection's mitm server name.
    pub(crate) server_name: String,
    /// The configured `alpn`; the single `frommitm` entry expands per the
    /// mitm context's alpn11 flag.
    pub(crate) alpn: Vec<String>,
    /// The raw `verifyPeerCertByName` entries; a `frommitm` entry expands
    /// to the mitm name and its parent domains at dial time.
    pub(crate) verify_names: Option<Vec<String>>,
    /// The trust anchors: the built-in root set (unless
    /// `disableSystemRoot`) plus the configured `authority` certificates.
    pub(crate) trust_store: xray_tls::x509::TrustStore,
}

impl Default for DirectConfig {
    fn default() -> Self {
        Self {
            tag: "direct".to_string(),
            timeout: OUTBOUND_ESTABLISH_TIMEOUT,
            final_rules: Vec::new(),
            domain_strategy: None,
            dns: None,
            tls: None,
        }
    }
}

impl DirectConfig {
    /// Create a new configuration with the given tag.
    #[cfg(test)]
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            ..Default::default()
        }
    }

    /// Set connection timeout.
    #[cfg(test)]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

/// Freedom address-family policy:
/// `use` falls back to the system resolver when the DNS
/// module returns nothing, `force` fails the dial instead. `prefer` picks
/// the queried families; `fallback` re-queries the other family when the
/// preferred ones came up empty (`UseIPv4v6` / `UseIPv6v4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DialDomainStrategy {
    /// `UseIP` variants: resolve, dial a resolved IP, else system dial.
    Use {
        /// Families queried first.
        prefer: Families,
        /// Families of the fallback re-query.
        fallback: Option<Families>,
    },
    /// `ForceIP` variants: resolve, dial a resolved IP, else fail.
    Force {
        /// Families queried first.
        prefer: Families,
        /// Families of the fallback re-query.
        fallback: Option<Families>,
    },
}

impl DialDomainStrategy {
    fn is_force(self) -> bool {
        matches!(self, Self::Force { .. })
    }

    fn prefer(self) -> Families {
        match self {
            Self::Use { prefer, .. } | Self::Force { prefer, .. } => prefer,
        }
    }

    fn fallback(self) -> Option<Families> {
        match self {
            Self::Use { fallback, .. } | Self::Force { fallback, .. } => fallback,
        }
    }
}

/// Parse the freedom strategy spelling set:
/// case-insensitive; `AsIs` and an empty value parse to `None`, the
/// `UseIP*`/`ForceIP*` spellings map to the family policy, and anything
/// else is a config error.
fn parse_dial_domain_strategy(raw: &str) -> ProxyResult<Option<DialDomainStrategy>> {
    match raw.to_ascii_lowercase().as_str() {
        "asis" | "" => Ok(None),
        "useip" => Ok(Some(DialDomainStrategy::Use {
            prefer: Families::BOTH,
            fallback: None,
        })),
        "useipv4" => Ok(Some(DialDomainStrategy::Use {
            prefer: Families::IP4,
            fallback: None,
        })),
        "useipv6" => Ok(Some(DialDomainStrategy::Use {
            prefer: Families::IP6,
            fallback: None,
        })),
        "useipv4v6" => Ok(Some(DialDomainStrategy::Use {
            prefer: Families::IP4,
            fallback: Some(Families::IP6),
        })),
        "useipv6v4" => Ok(Some(DialDomainStrategy::Use {
            prefer: Families::IP6,
            fallback: Some(Families::IP4),
        })),
        "forceip" => Ok(Some(DialDomainStrategy::Force {
            prefer: Families::BOTH,
            fallback: None,
        })),
        "forceipv4" => Ok(Some(DialDomainStrategy::Force {
            prefer: Families::IP4,
            fallback: None,
        })),
        "forceipv6" => Ok(Some(DialDomainStrategy::Force {
            prefer: Families::IP6,
            fallback: None,
        })),
        "forceipv4v6" => Ok(Some(DialDomainStrategy::Force {
            prefer: Families::IP4,
            fallback: Some(Families::IP6),
        })),
        "forceipv6v4" => Ok(Some(DialDomainStrategy::Force {
            prefer: Families::IP6,
            fallback: Some(Families::IP4),
        })),
        _ => Err(ProxyError::Config(format!(
            "unsupported domain strategy: {raw}"
        ))),
    }
}

/// The dial target after applying the freedom domain strategy.
#[derive(Clone, Copy, Debug)]
enum DialTarget {
    /// Strategy-resolved address (a random resolved IP, `dice.Roll`
    /// parity).
    Socket(SocketAddr),
    /// No strategy, an IP-literal target, or a `Use*` resolution that came
    /// up empty: dial the configured destination through the system
    /// resolver.
    System,
}

/// Direct outbound handler.
/// Connects directly to the destination without any proxy protocol.
pub(crate) struct DirectOutbound {
    config: DirectConfig,
}

impl DirectOutbound {
    /// The configured domain-family policy (wiring introspection).
    #[cfg(test)]
    pub(crate) fn domain_strategy(&self) -> Option<DialDomainStrategy> {
        self.config.domain_strategy
    }

    /// The DNS module handle backing `domain_strategy`.
    #[cfg(test)]
    pub(crate) fn dns(&self) -> Option<&Arc<DnsResolver>> {
        self.config.dns.as_ref()
    }

    /// Create a new direct outbound handler.
    pub fn new(config: DirectConfig) -> Self {
        Self { config }
    }

    /// Build from the outbound's `settings` object. Honored: `finalRules`
    /// and the `domainStrategy`/`targetStrategy` family policy; other
    /// freedom keys parse (and are ignored) so configs validate
    /// the same. `geoip:<cc>` patterns load from the geo asset directory
    /// like routing rules.
    pub(crate) fn from_config(
        tag: impl Into<String>,
        config: &OutboundConfig,
        geo: &mut GeoAssets,
        dns: Option<Arc<DnsResolver>>,
    ) -> ProxyResult<Self> {
        let settings: FreedomSettings = if config.settings.is_null() {
            FreedomSettings::default()
        } else {
            serde_json::from_value(config.settings.clone())
                .map_err(|e| ProxyError::Config(format!("freedom outbound settings: {e}")))?
        };
        let final_rules = crate::final_rule::compile_rules(&settings.final_rules, geo)?;
        // Precedence: a non-empty
        // `targetStrategy` wins over `domainStrategy`.
        let strategy_raw = match (&settings.target_strategy, &settings.domain_strategy) {
            (Some(target), _) if !target.is_empty() => target.as_str(),
            (_, Some(domain)) => domain.as_str(),
            _ => "",
        };
        let domain_strategy = parse_dial_domain_strategy(strategy_raw)?;
        let tls = compile_freedom_tls(config)?;
        Ok(Self::new(DirectConfig {
            tag: tag.into(),
            timeout: OUTBOUND_ESTABLISH_TIMEOUT,
            final_rules,
            domain_strategy,
            dns,
            tls,
        }))
    }

    /// Connect to a destination and return the TCP connection outcome.
    ///
    /// With no rules configured (and no default rule for the inbound) this
    /// is a plain dial. Otherwise the destination is checked first — IP
    /// literals directly, domains after resolving (a domain with any
    /// blocked address is blocked) — and the actual peer address is
    /// rechecked after dialing (the pre-check plus a
    /// `RemoteAddr` recheck). A blocked destination blackholes instead.
    pub(crate) async fn connect_tcp(
        &self,
        dest: &Destination,
        default_rule: Option<&'static FinalRule>,
        // The dokodemo MITM context: the frommitm TLS
        // re-encryption reads it when freedom carries
        // streamSettings.tls with frommitm semantics.
        mitm: Option<&crate::dispatcher::MitmContext>,
    ) -> ProxyResult<DirectTcp> {
        let has_rules = !self.config.final_rules.is_empty() || default_rule.is_some();

        if has_rules
            && let Some(delay) = self
                .pre_check_block_delay(dest, Network::Tcp, default_rule)
                .await
        {
            return Ok(Self::blackhole(delay, dest));
        }

        let stream = self.dial_tcp(dest).await?;

        // The dialer's resolution may differ from the pre-check (or the
        // pre-check DNS failure may have recovered); judge the actual peer
        // like the post-dial recheck. The address is captured
        // before the TLS face wraps the socket — the encrypted
        // stream no longer exposes it.
        let peer = stream.peer_addr().ok();

        // The TLS face: the handshake runs on the raw dial.
        let stream: Box<dyn AsyncStream> = match &self.config.tls {
            Some(tls) => tls.wrap(stream, dest, mitm).await?,
            None => Box::new(stream),
        };

        if has_rules
            && let Some(peer) = peer
            && let Some(rule) =
                self.match_final_rule(Some(peer.ip()), dest.port, Network::Tcp, default_rule)
            && rule.is_block()
        {
            let delay = rule.sample_block_delay();
            drop(stream);
            return Ok(Self::blackhole(delay, dest));
        }

        Ok(DirectTcp::Connected(stream))
    }

    /// Connect a UDP socket to the destination (freedom UDP outbound).
    /// The socket is ephemeral and, by default, connected — `send`/`recv`
    /// only talk to this destination. With `per_packet` the socket stays
    /// unconnected instead: datagrams carry per-packet destinations (XUDP
    /// upstreams, docs/design/udp-over-mux-xudp.md). A blocked destination yields
    /// [`DirectUdp::Blocked`].
    pub(crate) async fn connect_udp(
        &self,
        dest: &Destination,
        default_rule: Option<&'static FinalRule>,
        per_packet: bool,
    ) -> ProxyResult<DirectUdp> {
        let has_rules = !self.config.final_rules.is_empty() || default_rule.is_some();

        if has_rules
            && self
                .pre_check_block_delay(dest, Network::Udp, default_rule)
                .await
                .is_some()
        {
            info!("blocked UDP target: {dest}, blackholing association");
            return Ok(DirectUdp::Blocked);
        }

        let resolved = match self.resolve_dial_target(dest).await? {
            DialTarget::Socket(resolved) => resolved,
            DialTarget::System => resolve_dest(dest)
                .await
                .map_err(|e| ProxyError::Connection(format!("resolve {}: {e:#}", dest)))?,
        };

        if has_rules
            && let Some(rule) =
                self.match_final_rule(Some(resolved.ip()), dest.port, Network::Udp, default_rule)
            && rule.is_block()
        {
            info!("blocked UDP target: {dest}, blackholing association");
            return Ok(DirectUdp::Blocked);
        }

        if per_packet {
            let udp = bind_freedom_udp(resolved.is_ipv4())
                .await
                .inspect_err(|e| {
                    warn!(
                        stage = %Stage::Dial,
                        error_class = %ErrorClass::of_proxy(e),
                        dest = %dest,
                        "freedom UDP bind failed: {e:#}"
                    );
                })?;
            debug!("Direct UDP unconnected socket ready for {dest}");
            return Ok(DirectUdp::Unconnected(udp));
        }

        let udp = connect_freedom_udp(resolved).await.inspect_err(|e| {
            warn!(
                stage = %Stage::Dial,
                error_class = %ErrorClass::of_proxy(e),
                dest = %dest,
                "freedom UDP dial failed: {e:#}"
            );
        })?;

        debug!("Direct UDP connected to {}", dest);
        Ok(DirectUdp::Connected(udp))
    }

    /// Apply the freedom domain strategy to a destination:
    /// only domain targets with a
    /// configured strategy resolve through the DNS module. `Force*` fails
    /// the dial when resolution yields nothing (or no DNS module is
    /// configured); `Use*` falls back to the system resolver.
    async fn resolve_dial_target(&self, dest: &Destination) -> ProxyResult<DialTarget> {
        let Some(strategy) = self.config.domain_strategy else {
            return Ok(DialTarget::System);
        };
        let Some(domain) = dest.address.as_domain() else {
            // IP-literal targets never go through the strategy (it
            // gates on the address being a domain).
            return Ok(DialTarget::System);
        };
        let Some(resolver) = self.config.dns.as_ref() else {
            if strategy.is_force() {
                return Err(ProxyError::Connection("DNS client not initialized".into()));
            }
            return Ok(DialTarget::System);
        };
        let ips = resolver
            .lookup_for_ip(domain, strategy.prefer(), strategy.fallback())
            .await;
        if ips.is_empty() {
            if strategy.is_force() {
                return Err(ProxyError::Connection(format!(
                    "failed to resolve ip for {domain}: empty DNS response"
                )));
            }
            debug!(
                "dns resolution for {domain} came up empty; dialing through the system resolver"
            );
            return Ok(DialTarget::System);
        }
        let picked = rand::thread_rng().gen_range(0..ips.len());
        Ok(DialTarget::Socket(SocketAddr::new(ips[picked], dest.port)))
    }

    /// Dial the destination with the configured timeout; TCP_NODELAY on.
    /// A configured domain strategy resolves the target through the DNS
    /// module first; the strategy resolution and the connect share the dial
    /// budget.
    async fn dial_tcp(&self, dest: &Destination) -> ProxyResult<TcpStream> {
        let addr = dest.to_string();
        debug!("Direct connecting to {}", addr);

        let connect = async {
            let stream = match self.resolve_dial_target(dest).await? {
                DialTarget::Socket(resolved) => TcpStream::connect(resolved).await,
                DialTarget::System => TcpStream::connect(&addr).await,
            };
            Ok::<TcpStream, ProxyError>(stream?)
        };

        let stream = tokio::time::timeout(self.config.timeout, connect)
            .await
            .map_err(|_| {
                warn!(
                    stage = %Stage::Dial,
                    error_class = %ErrorClass::Timeout,
                    dest = %addr,
                    "dial timed out after {:?}",
                    self.config.timeout
                );
                ProxyError::Timeout
            })?
            .inspect_err(|e| {
                warn!(
                    stage = %Stage::Dial,
                    error_class = %ErrorClass::of_proxy(e),
                    dest = %addr,
                    "dial failed: {e}"
                );
            })?;

        stream.set_nodelay(true)?;

        trace!("Direct connected to {}", addr);
        Ok(stream)
    }

    /// Pre-dial judgment: IP-literal targets are judged directly; domain
    /// targets are resolved and blocked when any resolved address matches
    /// a block rule (domains resolve before dialing when rules apply).
    /// Returns the sampled blackhole duration of the decisive block rule,
    /// if any.
    async fn pre_check_block_delay(
        &self,
        dest: &Destination,
        network: Network,
        default_rule: Option<&'static FinalRule>,
    ) -> Option<Duration> {
        if let Some(ip) = dest.address.as_ip() {
            let rule = self.match_final_rule(Some(ip), dest.port, network, default_rule)?;
            return rule.is_block().then(|| rule.sample_block_delay());
        }
        let domain = dest.address.as_domain()?;
        let addrs = self.pre_check_addresses(domain, dest.port).await?;
        for &addr in addrs.iter() {
            if let Some(rule) = self.match_final_rule(Some(addr), dest.port, network, default_rule)
                && rule.is_block()
            {
                return Some(rule.sample_block_delay());
            }
        }
        None
    }

    /// The addresses the pre-check judges: strategy-configured targets go
    /// through the DNS module, everything else through
    /// the system resolver. Resolution errors mean no pre-check — the dial
    /// decides (`Use*`) or fails (`Force*`) on its own path.
    async fn pre_check_addresses(&self, domain: &str, port: u16) -> Option<Arc<[IpAddr]>> {
        if let Some(strategy) = self.config.domain_strategy {
            let resolver = self.config.dns.as_ref()?;
            return Some(
                resolver
                    .lookup_for_ip(domain, strategy.prefer(), strategy.fallback())
                    .await,
            );
        }
        // Bound the pre-check lookup like the dial-path resolve: a stalled
        // resolver defers to the dial (which has its own budget) instead of
        // hanging the pre-check, mirroring the `.ok()?`-on-error semantics.
        let lookup =
            tokio::time::timeout(DNS_QUERY_TIMEOUT, tokio::net::lookup_host((domain, port)))
                .await
                .ok()?;
        Some(lookup.ok()?.map(|addr| addr.ip()).collect())
    }

    /// First matching rule: user rules in order, then the default rule.
    fn match_final_rule<'a>(
        &'a self,
        ip: Option<IpAddr>,
        port: u16,
        network: Network,
        default_rule: Option<&'a FinalRule>,
    ) -> Option<&'a FinalRule> {
        for rule in &self.config.final_rules {
            if rule.apply(network, ip, port) {
                return Some(rule);
            }
        }
        let rule = default_rule?;
        rule.apply(network, ip, port).then_some(rule)
    }

    /// Build the blackhole stream for a blocked destination, logging in the
    /// established form ("blocked target: ..., blackholing connection for Xs").
    fn blackhole(delay: Duration, dest: &Destination) -> DirectTcp {
        info!(
            "blocked target: {dest}, blackholing connection for {}s",
            delay.as_secs()
        );
        DirectTcp::Blocked(FreedomBlockedStream::new(delay))
    }
}

impl FreedomTls {
    /// Run the TLS handshake over the raw dial and return the encrypted
    /// stream.
    ///
    /// The SNI is the configured `serverName` or, when empty, the dial
    /// domain; the `frommitm` literal swaps in the
    /// connection's mitm server name (`WithOverrideName`). A single
    /// `frommitm` ALPN entry expands per the mitm alpn11 flag, and the
    /// negotiated protocol must be `h2` when the inbound negotiated `h2`
    /// (`!mitm_alpn11`); a `frommitm` verify entry expands to the parent
    /// domain chain.
    pub(crate) async fn wrap<S>(
        &self,
        stream: S,
        dest: &Destination,
        mitm: Option<&MitmContext>,
    ) -> ProxyResult<Box<dyn AsyncStream>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let from_mitm_name = is_from_mitm(&self.server_name);
        let mitm_alpn_marker = self.alpn.len() == 1 && is_from_mitm(&self.alpn[0]);
        let from_mitm_verify = self
            .verify_names
            .as_ref()
            .is_some_and(|names| names.iter().any(|name| is_from_mitm(name)));

        // The expansions all key on the connection's mitm context; without
        // one there is no name to re-encrypt toward, and the wrap fails
        // below.
        let mitm = if from_mitm_name || mitm_alpn_marker || from_mitm_verify {
            Some(mitm.ok_or_else(|| {
                ProxyError::Connection(
                    "freedom frommitm: the connection carries no mitm context \
                     (the inbound did not terminate TLS with an SNI)"
                        .to_string(),
                )
            })?)
        } else {
            mitm
        };

        let server_name = if from_mitm_name {
            mitm.as_ref().expect("checked above").server_name.clone()
        } else if !self.server_name.is_empty() {
            self.server_name.clone()
        } else {
            dest.address
                .as_domain()
                .map(str::to_string)
                .unwrap_or_default()
        };
        let alpn = expand_mitm_alpn(&self.alpn, mitm.is_some_and(|mitm| mitm.alpn11));

        let config = TlsClientConfig::new(&server_name)
            .with_trust_store(self.trust_store.clone())
            .with_alpn_protocols(alpn);
        let config = match &self.verify_names {
            Some(names) => {
                let candidates = if from_mitm_verify {
                    expand_mitm_verify_names(
                        names,
                        &mitm.as_ref().expect("checked above").server_name,
                    )
                } else {
                    names.clone()
                };
                config.with_verify_by_names(candidates)
            }
            None => config,
        };

        let client = TlsClient::new(stream, config)
            .with_timeout(crate::handler::timeouts::OUTBOUND_ESTABLISH_TIMEOUT);
        match client.connect().await {
            Ok(tls_stream) => {
                // With the mitm ALPN marker and the
                // inbound having negotiated h2, the upstream must too.
                if mitm_alpn_marker && !mitm.is_some_and(|mitm| mitm.alpn11) {
                    let negotiated = tls_stream.alpn_protocol().unwrap_or("");
                    if negotiated != "h2" {
                        return Err(ProxyError::Connection(format!(
                            "MITM freedom RAW TLS: unexpected Negotiated Protocol \
                             ({negotiated}) with {server_name}"
                        )));
                    }
                }
                Ok(Box::new(tls_stream))
            }
            Err(e) if from_mitm_verify => Err(ProxyError::Connection(format!(
                "MITM freedom RAW TLS: failed to verify Domain Fronting \
                 certificate from {server_name}: {e}"
            ))),
            Err(e) => Err(ProxyError::Connection(format!(
                "freedom TLS handshake failed: {e}"
            ))),
        }
    }
}

/// Compile the freedom outbound's `streamSettings.tls` face.
///
/// Only `network: tcp` + `security: tls` is supported: the WebSocket /
/// HTTPUpgrade / REALITY freedom transports and every other security stay
/// loudly rejected (registered divergence,
/// docs/design/dokodemo-tproxy.md §4).
fn compile_freedom_tls(config: &OutboundConfig) -> ProxyResult<Option<FreedomTls>> {
    let Some(stream) = config.stream_settings.as_ref() else {
        return Ok(None);
    };
    let owner = format!("outbound {:?}", config.tag);
    if stream.network != Transport::Tcp {
        return Err(ProxyError::Config(format!(
            "{owner}: freedom streamSettings network {:?} is not supported \
             (only \"tcp\")",
            stream.network.as_str()
        )));
    }
    if !stream.is_tls() {
        return Err(ProxyError::Config(format!(
            "{owner}: freedom streamSettings security {:?} is not supported \
             (only \"tls\")",
            stream.security
        )));
    }
    let Some(tls_settings) = stream.tls_settings.as_ref() else {
        return Err(ProxyError::Config(format!(
            "{owner}: freedom streamSettings security=tls requires tlsSettings"
        )));
    };
    tls_settings.validate(&owner).map_err(ProxyError::Config)?;

    // Parse rule: at most one frommitm in the alpn list.
    let marker_count = tls_settings
        .alpn
        .iter()
        .filter(|protocol| is_from_mitm(protocol))
        .count();
    if marker_count > 0 && tls_settings.alpn.len() > 1 {
        return Err(ProxyError::Config(format!(
            "{owner}: only one element is allowed in \"alpn\" when using \"fromMitm\" in it"
        )));
    }

    // The trust anchors: the built-in root set (unless disabled) plus the
    // configured certificates (an `authority` entry pins the upstream CA).
    let mut trust_store = if tls_settings.disable_system_root {
        TrustStore::empty()
    } else {
        TrustStore::builtin().clone()
    };
    for certificate in &tls_settings.certificates {
        if certificate.certificate.is_empty() {
            continue;
        }
        trust_store
            .add_pem(certificate.certificate.as_str())
            .map_err(|e| ProxyError::Config(format!("{owner}: tlsSettings.certificates: {e}")))?;
    }

    // verifyPeerCertByName: comma-separated, trimmed, empty entries skipped.
    let verify_names = tls_settings
        .verify_peer_cert_by_name
        .as_deref()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|names| !names.is_empty());

    Ok(Some(FreedomTls {
        server_name: tls_settings.server_name.clone(),
        alpn: tls_settings.alpn.clone(),
        verify_names,
        trust_store,
    }))
}

/// The TCP side of a direct outbound: a real connection or a blackhole.
pub(crate) enum DirectTcp {
    Connected(Box<dyn AsyncStream>),
    Blocked(FreedomBlockedStream),
}

impl AsyncRead for DirectTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            DirectTcp::Connected(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
            DirectTcp::Blocked(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for DirectTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            DirectTcp::Connected(stream) => Pin::new(&mut **stream).poll_write(cx, data),
            DirectTcp::Blocked(stream) => Pin::new(stream).poll_write(cx, data),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            DirectTcp::Connected(stream) => Pin::new(&mut **stream).poll_flush(cx),
            DirectTcp::Blocked(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            DirectTcp::Connected(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
            DirectTcp::Blocked(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// The UDP side of a direct outbound.
pub(crate) enum DirectUdp {
    /// Connected socket: fixed-destination association.
    Connected(Arc<TransportUdpSocket>),
    /// Unconnected socket: per-packet destinations (XUDP upstreams).
    Unconnected(Arc<TransportUdpSocket>),
    /// Destination blocked by a final rule; the caller blackholes.
    Blocked,
}

impl std::fmt::Debug for DirectOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectOutbound")
            .field("tag", &self.config.tag)
            .field("timeout", &self.config.timeout)
            .finish()
    }
}

/// Resolve a destination to a socket address, preferring the first resolved
/// address for domain targets. The lookup is bounded by
/// [`DNS_QUERY_TIMEOUT`]. Also used by the mux UDP relays for per-packet
/// domain targets, where the caller keeps its own last-success cache
/// (udp-over-mux-xudp §3.4 第 3 项).
pub(crate) async fn resolve_dest(dest: &Destination) -> ProxyResult<SocketAddr> {
    resolve_dest_in(dest, DNS_QUERY_TIMEOUT, tokio::net::lookup_host).await
}

/// `resolve_dest` with the resolver and its budget injected (tests stall the
/// resolver to prove the bound).
async fn resolve_dest_in<F, Fut, I>(
    dest: &Destination,
    timeout: Duration,
    resolver: F,
) -> ProxyResult<SocketAddr>
where
    F: FnOnce((String, u16)) -> Fut,
    Fut: Future<Output = std::io::Result<I>>,
    I: Iterator<Item = SocketAddr>,
{
    if let Some(ip) = dest.address.as_ip() {
        return Ok(SocketAddr::new(ip, dest.port));
    }
    let Some(host) = dest.address.as_domain() else {
        return Err(ProxyError::Protocol(format!(
            "unresolvable destination {dest}"
        )));
    };
    let mut addrs = tokio::time::timeout(timeout, resolver((host.to_string(), dest.port)))
        .await
        .map_err(|_| ProxyError::Timeout)?
        .map_err(|e| std::io::Error::new(e.kind(), format!("failed to resolve {dest}: {e}")))?;
    addrs.next().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{dest} resolved to no addresses"),
        )
        .into()
    })
}

/// Bind an ephemeral local UDP socket connected to `dest` (freedom outbound).
/// The local family matches the destination family so `connect` succeeds.
async fn connect_freedom_udp(dest: SocketAddr) -> ProxyResult<Arc<TransportUdpSocket>> {
    let socket = bind_freedom_udp(dest.is_ipv4()).await?;
    socket.connect(dest).await?;
    debug!("freedom UDP socket connected to {}", dest);
    Ok(socket)
}

/// Bind the local half of a freedom UDP socket (family chosen by the
/// destination); the caller decides between connecting it or leaving it
/// unconnected for per-packet destinations.
async fn bind_freedom_udp(dest_is_ipv4: bool) -> ProxyResult<Arc<TransportUdpSocket>> {
    let bind_addr: &str = if dest_is_ipv4 { "0.0.0.0:0" } else { "[::]:0" };
    Ok(Arc::new(TransportUdpSocket::bind(bind_addr).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freedom_strategy_spellings_parse() {
        // The DNS `queryStrategy` key has its own wider, separator-insensitive
        // spelling set, so those spellings must
        // stay rejected here.
        assert_eq!(parse_dial_domain_strategy("").unwrap(), None);
        assert_eq!(parse_dial_domain_strategy("AsIs").unwrap(), None);
        for (spelling, prefer, fallback) in [
            ("useip", Families::BOTH, None),
            ("UseIPv4", Families::IP4, None),
            ("useipv6", Families::IP6, None),
            ("useipv4v6", Families::IP4, Some(Families::IP6)),
            ("useipv6v4", Families::IP6, Some(Families::IP4)),
        ] {
            assert_eq!(
                parse_dial_domain_strategy(spelling).unwrap(),
                Some(DialDomainStrategy::Use { prefer, fallback }),
                "{spelling}"
            );
        }
        for (spelling, prefer, fallback) in [
            ("forceip", Families::BOTH, None),
            ("forceIPv4", Families::IP4, None),
            ("forceipv6", Families::IP6, None),
            ("forceipv4v6", Families::IP4, Some(Families::IP6)),
            ("forceipv6v4", Families::IP6, Some(Families::IP4)),
        ] {
            assert_eq!(
                parse_dial_domain_strategy(spelling).unwrap(),
                Some(DialDomainStrategy::Force { prefer, fallback }),
                "{spelling}"
            );
        }
        for rejected in ["use_ipv4", "ipifnonmatch", "ipondemand"] {
            let err = parse_dial_domain_strategy(rejected).unwrap_err();
            assert!(
                err.to_string().contains("unsupported domain strategy"),
                "{rejected}: {err}"
            );
        }
    }

    #[test]
    fn target_strategy_overrides_domain_strategy() {
        let outbound: OutboundConfig = serde_json::from_value(serde_json::json!({
            "protocol": "freedom",
            "tag": "direct",
            "settings": {"domainStrategy": "UseIP", "targetStrategy": "ForceIP"}
        }))
        .unwrap();
        let direct =
            DirectOutbound::from_config("direct", &outbound, &mut GeoAssets::default(), None)
                .unwrap();
        assert_eq!(
            direct.domain_strategy(),
            Some(DialDomainStrategy::Force {
                prefer: Families::BOTH,
                fallback: None,
            })
        );
    }

    #[test]
    fn test_direct_config_builder() {
        let config = DirectConfig::new("my-direct").with_timeout(Duration::from_secs(10));

        assert_eq!(config.tag, "my-direct");
        assert_eq!(config.timeout, Duration::from_secs(10));
    }

    // ---- freedom streamSettings.tls face ----

    fn freedom_with_stream(stream: serde_json::Value) -> ProxyResult<Option<FreedomTls>> {
        let outbound: OutboundConfig = serde_json::from_value(serde_json::json!({
            "protocol": "freedom",
            "tag": "direct",
            "streamSettings": stream
        }))
        .unwrap();
        compile_freedom_tls(&outbound)
    }

    fn tls_pem(name: &str) -> Vec<String> {
        tls_pem_text(name).lines().map(str::to_string).collect()
    }

    fn tls_pem_text(name: &str) -> String {
        std::fs::read_to_string(format!(
            "{}/../xray-tls/tests/fixtures/pki/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    #[test]
    fn freedom_tls_face_compiles_the_frommitm_shape() {
        let tls = freedom_with_stream(serde_json::json!({
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {
                "serverName": "frommitm",
                "alpn": ["frommitm"],
                "verifyPeerCertByName": " frommitm , pinned.example ",
                "disableSystemRoot": true,
                "certificates": [{
                    "certificate": tls_pem("root-ca.pem"),
                    "usage": "authority"
                }]
            }
        }))
        .unwrap()
        .expect("the tls face must compile");
        assert_eq!(tls.server_name, "frommitm");
        assert_eq!(tls.alpn, ["frommitm"]);
        assert_eq!(
            tls.verify_names.as_deref(),
            Some(["frommitm".to_string(), "pinned.example".to_string()].as_slice())
        );
        // The authority certificate is the only anchor (the pinned CA).
        assert_eq!(tls.trust_store.anchors().len(), 1);

        // Without streamSettings there is no TLS face.
        let outbound: OutboundConfig = serde_json::from_value(serde_json::json!({
            "protocol": "freedom", "tag": "direct"
        }))
        .unwrap();
        assert!(compile_freedom_tls(&outbound).unwrap().is_none());
    }

    #[test]
    fn freedom_tls_face_rejects_unsupported_shapes() {
        // REALITY and other securities ride the vless outbound, not freedom.
        let err = freedom_with_stream(serde_json::json!({
            "network": "tcp", "security": "reality"
        }))
        .unwrap_err();
        assert!(err.to_string().contains("only \"tls\""), "{err}");

        // Non-TCP transports are not implemented for freedom.
        let err = freedom_with_stream(serde_json::json!({
            "network": "ws", "security": "tls",
            "tlsSettings": {"serverName": "x.example.com"}
        }))
        .unwrap_err();
        assert!(err.to_string().contains("only \"tcp\""), "{err}");

        // security=tls without tlsSettings is a dead config.
        let err = freedom_with_stream(serde_json::json!({
            "network": "tcp", "security": "tls"
        }))
        .unwrap_err();
        assert!(err.to_string().contains("tlsSettings"), "{err}");

        let err = freedom_with_stream(serde_json::json!({
            "network": "tcp", "security": "tls",
            "tlsSettings": {"alpn": ["frommitm", "h2"]}
        }))
        .unwrap_err();
        assert!(err.to_string().contains("fromMitm"), "{err}");
    }

    /// A real TLS dial through the face: server (a duplex peer) presents
    /// the leaf; the face wraps with frommitm semantics driven by the
    /// supplied mitm context.
    async fn wrap_with_mitm(tls: FreedomTls, mitm: Option<MitmContext>) -> ProxyResult<()> {
        use tokio::io::AsyncWriteExt;
        use xray_tls::tls_server::{TlsServerConfig, accept};

        let server_config = TlsServerConfig::from_pem(
            &tls_pem_text("leaf-direct.pem"),
            "",
            &tls_pem_text("leaf-direct-key.pem"),
        )
        .unwrap()
        .with_alpn(["h2", "http/1.1"]);
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut stream = accept(server_io, server_config, None).await?;
            stream.write_all(b"pong").await?;
            stream.flush().await?;
            Ok::<_, xray_tls::TlsError>(())
        });

        let dest = Destination::from_host("direct.example.com", 443);
        let mut stream = tls.wrap(client_io, &dest, mitm.as_ref()).await?;
        use tokio::io::AsyncReadExt;
        let mut buffer = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        server_task.await.unwrap().unwrap();
        Ok(())
    }

    #[tokio::test]
    async fn freedom_tls_wrap_reencrypts_with_the_mitm_context() {
        // The full frommitm shape: SNI + verify names from the context.
        let tls = FreedomTls {
            server_name: "frommitm".to_string(),
            alpn: vec!["frommitm".to_string()],
            verify_names: Some(vec!["frommitm".to_string()]),
            trust_store: {
                let mut store = TrustStore::empty();
                store.add_pem(&tls_pem_text("root-ca.pem")).unwrap();
                store
            },
        };
        let mitm = MitmContext {
            server_name: "direct.example.com".to_string(),
            alpn11: true,
        };
        wrap_with_mitm(tls, Some(mitm))
            .await
            .expect("the frommitm re-encryption must succeed");
    }

    #[tokio::test]
    async fn freedom_tls_wrap_without_a_mitm_context_fails() {
        let tls = FreedomTls {
            server_name: "frommitm".to_string(),
            alpn: Vec::new(),
            verify_names: None,
            trust_store: TrustStore::empty(),
        };
        let err = wrap_with_mitm(tls, None).await.unwrap_err();
        assert!(err.to_string().contains("no mitm context"), "{err}");
    }

    /// A stalled resolver must hit the injected DNS budget instead of
    /// hanging the resolve outside the dial budget.
    #[tokio::test(start_paused = true)]
    async fn resolve_dest_bounds_a_stalled_resolver() {
        let dest = Destination::from_host("blackhole.test", 443);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            resolve_dest_in(&dest, Duration::from_millis(100), |_| {
                std::future::pending::<std::io::Result<std::option::IntoIter<SocketAddr>>>()
            }),
        )
        .await
        .expect("stalled resolver outlived the DNS budget");
        assert!(matches!(result, Err(ProxyError::Timeout)));
    }
}
