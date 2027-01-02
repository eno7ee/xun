//! Route resolution and outbound execution for relayed connections.
//!
//! The [`Dispatcher`] owns the compiled [`Router`] and the outbound table
//! built from configuration. Every relay site (SOCKS5 CONNECT, SOCKS5 UDP
//! routes, plain-VLESS and REALITY inbound) asks the dispatcher where a
//! connection goes and receives a ready-to-relay endpoint, so routing rules
//! have a real effect on the data path.

use crate::config::{
    BalancerStrategy, InboundConfig, OutboundConfig, OutboundProtocol, RoutingConfig, Transport,
};
use crate::dns::DnsResolver;
use crate::error::{ErrorClass, ProxyError, ProxyResult, Stage};
use crate::final_rule::FinalRule;
use crate::handler::DirectOutbound;
use crate::handler::dns_outbound::{DnsOutbound, DnsStream, DnsUdpEnd};
use crate::handler::mux_outbound::MuxManager;
use crate::handler::reality::outbound::RealityOutbound;
use crate::handler::udp_datagram::{UdpOutbound, UdpVlessFlow};
use crate::handler::upstream::Upstream;
use crate::handler::vless_outbound::VlessOutbound;
use crate::inbound::AsyncStream;
use crate::matcher::{GeoAssets, resolve_geo_asset_dir};
use crate::outbound::Destination;
use crate::protocol::InboundProtocol;
use crate::router::{DomainStrategy, Network, RouteTrace, Router, RoutingContext, RuleTarget};

use rand::Rng;
use serde::Serialize;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::{info, trace, warn};
use xray_vless::protocol::Command;

/// The dokodemo-door MITM context.
///
/// Produced when a TLS-terminated inbound connection has no steered original
/// destination and its ClientHello carries a server name: the connection is
/// re-targeted at that name and the outbound re-encrypts toward it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MitmContext {
    /// The server name from the terminated ClientHello SNI.
    pub server_name: String,
    /// Whether the negotiated ALPN is not `h2` — the re-encryption side
    /// offers only `http/1.1` in that case (unset ALPN counts as 1.1).
    pub alpn11: bool,
}

/// An outbound built from configuration and addressable by tag.
#[derive(Debug)]
pub(crate) enum OutboundRef {
    /// Direct connection to the destination.
    Freedom(DirectOutbound),
    /// VLESS over REALITY towards the remote server; the second element is
    /// the mux.cool pool when the outbound enables multiplexing.
    /// Boxed: the manager is pool-sized state behind a shared handle and
    /// the enum must stay small (every relay site matches on it) — the
    /// outbound config itself is the enum's bulk, so it goes behind the
    /// box too.
    Reality(Box<RealityOutbound>, Option<Box<MuxManager>>),
    /// Plain VLESS over a non-REALITY transport: tcp / ws / httpupgrade /
    /// xhttp with `security = none` or `tls`. No mux: mux.cool rides REALITY
    /// only.
    Vless(VlessOutbound),
    /// DNS outbound: terminates DNS traffic locally; shared by
    /// every relay routed to its tag, so each dial clones the handle.
    Dns(Arc<DnsOutbound>),
    /// TCP tunnel via a SOCKS5 or HTTP proxy.
    Upstream(Upstream),
    /// Drop all traffic.
    Blackhole,
}

impl OutboundRef {
    /// The explain "outbound family": what the `explain` output reports.
    ///
    /// Not the configuration `protocol` vocabulary ([`OutboundProtocol`]):
    /// REALITY is configured as `protocol: vless` and is split out here so
    /// explain distinguishes it from plain VLESS. Not a wire-visible
    /// identity.
    fn family_name(&self) -> &'static str {
        match self {
            Self::Freedom(_) => "freedom",
            Self::Reality(..) => "reality",
            Self::Vless(_) => "vless",
            Self::Upstream(proxy) => proxy.family_name(),
            Self::Dns(_) => "dns",
            Self::Blackhole => "blackhole",
        }
    }
}

/// A compiled balancer: the candidate set
/// is fixed at compile time, so the pick itself cannot fail — there is no
/// probing plane to empty it.
#[derive(Debug)]
struct Balancer {
    /// Candidate outbound tags, sorted so roundRobin walks a deterministic
    /// order for the same config.
    candidates: Vec<String>,
    strategy: BalancerStrategy,
    /// Configured fallback outbound. Config-compat only today (the pick
    /// cannot fail); its only reader is the empty-candidate defense below.
    fallback_tag: Option<String>,
    /// Round-robin cursor. Relaxed is enough: any modulo result is a valid
    /// candidate, so a race costs only order fidelity.
    rr_index: AtomicUsize,
}

impl Balancer {
    /// Pick one candidate (TCP: once per connection; UDP: once per session).
    fn pick(&self) -> String {
        let Some(last) = self.candidates.len().checked_sub(1) else {
            // Unreachable after compile-time validation; falling back keeps
            // `fallback_tag` read and turns any future regression into a
            // benign default route instead of a panic.
            return self.fallback_tag.clone().unwrap_or_default();
        };
        let index = match self.strategy {
            BalancerStrategy::Random => rand::thread_rng().gen_range(0..=last),
            BalancerStrategy::RoundRobin => {
                self.rr_index.fetch_add(1, Ordering::Relaxed) % self.candidates.len()
            }
        };
        self.candidates[index].clone()
    }

    /// The explain view: strategy spelling, candidate list, the pick an
    /// explanation can vouch for, and whether that pick is reproducible.
    /// Random never picks (a runtime pick is not reproducible);
    /// RoundRobin reports the fresh-instance first pick (a running
    /// server's rotation cursor may have advanced) without advancing the
    /// cursor.
    fn explain_pick(&self) -> (&'static str, Vec<String>, Option<String>, bool) {
        match self.strategy {
            BalancerStrategy::Random => ("random", self.candidates.clone(), None, false),
            BalancerStrategy::RoundRobin => (
                "roundRobin",
                self.candidates.clone(),
                self.candidates.first().cloned(),
                true,
            ),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct RoutingPlan {
    router: Router,
    balancers: HashMap<String, Balancer>,
}

/// Router plus outbound table; the single decision point of the data path.
#[derive(Debug, Default)]
pub struct Dispatcher {
    routing: parking_lot::RwLock<Arc<RoutingPlan>>,
    #[cfg(unix)]
    default_tag: String,
    outbounds: HashMap<String, OutboundRef>,
    /// Inbound tag (as passed by the relay sites; an untagged inbound is
    /// keyed by its empty tag) → inbound protocol, backing the freedom
    /// default final rule (keyed on the inbound's protocol).
    inbound_protocols: HashMap<String, InboundProtocol>,
    /// DNS module handle for routing-time resolution (`IPIfNonMatch` /
    /// `IPOnDemand`); freedom outbounds keep their own clone for dial-time
    /// `domainStrategy`. `None` disables routing resolution.
    dns: Option<Arc<DnsResolver>>,
    /// Per-inbound compiled sniffing gates keyed by tag: the UDP
    /// relay reads the FakeDNS phase here; TCP relays receive their gate
    /// from the handlers, which clone the same entry.
    sniffings: HashMap<String, crate::sniff::Sniffing>,
}

impl Dispatcher {
    /// An empty dispatcher (no rules, no outbounds). Only useful as a
    /// pre-`init` placeholder.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Compiled DNS module handle, if the configuration had a `dns` block.
    pub(crate) fn dns(&self) -> Option<&Arc<DnsResolver>> {
        self.dns.as_ref()
    }

    /// Build from configuration: compile the router and every usable
    /// outbound, then validate that the default and all routing targets
    /// exist. Misconfiguration fails before any listener is bound.
    pub fn build(
        routing: Option<&RoutingConfig>,
        inbounds: &[InboundConfig],
        outbounds: &[OutboundConfig],
    ) -> ProxyResult<Self> {
        let mut geo = GeoAssets::with_dir(routing.and_then(resolve_geo_asset_dir));
        Self::build_with_dns(routing, inbounds, outbounds, None, HashMap::new(), &mut geo)
    }

    /// `build` with the compiled DNS module: every freedom outbound gets a
    /// handle for its `domainStrategy` resolution, and the
    /// per-inbound sniffing gates compiled by [`crate::config::Config::
    /// compile`] back the UDP relay's FakeDNS phase.
    pub(crate) fn build_with_dns(
        routing: Option<&RoutingConfig>,
        inbounds: &[InboundConfig],
        outbounds: &[OutboundConfig],
        dns: Option<Arc<DnsResolver>>,
        sniffings: HashMap<String, crate::sniff::Sniffing>,
        geo: &mut GeoAssets,
    ) -> ProxyResult<Self> {
        crate::config::validate_inbound_tags(inbounds.iter().map(|inbound| inbound.tag.as_str()))
            .map_err(ProxyError::Config)?;
        // The caller's instance serves the router and every geo-consuming
        // outbound: each geosite/geoip section decodes once for the whole
        // startup instead of once per consumer.
        let mut router = match routing {
            Some(routing) => Router::from_config_with_geo(routing, geo)?,
            None => Router::new(),
        };

        let mut inbound_protocols: HashMap<String, InboundProtocol> = HashMap::new();
        for inbound in inbounds {
            // Compile rejects unsupported protocols, so every inbound here
            // classifies; the filter only guards a hand-built config from
            // injecting an unknown tag into the route map.
            if let Some(protocol) = InboundProtocol::of(inbound) {
                inbound_protocols
                    .entry(inbound.tag.clone())
                    .or_insert(protocol);
            }
        }

        let mut table: HashMap<String, OutboundRef> = HashMap::new();
        let mut first_tag: Option<String> = None;
        for config in outbounds {
            if config
                .stream_settings
                .as_ref()
                .is_some_and(|s| s.contains_listener_options())
            {
                return Err(ProxyError::Config(format!(
                    "outbound '{}': sockopt.v6only requires an IPv6 listener",
                    config.tag
                )));
            }
            let effective_tag = if config.tag.is_empty() {
                config.protocol.clone()
            } else {
                config.tag.clone()
            };

            let protocol = OutboundProtocol::parse(&config.protocol).map_err(ProxyError::Config)?;

            let outbound = match protocol {
                OutboundProtocol::Socks | OutboundProtocol::Http => {
                    OutboundRef::Upstream(Upstream::from_config(config, protocol)?)
                }
                OutboundProtocol::Freedom => {
                    let direct = DirectOutbound::from_config(
                        effective_tag.clone(),
                        config,
                        geo,
                        dns.clone(),
                    )?;
                    OutboundRef::Freedom(direct)
                }
                OutboundProtocol::Blackhole => OutboundRef::Blackhole,
                OutboundProtocol::Dns => {
                    let Some(resolver) = dns.clone() else {
                        return Err(ProxyError::Config(format!(
                            "outbound {:?}: protocol \"dns\" requires a configured dns module",
                            effective_tag
                        )));
                    };
                    let outbound = DnsOutbound::from_config(
                        effective_tag.clone(),
                        config,
                        geo,
                        Some(resolver),
                    )?;
                    OutboundRef::Dns(Arc::new(outbound))
                }
                OutboundProtocol::Vless => {
                    // REALITY is selected by `security`; everything else is
                    // a plain VLESS transport (tcp / ws / httpupgrade / xhttp
                    // with security=none or tls; the TLS settings are built
                    // in the constructor).
                    let is_reality = config
                        .stream_settings
                        .as_ref()
                        .map(|s| s.is_reality())
                        .unwrap_or(true);
                    // REALITY rides raw tcp or xhttp only; the transport
                    // matrix lives in `StreamSettings::validate_transport`.
                    // Every outbound goes through it, so the dispatch-time
                    // `expect("validated at startup")` facts really exist.
                    if let Some(stream) = &config.stream_settings {
                        stream
                            .validate_transport(&effective_tag)
                            .map_err(ProxyError::Config)?;
                    }
                    if is_reality {
                        let reality = RealityOutbound::from_config(config).map_err(|e| {
                            ProxyError::Config(format!("outbound {:?}: {e}", effective_tag))
                        })?;
                        let mux = match &config.mux {
                            Some(mux_config) => MuxManager::from_config(&reality, mux_config)
                                .map_err(|e| {
                                    ProxyError::Config(format!("outbound {:?}: {e}", effective_tag))
                                })?
                                .map(Box::new),
                            None => None,
                        };
                        // XHTTP restricts the outbound surface: Vision needs
                        // the raw encrypted stream for the direct-copy hooks,
                        // and mux.cool needs one pooled raw tunnel.
                        let network = config
                            .stream_settings
                            .as_ref()
                            .map(|s| s.network)
                            .unwrap_or(Transport::Tcp);
                        if network == Transport::Xhttp {
                            if reality.flow() == xray_vless::addons::FLOW_VISION {
                                return Err(ProxyError::Config(format!(
                                    "outbound {:?}: flow {} requires the raw REALITY \
                                     transport; unsupported with network=xhttp",
                                    effective_tag,
                                    xray_vless::addons::FLOW_VISION
                                )));
                            }
                            if mux.is_some() {
                                return Err(ProxyError::Config(format!(
                                    "outbound {:?}: mux.cool requires the raw REALITY \
                                     transport; unsupported with network=xhttp",
                                    effective_tag
                                )));
                            }
                        }
                        OutboundRef::Reality(Box::new(reality), mux)
                    } else {
                        if config.mux.as_ref().map(|m| m.enabled).unwrap_or(false) {
                            return Err(ProxyError::Config(format!(
                                "outbound {:?}: mux.cool requires the REALITY transport",
                                effective_tag
                            )));
                        }
                        let vless = VlessOutbound::from_config(config).map_err(|e| {
                            ProxyError::Config(format!("outbound {:?}: {e}", effective_tag))
                        })?;
                        OutboundRef::Vless(vless)
                    }
                }
            };

            if first_tag.is_none() {
                first_tag = Some(effective_tag.clone());
            }
            if table.insert(effective_tag.clone(), outbound).is_some() {
                return Err(ProxyError::Config(format!(
                    "duplicate outbound tag {effective_tag:?}"
                )));
            }
        }

        if table.is_empty() {
            return Err(ProxyError::Config(
                "no usable outbounds configured".to_string(),
            ));
        }

        // xray semantics: the first outbound is the default route.
        let default_tag = first_tag.expect("checked non-empty above");
        router.set_default_outbound(default_tag.clone());

        let plan = Self::checked_plan(router, routing, &table)?;
        info!(
            "Dispatcher ready: {} rule(s), default outbound {:?}",
            plan.router.rule_count(),
            default_tag
        );

        Ok(Self {
            routing: parking_lot::RwLock::new(Arc::new(plan)),
            #[cfg(unix)]
            default_tag,
            outbounds: table,
            inbound_protocols,
            dns,
            sniffings,
        })
    }

    fn checked_plan(
        router: Router,
        routing: Option<&RoutingConfig>,
        table: &HashMap<String, OutboundRef>,
    ) -> ProxyResult<RoutingPlan> {
        let balancers = Self::compile_balancers(routing, table)?;
        for tag in router.referenced_outbound_tags() {
            if !table.contains_key(&tag) {
                return Err(ProxyError::Config(format!(
                    "routing rule targets unknown outbound {tag:?}"
                )));
            }
        }
        for tag in router.referenced_balancer_tags() {
            if !balancers.contains_key(&tag) {
                return Err(ProxyError::Config(format!(
                    "routing rule targets unknown balancer {tag:?}"
                )));
            }
        }

        Ok(RoutingPlan { router, balancers })
    }

    #[cfg(unix)]
    pub(crate) fn prepare_routing(
        &self,
        routing: Option<&RoutingConfig>,
    ) -> ProxyResult<RoutingPlan> {
        let mut geo = GeoAssets::with_dir(routing.and_then(resolve_geo_asset_dir));
        let mut router = match routing {
            Some(config) => Router::from_config_with_geo(config, &mut geo)?,
            None => Router::new(),
        };
        router.set_default_outbound(self.default_tag.clone());
        Self::checked_plan(router, routing, &self.outbounds)
    }

    #[cfg(unix)]
    pub(crate) fn install_routing(&self, plan: RoutingPlan) {
        let old = std::mem::replace(&mut *self.routing.write(), Arc::new(plan));
        drop(old);
    }

    /// Compile the configured balancers against the outbound table.
    ///
    /// Everything questionable fails here instead of at the first relay:
    /// empty or outbound-colliding/duplicate balancer tags, selectors
    /// matching nothing, unknown `fallbackTag`s, non-empty strategy
    /// settings (the strategy spelling itself is already checked at parse).
    fn compile_balancers(
        routing: Option<&RoutingConfig>,
        outbounds: &HashMap<String, OutboundRef>,
    ) -> ProxyResult<HashMap<String, Balancer>> {
        let Some(routing) = routing else {
            return Ok(HashMap::new());
        };

        let mut balancers = HashMap::new();
        for config in &routing.balancers {
            if config.tag.is_empty() {
                return Err(ProxyError::Config(
                    "balancer tag must not be empty".to_string(),
                ));
            }
            if outbounds.contains_key(&config.tag) {
                return Err(ProxyError::Config(format!(
                    "balancer tag {:?} collides with an outbound tag",
                    config.tag
                )));
            }
            if balancers.contains_key(&config.tag) {
                return Err(ProxyError::Config(format!(
                    "duplicate balancer tag {:?}",
                    config.tag
                )));
            }
            if config.selector.is_empty() {
                return Err(ProxyError::Config(format!(
                    "balancer {:?}: selector must list at least one outbound tag prefix",
                    config.tag
                )));
            }
            let mut candidates: Vec<String> = outbounds
                .keys()
                .filter(|tag| config.selector.iter().any(|sel| tag.starts_with(sel)))
                .cloned()
                .collect();
            // Sorted so roundRobin walks a deterministic order for the
            // same config.
            candidates.sort();
            if candidates.is_empty() {
                return Err(ProxyError::Config(format!(
                    "balancer {:?}: no outbound matches selector {selector:?}",
                    config.tag,
                    selector = config.selector
                )));
            }

            // Strategy settings are per strategy type; content is ignored
            // for the empty strategies; rs
            // rejects non-empty content instead (registered divergence).
            match &config.strategy.settings {
                None | Some(serde_json::Value::Null) => {}
                Some(serde_json::Value::Object(map)) if map.is_empty() => {}
                Some(_) => {
                    return Err(ProxyError::Config(format!(
                        "balancer {:?}: strategy settings are not supported (core ignores \
                         them for random / roundRobin)",
                        config.tag
                    )));
                }
            }
            let strategy = BalancerStrategy::parse(config.strategy.kind.as_deref())
                .map_err(|e| ProxyError::Config(format!("balancer {:?}: {e}", config.tag)))?;
            if let Some(fallback) = &config.fallback_tag
                && !outbounds.contains_key(fallback)
            {
                return Err(ProxyError::Config(format!(
                    "balancer {:?}: fallbackTag {fallback:?} is not a configured outbound",
                    config.tag
                )));
            }

            balancers.insert(
                config.tag.clone(),
                Balancer {
                    candidates,
                    strategy,
                    fallback_tag: config.fallback_tag.clone(),
                    rr_index: AtomicUsize::new(0),
                },
            );
        }
        Ok(balancers)
    }

    /// The compiled sniffing gate for an inbound tag (the handlers clone
    /// it; absent for hand-built dispatchers in tests).
    pub(crate) fn sniffing(&self, inbound_tag: &str) -> Option<&crate::sniff::Sniffing> {
        self.sniffings.get(inbound_tag)
    }

    /// The compiled sniffing gate for an inbound, falling back to compiling
    /// its schema entry when the dispatcher was built without one.
    pub(crate) fn sniffing_for(
        &self,
        inbound: &crate::config::InboundConfig,
    ) -> crate::sniff::Sniffing {
        self.sniffing(&inbound.tag).cloned().unwrap_or_else(|| {
            crate::sniff::Sniffing::from_config(inbound.sniffing.as_ref(), None, Vec::new())
        })
    }

    /// Resolve the outbound tag for a connection: the router's decision,
    /// with a balancer hit resolved to the picked candidate.
    pub async fn route(&self, ctx: &mut RoutingContext) -> Option<String> {
        let plan = Arc::clone(&self.routing.read());
        match plan.router.route_with_dns(ctx, self.dns.as_deref()).await {
            Some(RuleTarget::Tag(tag)) => Some(tag),
            Some(RuleTarget::Balancer(name)) => {
                let tag = plan.balancers.get(&name).map(Balancer::pick);
                trace!(
                    "[route] balancer {name:?} picked outbound {:?}",
                    tag.as_deref().unwrap_or("<missing>")
                );
                tag
            }
            None => None,
        }
    }

    async fn resolve(&self, ctx: &mut RoutingContext) -> ProxyResult<(String, &OutboundRef)> {
        let tag = match self.route(ctx).await {
            Some(tag) => tag,
            None => {
                warn!(
                    stage = %Stage::Route,
                    error_class = %ErrorClass::NoRoute,
                    dest = %ctx.destination,
                    "no matching route and no default outbound"
                );
                return Err(ProxyError::Connection(
                    "no route and no default outbound configured".to_string(),
                ));
            }
        };
        let outbound = match self.outbounds.get(&tag) {
            Some(outbound) => outbound,
            None => {
                warn!(
                    stage = %Stage::Route,
                    error_class = %ErrorClass::Internal,
                    dest = %ctx.destination,
                    outbound = %tag,
                    "routed to unknown outbound"
                );
                return Err(ProxyError::Connection(format!(
                    "routed to unknown outbound {tag:?}"
                )));
            }
        };
        Ok((tag, outbound))
    }

    fn context_for(
        &self,
        inbound_tag: &str,
        destination: &Destination,
        source: Option<std::net::SocketAddr>,
        network: Network,
        sniffed_protocol: Option<&str>,
    ) -> RoutingContext {
        RoutingContext::new(inbound_tag, destination.clone(), source, network)
            .with_sniffed_protocol(sniffed_protocol)
    }

    /// The freedom default final rule for connections from `inbound_tag`
    /// (keyed on the inbound's protocol).
    fn default_final_rule(&self, inbound_tag: &str) -> Option<&'static FinalRule> {
        self.inbound_protocols
            .get(inbound_tag)
            .and_then(|protocol| protocol.default_final_rule())
    }

    /// Establish the TCP connection for `destination` via the routed outbound.
    /// Returns the resolved outbound tag and a ready-to-relay stream; a
    /// REALITY outbound returns a stream whose read side consumes the VLESS
    /// response header. No protocol reaches the routing context: this entry
    /// serves relays without a sniff view.
    pub(crate) async fn connect_tcp(
        &self,
        inbound_tag: &str,
        destination: &Destination,
        source: Option<std::net::SocketAddr>,
    ) -> ProxyResult<(String, Box<dyn AsyncStream>)> {
        self.connect_tcp_routed(inbound_tag, destination, destination, source, None, None)
            .await
    }

    /// [`Self::connect_tcp`] with a separate routing view and the protocol a
    /// sniff hit attributed (feeding the
    /// `protocol` route dimension; `None` when the gate found nothing):
    /// sniffing with `routeOnly` routes by the sniffed domain while the
    /// outbound dials the original destination. Without sniffing both views
    /// are the same destination.
    ///
    /// `mitm` carries the dokodemo-door MITM context: the SNI read
    /// from the terminated inbound handshake plus the ALPN 1.1 flag. It is
    /// invisible to routing (the name rides on the session
    /// context, not on the destination) and is consumed by the freedom
    /// outbound's frommitm TLS dial.
    pub(crate) async fn connect_tcp_routed(
        &self,
        inbound_tag: &str,
        dial: &Destination,
        route: &Destination,
        source: Option<std::net::SocketAddr>,
        sniffed_protocol: Option<&str>,
        mitm: Option<MitmContext>,
    ) -> ProxyResult<(String, Box<dyn AsyncStream>)> {
        let mut ctx = self.context_for(inbound_tag, route, source, Network::Tcp, sniffed_protocol);
        let (tag, outbound) = self.resolve(&mut ctx).await?;

        match outbound {
            OutboundRef::Freedom(direct) => {
                let stream = direct
                    .connect_tcp(dial, self.default_final_rule(inbound_tag), mitm.as_ref())
                    .await?;
                Ok((tag, Box::new(stream)))
            }
            OutboundRef::Reality(reality, mux) => {
                if let Some(manager) = mux {
                    // mux.cool session over a pooled REALITY tunnel: the
                    // VLESS header (command 3) and session framing are
                    // handled inside the manager.
                    let stream = manager
                        .connect(dial)
                        .await
                        .map_err(|e| e.context("mux outbound"))?;
                    return Ok((tag, Box::new(stream)));
                }
                let mut conn = reality
                    .connect(dial)
                    .await
                    .map_err(|e| e.context("reality outbound"))?;
                conn.send_vless_request()
                    .await
                    .map_err(|e| e.context("vless request"))?;
                if conn.uses_vision() {
                    let stream = conn
                        .into_vision_stream()
                        .await
                        .map_err(|e| e.context("vision stream"))?;
                    Ok((tag, Box::new(stream)))
                } else {
                    // Read side consumes the VLESS response header; works for
                    // both the raw REALITY channel and the xhttp channel.
                    Ok((tag, conn.into_plain_stream()?))
                }
            }
            OutboundRef::Vless(vless) => {
                let stream = vless
                    .connect(dial)
                    .await
                    .map_err(|e| e.context("vless outbound"))?;
                Ok((tag, Box::new(stream)))
            }
            OutboundRef::Upstream(proxy) => {
                let stream = proxy
                    .connect(dial)
                    .await
                    .map_err(|e| e.context(format!("{} outbound", proxy.family_name())))?;
                Ok((tag, stream))
            }
            OutboundRef::Dns(dns_outbound) => {
                let stream = DnsStream::new(dns_outbound.clone(), dial.clone());
                Ok((tag, Box::new(stream)))
            }
            OutboundRef::Blackhole => {
                info!("[route] blackholed TCP connection to {dial} (outbound {tag})");
                Ok((tag, Box::new(BlackholeStream)))
            }
        }
    }

    /// Open the UDP association for `destination` via the routed outbound.
    ///
    /// The FakeDNS reverse lookup and the UDP payload sniffers live in
    /// `Sniffing::udp_route`; `open_udp` is the only caller.
    ///
    /// `first_datagram` feeds the UDP sniff phase (the FakeDNS
    /// reverse lookup and the UDP payload sniffers run before the route is
    /// decided; handlers pass the datagram
    /// already in their hands). `per_packet` requests a destination-multiplexed
    /// end (unconnected freedom socket): the XUDP registry pump carries
    /// per-packet targets on it. Outbounds without per-packet semantics
    /// (VLESS, XUDP, blackhole) silently keep their fixed destination
    /// (docs/design/udp-over-mux-xudp.md).
    pub(crate) async fn open_udp(
        &self,
        inbound_tag: &str,
        destination: &Destination,
        source: Option<std::net::SocketAddr>,
        per_packet: bool,
        first_datagram: Option<&[u8]>,
    ) -> ProxyResult<Arc<UdpOutbound>> {
        // The UDP sniff phase: a FakeDNS reverse hit swaps the destination;
        // a QUIC domain hit swaps route and dial under `destOverride:
        // "quic"` (dial keeps the original under routeOnly); a uTP hit
        // surfaces the `bittorrent` protocol metadata (the destination
        // stays — the result carries no domain) so protocol routing rules
        // can act on it.
        let (route, dial, sniffed_protocol) = match self.sniffings.get(inbound_tag) {
            Some(sniffing) => {
                let (route, dial, protocol) = sniffing.udp_route(destination, first_datagram);
                if let Some(protocol) = protocol {
                    trace!(
                        "[route] udp sniffed protocol {} for {dial}",
                        protocol.as_str()
                    );
                }
                (
                    route,
                    dial,
                    protocol.map(crate::sniff::SniffProtocol::as_str),
                )
            }
            None => (destination.clone(), destination.clone(), None),
        };
        let mut ctx = self.context_for(inbound_tag, &route, source, Network::Udp, sniffed_protocol);
        let (tag, outbound) = self.resolve(&mut ctx).await?;

        match outbound {
            OutboundRef::Freedom(direct) => {
                let udp = direct
                    .connect_udp(&dial, self.default_final_rule(inbound_tag), per_packet)
                    .await?;
                match udp {
                    crate::handler::direct::DirectUdp::Connected(udp) => {
                        Ok(Arc::new(UdpOutbound::Freedom(udp)))
                    }
                    crate::handler::direct::DirectUdp::Unconnected(udp) => {
                        Ok(Arc::new(UdpOutbound::FreedomUnconnected(udp)))
                    }
                    crate::handler::direct::DirectUdp::Blocked => {
                        info!("[route] blackholed UDP association to {dial} (finalRule)");
                        Ok(Arc::new(UdpOutbound::Blackhole))
                    }
                }
            }
            OutboundRef::Reality(reality, _) => {
                if reality.flow() == xray_vless::addons::FLOW_VISION {
                    // Vision UDP rides XUDP 666: the
                    // association is one packet-mode mux connection with a
                    // fixed uplink target.
                    let flow = reality
                        .connect_xudp(&dial, source)
                        .await
                        .map_err(|e| e.context("xudp outbound"))?;
                    return Ok(Arc::new(UdpOutbound::Xudp(flow)));
                }
                let mut conn = reality
                    .connect_with_command(&dial, Command::Udp)
                    .await
                    .map_err(|e| e.context("reality outbound"))?;
                conn.send_vless_request()
                    .await
                    .map_err(|e| e.context("vless request"))?;
                let (writer, reader) = conn
                    .into_udp_parts()
                    .map_err(|e| e.context("udp association"))?;
                Ok(Arc::new(UdpOutbound::Vless(UdpVlessFlow::new(
                    writer, reader,
                ))))
            }
            OutboundRef::Vless(vless) => {
                let stream = vless
                    .connect_with_command(&dial, Command::Udp)
                    .await
                    .map_err(|e| e.context("vless outbound"))?;
                let (reader, writer) = tokio::io::split(stream);
                Ok(Arc::new(UdpOutbound::Vless(UdpVlessFlow::new(
                    Box::new(writer),
                    Box::new(reader),
                ))))
            }
            OutboundRef::Upstream(proxy) => Err(ProxyError::Outbound(format!(
                "{} outbound does not support UDP",
                proxy.family_name()
            ))),
            OutboundRef::Dns(dns_outbound) => Ok(Arc::new(UdpOutbound::Dns(DnsUdpEnd::new(
                dns_outbound.clone(),
                dial.clone(),
            )))),
            OutboundRef::Blackhole => {
                info!("[route] blackholed UDP association to {dial} (outbound {tag})");
                Ok(Arc::new(UdpOutbound::Blackhole))
            }
        }
    }

    /// The configured, supported inbound tags (the routable universe for
    /// explain; unsupported protocols never reach routing).
    fn explain_inbound_tags(&self) -> Vec<String> {
        let mut tags: Vec<String> = self.inbound_protocols.keys().cloned().collect();
        tags.sort();
        tags
    }

    /// Replay the routing decision for a simulated connection and explain
    /// it: premises, per-rule trace, decision and certainty. The walk is
    /// the data path's own `Router::route_with_dns` with a trace
    /// attached, so the verdict is the runtime verdict for the same input;
    /// the caller only supplies the premises a local replay cannot observe
    /// (sniff assumptions, whether resolution may run).
    pub async fn explain_route(&self, input: ExplainInput) -> ProxyResult<RouteExplanation> {
        let available = self.explain_inbound_tags();
        if !available.iter().any(|tag| tag == &input.inbound_tag) {
            let listed = if available.is_empty() {
                "<none>".to_string()
            } else {
                available.join(", ")
            };
            return Err(ProxyError::Config(format!(
                "unknown inbound tag {:?} (configured inbound tags: {listed})",
                input.inbound_tag
            )));
        }

        // The assumed sniff domain replaces the destination exactly like a
        // real sniff hit would in the routing view (a real hit with
        // routeOnly=false also rewrites the dial view, which does not
        // affect which outbound the rules pick).
        let route_view = input
            .assumed_sniff_domain
            .as_ref()
            .map(|domain| Destination::domain(domain.clone(), input.destination.port))
            .unwrap_or_else(|| input.destination.clone());
        let mut ctx =
            RoutingContext::new(&input.inbound_tag, route_view, input.source, input.network)
                .with_sniffed_protocol(input.assumed_protocol.as_deref());

        let dns = if input.resolve {
            self.dns.as_deref()
        } else {
            None
        };
        let mut trace = RouteTrace::default();
        let plan = Arc::clone(&self.routing.read());
        let target = plan
            .router
            .route_with_dns_traced(&mut ctx, dns, Some(&mut trace))
            .await;

        // Premises and certainty. Every assumed premise makes the whole
        // explanation assumption-grade; informational notes stay separate.
        let strategy = plan.router.domain_strategy();
        let mut notes: Vec<String> = Vec::new();
        let mut assumptions: Vec<String> = Vec::new();
        let mut assumed = false;

        let mut dns_error = None;
        let resolved = match trace.resolution {
            None => {
                notes.push("no rule required a DNS lookup".to_string());
                None
            }
            Some(_) if !input.resolve => {
                assumed = true;
                assumptions.push("domain target not resolved (no-resolve); IP rules evaluated against an empty set".into());
                Some(Vec::new())
            }
            Some(_) if dns.is_none() => {
                dns_error = Some("resolver_not_configured".into());
                notes.push("DNS resolver not configured; no lookup performed".into());
                None
            }
            Some(Ok(ips)) => Some(ips.to_vec()),
            Some(Err(crate::dns::DnsMiss::Empty)) => {
                notes.push("DNS lookup returned no matching addresses".into());
                Some(Vec::new())
            }
            Some(Err(crate::dns::DnsMiss::Failed)) => {
                dns_error = Some("lookup_failed".into());
                notes.push("DNS lookup failed; IP rules evaluated against an empty set".into());
                Some(Vec::new())
            }
        };
        if input.source.is_none() && trace.verdicts.iter().any(|rule| rule.missed_source_port()) {
            assumed = true;
            assumptions.push("source port unknown; sourcePort treated as a miss. Supply --source ip:port to replay it".into());
        }

        // Sniffing: explicit assumptions, or the honest no-hit premise.
        let gate = self.sniffing(&input.inbound_tag);
        let sniff_enabled = gate.is_some_and(crate::sniff::Sniffing::enabled);
        let explicit_assumption =
            input.assumed_protocol.is_some() || input.assumed_sniff_domain.is_some();
        let assumed_no_hit = sniff_enabled && !explicit_assumption;
        if assumed_no_hit {
            assumed = true;
            assumptions.push(format!(
                "inbound {:?} has sniffing enabled; the verdict assumes the sniffer \
                 finds nothing",
                input.inbound_tag
            ));
        }
        if explicit_assumption && !sniff_enabled {
            notes.push(format!(
                "inbound {:?} has sniffing disabled; the assumed protocol/domain \
                 cannot occur at runtime",
                input.inbound_tag
            ));
        }
        if input.assumed_protocol.is_some() {
            assumed = true;
            assumptions
                .push("protocol dimension fed by an assumed sniff, not a real one".to_string());
        }
        if input.assumed_sniff_domain.is_some() {
            assumed = true;
            assumptions.push("routing-view domain is an assumed sniff rewrite".to_string());
        }

        // Decision + outbound identity; balancer picks carry their own
        // reproducibility premises.
        let decision = match target {
            Some(RuleTarget::Tag(tag)) => {
                let outbound_type = self.outbounds.get(&tag).map(OutboundRef::family_name);
                ExplainDecision {
                    outbound: tag,
                    outbound_type,
                    balancer: None,
                }
            }
            Some(RuleTarget::Balancer(name)) => {
                let (strategy_spelling, candidates, picked, reproducible) = plan
                    .balancers
                    .get(&name)
                    .map(Balancer::explain_pick)
                    .unwrap_or(("<unknown>", Vec::new(), None, false));
                if picked.is_some() {
                    assumed = true;
                    assumptions.push(format!(
                        "balancer {name:?} roundRobin pick is the fresh-instance first \
                         candidate; a running server's rotation cursor may differ"
                    ));
                } else {
                    assumed = true;
                    assumptions.push(format!(
                        "balancer {name:?} uses the random strategy; any candidate may \
                         be picked at runtime"
                    ));
                }
                let outbound_type = picked
                    .as_ref()
                    .and_then(|tag| self.outbounds.get(tag))
                    .map(OutboundRef::family_name);
                let outbound = picked.clone().unwrap_or_else(|| format!("balancer:{name}"));
                ExplainDecision {
                    outbound,
                    outbound_type,
                    balancer: Some(ExplainBalancer {
                        name,
                        strategy: strategy_spelling,
                        candidates,
                        picked,
                        reproducible,
                    }),
                }
            }
            None => {
                notes.push(
                    "no matching rule and no default outbound: the connection has \
                          no route"
                        .to_string(),
                );
                ExplainDecision {
                    outbound: String::new(),
                    outbound_type: None,
                    balancer: None,
                }
            }
        };

        // Walk observations.
        if trace.second_pass {
            notes.push("IPIfNonMatch second pass evaluated the IP rules".to_string());
        }
        if let Some(hit_index) = trace.verdicts.iter().position(|v| v.evaluated && v.matched) {
            let trailing: Vec<String> = trace.verdicts[hit_index + 1..]
                .iter()
                .map(|v| v.index.to_string())
                .collect();
            if !trailing.is_empty() {
                // With a second pass the trailing rules keep their
                // first-pass verdicts; without one they were never
                // evaluated at all.
                let tail = if trace.second_pass {
                    "were last evaluated in the first pass"
                } else {
                    "not evaluated"
                };
                notes.push(format!(
                    "rule(s) {} {tail}: the walk ended at rule {hit_index}",
                    trailing.join(", ")
                ));
            }
        }

        notes.extend(assumptions);
        let certainty = if assumed {
            ExplainCertainty::Assumption
        } else {
            ExplainCertainty::Definitive
        };

        Ok(RouteExplanation {
            input: ExplainInputEcho {
                inbound: input.inbound_tag,
                to: input.destination.to_string(),
                network: input.network.as_str(),
                source: input.source.map(|source| source.to_string()),
                protocol: input.assumed_protocol.clone(),
                sniff_domain: input.assumed_sniff_domain.clone(),
            },
            premises: ExplainPremises {
                domain_strategy: strategy_name(strategy),
                dns: ExplainDnsPremise {
                    mode: if input.resolve {
                        "resolve"
                    } else {
                        "no-resolve"
                    },
                    resolved,
                    error: dns_error,
                },
                sniffing: ExplainSniffPremise {
                    enabled: sniff_enabled,
                    dest_override: gate
                        .map(crate::sniff::Sniffing::dest_override_names)
                        .unwrap_or_default(),
                    route_only: gate.is_some_and(crate::sniff::Sniffing::route_only),
                    assumed_protocol: input.assumed_protocol,
                    assumed_domain: input.assumed_sniff_domain,
                    assumed_no_hit,
                },
            },
            rules: trace
                .verdicts
                .iter()
                .map(|v| ExplainRuleVerdict {
                    index: v.index,
                    summary: v.summary.clone(),
                    target: v.target.clone(),
                    matched: v.matched,
                    evaluated: v.evaluated,
                    first_miss_dimension: v.first_miss,
                    dimensions: v.dimensions.clone(),
                })
                .collect(),
            decision,
            certainty,
            notes,
        })
    }
}

/// A simulated connection the explain command asks about. Premises a
/// local replay cannot observe are explicit: sniff assumptions and whether
/// resolution may run (the only side effect — real DNS queries).
#[derive(Debug, Clone)]
pub struct ExplainInput {
    /// Inbound tag the connection arrives on; must name a configured,
    /// supported inbound.
    pub inbound_tag: String,
    /// Destination the connection targets.
    pub destination: Destination,
    /// Source address (`sourcePort` dimension; `None` never matches a
    /// source-port rule, like a context without one).
    pub source: Option<std::net::SocketAddr>,
    /// Transport of the simulated connection.
    pub network: Network,
    /// Assumed sniff-attributed protocol (`protocol` dimension); the
    /// explanation labels it an assumption, never a sniff result.
    pub assumed_protocol: Option<String>,
    /// Assumed sniffed routing-view domain: a real sniff hit replaces the
    /// destination the rules see, while the outbound keeps dialing
    /// [`Self::destination`].
    pub assumed_sniff_domain: Option<String>,
    /// Allow the decision to resolve domains through the DNS module.
    /// Without it, IP rules evaluate domain targets against an assumed
    /// empty set (labeled in the explanation).
    pub resolve: bool,
}

/// The explain output for one simulated decision: premises, per-rule
/// trace, decision and certainty. The JSON shape is the explain command's
/// `--json` schema (serde field names); additive fields are a schema
/// change and belong in the release notes.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct RouteExplanation {
    /// The simulated connection, echoed back.
    pub input: ExplainInputEcho,
    /// The premises the verdict rests on.
    pub premises: ExplainPremises,
    /// One verdict per configured rule, in rule order.
    pub rules: Vec<ExplainRuleVerdict>,
    /// The routing decision.
    pub decision: ExplainDecision,
    /// `definitive` only when every premise was established; any assumed
    /// premise (sniff assumption, unresolved domain, non-reproducible
    /// balancer pick) marks the whole explanation assumption-grade.
    pub certainty: ExplainCertainty,
    /// Informational notes first, then the assumption premises.
    pub notes: Vec<String>,
}

/// The simulated connection, echoed for self-contained output.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct ExplainInputEcho {
    /// The inbound tag the connection was routed from.
    pub inbound: String,
    /// The destination, as `host:port`.
    pub to: String,
    /// `tcp` or `udp`.
    pub network: &'static str,
    /// The source address, when supplied.
    pub source: Option<String>,
    /// The assumed sniffed protocol, when supplied.
    pub protocol: Option<String>,
    /// The assumed sniffed routing-view domain, when supplied.
    pub sniff_domain: Option<String>,
}

/// The premises a verdict rests on: IP-dimension strategy, DNS mode and
/// what a lookup returned, and the inbound's sniffing gate.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct ExplainPremises {
    /// The configured IP-dimension strategy spelling.
    pub domain_strategy: &'static str,
    /// DNS mode and lookup result.
    pub dns: ExplainDnsPremise,
    /// The inbound's sniffing gate and the caller's assumptions.
    pub sniffing: ExplainSniffPremise,
}

/// The DNS premise: which mode the decision ran in and what it saw.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct ExplainDnsPremise {
    /// `resolve` (queries allowed) or `no-resolve` (pure simulation).
    pub mode: &'static str,
    /// Addresses used for matching. Simulated, empty and failed lookups
    /// yield `[]`; unused or unconfigured resolution omits the field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved: Option<Vec<std::net::IpAddr>>,
    /// `resolver_not_configured` or `lookup_failed` when resolution was
    /// requested but unavailable. Empty successful answers have no error.
    pub error: Option<String>,
}

/// The sniffing premise: the inbound's compiled gate plus the caller's
/// explicit assumptions.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct ExplainSniffPremise {
    /// Whether the inbound's sniffing gate is enabled.
    pub enabled: bool,
    /// The `destOverride` protocol names gating destination replacement.
    pub dest_override: Vec<&'static str>,
    /// Whether a sniffed domain is routing-only.
    pub route_only: bool,
    /// The assumed sniffed protocol, when supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assumed_protocol: Option<String>,
    /// The assumed sniffed routing-view domain, when supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assumed_domain: Option<String>,
    /// True when the verdict rests on "the sniffer finds nothing" (the
    /// gate is enabled but no assumption was supplied).
    pub assumed_no_hit: bool,
}

/// The explain verdict for one rule.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct ExplainRuleVerdict {
    /// Position in the rule table.
    pub index: usize,
    /// One-line summary rendered from the raw configuration patterns.
    pub summary: String,
    /// An outbound tag or `balancer:<name>`.
    pub target: String,
    /// Whether the rule matched (a rule the walk never reached is a
    /// non-match with `evaluated: false`; the notes say where the walk
    /// ended).
    pub matched: bool,
    /// Whether the walk evaluated this rule. Rules after the walk's end
    /// keep the first-pass verdict when a second pass ran; false only when
    /// the walk ended before the rule was ever evaluated.
    pub evaluated: bool,
    /// The first declared dimension the evaluation short-circuited on;
    /// absent when the rule matched or was never reached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_miss_dimension: Option<&'static str>,
    /// The dimensions the rule declares, in evaluation order.
    pub dimensions: Vec<&'static str>,
}

/// The routing decision for the simulated connection.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct ExplainDecision {
    /// The concrete outbound tag when one is determinable; otherwise the
    /// `balancer:<name>` reference (random strategy) or empty (no route).
    pub outbound: String,
    /// The outbound's explain family (freedom/vless/reality/dns/blackhole);
    /// absent when no concrete outbound is determinable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_type: Option<&'static str>,
    /// The balancer expansion when the decision routed through one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub balancer: Option<ExplainBalancer>,
}

/// The balancer a rule routed through, with its reproducibility.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct ExplainBalancer {
    /// The balancer tag.
    pub name: String,
    /// `random` or `roundRobin`.
    pub strategy: &'static str,
    /// Candidate outbound tags (sorted at compile time).
    pub candidates: Vec<String>,
    /// The pick an explanation can vouch for: the fresh-instance first
    /// candidate for roundRobin; absent for random.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picked: Option<String>,
    /// Whether `picked` is reproducible (roundRobin's fresh-instance pick;
    /// random never is).
    pub reproducible: bool,
}

/// Whether the explanation's premises were all established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplainCertainty {
    /// Every premise was established: no sniff assumption, resolution
    /// performed where it could matter, balancer pick reproducible.
    Definitive,
    /// At least one premise was assumed; the notes name them.
    Assumption,
}

/// The configuration spelling of an IP-dimension strategy.
fn strategy_name(strategy: DomainStrategy) -> &'static str {
    match strategy {
        DomainStrategy::AsIs => "AsIs",
        DomainStrategy::IpIfNonMatch => "IPIfNonMatch",
        DomainStrategy::IpOnDemand => "IPOnDemand",
    }
}

/// TCP endpoint for a blackholed connection: reads hit EOF immediately and
/// writes are discarded, so a relay on both sides ends without any payload.
#[derive(Debug, Default)]
pub(crate) struct BlackholeStream;

impl AsyncRead for BlackholeStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        buf.clear();
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for BlackholeStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn upstream(protocol: &str, settings: serde_json::Value) -> Dispatcher {
        let config = serde_json::from_value(serde_json::json!({
            "protocol":protocol,"settings":settings,"tag":"via"
        }))
        .unwrap();
        Dispatcher::build(None, &[], &[config]).unwrap()
    }

    #[tokio::test]
    async fn upstream_http_basic_preserves_tunnel_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dispatcher = upstream(
            "http",
            serde_json::json!({
                "address":"127.0.0.1","port":listener.local_addr().unwrap().port(),"user":"u","pass":"p"
            }),
        );
        let peer = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let request = b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\nProxy-Authorization: Basic dTpw\r\n\r\n";
            let mut buf = vec![0; request.len()];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, request);
            s.write_all(b"HTTP/1.1 200 OK\r\nX: 1\r\n\r\nhello")
                .await
                .unwrap();
        });
        let (tag, mut stream) = dispatcher
            .connect_tcp("in", &Destination::from_host("::1", 443), None)
            .await
            .unwrap();
        assert_eq!(tag, "via");
        let mut data = [0; 5];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"hello");
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn upstream_socks_auth_forwards_domain_and_rejects_udp() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dispatcher = upstream(
            "socks",
            serde_json::json!({
                "servers":[{"address":"127.0.0.1","port":listener.local_addr().unwrap().port(),"users":[{"user":"u","pass":"p"}]}]
            }),
        );
        let peer = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            for (expected, reply) in [
                (&[5, 1, 2][..], &[5, 2][..]),
                (b"\x01\x01u\x01p", &[1, 0]),
                (
                    b"\x05\x01\x00\x03\x06a.test\x01\xbb",
                    b"\x05\x00\x00\x03\x01x\x00\x50!",
                ),
            ] {
                let mut buf = vec![0; expected.len()];
                s.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, expected);
                s.write_all(reply).await.unwrap();
            }
        });
        let dest = Destination::domain("a.test", 443);
        let (_, mut stream) = dispatcher.connect_tcp("in", &dest, None).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'!');
        peer.await.unwrap();
        assert!(matches!(
            dispatcher.open_udp("in", &dest, None, false, None).await,
            Err(ProxyError::Outbound(_))
        ));
    }

    #[test]
    fn upstream_rejects_security_mux_and_ambiguous_credentials() {
        for protocol in ["socks", "http"] {
            for extra in [
                serde_json::json!({"streamSettings":{"security":"tls"}}),
                serde_json::json!({"streamSettings":{"network":"ws"}}),
                serde_json::json!({"mux":{"enabled":true}}),
                serde_json::json!({"settings":{"address":"localhost","port":80,"pass":"sensitive"}}),
                serde_json::json!({"settings":{"servers":[{"address":"localhost","port":80,"users":[{"user":"a","pass":"sensitive"},{"user":"b","pass":"p"}]}]}}),
            ] {
                let mut raw = serde_json::json!({"protocol":protocol,"settings":{"address":"localhost","port":80}});
                raw.as_object_mut()
                    .unwrap()
                    .extend(extra.as_object().unwrap().clone());
                let config: OutboundConfig = serde_json::from_value(raw).unwrap();
                assert!(!format!("{config:?}").contains("sensitive"));
                let err = Dispatcher::build(None, &[], &[config]).unwrap_err();
                assert!(!err.to_string().contains("sensitive"));
            }
        }
    }

    #[tokio::test]
    async fn upstream_http_reports_status_without_echoing_reason() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dispatcher = upstream(
            "http",
            serde_json::json!({
                "servers":[{"address":"127.0.0.1","port":listener.local_addr().unwrap().port()}]
            }),
        );
        let peer = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let request = b"CONNECT 192.0.2.1:80 HTTP/1.1\r\nHost: 192.0.2.1:80\r\n\r\n";
            let mut buf = vec![0; request.len()];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, request);
            s.write_all(b"HTTP/1.1 407 sensitive\r\n\r\n")
                .await
                .unwrap();
        });
        let err = dispatcher
            .connect_tcp("in", &Destination::from_host("192.0.2.1", 80), None)
            .await
            .err()
            .unwrap()
            .to_string();
        peer.await.unwrap();
        assert!(err.contains("407"));
        assert!(!err.contains("sensitive"));
    }

    #[tokio::test(start_paused = true)]
    async fn upstream_stalled_handshake_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dispatcher = upstream(
            "socks",
            serde_json::json!({
                "address":"127.0.0.1","port":listener.local_addr().unwrap().port()
            }),
        );
        let err = dispatcher
            .connect_tcp("in", &Destination::domain("a.test", 80), None)
            .await
            .err()
            .unwrap();
        assert_eq!(ErrorClass::of_proxy(&err), ErrorClass::Timeout);
    }

    fn outbounds_config() -> Vec<OutboundConfig> {
        vec![
            serde_json::from_value(serde_json::json!({
                "protocol": "freedom", "tag": "direct"
            }))
            .unwrap(),
            serde_json::from_value(serde_json::json!({
                "protocol": "blackhole", "tag": "block"
            }))
            .unwrap(),
        ]
    }

    fn routing_config() -> RoutingConfig {
        serde_json::from_value(serde_json::json!({
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "outboundTag": "block", "domain": ["full:blocked.test"]},
                {"type": "field", "outboundTag": "block", "ip": ["192.0.2.0/24"]}
            ]
        }))
        .unwrap()
    }

    fn ctx(address: &str, port: u16, network: Network) -> RoutingContext {
        RoutingContext::new("in", Destination::from_host(address, port), None, network)
    }

    #[tokio::test]
    async fn build_with_dns_hands_the_resolver_and_strategy_to_freedom() {
        use crate::handler::direct::DialDomainStrategy;

        let outbound: OutboundConfig = serde_json::from_value(serde_json::json!({
            "protocol": "freedom",
            "tag": "direct",
            "settings": {"domainStrategy": "UseIPv4"}
        }))
        .unwrap();
        let dns_config: crate::config::DnsConfig =
            serde_json::from_value(serde_json::json!({"servers": ["1.1.1.1"]})).unwrap();
        let dns = Arc::new(
            DnsResolver::from_config(
                &dns_config,
                &mut GeoAssets::default(),
                None,
                xray_tls::x509::TrustStore::new(),
            )
            .unwrap(),
        );

        let dispatcher = Dispatcher::build_with_dns(
            None,
            &[],
            &[outbound],
            Some(dns.clone()),
            HashMap::new(),
            &mut GeoAssets::default(),
        )
        .unwrap();
        let tag = dispatcher
            .route(&mut ctx("a.example", 80, Network::Tcp))
            .await
            .expect("default outbound");
        assert_eq!(tag, "direct");
        let OutboundRef::Freedom(direct) = dispatcher
            .resolve(&mut ctx("a.example", 80, Network::Tcp))
            .await
            .expect("resolved")
            .1
        else {
            panic!("expected the freedom outbound");
        };
        assert!(direct.dns().is_some());
        assert_eq!(
            direct.domain_strategy(),
            Some(DialDomainStrategy::Use {
                prefer: crate::dns::Families::IP4,
                fallback: None,
            })
        );
    }

    #[test]
    fn unknown_outbound_protocol_fails_the_build() {
        let config: OutboundConfig =
            serde_json::from_value(serde_json::json!({"protocol": "vmess", "tag": "old"})).unwrap();
        let error = Dispatcher::build(None, &[], &[config]).unwrap_err();
        assert!(error.to_string().contains("vmess"), "{error}");
    }

    /// A REALITY outbound whose `streamSettings` cannot carry REALITY is a
    /// configuration error, not a silently-downgraded raw TCP dial.
    fn reality_outbound(stream: serde_json::Value) -> OutboundConfig {
        serde_json::from_value(serde_json::json!({
            "protocol": "vless",
            "tag": "reality-out",
            "settings": {
                "vnext": [{
                    "address": "example.com",
                    "port": 443,
                    "users": [{"id": "11111111-1111-1111-1111-111111111111"}]
                }]
            },
            "streamSettings": stream
        }))
        .unwrap()
    }

    #[test]
    fn reality_outbound_rejects_a_transport_it_cannot_ride() {
        let config = reality_outbound(serde_json::json!({
            "network": "ws",
            "security": "reality",
            "wsSettings": {"path": "/"},
            "realitySettings": {"publicKey": "pk", "serverName": "www.example.com"}
        }));
        let error = Dispatcher::build(None, &[], &[config]).unwrap_err();
        assert!(
            error.to_string().contains("REALITY cannot stack"),
            "{error}"
        );
    }

    #[test]
    fn reality_xhttp_download_without_a_destination_is_a_config_error() {
        let config = reality_outbound(serde_json::json!({
            "network": "xhttp",
            "security": "reality",
            "realitySettings": {"publicKey": "pk", "serverName": "www.example.com"},
            "xhttpSettings": {
                "path": "/",
                "downloadSettings": {"network": "xhttp", "xhttpSettings": {"path": "/dl"}}
            }
        }));
        let error = Dispatcher::build(None, &[], &[config]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("downloadSettings requires address and port"),
            "{error}"
        );
    }

    /// REALITY is configured as `protocol: vless` but explain reports its own
    /// family, so `--json` consumers can tell it from plain VLESS.
    #[tokio::test]
    async fn explain_reports_reality_as_its_own_family() {
        let inbound: InboundConfig = serde_json::from_value(serde_json::json!({
            "port": 10001, "protocol": "socks", "tag": "in"
        }))
        .unwrap();
        let outbound = reality_outbound(serde_json::json!({
            "network": "tcp",
            "security": "reality",
            "realitySettings": {"publicKey": "pk", "serverName": "www.example.com"}
        }));
        let dispatcher = Dispatcher::build(None, &[inbound], &[outbound]).unwrap();

        let out = dispatcher
            .explain_route(explain_input("in", "example.com", 443))
            .await
            .unwrap();

        assert_eq!(out.decision.outbound, "reality-out");
        assert_eq!(out.decision.outbound_type, Some("reality"));
    }

    /// The configuration vocabulary round-trips and rejects spellings outside
    /// the implemented outbound set.
    #[test]
    fn outbound_protocol_spellings_round_trip() {
        for protocol in OutboundProtocol::ALL {
            assert_eq!(OutboundProtocol::parse(protocol.as_str()), Ok(protocol));
        }
        let error = OutboundProtocol::parse("vmess").unwrap_err();
        assert!(error.contains("vmess"), "{error}");
        assert!(error.contains("freedom"), "{error}");
    }

    #[tokio::test]
    async fn dns_outbound_requires_the_dns_module() {
        let config: OutboundConfig = serde_json::from_value(serde_json::json!({
            "protocol": "dns", "tag": "dns-out", "settings": {"rewritePort": 1053}
        }))
        .unwrap();
        // No dns block: the outbound cannot resolve, so the build fails
        // instead of silently skipping the protocol.
        let error = Dispatcher::build(None, &[], std::slice::from_ref(&config)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("requires a configured dns module"),
            "{error}"
        );
        // With the dns module the outbound builds and routes.
        let dns = std::sync::Arc::new(
            crate::dns::DnsResolver::from_config(
                &dns_config(),
                &mut GeoAssets::with_dir(None),
                None,
                xray_tls::x509::TrustStore::new(),
            )
            .unwrap(),
        );
        let dispatcher = Dispatcher::build_with_dns(
            None,
            &[],
            &[config],
            Some(dns),
            HashMap::new(),
            &mut GeoAssets::default(),
        )
        .unwrap();
        assert_eq!(
            dispatcher
                .route(&mut ctx("10.9.9.9", 53, Network::Udp))
                .await,
            Some("dns-out".to_string())
        );
    }

    fn dns_config() -> crate::config::DnsConfig {
        serde_json::from_value(serde_json::json!({
            "servers": ["udp://127.0.0.1:19999"]
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn test_build_selects_by_rule() {
        let dispatcher =
            Dispatcher::build(Some(&routing_config()), &[], &outbounds_config()).unwrap();

        assert_eq!(
            dispatcher
                .route(&mut ctx("blocked.test", 443, Network::Tcp))
                .await,
            Some("block".to_string())
        );
        assert_eq!(
            dispatcher
                .route(&mut ctx("192.0.2.9", 443, Network::Tcp))
                .await,
            Some("block".to_string())
        );
        assert_eq!(
            dispatcher
                .route(&mut ctx("open.example", 443, Network::Tcp))
                .await,
            Some("direct".to_string()),
            "first outbound is the default"
        );
    }

    #[test]
    fn test_routing_to_unknown_outbound_fails() {
        let routing: RoutingConfig = serde_json::from_value(serde_json::json!({
            "rules": [
                {"type": "field", "outboundTag": "ghost", "domain": ["full:x.test"]}
            ]
        }))
        .unwrap();

        let err = Dispatcher::build(Some(&routing), &[], &outbounds_config()).unwrap_err();
        assert!(err.to_string().contains("ghost"));
    }

    #[test]
    fn test_build_without_outbounds_fails() {
        let err = Dispatcher::build(None, &[], &[]).unwrap_err();
        assert!(err.to_string().contains("no usable outbounds"));
    }

    // Balancer: config-to-pick wiring.

    /// freedom outbounds declared out of order, so candidate sorting is
    /// observable.
    fn balancer_outbounds() -> Vec<OutboundConfig> {
        ["c", "a", "b"]
            .into_iter()
            .map(|tag| {
                serde_json::from_value(serde_json::json!({
                    "protocol": "freedom", "tag": tag
                }))
                .unwrap()
            })
            .collect()
    }

    fn balancer_routing(balancers: serde_json::Value, rules: serde_json::Value) -> RoutingConfig {
        serde_json::from_value(serde_json::json!({
            "domainStrategy": "AsIs",
            "balancers": balancers,
            "rules": rules,
        }))
        .unwrap()
    }

    fn balancer_rule() -> serde_json::Value {
        serde_json::json!([{
            "type": "field", "balancerTag": "bal", "network": "tcp"
        }])
    }

    #[tokio::test]
    async fn round_robin_balancer_walks_sorted_candidates_and_wraps() {
        let routing = balancer_routing(
            serde_json::json!([{
                "tag": "bal",
                "selector": ["a", "b", "c"],
                "strategy": {"type": "roundRobin"}
            }]),
            balancer_rule(),
        );
        let dispatcher = Dispatcher::build(Some(&routing), &[], &balancer_outbounds()).unwrap();

        // Outbounds are declared c, a, b; candidates sort to [a, b, c]
        // and the cursor wraps after the last.
        let mut picks = Vec::new();
        for _ in 0..4 {
            picks.push(
                dispatcher
                    .route(&mut ctx("open.example", 443, Network::Tcp))
                    .await
                    .expect("balancer pick"),
            );
        }
        assert_eq!(picks, ["a", "b", "c", "a"]);
    }

    #[tokio::test]
    async fn random_balancer_spreads_over_both_candidates() {
        let routing = balancer_routing(
            serde_json::json!([{"tag": "bal", "selector": ["direct", "block"]}]),
            balancer_rule(),
        );
        let dispatcher = Dispatcher::build(Some(&routing), &[], &outbounds_config()).unwrap();

        let mut seen = std::collections::HashSet::new();
        for _ in 0..100 {
            seen.insert(
                dispatcher
                    .route(&mut ctx("open.example", 443, Network::Tcp))
                    .await
                    .expect("balancer pick"),
            );
        }
        assert_eq!(seen.len(), 2, "both candidates should appear: {seen:?}");
    }

    #[test]
    fn balancer_build_rejections_name_the_problem() {
        let cases = [
            // Selector zero-match: compile-time fail-fast instead of a
            // runtime fallback (registered divergence).
            (
                serde_json::json!([{"tag": "bal", "selector": ["ghost"]}]),
                "no outbound matches",
            ),
            // Empty selector.
            (
                serde_json::json!([{"tag": "bal", "selector": []}]),
                "selector must list",
            ),
            // Balancer tag colliding with an outbound tag.
            (
                serde_json::json!([{"tag": "direct", "selector": ["block"]}]),
                "collides with an outbound",
            ),
            // Duplicate balancer tag.
            (
                serde_json::json!([
                    {"tag": "bal", "selector": ["direct"]},
                    {"tag": "bal", "selector": ["block"]}
                ]),
                "duplicate balancer tag",
            ),
            (
                serde_json::json!([{
                    "tag": "bal", "selector": ["direct"], "fallbackTag": "ghost"
                }]),
                "fallbackTag",
            ),
            (
                serde_json::json!([{
                    "tag": "bal",
                    "selector": ["direct"],
                    "strategy": {"type": "roundRobin", "settings": {"maxFailures": 2}}
                }]),
                "strategy settings",
            ),
        ];
        for (balancers, expected) in cases {
            let routing = balancer_routing(balancers, balancer_rule());
            let err = Dispatcher::build(Some(&routing), &[], &outbounds_config())
                .expect_err("misconfigured balancer must fail the build");
            assert!(
                err.to_string().contains(expected),
                "expected {expected:?} in: {err}"
            );
        }
    }

    #[test]
    fn balancer_rule_referencing_unknown_balancer_fails() {
        let routing: RoutingConfig = serde_json::from_value(serde_json::json!({
            "rules": [{"type": "field", "balancerTag": "ghost", "network": "tcp"}]
        }))
        .unwrap();
        let err = Dispatcher::build(Some(&routing), &[], &outbounds_config()).unwrap_err();
        assert!(err.to_string().contains("unknown balancer"), "{err}");
    }

    #[tokio::test]
    async fn fallback_tag_stays_config_compat_when_candidates_exist() {
        // With no probing plane the pick cannot fail, so the fallback never
        // fires; the balancer still builds and serves picks.
        let routing = balancer_routing(
            serde_json::json!([{
                "tag": "bal",
                "selector": ["block"],
                "strategy": {"type": "roundRobin"},
                "fallbackTag": "direct"
            }]),
            balancer_rule(),
        );
        let dispatcher = Dispatcher::build(Some(&routing), &[], &outbounds_config()).unwrap();
        for _ in 0..3 {
            assert_eq!(
                dispatcher
                    .route(&mut ctx("open.example", 443, Network::Tcp))
                    .await,
                Some("block".to_string())
            );
        }
    }

    #[test]
    fn test_vless_outbound_without_reality_fails_loudly() {
        let outbounds = vec![serde_json::from_value::<OutboundConfig>(serde_json::json!({
            "protocol": "vless",
            "tag": "plain-vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": 1, "users": [{"id": "12345678-1234-1234-1234-123456789abc"}]}]}
        }))
        .unwrap()];

        let err = Dispatcher::build(None, &[], &outbounds).unwrap_err();
        assert!(
            err.to_string().contains("plain-vless"),
            "vless without REALITY settings must fail with a config error \
             naming the outbound, got: {err}"
        );
    }

    /// A REALITY+xhttp VLESS outbound; `flow` adds a Vision flow to the user
    /// entry, `mux` adds the mux.cool block.
    fn reality_xhttp_outbound(flow: Option<&str>, mux: bool) -> Vec<OutboundConfig> {
        let mut user = serde_json::json!({"id": "12345678-1234-1234-1234-123456789abc"});
        if let Some(flow) = flow {
            user["flow"] = serde_json::json!(flow);
        }
        let mut outbound = serde_json::json!({
            "protocol": "vless",
            "tag": "vless-xhttp-out",
            "settings": {
                "vnext": [{"address": "127.0.0.1", "port": 19470, "users": [user]}]
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "reality",
                "xhttpSettings": {"path": "/xhttp"},
                "realitySettings": {
                    "fingerprint": "chrome",
                    "serverName": "addons.mozilla.org",
                    "publicKey": "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4",
                    "shortId": "abcd1234"
                }
            }
        });
        if mux {
            outbound["mux"] = serde_json::json!({"enabled": true, "concurrency": 8});
        }
        vec![serde_json::from_value(outbound).unwrap()]
    }

    #[test]
    fn xhttp_rejects_mux_at_startup() {
        // mux.cool reuses one pooled raw REALITY tunnel; the xhttp transport
        // has no such tunnel (every request dials on its own), so the
        // combination must fail at startup instead of degrading silently.
        let outbounds = reality_xhttp_outbound(None, true);
        let err = Dispatcher::build(None, &[], &outbounds).unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains("mux.cool requires the raw REALITY transport")
                && message.contains("unsupported with network=xhttp"),
            "mux+xhttp must fail at startup, got: {message}"
        );
        assert!(
            message.contains("vless-xhttp-out"),
            "the error must name the offending outbound, got: {message}"
        );
    }

    #[test]
    fn xhttp_rejects_vision_flow_at_startup() {
        // Vision's direct-copy hooks need the raw encrypted stream.
        let outbounds = reality_xhttp_outbound(Some("xtls-rprx-vision"), false);
        let err = Dispatcher::build(None, &[], &outbounds).unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains("requires the raw REALITY transport")
                && message.contains("unsupported with network=xhttp"),
            "vision+xhttp must fail at startup, got: {message}"
        );
    }

    #[test]
    fn plain_vless_rejects_mux_at_startup() {
        // mux.cool rides REALITY only, so the plain outbound refuses it too.
        let outbounds = vec![serde_json::from_value::<OutboundConfig>(serde_json::json!({
            "protocol": "vless",
            "tag": "vless-xhttp-out",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": 19470, "users": [{"id": "12345678-1234-1234-1234-123456789abc"}]}]},
            "streamSettings": {
                "network": "xhttp",
                "security": "none",
                "xhttpSettings": {"path": "/xhttp"}
            },
            "mux": {"enabled": true, "concurrency": 8}
        }))
        .unwrap()];

        let err = Dispatcher::build(None, &[], &outbounds).unwrap_err();
        assert!(
            err.to_string()
                .contains("mux.cool requires the REALITY transport"),
            "plain vless + mux must fail at startup, got: {err}"
        );
    }

    #[tokio::test]
    async fn test_blackhole_tcp_reads_eof_and_swallows_writes() {
        let dispatcher =
            Dispatcher::build(Some(&routing_config()), &[], &outbounds_config()).unwrap();

        let (_outbound_tag, mut stream) = dispatcher
            .connect_tcp("in", &Destination::domain("blocked.test", 443), None)
            .await
            .unwrap();

        // Writes are accepted and discarded.
        stream.write_all(b"ignored").await.unwrap();
        stream.flush().await.unwrap();

        // Reads hit EOF immediately: a relay ends without payload.
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "blackhole must EOF immediately");
    }

    #[tokio::test]
    async fn test_blackhole_udp_swallows_and_never_replies() {
        let dispatcher =
            Dispatcher::build(Some(&routing_config()), &[], &outbounds_config()).unwrap();

        let outbound = dispatcher
            .open_udp(
                "in",
                &Destination::domain("blocked.test", 53),
                None,
                false,
                None,
            )
            .await
            .unwrap();

        // Uplink is swallowed without error.
        outbound.send(b"query").await.unwrap();

        // Downlink never arrives.
        let mut buf = bytes::BytesMut::with_capacity(512);
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            outbound.recv(&mut buf),
        )
        .await;
        assert!(result.is_err(), "blackhole downlink must never yield");
    }

    fn inbounds_config() -> Vec<InboundConfig> {
        vec!["vless", "socks"]
            .into_iter()
            .enumerate()
            .map(|(i, protocol)| {
                serde_json::from_value(serde_json::json!({
                    "port": 10000 + i,
                    "protocol": protocol,
                    "tag": protocol
                }))
                .unwrap()
            })
            .collect()
    }

    #[test]
    fn default_final_rule_follows_inbound_protocol() {
        let dispatcher = Dispatcher::build(None, &inbounds_config(), &outbounds_config()).unwrap();

        assert!(
            dispatcher.default_final_rule("vless").is_some(),
            "vless inbound gets the private-range default rule"
        );
        assert!(
            dispatcher.default_final_rule("socks").is_none(),
            "local-facing inbounds are exempt"
        );
        assert!(
            dispatcher.default_final_rule("unknown").is_none(),
            "unknown tags get no default rule"
        );
    }

    // Explain: decision replay for the route-explain command

    /// The full fixture: sniffing socks inbound, IPIfNonMatch with
    /// domain/ip/udp rules, DNS with a static host, freedom + blackhole
    /// outbounds.
    fn explain_dispatcher() -> std::sync::Arc<Dispatcher> {
        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "inbounds": [{
                "port": 10001, "protocol": "socks", "tag": "socks-in",
                "sniffing": {"enabled": true, "destOverride": ["tls"]}
            }],
            "outbounds": [
                {"protocol": "freedom", "tag": "direct"},
                {"protocol": "blackhole", "tag": "block"}
            ],
            "dns": {
                "servers": ["127.0.0.1"],
                "hosts": {"resolved.test": "192.0.2.1"}
            },
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "outboundTag": "block", "domain": ["full:blocked.test"]},
                    {"type": "field", "outboundTag": "block", "ip": ["192.0.2.0/24"]},
                    {"type": "field", "outboundTag": "block", "network": "udp", "port": "53"}
                ]
            }
        }))
        .unwrap();
        config.compile().unwrap().dispatcher
    }

    /// A minimal fixture without sniffing (for definitive-certainty
    /// assertions).
    fn explain_plain_dispatcher(rules: serde_json::Value) -> std::sync::Arc<Dispatcher> {
        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "inbounds": [{"port": 10001, "protocol": "socks", "tag": "in"}],
            "outbounds": [
                {"protocol": "freedom", "tag": "direct"},
                {"protocol": "blackhole", "tag": "block"}
            ],
            "routing": {"rules": rules}
        }))
        .unwrap();
        config.compile().unwrap().dispatcher
    }

    fn explain_input(inbound: &str, host: &str, port: u16) -> ExplainInput {
        ExplainInput {
            inbound_tag: inbound.to_string(),
            destination: Destination::from_host(host, port),
            source: None,
            network: Network::Tcp,
            assumed_protocol: None,
            assumed_sniff_domain: None,
            resolve: false,
        }
    }

    #[tokio::test]
    async fn explain_traces_the_walk_and_stops_at_the_hit() {
        let dispatcher = explain_dispatcher();
        let out = dispatcher
            .explain_route(explain_input("socks-in", "blocked.test", 443))
            .await
            .unwrap();

        assert_eq!(out.decision.outbound, "block");
        assert_eq!(out.decision.outbound_type, Some("blackhole"));
        assert_eq!(out.rules.len(), 3);
        assert!(out.rules[0].matched);
        assert_eq!(out.rules[0].target, "block");
        assert_eq!(out.rules[0].dimensions, ["domain"]);
        assert_eq!(out.rules[0].summary, "domain=[full:blocked.test] -> block");
        assert!(!out.rules[1].evaluated);
        assert!(!out.rules[2].evaluated);
        assert!(
            out.notes
                .iter()
                .any(|n| n.contains("not evaluated") && n.contains("walk ended at rule 0"))
        );
        // Sniffing is enabled and no sniff assumption was supplied: the
        // verdict rests on the assumed no-hit premise.
        assert_eq!(out.certainty, ExplainCertainty::Assumption);
        assert!(out.premises.sniffing.assumed_no_hit);
    }

    #[tokio::test]
    async fn explain_reports_the_first_missed_dimension_per_rule() {
        let dispatcher = explain_dispatcher();
        let out = dispatcher
            .explain_route(explain_input("socks-in", "other.test", 80))
            .await
            .unwrap();

        // Rule 0 misses on its only dimension; the domain target then
        // resolves (IPIfNonMatch second pass) but the static host has no
        // answer, so rule 1's IP dimension misses; rule 2 misses on network.
        assert!(!out.rules[0].matched);
        assert_eq!(out.rules[0].first_miss_dimension, Some("domain"));
        assert!(!out.rules[1].matched);
        assert_eq!(out.rules[1].first_miss_dimension, Some("ip"));
        assert!(!out.rules[2].matched);
        assert_eq!(out.rules[2].first_miss_dimension, Some("network"));
        // Default outbound.
        assert_eq!(out.decision.outbound, "direct");
        assert_eq!(out.decision.outbound_type, Some("freedom"));
        // The second pass ran; the simulated lookup produced an empty set.
        assert!(out.premises.dns.resolved.as_deref().unwrap().is_empty());
        assert!(
            out.notes
                .iter()
                .any(|n| n.contains("domain target not resolved"))
        );
        assert!(out.notes.iter().any(|n| n.contains("second pass")));
    }

    #[tokio::test]
    async fn overlapping_hosts_select_the_same_outbound_for_explain_and_tcp() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "dns": {"hosts":{"domain:example.test":"192.0.2.1","app.example.test":"127.0.0.1"}},
            "routing": {"domainStrategy":"IPOnDemand","rules":[{"ip":["127.0.0.1"],"outboundTag":"direct"}]},
            "inbounds":[{"tag":"in","protocol":"socks","listen":"127.0.0.1","port":0}],
            "outbounds":[{"tag":"block","protocol":"blackhole"},
                {"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"ForceIPv4"}}]
        })).unwrap();
        assert!(config.validate_detailed().is_empty());
        let mut input = explain_input("in", "app.example.test", port);
        input.resolve = true;
        let decision = config
            .compile()
            .unwrap()
            .dispatcher
            .explain_route(input)
            .await
            .unwrap()
            .decision;
        assert_eq!(decision.outbound, "direct");
        let dispatcher = config.compile().unwrap().dispatcher;
        let target = Destination::domain("app.example.test", port);
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let (tag, stream) = dispatcher.connect_tcp("in", &target, None).await.unwrap();
            assert_eq!(tag, decision.outbound);
            let (peer, _) = listener.accept().await.unwrap();
            assert!(peer.peer_addr().unwrap().ip().is_loopback());
            drop(stream);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn explain_resolve_mode_uses_the_static_host() {
        let dispatcher = explain_dispatcher();
        let mut input = explain_input("socks-in", "resolved.test", 80);
        input.resolve = true;
        let out = dispatcher.explain_route(input).await.unwrap();

        // resolved.test -> 192.0.2.1 falls inside rule 1's CIDR.
        assert_eq!(out.decision.outbound, "block");
        assert!(out.rules[1].matched);
        assert_eq!(
            out.premises.dns.resolved.as_deref(),
            Some(&[std::net::IpAddr::from([192, 0, 2, 1])][..])
        );
    }

    #[tokio::test]
    async fn explain_ip_literal_target_is_definitive_without_sniffing() {
        let dispatcher = explain_plain_dispatcher(serde_json::json!([
            {"type": "field", "outboundTag": "block", "ip": ["10.0.0.0/8"]}
        ]));

        let out = dispatcher
            .explain_route(explain_input("in", "10.1.2.3", 80))
            .await
            .unwrap();
        assert_eq!(out.decision.outbound, "block");
        // IP-literal target, no sniffing on the inbound, no resolution
        // premise: nothing was assumed (the only note is the informational
        // no-lookup line).
        assert_eq!(out.certainty, ExplainCertainty::Definitive);
        assert_eq!(out.notes.len(), 1);
        assert!(out.notes[0].contains("no rule required a DNS lookup"));
    }

    #[tokio::test]
    async fn explain_random_balancer_lists_candidates_without_picking() {
        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "inbounds": [{"port": 10001, "protocol": "socks", "tag": "in"}],
            "outbounds": [
                {"protocol": "freedom", "tag": "direct"},
                {"protocol": "blackhole", "tag": "block"}
            ],
            "routing": {
                "balancers": [{"tag": "lb", "selector": ["direct", "block"],
                               "strategy": {"type": "random"}}],
                "rules": [{"type": "field", "balancerTag": "lb", "port": "443"}]
            }
        }))
        .unwrap();
        let dispatcher = config.compile().unwrap().dispatcher;

        let out = dispatcher
            .explain_route(explain_input("in", "any.test", 443))
            .await
            .unwrap();
        let balancer = out.decision.balancer.as_ref().unwrap();
        assert_eq!(balancer.strategy, "random");
        assert_eq!(balancer.candidates, ["block", "direct"]);
        assert_eq!(balancer.picked, None);
        assert!(!balancer.reproducible);
        assert_eq!(out.certainty, ExplainCertainty::Assumption);
    }

    #[tokio::test]
    async fn explain_roundrobin_names_the_first_candidate() {
        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "inbounds": [{"port": 10001, "protocol": "socks", "tag": "in"}],
            "outbounds": [
                {"protocol": "freedom", "tag": "direct"},
                {"protocol": "blackhole", "tag": "block"}
            ],
            "routing": {
                "balancers": [{"tag": "lb", "selector": ["direct", "block"],
                               "strategy": {"type": "roundRobin"}}],
                "rules": [{"type": "field", "balancerTag": "lb", "port": "443"}]
            }
        }))
        .unwrap();
        let dispatcher = config.compile().unwrap().dispatcher;

        let out = dispatcher
            .explain_route(explain_input("in", "any.test", 443))
            .await
            .unwrap();
        let balancer = out.decision.balancer.as_ref().unwrap();
        assert_eq!(balancer.picked.as_deref(), Some("block"));
        assert!(balancer.reproducible);
        assert_eq!(out.decision.outbound, "block");
        assert_eq!(out.decision.outbound_type, Some("blackhole"));
        // The pick is still assumption-grade: a running server's rotation
        // cursor may have advanced.
        assert_eq!(out.certainty, ExplainCertainty::Assumption);
    }

    #[tokio::test]
    async fn explain_unknown_inbound_tag_lists_the_universe() {
        let dispatcher = explain_dispatcher();
        let err = dispatcher
            .explain_route(explain_input("nope", "a.test", 80))
            .await
            .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("unknown inbound tag"));
        assert!(message.contains("socks-in"));
    }

    #[tokio::test]
    async fn explain_assumed_protocol_feeds_the_protocol_dimension() {
        let dispatcher = explain_plain_dispatcher(serde_json::json!([
            {"type": "field", "outboundTag": "block", "protocol": ["bittorrent"]}
        ]));

        let mut input = explain_input("in", "swarm.test", 6881);
        input.assumed_protocol = Some("bittorrent".to_string());
        let out = dispatcher.explain_route(input).await.unwrap();
        assert_eq!(out.decision.outbound, "block");
        assert!(out.rules[0].matched);
        assert!(out.notes.iter().any(|n| n.contains("assumed sniff")));
        assert_eq!(out.certainty, ExplainCertainty::Assumption);
    }
}
