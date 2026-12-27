//! Routing engine for proxy traffic.

use crate::config::{RoutingConfig, RoutingRule};
use crate::dns::{DnsResolver, Families};
use crate::error::{ProxyError, ProxyResult};
use crate::matcher::{
    DomainMatcher, GeoAssets, IpIndex, compile_domain_matcher, compile_ip_patterns,
    lowercase_domain, resolve_geo_asset_dir,
};
use crate::outbound::Destination;

use std::net::IpAddr;
use std::sync::Arc;

/// Transport a rule dimension applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    /// TCP relay.
    Tcp,
    /// UDP relay.
    Udp,
}

impl Network {
    /// Parse one `network` spelling: case-insensitive `tcp` / `udp`.
    ///
    /// Single authority for the vocabulary. Callers reject `None` with their
    /// own config-key name in the message.
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            _ => None,
        }
    }

    /// The xray spelling of this network.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// How the IP dimension evaluates a domain target: never, after the first
/// pass missed, or on demand mid-walk. Resolutions share one cache slot per
/// decision — a target is resolved at most once per [`RoutingContext`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DomainStrategy {
    /// Use the destination as-is: IP rules match IP-literal targets only.
    #[default]
    AsIs,
    /// Resolve only when the first pass found no rule, then re-walk every
    /// rule.
    IpIfNonMatch,
    /// Resolve the first time an IP rule needs a domain target's addresses.
    IpOnDemand,
}

impl DomainStrategy {
    /// Parse the config spelling. Values are lowercased before matching;
    /// unknown spellings are rejected instead of silently falling back
    /// to AsIs (that fallback quietly changes how IP
    /// rules evaluate; registered divergence).
    fn parse(raw: &str) -> ProxyResult<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "asis" => Ok(Self::AsIs),
            "ipifnonmatch" => Ok(Self::IpIfNonMatch),
            "ipondemand" => Ok(Self::IpOnDemand),
            _ => Err(ProxyError::Config(format!(
                "unknown routing.domainStrategy {raw:?} (AsIs, IPIfNonMatch or IPOnDemand)"
            ))),
        }
    }
}

/// Router for determining outbound handler based on rules.
#[derive(Default)]
pub struct Router {
    rules: Vec<CompiledRule>,
    default_outbound: Option<String>,
    /// How the IP dimension evaluates domain targets.
    domain_strategy: DomainStrategy,
    /// True when any rule has domain patterns: route() normalizes the
    /// destination to lowercase once per decision instead of once per rule.
    has_domain_rules: bool,
    /// True when any rule has IP patterns: route() parses the destination
    /// once per decision instead of once per rule, and IPIfNonMatch skips
    /// its second pass entirely when no rule could use the addresses.
    has_ip_rules: bool,
}

/// Where a compiled rule sends its matches (the two targets are
/// mutually exclusive; the type enforces it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleTarget {
    /// A direct outbound tag.
    Tag(String),
    /// A balancer tag; the balancer picks the outbound per connection /
    /// UDP session.
    Balancer(String),
}

impl From<String> for RuleTarget {
    fn from(tag: String) -> Self {
        Self::Tag(tag)
    }
}

impl From<&str> for RuleTarget {
    fn from(tag: &str) -> Self {
        Self::Tag(tag.to_owned())
    }
}

/// A routing rule with all patterns pre-compiled: invalid patterns are
/// rejected at startup; per-rule matching performs no allocations (the
/// destination is normalized once per decision in [`Router::route`]).
#[derive(Debug)]
struct CompiledRule {
    inbound_tags: Vec<String>,
    target: RuleTarget,
    network: Option<Network>,
    ports: Vec<PortRange>,
    source_ports: Vec<PortRange>,
    domains: RuleDomains,
    /// Compiled IP dimension: every pattern's CIDRs merged into one sorted
    /// interval table (`None` when the rule has no IP patterns).
    ips: Option<IpIndex>,
    /// Protocol dimension: prefix-matched against the sniffed protocol.
    protocols: Vec<String>,
    /// One-line dimension summary rendered from the raw configuration
    /// patterns at compile time (the compiled forms above lose the original
    /// spellings). Diagnostic surface for the explain walk.
    summary: String,
}

#[derive(Debug)]
enum RuleDomains {
    Linear(Vec<DomainMatcher>),
    Exact(Box<[String]>),
}

impl RuleDomains {
    fn new(patterns: Vec<DomainMatcher>) -> Self {
        if patterns.len() >= 32 && patterns.iter().all(|p| matches!(p, DomainMatcher::Full(_))) {
            let mut names: Box<[_]> = patterns
                .into_iter()
                .map(|p| match p {
                    DomainMatcher::Full(name) => name,
                    _ => unreachable!(),
                })
                .collect();
            names[1..].sort_unstable();
            Self::Exact(names)
        } else {
            Self::Linear(patterns)
        }
    }

    fn is_empty(&self) -> bool {
        matches!(self, Self::Linear(patterns) if patterns.is_empty())
    }

    fn matches(&self, address: &str) -> bool {
        match self {
            Self::Linear(patterns) => patterns.iter().any(|p| p.matches(address)),
            Self::Exact(names) => {
                names[0] == address
                    || names[1..]
                        .binary_search_by(|name| name.as_str().cmp(address))
                        .is_ok()
            }
        }
    }
}

/// Inclusive port range.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    /// A single-port range.
    pub(crate) const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    pub(crate) fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}
/// One routing-rule dimension, named with the configuration vocabulary.
/// Private to the router: the trace and the explain output carry the
/// rendered names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleDimension {
    InboundTag,
    Network,
    Port,
    SourcePort,
    Domain,
    Protocol,
    Ip,
}

impl RuleDimension {
    /// The dimensions in evaluation order: [`Router::matches_rule`] walks
    /// them in this order and stops at the first declared dimension that
    /// misses, and the explain walk reports the same order.
    const ALL: [Self; 7] = [
        Self::InboundTag,
        Self::Network,
        Self::Port,
        Self::SourcePort,
        Self::Domain,
        Self::Protocol,
        Self::Ip,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::InboundTag => "inboundTag",
            Self::Network => "network",
            Self::Port => "port",
            Self::SourcePort => "sourcePort",
            Self::Domain => "domain",
            Self::Protocol => "protocol",
            Self::Ip => "ip",
        }
    }

    /// Whether the compiled rule declares this dimension.
    fn declared(self, rule: &CompiledRule) -> bool {
        match self {
            Self::InboundTag => !rule.inbound_tags.is_empty(),
            Self::Network => rule.network.is_some(),
            Self::Port => !rule.ports.is_empty(),
            Self::SourcePort => !rule.source_ports.is_empty(),
            Self::Domain => !rule.domains.is_empty(),
            Self::Protocol => !rule.protocols.is_empty(),
            Self::Ip => rule.ips.is_some(),
        }
    }

    /// The rule's own spelling of this dimension for the explain summary,
    /// or `None` when it does not declare it. Read from the raw
    /// configuration because the compiled forms lose the original
    /// patterns.
    fn summary(self, rule: &RoutingRule) -> Option<String> {
        match self {
            Self::InboundTag => rule
                .inbound_tag
                .as_ref()
                .map(|tags| format!("inboundTag=[{}]", tags.join(","))),
            Self::Network => rule
                .network
                .as_ref()
                .map(|network| format!("network={network}")),
            Self::Port => rule.port.as_ref().map(|ports| format!("port=[{ports}]")),
            Self::SourcePort => rule
                .source_port
                .as_ref()
                .map(|ports| format!("sourcePort=[{ports}]")),
            Self::Domain => rule
                .domain
                .as_ref()
                .map(|domains| format!("domain=[{}]", domains.join(","))),
            Self::Protocol => rule
                .protocol
                .as_ref()
                .map(|protocols| format!("protocol=[{}]", protocols.join(","))),
            Self::Ip => rule
                .ip
                .as_ref()
                .map(|ips| format!("ip=[{}]", ips.join(","))),
        }
    }
}

/// The outcome of evaluating one rule: the verdict plus, on a miss, the
/// first declared dimension that failed (evaluation short-circuits there).
/// The data path only reads `matched`; the explain walk records the rest.
#[derive(Clone, Copy, Debug)]
struct RuleEval {
    matched: bool,
    first_miss: Option<RuleDimension>,
}

impl RuleEval {
    const fn matched() -> Self {
        Self {
            matched: true,
            first_miss: None,
        }
    }

    const fn missed(at: RuleDimension) -> Self {
        Self {
            matched: false,
            first_miss: Some(at),
        }
    }
}

/// Per-rule trace of an explain walk. One verdict per rule in rule order;
/// the IPIfNonMatch second pass re-evaluates the IP rules and overwrites
/// those entries (non-IP rules keep their first-pass verdicts). The data
/// path runs the same walk without a trace and never builds this.
#[derive(Debug, Default)]
pub(crate) struct RouteTrace {
    pub(crate) verdicts: Vec<TraceVerdict>,
    /// A second pass ran (IPIfNonMatch): the walk resolved the domain
    /// target and re-evaluated the IP rules.
    pub(crate) second_pass: bool,
    /// The addresses the decision saw, when a lookup happened (`None` when
    /// no rule required one; an attempted-but-empty lookup is `Some([])`,
    /// simulated lookups included).
    pub(crate) resolved: Option<Arc<[IpAddr]>>,
}

/// The explain view of one rule: declared dimensions (evaluation order),
/// a rendered summary, and where the evaluation stopped.
#[derive(Debug)]
pub(crate) struct TraceVerdict {
    pub(crate) index: usize,
    /// The rule's target: an outbound tag or `balancer:<name>`.
    pub(crate) target: String,
    pub(crate) summary: String,
    pub(crate) dimensions: Vec<&'static str>,
    /// False when the walk ended before reaching this rule.
    pub(crate) evaluated: bool,
    pub(crate) matched: bool,
    pub(crate) first_miss: Option<&'static str>,
}

impl TraceVerdict {
    fn unevaluated(index: usize, rule: &CompiledRule) -> Self {
        Self {
            index,
            target: match &rule.target {
                RuleTarget::Tag(tag) => tag.clone(),
                RuleTarget::Balancer(name) => format!("balancer:{name}"),
            },
            summary: rule.summary.clone(),
            dimensions: declared_dimensions(rule),
            evaluated: false,
            matched: false,
            first_miss: None,
        }
    }

    fn evaluated(index: usize, rule: &CompiledRule, eval: RuleEval) -> Self {
        Self {
            evaluated: true,
            matched: eval.matched,
            first_miss: eval.first_miss.map(RuleDimension::name),
            ..Self::unevaluated(index, rule)
        }
    }
}

/// The dimensions a rule declares, in evaluation order.
fn declared_dimensions(rule: &CompiledRule) -> Vec<&'static str> {
    RuleDimension::ALL
        .iter()
        .filter(|dimension| dimension.declared(rule))
        .map(|dimension| dimension.name())
        .collect()
}

/// One-line rule summary for the explain output, rendered from the raw
/// configuration patterns: `dimensions -> target`.
fn render_rule_summary(rule: &RoutingRule, target: &RuleTarget) -> String {
    let parts: Vec<String> = RuleDimension::ALL
        .iter()
        .filter_map(|dimension| dimension.summary(rule))
        .collect();
    let target = match target {
        RuleTarget::Tag(tag) => tag.clone(),
        RuleTarget::Balancer(name) => format!("balancer:{name}"),
    };
    if parts.is_empty() {
        target
    } else {
        format!("{} -> {}", parts.join(" "), target)
    }
}

impl Router {
    /// Create a new router.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create router from configuration.
    ///
    /// Unsupported or unhonorable configuration fails loudly here instead of
    /// degrading into silent non-matching: unknown `domainStrategy`
    /// spellings are rejected instead of silently falling back to AsIs
    /// (registered divergence), and invalid regexes/CIDRs/ports are rejected.
    /// `geoip:<cc>` and `geosite:<tag>` patterns load their sections from
    /// the geo asset directory (`routing.geoAssetDir`, then `XUN_LOCATION_ASSET`, then
    /// `XRAY_LOCATION_ASSET`) once on first reference; a missing directory
    /// or file fails the startup.
    pub fn from_config(config: &RoutingConfig) -> ProxyResult<Self> {
        let mut geo = GeoAssets::with_dir(resolve_geo_asset_dir(config));
        Self::from_config_with_geo(config, &mut geo)
    }

    /// [`Self::from_config`] against a caller-owned asset cache: the
    /// startup compile threads one instance through the router and every
    /// geo-consuming outbound so each section decodes once.
    pub(crate) fn from_config_with_geo(
        config: &RoutingConfig,
        geo: &mut GeoAssets,
    ) -> ProxyResult<Self> {
        let domain_strategy = match config.domain_strategy.as_deref() {
            None => DomainStrategy::AsIs,
            Some(raw) => DomainStrategy::parse(raw)?,
        };

        let mut router = Router {
            domain_strategy,
            ..Self::new()
        };
        for rule in &config.rules {
            router.add_rule_impl(rule, geo)?;
        }
        Ok(router)
    }

    fn add_rule_impl(&mut self, rule: &RoutingRule, geo: &mut GeoAssets) -> ProxyResult<()> {
        match rule.rule_type.as_deref() {
            None | Some("field") => {}
            Some(other) => {
                return Err(ProxyError::Config(format!(
                    "unsupported routing rule type {other:?}"
                )));
            }
        }

        // `network` is a `tcp`/`udp` list in either order; selecting
        // both leaves the dimension unconstrained.
        let network = match rule.network.as_deref() {
            None => None,
            Some(spec) => {
                let mut tcp = false;
                let mut udp = false;
                for entry in spec.split(',') {
                    match Network::parse(entry.trim()) {
                        Some(Network::Tcp) => tcp = true,
                        Some(Network::Udp) => udp = true,
                        None => {
                            return Err(ProxyError::Config(format!(
                                "unsupported routing network {entry:?} (tcp, udp or tcp,udp)"
                            )));
                        }
                    }
                }
                match (tcp, udp) {
                    (true, false) => Some(Network::Tcp),
                    (false, true) => Some(Network::Udp),
                    _ => None,
                }
            }
        };

        let ports = match &rule.port {
            Some(spec) => parse_port_list(spec)?,
            None => Vec::new(),
        };
        let source_ports = match &rule.source_port {
            Some(spec) => parse_port_list(spec)?,
            None => Vec::new(),
        };

        let patterns = rule.domain.as_deref().unwrap_or_default();
        let mut domains = Vec::with_capacity(patterns.len());
        for pattern in patterns {
            domains.push(compile_domain_matcher(pattern, geo, "routing", false)?);
        }

        let ip_index =
            compile_ip_patterns(rule.ip.as_deref().unwrap_or_default(), &mut *geo, "routing")?;
        let ips = (!ip_index.is_empty()).then(|| ip_index.finish());

        // Setting both targets is rejected instead of silently
        // preferring one (registered divergence).
        let target = match (&rule.outbound_tag, &rule.balancer_tag) {
            (Some(tag), None) => RuleTarget::Tag(tag.clone()),
            (None, Some(tag)) => RuleTarget::Balancer(tag.clone()),
            (Some(_), Some(_)) => {
                return Err(ProxyError::Config(
                    "routing rule sets both outboundTag and balancerTag; core silently \
                     prefers outboundTag (registered divergence)"
                        .to_string(),
                ));
            }
            (None, None) => {
                return Err(ProxyError::Config(
                    "routing rule sets neither outboundTag nor balancerTag".to_string(),
                ));
            }
        };

        self.has_domain_rules |= !domains.is_empty();
        self.has_ip_rules |= ips.is_some();
        let summary = render_rule_summary(rule, &target);
        self.rules.push(CompiledRule {
            inbound_tags: rule.inbound_tag.clone().unwrap_or_default(),
            target,
            network,
            ports,
            source_ports,
            domains: RuleDomains::new(domains),
            ips,
            protocols: rule.protocol.clone().unwrap_or_default(),
            summary,
        });
        Ok(())
    }

    /// Set the default outbound tag.
    pub fn set_default_outbound(&mut self, tag: impl Into<String>) {
        self.default_outbound = Some(tag.into());
    }

    /// Number of compiled routing rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// The configured IP-dimension evaluation strategy (explain premise).
    pub(crate) fn domain_strategy(&self) -> DomainStrategy {
        self.domain_strategy
    }

    /// Whether any rule declares IP patterns (explain premise: without it,
    /// no resolution can affect the decision).
    pub(crate) fn has_ip_rules(&self) -> bool {
        self.has_ip_rules
    }

    /// Direct outbound tags referenced by the routing rules, in rule order.
    pub fn referenced_outbound_tags(&self) -> Vec<String> {
        self.rules
            .iter()
            .filter_map(|r| match &r.target {
                RuleTarget::Tag(tag) => Some(tag.clone()),
                RuleTarget::Balancer(_) => None,
            })
            .collect()
    }

    /// Balancer tags referenced by the routing rules, in rule order.
    pub fn referenced_balancer_tags(&self) -> Vec<String> {
        self.rules
            .iter()
            .filter_map(|r| match &r.target {
                RuleTarget::Balancer(tag) => Some(tag.clone()),
                RuleTarget::Tag(_) => None,
            })
            .collect()
    }

    /// Route a connection and return the target (an outbound tag or a
    /// balancer tag to pick from).
    ///
    /// Dimensions within a rule are ANDed; patterns within one dimension
    /// are ORed. The first matching rule wins, otherwise the default
    /// outbound. Without a DNS handle the IP dimension matches IP-literal
    /// targets only, regardless of the configured strategy — use the
    /// dispatcher (which feeds `Router::route_with_dns`) for
    /// resolution-aware routing.
    pub async fn route(&self, ctx: &mut RoutingContext) -> Option<RuleTarget> {
        self.route_with_dns(ctx, None).await
    }

    /// [`Router::route`] with the DNS module: the strategy decides when a
    /// domain target's addresses are fetched (see [`DomainStrategy`]) and
    /// every resolution is cached on the context — at most one lookup per
    /// decision, failures included (no retry within one decision).
    ///
    /// Routing walk: the walk returns
    /// the first match; IPIfNonMatch walks again after resolving when the
    /// first pass found nothing (only IP rules can newly match), guarded by
    /// `has_ip_rules` because a second walk without them cannot add a hit.
    pub(crate) async fn route_with_dns(
        &self,
        ctx: &mut RoutingContext,
        dns: Option<&DnsResolver>,
    ) -> Option<RuleTarget> {
        self.route_with_dns_traced(ctx, dns, None).await
    }

    /// [`Self::route_with_dns`] recording a per-rule trace for the explain
    /// walk. The trace is observation only: `None` (the data path) behaves
    /// identically.
    pub(crate) async fn route_with_dns_traced(
        &self,
        ctx: &mut RoutingContext,
        dns: Option<&DnsResolver>,
        mut trace: Option<&mut RouteTrace>,
    ) -> Option<RuleTarget> {
        if let Some(t) = trace.as_deref_mut() {
            t.verdicts = self
                .rules
                .iter()
                .enumerate()
                .map(|(index, rule)| TraceVerdict::unevaluated(index, rule))
                .collect();
        }

        // Normalize the destination once per decision, not once per rule.
        // The address kind is structural: an IP-literal target has no
        // target domain (an IP-literal target has none), so domain
        // rules never apply to it — even when a pattern would match the
        // address text. A domain target is lowercased once; already-lower
        // ASCII domains (the wire norm) borrow instead of allocating. The
        // `Cow` can borrow the destination because rule evaluation now
        // takes the context by shared reference (the on-demand resolve
        // cache lives in this function's frame, not on the context).
        let domain = self
            .has_domain_rules
            .then(|| ctx.destination.address.as_domain().map(lowercase_domain))
            .flatten();

        // On-demand (IPOnDemand) and pre-walk (IPIfNonMatch second pass)
        // resolution cache; `None` marks the lookup as not attempted. See
        // [`Self::resolve_target_ips`] for the caching contract.
        let mut resolved: Option<Arc<[IpAddr]>> = None;

        let mut first_pass_hit: Option<RuleTarget> = None;
        for (index, rule) in self.rules.iter().enumerate() {
            let eval = self
                .matches_rule(rule, ctx, dns, domain.as_deref(), true, &mut resolved)
                .await;
            if let Some(t) = trace.as_deref_mut() {
                t.verdicts[index] = TraceVerdict::evaluated(index, rule, eval);
            }
            if eval.matched {
                first_pass_hit = Some(rule.target.clone());
                break;
            }
        }

        let hit = if let Some(target) = first_pass_hit {
            Some(target)
        } else if self.domain_strategy == DomainStrategy::IpIfNonMatch
            && self.has_ip_rules
            && ctx.destination.address.as_domain().is_some()
        {
            resolve_target_ips(&ctx.destination.address, &mut resolved, dns).await;
            if let Some(t) = trace.as_deref_mut() {
                t.second_pass = true;
            }
            let mut second_pass_hit = None;
            for (index, rule) in self.rules.iter().enumerate() {
                // Entering the second pass means every rule already missed
                // on identical non-IP inputs (a first-pass hit skips this
                // branch), and the only state changed since is
                // `resolve_target_ips` filling `resolved`, which
                // only the IP dimension reads. Non-IP rules cannot change
                // their verdict, so they keep their first-pass trace entry.
                if rule.ips.is_none() {
                    continue;
                }
                let eval = self
                    .matches_rule(rule, ctx, dns, domain.as_deref(), false, &mut resolved)
                    .await;
                if let Some(t) = trace.as_deref_mut() {
                    t.verdicts[index] = TraceVerdict::evaluated(index, rule, eval);
                }
                if eval.matched {
                    second_pass_hit = Some(rule.target.clone());
                    break;
                }
            }
            second_pass_hit
        } else {
            None
        };

        Self::trace_resolution(trace, &resolved);

        hit.or_else(|| self.default_outbound.clone().map(RuleTarget::from))
    }

    /// Record what the walk resolved on the trace (lookup happened or was
    /// simulated). Runs after both passes so the final cache state wins.
    fn trace_resolution(trace: Option<&mut RouteTrace>, resolved: &Option<Arc<[IpAddr]>>) {
        if let Some(t) = trace {
            t.resolved = resolved.clone();
        }
    }

    /// Check a rule against the routing context, reporting which dimension
    /// failed on a miss (the first declared dimension the evaluation
    /// short-circuits on).
    ///
    /// `domain` is the lowercased destination (absent for IP-literal
    /// targets or when no rule has domain patterns). `allow_resolve`
    /// opens on-demand resolution for IPOnDemand; the IPIfNonMatch second
    /// pass resolves before its walk and needs none (a cached miss stays
    /// final). IPOnDemand resolves into the caller's `resolved` slot
    /// mid-walk; the context itself is read-only, which is what lets the
    /// borrowed domain `Cow` live across the walk.
    async fn matches_rule(
        &self,
        rule: &CompiledRule,
        ctx: &RoutingContext,
        dns: Option<&DnsResolver>,
        domain: Option<&str>,
        allow_resolve: bool,
        resolved: &mut Option<Arc<[IpAddr]>>,
    ) -> RuleEval {
        for dimension in RuleDimension::ALL {
            if !dimension.declared(rule) {
                continue;
            }
            let matched = match dimension {
                RuleDimension::InboundTag => {
                    rule.inbound_tags.iter().any(|t| t == &ctx.inbound_tag)
                }
                RuleDimension::Network => rule.network == Some(ctx.network),
                RuleDimension::Port => rule
                    .ports
                    .iter()
                    .any(|range| range.contains(ctx.destination.port)),
                RuleDimension::SourcePort => ctx.source.is_some_and(|source| {
                    rule.source_ports
                        .iter()
                        .any(|range| range.contains(source.port()))
                }),
                RuleDimension::Domain => match domain {
                    // IP-literal targets never match domain rules (see
                    // `Router::route`).
                    Some(address) => rule.domains.matches(address),
                    None => false,
                },
                RuleDimension::Protocol => {
                    // ProtocolMatcher: empty context protocol never
                    // matches, entries hit by prefix.
                    ctx.sniffed_protocol.as_deref().is_some_and(|seen| {
                        rule.protocols
                            .iter()
                            .any(|declared| seen.starts_with(declared.as_str()))
                    })
                }
                RuleDimension::Ip => {
                    let index = rule.ips.as_ref().expect("declared above");
                    match ctx.destination.address.as_ip() {
                        // Literal target: the address itself is what IP rules see.
                        Some(ip) => index.contains(ip),
                        None => {
                            if self.domain_strategy == DomainStrategy::IpOnDemand
                                && allow_resolve
                                && resolved.is_none()
                            {
                                resolve_target_ips(&ctx.destination.address, resolved, dns).await;
                            }
                            // Anywhere else a domain target carries no addresses
                            // (AsIs parity, or the first pass of IPIfNonMatch);
                            // the second pass resolved before its walk.
                            let resolved_list = resolved.as_deref().unwrap_or(&[]);
                            resolved_list.iter().any(|ip| index.contains(*ip))
                        }
                    }
                }
            };
            if !matched {
                return RuleEval::missed(dimension);
            }
        }

        RuleEval::matched()
    }
}

/// Resolve the destination domain once per decision and cache the answer,
/// failures included: the DNS routing context sticks its error and
/// never retries within one decision. An empty answer and a failed lookup
/// both cache as
/// "no IPs", so IP rules never match them.
async fn resolve_target_ips(
    address: &xray_vless::protocol::Address,
    resolved: &mut Option<Arc<[IpAddr]>>,
    dns: Option<&DnsResolver>,
) {
    if resolved.is_some() {
        return;
    }
    let ips = match (dns, address.as_domain()) {
        // Routing lookups mirror ResolvableContext.GetTargetIPs: both
        // families, unlike the freedom dialer's prefer/fallback split.
        (Some(dns), Some(domain)) => dns.query(domain, Families::BOTH).await,
        _ => Arc::default(),
    };
    *resolved = Some(ips);
}

/// Parse a port spec: a port, a `start-end` range, or a comma-separated
/// list of both.
pub(crate) fn parse_port_list(spec: &str) -> ProxyResult<Vec<PortRange>> {
    spec.split(',')
        .map(|part| {
            let part = part.trim();
            let (start, end) = match part.split_once('-') {
                Some((a, b)) => {
                    let start: u16 = a.trim().parse().map_err(|_| {
                        ProxyError::Config(format!("invalid port {a:?} in {spec:?}"))
                    })?;
                    let end: u16 = b.trim().parse().map_err(|_| {
                        ProxyError::Config(format!("invalid port {b:?} in {spec:?}"))
                    })?;
                    if start > end {
                        return Err(ProxyError::Config(format!(
                            "inverted port range {part:?} in {spec:?}"
                        )));
                    }
                    (start, end)
                }
                None => {
                    let port: u16 = part.parse().map_err(|_| {
                        ProxyError::Config(format!("invalid port {part:?} in {spec:?}"))
                    })?;
                    (port, port)
                }
            };
            Ok(PortRange { start, end })
        })
        .collect()
}

/// Routing context containing information for rule matching.
#[derive(Clone, Debug)]
pub struct RoutingContext {
    /// Inbound tag.
    pub inbound_tag: String,
    /// Destination address.
    pub destination: Destination,
    /// Source address (optional).
    pub source: Option<std::net::SocketAddr>,
    /// Transport of the relayed connection.
    pub network: Network,
    /// Protocol a sniff hit attributed to this connection
    /// ("http" / "tls"). `None` when sniffing is disabled, missed, or the
    /// relay is UDP — protocol rules never match then (rs sniffs TCP only;
    /// registered divergence).
    pub sniffed_protocol: Option<String>,
}

impl RoutingContext {
    /// A routing context for a relayed connection; protocol rules see no
    /// sniffed protocol unless `Self::with_sniffed_protocol` feeds one.
    pub fn new(
        inbound_tag: impl Into<String>,
        destination: Destination,
        source: Option<std::net::SocketAddr>,
        network: Network,
    ) -> Self {
        Self {
            inbound_tag: inbound_tag.into(),
            destination,
            source,
            network,
            sniffed_protocol: None,
        }
    }

    /// Attach the protocol a sniff hit produced ("http" / "tls").
    pub(crate) fn with_sniffed_protocol(mut self, protocol: Option<&str>) -> Self {
        self.sniffed_protocol = protocol.map(str::to_string);
        self
    }
}

impl std::fmt::Debug for Router {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Router")
            .field("rules_count", &self.rules.len())
            .field("default_outbound", &self.default_outbound)
            .finish()
    }
}

#[cfg(test)]
mod tests;
