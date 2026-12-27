//! Routing schema: rules, balancers and their strategies.

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::{ProxyError, ProxyResult};

/// Routing configuration.
///
/// Unknown keys fail the parse (`deny_unknown_fields`): a silently ignored
/// rule would mis-route traffic, and keys without an rs implementation
/// (`script`) must not pass unnoticed.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RoutingConfig {
    /// Domain strategy: AsIs, IPIfNonMatch, IPOnDemand.
    #[serde(rename = "domainStrategy")]
    pub domain_strategy: Option<String>,

    /// Balancers referenced by rule `balancerTag`.
    #[serde(default)]
    pub balancers: Vec<BalancerConfig>,

    /// Routing rules.
    #[serde(default)]
    pub rules: Vec<RoutingRule>,

    /// Directory holding `geoip.dat` / `geosite.dat` for `geoip:<cc>` and
    /// `geosite:<tag>` rules. Falls back to `XUN_LOCATION_ASSET`, then
    /// `XRAY_LOCATION_ASSET`. Required only for geo patterns.
    #[serde(rename = "geoAssetDir", default)]
    pub geo_asset_dir: Option<String>,
}

/// Balancer pick strategy:
/// `random` is a uniform sample, `roundRobin` walks the sorted candidate
/// list. `leastping` / `leastload` need the Observatory probing plane, which
/// rs does not implement — both spellings fail the parse instead of
/// degrading into an always-first pick (registered divergence).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum BalancerStrategy {
    /// Uniform random candidate (the default).
    #[default]
    Random,
    /// Round-robin over the sorted candidate list.
    RoundRobin,
}

impl BalancerStrategy {
    /// Parse a strategy spelling, lowercased first.
    /// `None` defaults to `random`.
    pub fn parse(raw: Option<&str>) -> ProxyResult<Self> {
        match raw.map(str::to_ascii_lowercase).as_deref() {
            None | Some("random") => Ok(Self::Random),
            Some("roundrobin") => Ok(Self::RoundRobin),
            Some("leastping") | Some("leastload") => Err(ProxyError::Config(format!(
                "balancer strategy {raw:?} needs the Observatory probing plane, \
                 which is not implemented (supported: random, roundRobin)"
            ))),
            Some(other) => Err(ProxyError::Config(format!(
                "unknown balancer strategy {other:?} (supported: random, roundRobin)"
            ))),
        }
    }
}

/// Balancer `strategy` entry.
///
/// The raw spelling is kept here and validated on deserialize (the parse
/// rejection happens even for configs nobody compiles); the dispatcher
/// parses it into [`BalancerStrategy`] again at build time.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct BalancerStrategyConfig {
    /// Strategy spelling (`random` / `roundRobin`, case-insensitive).
    #[serde(
        rename = "type",
        default,
        deserialize_with = "validate_strategy_kind",
        skip_serializing_if = "Option::is_none"
    )]
    pub kind: Option<String>,

    /// Strategy settings; rs rejects non-empty content for
    /// `random` / `roundrobin` instead of loading and ignoring it
    /// (registered divergence).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<serde_json::Value>,
}

/// Deserialize-time strategy check: an unsupported `type` fails the parse,
/// not only the startup.
fn validate_strategy_kind<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    BalancerStrategy::parse(raw.as_deref()).map_err(|e| serde::de::Error::custom(e.to_string()))?;
    Ok(raw)
}

/// A balancer: selector-narrowed outbound candidates plus a pick strategy
/// and a fallback outbound.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BalancerConfig {
    /// Balancer tag referenced by rule `balancerTag`.
    pub tag: String,

    /// Outbound tag prefixes narrowing the candidates: prefix match,
    /// not regex; matched candidates come out sorted.
    #[serde(default)]
    pub selector: Vec<String>,

    /// Pick strategy; absent defaults to `random`.
    #[serde(default)]
    pub(crate) strategy: BalancerStrategyConfig,

    /// Outbound used when the strategy returns nothing. With no probing
    /// plane the pick cannot fail, so this stays config-compat (kept for the
    /// key's semantics; unreachable today — registered divergence).
    #[serde(
        rename = "fallbackTag",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub fallback_tag: Option<String>,
}

/// Routing rule.
///
/// Unknown keys fail the parse (`deny_unknown_fields`) for the same reason
/// as [`RoutingConfig`]: an ignored rule dimension silently changes routing,
/// and keys with no rs matcher (e.g. `user`, `attr`) fail the parse instead
/// of being accepted unmatched (registered divergence).
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RoutingRule {
    /// Rule type.
    #[serde(rename = "type")]
    pub rule_type: Option<String>,

    /// Domain patterns.
    pub domain: Option<Vec<String>>,

    /// IP patterns.
    pub ip: Option<Vec<String>>,

    /// Protocol dimension: entries match the sniffed protocol by prefix,
    /// any entry matching is a hit. Only traffic a
    /// sniffer attributed (`"http"` / `"tls"`) can match; UDP never does.
    pub protocol: Option<Vec<String>>,

    /// Port patterns.
    pub port: Option<String>,

    /// Source port patterns.
    #[serde(rename = "sourcePort")]
    pub source_port: Option<String>,

    /// Network type: tcp, udp, tcp,udp.
    pub network: Option<String>,

    /// Inbound tag.
    #[serde(rename = "inboundTag")]
    pub inbound_tag: Option<Vec<String>>,

    /// Outbound tag to route to. Mutually exclusive with
    /// [`Self::balancer_tag`]: both set or both unset fail the compile
    /// (registered divergence: `outboundTag` would silently win when both
    /// are set).
    #[serde(rename = "outboundTag", default)]
    pub outbound_tag: Option<String>,

    /// Balancer tag to route through; the balancer picks the outbound per
    /// connection / UDP session.
    #[serde(rename = "balancerTag", default)]
    pub balancer_tag: Option<String>,
}
