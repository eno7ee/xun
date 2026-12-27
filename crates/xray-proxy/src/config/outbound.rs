//! Outbound schema: protocol settings, mux, freedom final rules and the DNS
//! outbound.

use serde::{Deserialize, Serialize};

use super::*;

/// Outbound implementation kind: the `protocol` field's vocabulary.
///
/// [`OutboundProtocol::parse`] is the single authority for the accepted
/// spellings. This is the *configuration* vocabulary — what a user may
/// write. It is not the explain "outbound family"
/// (`dispatcher::OutboundRef::family_name`), which additionally splits
/// `Vless` into plain VLESS and REALITY by `security`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundProtocol {
    /// Direct dial (`freedom`).
    Freedom,
    /// Discard everything (`blackhole`).
    Blackhole,
    /// VLESS; REALITY when `security: reality`.
    Vless,
    /// SOCKS5 CONNECT over TCP.
    Socks,
    /// HTTP CONNECT over TCP.
    Http,
    /// The DNS outbound.
    Dns,
}

impl OutboundProtocol {
    /// Every outbound protocol XUN implements, in diagnostic order.
    pub const ALL: [Self; 6] = [
        Self::Freedom,
        Self::Blackhole,
        Self::Vless,
        Self::Dns,
        Self::Socks,
        Self::Http,
    ];

    /// Parse one `protocol` spelling.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "freedom" => Ok(Self::Freedom),
            "blackhole" => Ok(Self::Blackhole),
            "vless" => Ok(Self::Vless),
            "socks" => Ok(Self::Socks),
            "http" => Ok(Self::Http),
            "dns" => Ok(Self::Dns),
            other => Err(format!(
                "unsupported outbound protocol {other:?} ({})",
                Self::ALL.map(|p| p.as_str()).join(", ")
            )),
        }
    }

    /// The canonical `protocol` spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Freedom => "freedom",
            Self::Blackhole => "blackhole",
            Self::Vless => "vless",
            Self::Socks => "socks",
            Self::Http => "http",
            Self::Dns => "dns",
        }
    }
}

/// Outbound configuration.
#[derive(Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(transform = super::schema::outbound_schema)]
pub struct OutboundConfig {
    /// Protocol type; [`OutboundProtocol::parse`] is the accepted set.
    pub protocol: String,

    /// Protocol-specific settings.
    #[serde(default)]
    pub settings: serde_json::Value,

    /// Stream settings (transport layer).
    #[serde(rename = "streamSettings")]
    pub stream_settings: Option<StreamSettings>,

    /// mux.cool multiplexing settings (`"mux"` semantics:
    /// `concurrency < 0` disables, `0` selects the default of 8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux: Option<MuxConfig>,

    /// Tag for routing.
    #[serde(default)]
    pub tag: String,
}

impl std::fmt::Debug for OutboundConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundConfig")
            .field("protocol", &self.protocol)
            .field("tag", &self.tag)
            .finish_non_exhaustive()
    }
}

/// mux.cool multiplexing settings for a VLESS outbound (docs/design/mux-cool.md).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MuxConfig {
    /// Whether mux is enabled for this outbound.
    #[serde(default)]
    pub enabled: bool,
    /// Per-tunnel session cap; `< 0` disables mux, `0` means the default of 8.
    #[serde(default)]
    pub concurrency: i16,
}

/// Default per-tunnel concurrent-session cap when the config leaves
/// `concurrency` unset (`concurrency == 0` selects
/// the default of 8). The schema owns the default's meaning; the mux
/// runtime consumes it.
pub(crate) const DEFAULT_MUX_CONCURRENCY: usize = 8;

impl MuxConfig {
    /// Per-tunnel session cap to apply, or `None` when mux is off
    /// (a negative value disables this,
    /// `0` selects the default of 8).
    pub fn effective_concurrency(&self) -> Option<usize> {
        if !self.enabled || self.concurrency < 0 {
            None
        } else if self.concurrency == 0 {
            Some(DEFAULT_MUX_CONCURRENCY)
        } else {
            Some(self.concurrency as usize)
        }
    }
}

/// Freedom outbound settings. Honored: `finalRules` plus the address-family
/// policy `domainStrategy`/`targetStrategy`. Every other
/// key parses (and is ignored) so configs validate the same.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct FreedomSettings {
    /// Egress rules evaluated in order before dialing (`finalRules`); the
    /// first matching rule decides allow/block.
    #[serde(default, rename = "finalRules")]
    pub final_rules: Vec<FinalRuleConfig>,

    /// Address-family policy for dialing domain targets (freedom
    /// `domainStrategy`): `AsIs` (default) or `UseIP*` / `ForceIP*`, which
    /// resolve through the DNS module. Other freedom dial knobs
    /// (`sockopt.*`) are not implemented; this key is the only one.
    #[serde(default, rename = "domainStrategy")]
    pub domain_strategy: Option<String>,

    /// Overrides `domainStrategy` when set to a non-empty value.
    #[serde(default, rename = "targetStrategy")]
    pub target_strategy: Option<String>,
}

/// DNS outbound settings (the `"protocol": "dns"` outbound that
/// terminates DNS traffic locally).
/// Unknown keys fail the config: this block has no tolerated legacy
/// surface beyond the two named keys rejected at compile time.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DnsOutboundSettings {
    /// Upstream transport rewrite (`"udp"` / `"tcp"`); unset keeps the
    /// original connection's transport.
    #[serde(default, rename = "rewriteNetwork")]
    pub rewrite_network: Option<String>,

    /// Upstream address rewrite; unset keeps the original destination.
    #[serde(default, rename = "rewriteAddress")]
    pub rewrite_address: Option<String>,

    /// Upstream port rewrite (`0` means unset, `Port != 0`).
    #[serde(default, rename = "rewritePort")]
    pub rewrite_port: Option<u16>,

    /// Legacy spelling of `rewriteNetwork`; a non-empty value overrides
    /// the explicit one.
    #[serde(default)]
    pub network: Option<String>,

    /// Legacy spelling of `rewriteAddress`; same precedence.
    #[serde(default)]
    pub address: Option<String>,

    /// Legacy spelling of `rewritePort`; same precedence.
    #[serde(default)]
    pub port: Option<u16>,

    /// Parsed and accepted; rs has no policy engine to apply it to
    /// (registered divergence).
    #[serde(default, rename = "userLevel")]
    pub user_level: Option<u32>,

    /// Query rules, evaluated in order, first match wins.
    #[serde(default)]
    pub rules: Vec<DnsOutboundRuleConfig>,

    /// Legacy keys replaced by `rules`; rejected with the key
    /// named instead of being silently translated.
    #[serde(default, rename = "nonIPQuery")]
    pub non_ip_query: Option<serde_json::Value>,

    /// Legacy companion of `nonIPQuery`; same rejection.
    #[serde(default, rename = "blockTypes")]
    pub block_types: Option<serde_json::Value>,
}

/// `qType` accepts a `"53"` / `"53-56,80"` port-list spelling or a bare
/// number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum QTypeSpec {
    /// Port-list string.
    Text(String),
    /// Bare number.
    Number(u64),
}

/// One DNS outbound rule. `qType` and
/// `domain` are ANDed inside a rule; absent dimensions match everything.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DnsOutboundRuleConfig {
    /// `hijack` / `return` / `drop` / `direct` (case-insensitive).
    #[serde(default)]
    pub action: String,

    /// Query types the rule applies to; an absent field matches all types.
    #[serde(default, rename = "qType")]
    pub q_type: Option<QTypeSpec>,

    /// Domain patterns (a bare string means a substring match); an absent
    /// field matches all domains.
    #[serde(default)]
    pub domain: Vec<String>,

    /// RCODE for `return` answers and non-A/AAAA `hijack` rejects
    /// (65535 max, rejected beyond that as `rCode out of range`).
    #[serde(default, rename = "rCode")]
    pub r_code: u32,
}

/// One freedom final rule. All
/// dimensions of a rule are ANDed; absent dimensions match everything.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct FinalRuleConfig {
    /// `allow` or `block` (case-insensitive; required).
    #[serde(default)]
    pub action: String,
    /// Networks the rule applies to; an absent field matches all networks.
    #[serde(default, rename = "network")]
    pub network: Option<NetworkSpec>,
    /// Port spec (`"80"`, `"1000-2000"`, comma-separated list); an absent
    /// field matches all ports.
    #[serde(default)]
    pub port: Option<String>,
    /// IP patterns (`geoip:private`, `geoip:<cc>`, CIDR); an absent field
    /// matches all IPs.
    /// As elsewhere, a rule with IP patterns never matches a
    /// not-yet-resolved domain address directly.
    #[serde(default)]
    pub ip: Option<Vec<String>>,
    /// Blackhole duration range in seconds for `block` rules (`"30-90"` or
    /// a single number); defaults to the 30–90 window.
    #[serde(default, rename = "blockDelay")]
    pub block_delay: Option<DelayRange>,
}

/// `network` value: a comma-separated string (`"tcp,udp"`) or an array
/// (`["tcp", "udp"]`).
#[derive(Debug, Clone)]
pub(crate) struct NetworkSpec(pub Vec<String>);

impl<'de> Deserialize<'de> for NetworkSpec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = NetworkSpec;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a network list (\"tcp,udp\" or [\"tcp\", \"udp\"])")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<NetworkSpec, E> {
                Ok(NetworkSpec(
                    value
                        .split(',')
                        .map(str::trim)
                        .map(str::to_string)
                        .collect(),
                ))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<NetworkSpec, A::Error> {
                let mut networks = Vec::new();
                while let Some(item) = seq.next_element::<String>()? {
                    networks.push(item.trim().to_string());
                }
                Ok(NetworkSpec(networks))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

impl Serialize for NetworkSpec {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.join(","))
    }
}

/// `blockDelay` value: `"30-90"` or a single number (`30`); parsing keeps
/// the raw order — an inverted
/// range is swapped by [`DelayRange::ordered`] when sampled.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DelayRange {
    /// Range lower bound in seconds (exchanged with `max` when inverted).
    pub min: u64,
    /// Range upper bound in seconds.
    pub max: u64,
}

impl Serialize for DelayRange {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.min == self.max {
            serializer.serialize_u64(self.min)
        } else {
            serializer.serialize_str(&format!("{}-{}", self.min, self.max))
        }
    }
}

impl<'de> Deserialize<'de> for DelayRange {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = DelayRange;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a range string (\"30-90\") or a single number")
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<DelayRange, E> {
                Ok(DelayRange {
                    min: value,
                    max: value,
                })
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<DelayRange, E> {
                let value = u64::try_from(value)
                    .map_err(|_| E::custom(format!("negative blockDelay {value}")))?;
                Ok(DelayRange {
                    min: value,
                    max: value,
                })
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<DelayRange, E> {
                let (min, max) = match value.split_once('-') {
                    Some((a, b)) => {
                        let min: u64 = a
                            .trim()
                            .parse()
                            .map_err(|_| E::custom(format!("invalid blockDelay {value:?}")))?;
                        let max: u64 = b
                            .trim()
                            .parse()
                            .map_err(|_| E::custom(format!("invalid blockDelay {value:?}")))?;
                        (min, max)
                    }
                    None => {
                        let value: u64 = value
                            .trim()
                            .parse()
                            .map_err(|_| E::custom(format!("invalid blockDelay {value:?}")))?;
                        (value, value)
                    }
                };
                Ok(DelayRange { min, max })
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

impl DelayRange {
    /// Ordered `(min, max)` (ordered-range semantics).
    pub fn ordered(self) -> (u64, u64) {
        (self.min.min(self.max), self.min.max(self.max))
    }
}
