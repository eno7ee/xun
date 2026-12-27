//! Proxy configuration types.
//!
//! The schema mirrors the reference JSON configuration so configs written for
//! either implementation load (`streamSettings`, `realitySettings`, ...).
//! File loading stays application-side; this module owns the data model.
//!
//! The schema is split by concept: `inbound` (listen shape and protocol
//! settings), `outbound` (protocol settings, mux and freedom final rules),
//! `stream` (transport and TLS settings), `dns` (DNS servers, hosts and
//! FakeDNS pools) and `routing` (rules and balancers). Everything is
//! re-exported here, so callers keep using `crate::config::<Type>`.

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Default connection-drain budget when `shutdownGracePeriod` is absent.
pub(crate) const DEFAULT_SHUTDOWN_GRACE_SECS: u64 = 15;

pub use dns::{DnsConfig, FakeDnsConfig};
pub(crate) use dns::{HostValue, NameServerConfig};
pub(crate) use inbound::split_host_port;
pub(crate) use inbound::{DokodemoSettings, TproxyMode};
pub use inbound::{InboundConfig, SniffingConfig};
pub(crate) use outbound::{
    DelayRange, DnsOutboundRuleConfig, DnsOutboundSettings, FinalRuleConfig, FreedomSettings,
    QTypeSpec,
};
pub use outbound::{MuxConfig, OutboundConfig, OutboundProtocol};
pub(crate) use routing::BalancerStrategy;
pub use routing::{BalancerConfig, RoutingConfig, RoutingRule};

pub(crate) use stream::{DEFAULT_ALPN, NetworkSettings};
pub use stream::{
    HttpUpgradeSettings, RealitySettings, Security, SocketOptions, StreamSettings, TcpHeader,
    TcpSettings, TlsSettings, Transport, WsSettings, XhttpSettings, parse_security,
};

pub(crate) mod dns;
pub(crate) mod inbound;
pub(crate) mod outbound;
pub(crate) mod routing;
mod schema;
pub(crate) mod stream;

/// Main configuration structure.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Config {
    /// Log configuration.
    ///
    /// Accepted for config compatibility, not implemented: the
    /// level is superseded by the application's own `--log-level` flag and
    /// the file paths are ignored (logs go to stderr via `tracing`).
    #[serde(default)]
    pub log: LogConfig,

    /// Inbound configurations.
    #[serde(default)]
    #[schemars(!default, length(min = 1))]
    pub inbounds: Vec<InboundConfig>,

    /// Outbound configurations.
    #[serde(default)]
    #[schemars(!default, length(min = 1))]
    pub outbounds: Vec<OutboundConfig>,

    /// Routing configuration.
    #[serde(default)]
    pub routing: Option<RoutingConfig>,

    /// DNS module (top-level `"dns"`), backing the freedom
    /// `domainStrategy` dial resolution. Absent keeps system resolution
    /// (freedom `Use*` strategies dial through the system resolver, `Force*`
    /// fail).
    #[serde(default)]
    pub dns: Option<DnsConfig>,

    /// FakeDNS engine pools (top-level `"fakeDns"`).
    /// Absent still compiles the engine when a `"fakedns"` dns server asks
    /// for it (the default pools are auto-completed).
    #[serde(default, rename = "fakeDns")]
    pub fake_dns: Option<FakeDnsConfig>,

    /// Control-plane API; absent (or null) disables the API entirely.
    #[serde(default)]
    pub api: Option<ApiConfig>,

    /// XUN extension: connection-drain budget in seconds for a graceful
    /// shutdown. `None` keeps the 15 s default; `0` skips draining and
    /// forces every remaining connection closed immediately. Not a
    /// reference-schema key (that shutdown behavior is signal-kill semantics).
    #[serde(default, rename = "shutdownGracePeriod")]
    pub shutdown_grace_period: Option<u64>,
}

impl Config {
    /// Validate the configuration.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.inbounds.is_empty() {
            return Err("At least one inbound is required");
        }
        if self.outbounds.is_empty() {
            return Err("At least one outbound is required");
        }
        Ok(())
    }

    /// Drain budget for a graceful shutdown: the configured
    /// `shutdownGracePeriod` in seconds, or `DEFAULT_SHUTDOWN_GRACE_SECS` when
    /// absent.
    pub fn shutdown_grace(&self) -> Duration {
        Duration::from_secs(
            self.shutdown_grace_period
                .unwrap_or(DEFAULT_SHUTDOWN_GRACE_SECS),
        )
    }

    /// Parse configuration from a JSON string.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Serialize to JSON string.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Reject duplicate inbound tags, including more than one empty tag.
pub(crate) fn validate_inbound_tags<'a>(
    tags: impl IntoIterator<Item = &'a str>,
) -> Result<(), String> {
    let mut seen: HashMap<&'a str, usize> = HashMap::new();
    for (index, tag) in tags.into_iter().enumerate() {
        if let Some(first) = seen.insert(tag, index) {
            if tag.is_empty() {
                return Err(format!(
                    "duplicate inbound tag: inbounds[{first}] and inbounds[{index}] both have an empty tag; assign distinct tags"
                ));
            }
            return Err(format!(
                "duplicate inbound tag {tag:?} at inbounds[{first}] and inbounds[{index}]; inbound tags must be unique"
            ));
        }
    }
    Ok(())
}

/// Log configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
pub struct LogConfig {
    /// Log level: debug, info, warning, error, none.
    #[serde(default = "default_log_level")]
    pub loglevel: String,
}

fn default_log_level() -> String {
    "warning".to_string()
}

/// Control-plane API configuration.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ApiConfig {
    /// Listen address for the local HTTP stats API, e.g. "127.0.0.1:9527".
    pub listen: String,

    /// Bearer token guarding every request (`Authorization: Bearer <token>`).
    /// `None` (the default) keeps the API open exactly as before, so keep the
    /// listener local-only or behind a trusted reverse proxy.
    #[serde(default)]
    pub token: Option<String>,
}
