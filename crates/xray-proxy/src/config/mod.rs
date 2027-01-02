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

/// Canonical log levels shared by configuration and CLI validation.
pub const LOG_LEVELS: &[&str] = &["debug", "info", "warning", "error", "trace", "none"];

/// Default log level shared by configuration and CLI defaults.
pub const DEFAULT_LOG_LEVEL: &str = "warning";

/// Normalize a configured or command-line log level.
pub fn normalize_log_level(raw: &str) -> Result<&'static str, &'static str> {
    let raw = raw.trim();
    if raw.eq_ignore_ascii_case("warn") {
        return Ok("warning");
    }
    LOG_LEVELS
        .iter()
        .copied()
        .find(|level| level.eq_ignore_ascii_case(raw))
        .ok_or("invalid log level in log.loglevel")
}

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
        self.validate_endpoints()?;
        self.effective_log_level()?;
        Ok(())
    }

    pub(crate) fn validate_endpoints(&self) -> Result<(), &'static str> {
        if self.inbounds.is_empty() {
            return Err("At least one inbound is required");
        }
        if self.outbounds.is_empty() {
            return Err("At least one outbound is required");
        }
        Ok(())
    }

    /// Effective log level for a validated configuration.
    pub fn effective_log_level(&self) -> Result<&'static str, &'static str> {
        normalize_log_level(&self.log.loglevel)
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
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct LogConfig {
    /// Log level: trace, debug, info, warning, error, none.
    #[serde(default = "default_log_level")]
    pub loglevel: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            loglevel: default_log_level(),
        }
    }
}

fn default_log_level() -> String {
    DEFAULT_LOG_LEVEL.to_string()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_level_normalization_accepts_shared_vocabulary_and_rejects_invalid_values() {
        for (raw, expected) in [
            ("trace", "trace"),
            ("DEBUG", "debug"),
            (" info ", "info"),
            ("warning", "warning"),
            ("warn", "warning"),
            ("error", "error"),
            ("none", "none"),
            ("NONE", "none"),
        ] {
            assert_eq!(normalize_log_level(raw).unwrap(), expected, "{raw}");
        }
        for invalid in ["", "verbose", "off", "warning error"] {
            assert!(normalize_log_level(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn config_validation_uses_the_canonical_log_level_default_and_vocabulary() {
        let defaults = Config::default();
        assert_eq!(defaults.log.loglevel, "warning");
        assert_eq!(defaults.effective_log_level().unwrap(), "warning");

        let valid = Config::from_json(
            r#"{"inbounds":[{"protocol":"socks","port":0}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();
        assert_eq!(valid.log.loglevel, "warning");
        assert!(valid.validate().is_ok());
        assert!(valid.compile().is_ok());

        for level in [
            "trace", "debug", "info", "warning", "warn", "error", "none", "NONE",
        ] {
            let project = Config {
                log: LogConfig {
                    loglevel: level.to_string(),
                },
                ..valid.clone()
            };
            assert!(project.validate().is_ok(), "{level}");
            assert!(project.compile().is_ok(), "{level}");
        }

        for invalid in ["", "verbose", "off"] {
            let config = Config {
                log: LogConfig {
                    loglevel: invalid.to_string(),
                },
                ..valid.clone()
            };
            assert!(config.validate().is_err(), "{invalid}");
            assert!(config.compile().is_err(), "{invalid}");
        }
    }
}
