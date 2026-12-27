//! Inbound protocol vocabulary.
//!
//! Every place that needs to know "which inbound is this" asks this module
//! instead of re-comparing `config.protocol` strings: the compiler, the
//! handler registry, the unix-socket rules and the inbound-type default
//! final rule all consume [`InboundProtocol`]. Adding a protocol means adding
//! one variant here and one handler; the exhaustive matches point at every
//! site that must decide something.

use crate::config::InboundConfig;
use crate::final_rule::{self, FinalRule};

/// Inbound protocol plus the transport shape that decides its behaviour.
///
/// REALITY is a variant rather than a flag on [`Self::Vless`] because the two
/// serve different handshakes (REALITY owns the TLS layer) and only the
/// REALITY one is subject to the REALITY configuration rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboundProtocol {
    /// VLESS over tcp/ws/httpupgrade/xhttp.
    Vless,
    /// VLESS over REALITY.
    RealityVless,
    /// SOCKS5 (CONNECT and UDP associate).
    Socks,
    /// HTTP/1.1 CONNECT and absolute-URI forwarding.
    Http,
    /// dokodemo-door (transparent, rewrite, MITM).
    DokodemoDoor,
}

impl InboundProtocol {
    /// Classify an inbound, or `None` when the protocol is not implemented
    /// (the compiler rejects such a config, so `validate` cannot greenlight a
    /// config `run` could not serve).
    pub(crate) fn of(inbound: &InboundConfig) -> Option<Self> {
        match inbound.protocol.to_ascii_lowercase().as_str() {
            "vless" if inbound.is_reality_vless() => Some(Self::RealityVless),
            "vless" => Some(Self::Vless),
            "socks" => Some(Self::Socks),
            "http" => Some(Self::Http),
            "dokodemo-door" => Some(Self::DokodemoDoor),
            _ => None,
        }
    }

    /// The protocol name (the key of the compatibility tables).
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Vless | Self::RealityVless => "vless",
            Self::Socks => "socks",
            Self::Http => "http",
            Self::DokodemoDoor => "dokodemo-door",
        }
    }

    /// Whether the protocol authenticates against a VLESS account table.
    pub(crate) fn uses_client_table(self) -> bool {
        matches!(self, Self::Vless | Self::RealityVless)
    }

    /// Whether the inbound terminates REALITY.
    pub(crate) fn is_reality(self) -> bool {
        self == Self::RealityVless
    }

    /// Whether this protocol may be served over a unix socket (only
    /// `dokodemo-door` and `socks`). Only the unix branch of
    /// [`crate::compile`] consults it, so the method disappears on platforms
    /// that refuse unix inbounds outright.
    #[cfg(unix)]
    pub(crate) fn supports_unix_socket(self) -> bool {
        matches!(self, Self::Socks | Self::DokodemoDoor)
    }

    /// The inbound-type default final rule, delegated to the compatibility
    /// table in [`crate::final_rule`].
    pub(crate) fn default_final_rule(self) -> Option<&'static FinalRule> {
        final_rule::default_rule(self.name())
    }
}

/// Every inbound `protocol` spelling accepted in configuration, in diagnostic
/// order.
pub const INBOUND_PROTOCOLS: [&str; 4] = [
    InboundProtocol::Vless.name(),
    InboundProtocol::Socks.name(),
    InboundProtocol::Http.name(),
    InboundProtocol::DokodemoDoor.name(),
];

#[cfg(test)]
mod tests {
    use super::{INBOUND_PROTOCOLS, InboundProtocol};
    use crate::config::InboundConfig;

    fn inbound(protocol: &str) -> InboundConfig {
        serde_json::from_value(serde_json::json!({"protocol": protocol})).unwrap()
    }

    #[test]
    fn inbound_protocol_vocabulary_matches_classification() {
        for name in INBOUND_PROTOCOLS {
            let classified = InboundProtocol::of(&inbound(name)).expect(name);
            assert!(INBOUND_PROTOCOLS.contains(&classified.name()), "{name}");
        }
        assert!(InboundProtocol::of(&inbound("VLESS")).is_some());
        assert!(InboundProtocol::of(&inbound("vmess")).is_none());
    }
}
