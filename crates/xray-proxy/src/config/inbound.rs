//! Inbound schema: listen shape, protocol settings and admission state.

use std::collections::HashMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::*;

/// Default listen address when the inbound omits one.
fn default_listen() -> String {
    "0.0.0.0".to_string()
}

/// Inbound configuration.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(transform = super::schema::inbound_schema)]
pub struct InboundConfig {
    /// Listen address.
    ///
    /// A value that is not an IP literal turns the inbound into a unix
    /// domain socket listener when no port is set.
    #[serde(default = "default_listen")]
    pub listen: String,

    /// Listen port (absent for a unix socket inbound).
    #[serde(default)]
    pub port: u16,

    /// Inbound protocol name.
    pub protocol: String,

    /// Protocol-specific settings.
    #[serde(default)]
    pub settings: serde_json::Value,

    /// Stream settings (transport layer).
    #[serde(rename = "streamSettings")]
    pub stream_settings: Option<StreamSettings>,

    /// Per-inbound traffic sniffing (`sniffing`). Absent keeps the
    /// gate off.
    #[serde(default)]
    pub sniffing: Option<SniffingConfig>,

    /// Tag for routing.
    #[serde(default)]
    pub tag: String,
}

/// Inbound traffic sniffing settings (`sniffing`); the supported
/// sniffers are `tls` and `http` (TCP payload), BitTorrent (TCP handshake),
/// uTP (UDP ST_SYN) and QUIC (UDP Initial ClientHello), plus the FakeDNS
/// phases.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SniffingConfig {
    /// Run the sniffers on the connection's first bytes (TCP payload or UDP
    /// datagram) regardless of `destOverride`: an enabled gate surfaces the
    /// sniffed protocol metadata even when the list is empty.
    #[serde(default)]
    pub enabled: bool,

    /// Protocols whose sniffed domain replaces the destination:
    /// `"tls"` (aliases `"https"` / `"ssl"`), `"http"`, `"quic"`
    /// (UDP Initial ClientHello) and the FakeDNS spellings
    /// `"fakedns"` / `"fakedns+others"`. The list only gates destination
    /// replacement — an enabled inbound sniffs protocol metadata even with
    /// an empty list. A FakeDNS spelling without a compiled engine fails
    /// startup.
    #[serde(default, rename = "destOverride")]
    pub dest_override: Vec<String>,

    /// The sniffed domain is routing-only; the outbound keeps the original
    /// destination (`routeOnly`).
    #[serde(default, rename = "routeOnly")]
    pub route_only: bool,

    /// Domain patterns exempt from the destination override
    /// (`domainsExcluded`): a sniffed or reverse-looked domain matching any
    /// pattern keeps the original destination entirely. Prefix spellings
    /// match routing rules (`full:`, `domain:`, `regexp:`, `geosite:`); a
    /// bare pattern matches by substring.
    #[serde(default, rename = "domainsExcluded")]
    pub domains_excluded: Vec<String>,
}

/// Transparent-steering knob for the dokodemo-door inbound. rs keeps the
/// knob at the dokodemo settings level (`streamSettings.sockopt.tproxy`
/// is not read; registered divergence, same shape as
/// the freedom `domainStrategy` knob). JSON spellings:
/// `off` / `redirect` / `tproxy`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum TproxyMode {
    /// Plain listener; no transparent traffic (default).
    #[default]
    Off,
    /// iptables REDIRECT steering: the original destination is read back
    /// per accepted connection with `SO_ORIGINAL_DST`.
    Redirect,
    /// TPROXY steering: the kernel keeps the original destination on the
    /// local address of the accepted connection.
    Tproxy,
}

/// dokodemo-door network scope (`allowedNetworks`): the networks the
/// inbound serves. Two JSON shapes are accepted — a comma-separated string
/// (`"tcp,udp"`) or an array (`["tcp", "udp"]`) — normalizing case and
/// surrounding whitespace. An empty list (the missing field or an empty
/// string) serves TCP only, the `network: "tcp"` default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DokodemoNetworks(Vec<String>);

impl DokodemoNetworks {
    /// Whether `network` is served. An empty list serves TCP only.
    pub fn wants(&self, network: &str) -> bool {
        if self.0.is_empty() {
            return network == "tcp";
        }
        self.0.iter().any(|n| n == network)
    }

    /// The configured network names (lowercase, in configuration order);
    /// used by compile-time validation.
    pub fn values(&self) -> &[String] {
        &self.0
    }

    fn parse(entries: impl IntoIterator<Item = String>) -> Self {
        Self(
            entries
                .into_iter()
                .map(|n| n.trim().to_ascii_lowercase())
                .filter(|n| !n.is_empty())
                .collect(),
        )
    }
}

impl<'de> Deserialize<'de> for DokodemoNetworks {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NetworksVisitor;

        impl<'de> serde::de::Visitor<'de> for NetworksVisitor {
            type Value = DokodemoNetworks;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(
                    "a comma-separated network string (\"tcp,udp\") or an array of network names",
                )
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(DokodemoNetworks::parse(
                    value.split(',').map(str::to_string),
                ))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut networks = Vec::new();
                while let Some(entry) = seq.next_element::<String>()? {
                    networks.push(entry);
                }
                Ok(DokodemoNetworks::parse(networks))
            }
        }

        deserializer.deserialize_any(NetworksVisitor)
    }
}

impl Serialize for DokodemoNetworks {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0.join(","))
    }
}

/// dokodemo-door inbound settings.
/// With `followRedirect`, transparently redirected connections are
/// forwarded to their original destination; without it every connection
/// rewrites to `rewriteAddress`/`rewritePort`, falling back to the
/// listener address for missing parts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DokodemoSettings {
    /// Networks to serve: `allowedNetworks` (`network` as the
    /// alias). Values other than `tcp` / `udp` fail at compile time; an
    /// empty list serves TCP only.
    #[serde(rename = "allowedNetwork", alias = "network", default)]
    pub allowed_network: DokodemoNetworks,

    /// Fixed destination host for the rewrite mode (alias `address`).
    #[serde(rename = "rewriteAddress", alias = "address", default)]
    pub rewrite_address: Option<String>,

    /// Fixed destination port for the rewrite mode (alias `port`).
    #[serde(rename = "rewritePort", alias = "port", default)]
    pub rewrite_port: u16,

    /// Per-listener-port destination rewrite (`portMap`): the key is
    /// the accepted connection's local port in string form, the value a
    /// `"host:port"` pair where either side may be empty to keep the
    /// composed default. Consulted only by
    /// the rewrite path — a `followRedirect` inbound ignores the whole
    /// map. Values are shape- and range-checked at compile time.
    #[serde(rename = "portMap", default)]
    pub port_map: HashMap<String, String>,

    /// Forward transparently redirected connections to their original
    /// destination; requires a non-off `tproxy` mode, or a TLS-terminated
    /// inbound (the MITM mode: the ClientHello SNI becomes the
    /// destination).
    #[serde(rename = "followRedirect", default)]
    pub follow_redirect: bool,

    /// Transparent-steering mode (see [`TproxyMode`]).
    #[serde(default)]
    pub tproxy: TproxyMode,
}

/// Split a `"host:port"` pair — the shape check applied to every
/// `portMap` value at config build. Either side may be empty (the
/// consumer keeps its composed default for that side); the port side is
/// not range- or digit-checked here — [`crate::compile`] does that.
pub(crate) fn split_host_port(value: &str) -> Result<(&str, &str), String> {
    let Some((host, port)) = value.rsplit_once(':') else {
        return Err(format!("missing port in {value:?}"));
    };
    let host = if let Some(inner) = host.strip_prefix('[') {
        match inner.strip_suffix(']') {
            Some(inner) => inner,
            None => return Err(format!("missing ']' in {value:?}")),
        }
    } else if host.contains(':') {
        // Unbracketed IPv6 (or any extra colon) is rejected.
        return Err(format!("too many colons in {value:?}"));
    } else {
        host
    };
    Ok((host, port))
}

impl InboundConfig {
    /// Whether the inbound listens on a unix domain socket.
    ///
    /// A unix inbound has no port and its listen value is not an IP literal
    /// — the `dsWorker` shape (no port plus the UNIX network). Any address
    /// is accepted there, relative
    /// filesystem paths included, so the rule must not hinge on a `/`
    /// (`"xray.sock"` binds a file in the working directory).
    pub fn is_unix_socket(&self) -> bool {
        self.port == 0 && !self.listen.is_empty() && self.listen_ip_literal().is_none()
    }

    pub(crate) fn socket_addr(&self) -> crate::ProxyResult<std::net::SocketAddr> {
        self.listen_ip_literal()
            .map(|ip| std::net::SocketAddr::new(ip, self.port))
            .ok_or_else(|| crate::ProxyError::Config(format!(
                "inbound '{}': listen {:?} is not an IP literal; a unix socket inbound takes no port",
                self.tag, self.listen
            )))
    }

    /// The listen IP, including bare and bracketed IPv6 literals.
    fn listen_ip_literal(&self) -> Option<std::net::IpAddr> {
        let listen = self.listen.trim();
        let bare = listen
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(listen);
        bare.parse().ok()
    }

    /// The configured security layer (`Security::None` when `streamSettings`
    /// is absent), resolved by the shared
    /// [`StreamSettings::security_kind`] vocabulary.
    pub fn security_kind(&self) -> Result<Security, String> {
        match &self.stream_settings {
            Some(stream) => stream.security_kind(),
            None => Ok(Security::None),
        }
    }

    /// Whether this inbound serves VLESS.
    pub fn is_vless(&self) -> bool {
        self.protocol.eq_ignore_ascii_case("vless")
    }

    /// Whether `streamSettings.security` selects TLS.
    pub fn is_tls(&self) -> bool {
        self.security_kind() == Ok(Security::Tls)
    }

    /// Whether this inbound is VLESS over REALITY.
    pub fn is_reality_vless(&self) -> bool {
        self.is_vless() && self.security_kind() == Ok(Security::Reality)
    }
}
