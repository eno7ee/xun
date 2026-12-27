//! Transport and TLS schema: `streamSettings`, its TLS/REALITY halves and the
//! per-network header settings.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use xray_reality::SecretString;
use xray_reality::config::RealityConfig;
use xray_reality::fallback::FallbackLimit;
use xray_transport::xhttp::server::XHttpServerConfig;
use xray_transport::xhttp::{XHttpConfig, XHttpMode};
use xray_transport::{HttpUpgradeConfig, WebSocketConfig};

/// Stream transport kind: the `streamSettings.network` value.
///
/// [`Transport::parse`] is the single authority for the vocabulary: the
/// config schema, the outbound constructors and the share-link parser all
/// resolve through it. Which settings block a variant requires is owned by
/// `StreamSettings::network_settings`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Transport {
    /// Plain TCP (`raw` is a legacy alias).
    #[default]
    Tcp,
    /// WebSocket.
    Ws,
    /// HTTPUpgrade.
    HttpUpgrade,
    /// XHTTP (formerly SplitHTTP).
    Xhttp,
}

impl Transport {
    /// Every transport XUN implements, in diagnostic order.
    pub const ALL: [Self; 4] = [Self::Tcp, Self::Ws, Self::HttpUpgrade, Self::Xhttp];

    /// Parse one `network` spelling. `raw` normalizes to tcp; every other
    /// value must be a canonical name.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "tcp" | "raw" => Ok(Self::Tcp),
            "ws" => Ok(Self::Ws),
            "httpupgrade" => Ok(Self::HttpUpgrade),
            "xhttp" => Ok(Self::Xhttp),
            other => Err(format!(
                "unsupported transport {other:?} ({})",
                Self::ALL.map(|t| t.as_str()).join(", ")
            )),
        }
    }

    /// The canonical `network` spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ws => "ws",
            Self::HttpUpgrade => "httpupgrade",
            Self::Xhttp => "xhttp",
        }
    }

    /// Whether REALITY can ride this transport (tcp and xhttp only; ws and
    /// httpupgrade cannot stack with it).
    pub fn supports_reality(self) -> bool {
        matches!(self, Self::Tcp | Self::Xhttp)
    }
}

impl Serialize for Transport {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Transport {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// The ALPN pair used when the configuration sets none: `h2` first, then
/// `http/1.1`.
///
/// The browser fingerprints in `xray-tls` advertise their own real ALPN
/// lists; those are wire identity, not this default.
pub(crate) const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];

/// The settings block a network requires, resolved from
/// [`StreamSettings`].
///
/// Produced by `StreamSettings::network_settings`, the single place that
/// pairs a network with its block. The startup validator and the handlers
/// that dial or serve a transport both resolve it here instead of restating
/// which block belongs to which network.
#[derive(Debug)]
pub(crate) enum NetworkSettings<'a> {
    /// `tcp` needs no block of its own.
    Tcp,
    /// `wsSettings`.
    Ws(&'a WsSettings),
    /// `httpupgradeSettings`.
    HttpUpgrade(&'a HttpUpgradeSettings),
    /// `xhttpSettings`.
    Xhttp(&'a XhttpSettings),
}

impl<'a> NetworkSettings<'a> {
    /// The XHTTP block, when the network is xhttp.
    pub fn xhttp(self) -> Option<&'a XhttpSettings> {
        match self {
            Self::Xhttp(settings) => Some(settings),
            _ => None,
        }
    }
}

/// Socket options for an IPv6 TCP listener.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SocketOptions {
    /// Set IPV6_V6ONLY before binding the listening socket.
    pub v6only: bool,
}

/// Stream settings for transport layer.
///
/// Unknown keys are rejected at parse time (`deny_unknown_fields`): keys rs
/// does not implement (grpcSettings, kcpSettings, …) change wire behavior or
/// dial-time semantics, so silently ignoring them yields "looks configured,
/// behaves default" connections. Failing loudly at startup keeps "configured"
/// and "effective" identical.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(transform = super::schema::stream_alias)]
#[serde(deny_unknown_fields)]
pub struct StreamSettings {
    /// Explicit listener address-family policy. Omission preserves the OS default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sockopt: Option<SocketOptions>,

    /// Stream transport (`network`).
    ///
    /// A missing key means tcp. [`Transport::parse`]
    /// normalizes the legacy `raw` spelling to tcp, so a config copied
    /// from an older deployment loads and every consumer matches the same
    /// variant.
    #[serde(default)]
    #[schemars(schema_with = "super::schema::transport")]
    pub network: Transport,

    /// Security type: none, tls, reality.
    #[serde(default = "default_security")]
    #[schemars(schema_with = "super::schema::security")]
    pub security: String,

    /// REALITY settings.
    #[serde(rename = "realitySettings")]
    pub reality_settings: Option<RealitySettings>,

    /// TLS settings (`security: "tls"`).
    #[serde(rename = "tlsSettings")]
    pub tls_settings: Option<TlsSettings>,

    /// TCP settings.
    #[serde(rename = "tcpSettings")]
    pub tcp_settings: Option<TcpSettings>,

    /// WebSocket settings (`network: "ws"`).
    #[serde(rename = "wsSettings")]
    pub ws_settings: Option<WsSettings>,

    /// HTTPUpgrade settings (`network: "httpupgrade"`).
    #[serde(rename = "httpupgradeSettings")]
    pub httpupgrade_settings: Option<HttpUpgradeSettings>,

    /// XHTTP settings (`network: "xhttp"`).
    ///
    /// `splithttpSettings` is the other accepted spelling of the same
    /// block, so a config works whichever key it uses.
    #[serde(rename = "xhttpSettings", alias = "splithttpSettings")]
    pub xhttp_settings: Option<XhttpSettings>,

    /// Download-connection destination address. Only consumed when this block is
    /// used as `downloadSettings` (`StreamConfig.Address`); the
    /// main outbound address comes from the vnext entry instead.
    #[serde(default)]
    pub address: Option<String>,

    /// Download-connection destination port (see `address`).
    #[serde(default)]
    pub port: Option<u16>,
}

/// Recognized [`StreamSettings::security`] layers.
///
/// [`parse_security`] is the single authority for the vocabulary: the config
/// schema, the outbound constructors and the share-link parser all resolve
/// through it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Security {
    /// No cryptographic layer (plaintext transport).
    None,
    /// Standard TLS 1.3 (`security: "tls"`).
    Tls,
    /// REALITY (`security: "reality"`).
    Reality,
}

impl Security {
    /// The canonical `security` spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Tls => "tls",
            Self::Reality => "reality",
        }
    }
}

/// Parse an xray `security` value (case-insensitive) into a layer.
///
/// Single authority for the vocabulary: `""`/`"none"`, `"tls"` and
/// `"reality"` are accepted, the removed `"xtls"` gets its own migration
/// error, and anything else is rejected rather than degrading to plaintext.
///
/// Callers outside the config schema (share links) use this instead of
/// restating the spellings.
pub fn parse_security(value: &str) -> Result<Security, String> {
    match value.to_ascii_lowercase().as_str() {
        "" | "none" => Ok(Security::None),
        "tls" => Ok(Security::Tls),
        "reality" => Ok(Security::Reality),
        "xtls" => Err("legacy \"xtls\" security was removed; use \"tls\"".into()),
        other => Err(format!(
            "unsupported security {other:?} (expected \"none\", \"tls\", or \"reality\")"
        )),
    }
}

impl StreamSettings {
    pub(crate) fn contains_listener_options(&self) -> bool {
        self.sockopt.is_some() || self.download_has_listener_options()
    }

    fn download_has_listener_options(&self) -> bool {
        self.xhttp_settings
            .as_ref()
            .and_then(|x| x.download_settings.as_deref())
            .is_some_and(Self::contains_listener_options)
    }

    /// The recognized security layer, or a startup error for unknown values.
    ///
    /// Fails closed: an unrecognized `security` must not silently degrade to
    /// plaintext (that turns a typo into an exposed proxy). Unknown values
    /// are rejected, including the removed `xtls`.
    pub fn security_kind(&self) -> Result<Security, String> {
        parse_security(&self.security)
    }

    /// Whether `security` selects REALITY.
    pub fn is_reality(&self) -> bool {
        self.security_kind() == Ok(Security::Reality)
    }

    /// Whether `security` selects TLS.
    pub fn is_tls(&self) -> bool {
        self.security_kind() == Ok(Security::Tls)
    }

    /// Resolve the settings block `network` requires.
    ///
    /// This is the single authority for the `network=X without XSettings`
    /// rule: the error carries the same wording the startup validator
    /// reports, without the owner prefix. Callers with their own error type
    /// map it; they do not restate which block belongs to which network.
    pub(crate) fn network_settings(&self) -> Result<NetworkSettings<'_>, String> {
        let missing = |key: &str| format!("network={} without {key}", self.network.as_str());
        Ok(match self.network {
            Transport::Tcp => NetworkSettings::Tcp,
            Transport::Ws => NetworkSettings::Ws(
                self.ws_settings
                    .as_ref()
                    .ok_or_else(|| missing("wsSettings"))?,
            ),
            Transport::HttpUpgrade => NetworkSettings::HttpUpgrade(
                self.httpupgrade_settings
                    .as_ref()
                    .ok_or_else(|| missing("httpupgradeSettings"))?,
            ),
            Transport::Xhttp => NetworkSettings::Xhttp(
                self.xhttp_settings
                    .as_ref()
                    .ok_or_else(|| missing("xhttpSettings"))?,
            ),
        })
    }

    /// Enforce the transport/security combination rules:
    /// `security = reality` rides `tcp` or `xhttp` (ws/httpupgrade cannot
    /// stack with it), and a non-tcp network without its settings block is a
    /// configuration error.
    pub fn validate_transport(&self, owner: &str) -> Result<(), String> {
        if self.download_has_listener_options() {
            return Err(format!(
                "{owner}: sockopt.v6only is a listener option, not a download setting"
            ));
        }
        let security = self.security_kind().map_err(|e| format!("{owner}: {e}"))?;
        if security == Security::Tls
            && let Some(tls) = &self.tls_settings
        {
            tls.validate(owner)?;
        }
        if security == Security::Reality && !self.network.supports_reality() {
            return Err(format!(
                "{owner}: security=reality requires network=tcp; \
                 REALITY cannot stack with {}",
                self.network.as_str()
            ));
        }
        if let NetworkSettings::Xhttp(settings) = self
            .network_settings()
            .map_err(|e| format!("{owner}: {e}"))?
        {
            settings.validate_download_settings(owner)?;
        }
        Ok(())
    }
}

/// TLS settings (`tlsSettings`).
///
/// The settings drive both directions: an outbound uses the standard TLS
/// client of `xray-tls` (certificate chain verification and host name
/// matching), an inbound uses the standard TLS server (`certificates` with a
/// private key terminates TLS; `alpn` is the server preference list).
///
/// Only the keys below are implemented. Every other key
/// (`fingerprint`, `minVersion` / `maxVersion`,
/// `cipherSuites`, `curvePreferences`, `rejectUnknownSni`,
/// `enableSessionResumption`, `masterKeyLog`, the ECH family) changes the
/// wire or a security decision, so a configuration that sets one is rejected
/// at parse time rather than silently ignored into a connection that looks
/// configured but is not (`deny_unknown_fields`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsSettings {
    /// The name the server certificate is verified against; also the SNI
    /// sent to the server (`serverName`).
    ///
    /// Empty means the dial address. The
    /// literal `frommitm` (case-insensitive) turns the name into a marker
    /// consumed by the freedom outbound's mitm re-encryption.
    #[serde(rename = "serverName", default)]
    pub server_name: String,

    /// The ALPN protocols (`alpn`).
    ///
    /// Empty means `h2` and `http/1.1`, the default for both
    /// directions; a server selects in that order, and selects nothing when
    /// the client offers no ALPN at all. The single
    /// entry `frommitm` is a marker consumed by the freedom outbound's
    /// mitm re-encryption.
    #[serde(default)]
    pub alpn: Vec<String>,

    /// The certificates in PEM (`certificates`).
    ///
    /// A client uses them as additional trust anchors; a server terminates
    /// TLS with the first entry whose usage is `encipherment` (empty means
    /// the default) and that carries a certificate and a private key.
    #[serde(default)]
    pub certificates: Vec<TlsCertificateConfig>,

    /// Trust only the configured certificates, not the built-in root set
    /// (`disableSystemRoot`).
    #[serde(rename = "disableSystemRoot", default)]
    pub disable_system_root: bool,

    /// Skip the certificate verification (`allowInsecure`).
    ///
    /// Removed from the config surface; a configuration that sets it is
    /// rejected.
    #[serde(rename = "allowInsecure", default)]
    pub allow_insecure: bool,

    /// The SHA-256 fingerprints of the accepted peer certificates
    /// (`pinnedPeerCertSha256`).
    ///
    /// Not implemented: a configuration that sets it is rejected rather
    /// than silently ignoring the pin.
    #[serde(rename = "pinnedPeerCertSha256", default)]
    pub pinned_peer_cert_sha256: Option<String>,

    /// Extra names the peer certificate may verify against
    /// (`verifyPeerCertByName`), comma-separated.
    ///
    /// Implemented for the freedom outbound: each name is tried as
    /// the verification hostname, the first valid chain accepts; the
    /// literal `frommitm` expands to the mitm server name and its parent
    /// domains. A server-side (inbound) use is rejected — rs terminates
    /// inbound TLS without client-certificate verification.
    #[serde(rename = "verifyPeerCertByName", default)]
    pub verify_peer_cert_by_name: Option<String>,
}

impl TlsSettings {
    /// Check the settings that this implementation cannot honour.
    pub fn validate(&self, owner: &str) -> Result<(), String> {
        if self.allow_insecure {
            return Err(format!(
                "{owner}: tlsSettings.allowInsecure was removed upstream; \
                 use tlsSettings.pinnedPeerCertSha256 instead"
            ));
        }
        if self
            .pinned_peer_cert_sha256
            .as_ref()
            .is_some_and(|value| !value.trim().is_empty())
        {
            return Err(format!(
                "{owner}: tlsSettings.pinnedPeerCertSha256 is not implemented"
            ));
        }
        Ok(())
    }
}

/// A PEM value.
///
/// The `certificate` and `key` fields of `tlsSettings` accept an
/// array of lines (`[]string`) or one string; both are accepted.
#[derive(Debug, Clone, Default, PartialEq, Eq, schemars::JsonSchema)]
#[schemars(with = "OneOrMany")]
pub struct PemText(String);

impl PemText {
    /// A PEM value (test seam; deserialization builds values from config).
    #[cfg(test)]
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// The PEM text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the value is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Display for PemText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for PemText {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl<'de> Deserialize<'de> for PemText {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        match OneOrMany::deserialize(deserializer)? {
            OneOrMany::One(text) => Ok(PemText(text)),
            OneOrMany::Many(lines) => Ok(PemText(lines.join("\n"))),
        }
    }
}

/// A certificate entry of `tlsSettings.certificates` (`TLSCertConfig`).
///
/// Only the inline spellings are supported: `certificate` / `key` (a PEM
/// string or the array-of-lines form) plus the rs extension
/// `certChain` for intermediates. The file-path spellings
/// (`certificateFile`, `keyFile`) and the knobs this implementation does not
/// perform (`ocspStapling`, `buildChain`, `oneTimeLoading`) are rejected at
/// parse time, because silently ignoring one would turn a configured
/// certificate into "no certificate" or drop the chain from the wire.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsCertificateConfig {
    /// The certificate in PEM (`certificate`).
    #[serde(default)]
    pub certificate: PemText,

    /// The certificate chain in PEM (`certChain`).
    #[serde(rename = "certChain", default)]
    pub cert_chain: PemText,

    /// The private key in PEM (`key`).
    #[serde(default)]
    pub key: PemText,

    /// The usage of the certificate (`usage`): `encipherment`,
    /// `authority_issue` or `verify`.
    #[serde(default)]
    pub usage: String,
}

/// WebSocket transport settings (`wsSettings`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WsSettings {
    /// Host header value; empty falls back to the dial address.
    #[serde(default)]
    pub host: String,
    /// Request path; a `?ed=N` query sets the early-data allowance and is
    /// stripped from the wire path.
    #[serde(default)]
    pub path: String,
    /// Extra handshake headers. A `host` entry is rejected.
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Client heartbeat period in seconds (`heartbeatPeriod`). Parsed for
    /// configuration compatibility; not yet driven by the client loop.
    #[serde(rename = "heartbeatPeriod", default)]
    pub heartbeat_period: Option<u64>,
}

/// HTTPUpgrade transport settings (`httpupgradeSettings`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct HttpUpgradeSettings {
    /// Host header value; empty falls back to the dial address.
    #[serde(default)]
    pub host: String,
    /// Request path (`?ed=` parsed but unused on this transport).
    #[serde(default)]
    pub path: String,
    /// Extra request headers. A `host` entry is a config error.
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

/// `xhttpSettings` range value: `"100-1000"`, a single number, or `""`
/// (parsed as 0), mirroring `Int32Range`/`ParseRangeString`
/// including negative bounds (`"-114-514"`, `"-1919--810"`). The raw order
/// is kept; consumers normalize non-positive upper bounds to defaults.
///
/// The derived `Default` matches the zero value; the normalized_*
/// accessors fall back to per-key defaults when `to <= 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, schemars::JsonSchema)]
#[schemars(schema_with = "super::schema::xhttp_range")]
pub struct XhttpRange {
    /// Range lower bound.
    pub from: i64,
    /// Range upper bound.
    pub to: i64,
}

impl Serialize for XhttpRange {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.from == self.to {
            serializer.serialize_i64(self.from)
        } else {
            serializer.serialize_str(&format!("{}-{}", self.from, self.to))
        }
    }
}

impl<'de> Deserialize<'de> for XhttpRange {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = XhttpRange;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a range string (\"100-1000\") or a single number")
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<XhttpRange, E> {
                Ok(XhttpRange {
                    from: value,
                    to: value,
                })
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<XhttpRange, E> {
                let value = i64::try_from(value)
                    .map_err(|_| E::custom(format!("range {value} exceeds i64")))?;
                Ok(XhttpRange {
                    from: value,
                    to: value,
                })
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<XhttpRange, E> {
                parse_range_string(value)
                    .map(|(from, to)| XhttpRange { from, to })
                    .ok_or_else(|| E::custom(format!("invalid xhttp range {value:?}")))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// Range string parsing: full-string number,
/// empty string as 0, or a `from-to` pair with negative-bound handling.
pub(crate) fn parse_range_string(value: &str) -> Option<(i64, i64)> {
    if let Ok(v) = value.parse::<i64>() {
        return Some((v, v));
    }
    if value.is_empty() {
        return Some((0, 0));
    }
    let pair: Vec<&str> = if value.starts_with('-') {
        // Process sth like "-114-514" "-1919--810": split the full string at
        // the second dash; the empty first part gives the left bound its sign
        // (parts[0] + "-" + parts[1]).
        let parts: Vec<&str> = value.splitn(3, '-').collect();
        if parts.len() < 3 {
            return None;
        }
        vec![&value[..parts[0].len() + 1 + parts[1].len()], parts[2]]
    } else {
        value.splitn(2, '-').collect()
    };
    if pair.len() == 2
        && let (Ok(from), Ok(to)) = (pair[0].parse::<i64>(), pair[1].parse::<i64>())
    {
        return Some((from, to));
    }
    None
}

/// XHTTP transport settings (`xhttpSettings`, the subset rs
/// implements; deferred keys are listed in docs/design/xhttp-transport.md).
///
/// Unknown keys are rejected at parse time. Every deferred key
/// changes the wire format, so a config that sets one must fail at
/// startup rather than be silently ignored into a connection that behaves
/// like the default: the server answers 400 (padding / placement mismatch)
/// or drops the payload, and neither is distinguishable from a broken link.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct XhttpSettings {
    /// Request Host/authority (client); server-side host allowlist. Empty
    /// disables the server check, like an empty config.
    #[serde(default)]
    pub host: String,
    /// Request path, may carry a `?query` part.
    #[serde(default)]
    pub path: String,
    /// `""`/`auto`/`packet-up`/`stream-up`/`stream-one`.
    #[serde(default)]
    pub mode: String,
    /// Extra request headers (client side).
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// `xPaddingBytes` (inclusive range).
    #[serde(rename = "xPaddingBytes", default)]
    pub x_padding_bytes: XhttpRange,
    /// `noGRPCHeader`.
    #[serde(rename = "noGRPCHeader", default)]
    pub no_grpc_header: bool,
    /// `noSSEHeader`.
    #[serde(rename = "noSSEHeader", default)]
    pub no_sse_header: bool,
    /// `scMaxEachPostBytes` (inclusive range).
    #[serde(rename = "scMaxEachPostBytes", default)]
    pub sc_max_each_post_bytes: XhttpRange,
    /// `scMinPostsIntervalMs` (inclusive range).
    #[serde(rename = "scMinPostsIntervalMs", default)]
    pub sc_min_posts_interval_ms: XhttpRange,
    /// `scMaxBufferedPosts` (upload queue bound); 0 falls back to 30
    /// (`GetNormalizedScMaxBufferedPosts`).
    #[serde(rename = "scMaxBufferedPosts", default)]
    pub sc_max_buffered_posts: i64,
    /// `scStreamUpServerSecs` (inclusive range; server heartbeat).
    #[serde(rename = "scStreamUpServerSecs", default)]
    pub sc_stream_up_server_secs: XhttpRange,
    /// Separate download connection (`downloadSettings`): a full nested
    /// streamSettings consumed by the client only — the download GET dials
    /// its own address/security and uses its own host/path.
    /// `None` rides the uplink connection. Mutual exclusions: `stream-one`
    /// rejects it at config time, and `auto` resolves to stream-up when it
    /// is present.
    #[serde(rename = "downloadSettings", default)]
    pub download_settings: Option<Box<StreamSettings>>,
}

impl XhttpSettings {
    /// Client-side transport config (`splithttp.Config`).
    pub fn to_client_config(&self) -> Result<XHttpConfig, String> {
        let mode = XHttpMode::parse(&self.mode)?;
        // Sort for determinism.
        let mut headers: Vec<(String, String)> = self
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        headers.sort();
        // A negative scMaxBufferedPosts only breaks the queue it feeds;
        // rs maps every non-positive value to the default.
        let buffered = if self.sc_max_buffered_posts <= 0 {
            30
        } else {
            self.sc_max_buffered_posts as usize
        };
        Ok(XHttpConfig {
            host: self.host.clone(),
            path: self.path.clone(),
            mode,
            headers,
            x_padding_bytes: range(self.x_padding_bytes),
            no_grpc_header: self.no_grpc_header,
            no_sse_header: self.no_sse_header,
            sc_max_each_post_bytes: range(self.sc_max_each_post_bytes),
            sc_min_posts_interval_ms: range(self.sc_min_posts_interval_ms),
            sc_max_buffered_posts: buffered,
            sc_stream_up_server_secs: range(self.sc_stream_up_server_secs),
        })
    }

    /// Validate the client-only `downloadSettings` block (runs at startup
    /// through [`StreamSettings::validate_transport`]). The download
    /// destination is required (rs errors loudly when absent instead of
    /// dereferencing it), `stream-one` with a download connection is
    /// rejected, and the download
    /// streamSettings must carry its own xhttpSettings.
    pub fn validate_download_settings(&self, owner: &str) -> Result<(), String> {
        let Some(dl) = &self.download_settings else {
            return Ok(());
        };
        if self.mode == "stream-one" {
            return Err(format!(
                "{owner}: Can not use \"downloadSettings\" in \"stream-one\" mode."
            ));
        }
        if dl.address.is_none() || dl.port.is_none() {
            return Err(format!(
                "{owner}: downloadSettings requires address and port (the download connection dials them)"
            ));
        }
        if dl.network != Transport::Xhttp {
            return Err(format!(
                "{owner}: downloadSettings only supports network=xhttp, got {:?}",
                dl.network.as_str()
            ));
        }
        let Some(dl_xhttp) = dl
            .network_settings()
            .map_err(|e| format!("{owner}: downloadSettings: {e}"))?
            .xhttp()
        else {
            // `dl.network == Transport::Xhttp` was checked above.
            return Ok(());
        };
        dl_xhttp
            .to_client_config()
            .map(|_| ())
            .map_err(|e| format!("{owner}: downloadSettings: invalid xhttpSettings: {e}"))?;
        // `security` is validated for every nested download block too: an
        // unknown value must not slip through to connection time (the
        // top-level `validate_transport` applies the same fail-closed rule).
        let dl_owner = format!("{owner}: downloadSettings");
        let dl_security = dl.security_kind().map_err(|e| format!("{dl_owner}: {e}"))?;
        // `security: tls` gives the nested block real semantics, so the keys
        // this implementation cannot honour must not slip through unvalidated
        // (the top-level `security: tls` path validates the same way).
        if dl_security == Security::Tls
            && let Some(tls) = &dl.tls_settings
        {
            tls.validate(&dl_owner)?;
        }
        Ok(())
    }

    /// Server-side hub config: transport settings plus the host allowlist
    /// (`None` when `host` is empty, like an empty config).
    pub fn to_server_config(&self) -> Result<XHttpServerConfig, String> {
        let cfg = self.to_client_config()?;
        let host = if self.host.is_empty() {
            None
        } else {
            Some(self.host.clone())
        };
        Ok(XHttpServerConfig { cfg, host })
    }
}

/// Raw (unnormalized) inclusive range carried into [`XHttpConfig`].
fn range(value: XhttpRange) -> (i64, i64) {
    (value.from, value.to)
}

fn default_security() -> String {
    "none".to_string()
}

/// REALITY settings.
///
/// `Debug` is manual: `private_key` and `mldsa65_seed` are long-term
/// secrets and must never reach a log line through `{:?}`.
#[derive(Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(transform = super::schema::reality_alias)]
pub struct RealitySettings {
    /// Show option (for debugging; accepted, not implemented).
    #[serde(default)]
    pub show: bool,

    /// Destination server (server-side).
    ///
    /// Accepts the legacy `target` alias so configs written for either
    /// spelling load.
    #[serde(alias = "target")]
    pub dest: Option<String>,

    /// Server names for SNI.
    #[serde(rename = "serverNames")]
    pub server_names: Option<Vec<String>>,

    /// Private key (server-side, base64).
    #[serde(rename = "privateKey")]
    #[schemars(with = "Option<String>")]
    pub private_key: Option<SecretString>,

    /// Public key (client-side, base64).
    #[serde(rename = "publicKey")]
    pub public_key: Option<String>,

    /// Nonempty client-side public key overriding `publicKey`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,

    /// Short IDs (hex strings).
    #[serde(rename = "shortIds")]
    pub short_ids: Option<Vec<String>>,

    /// Short ID for client.
    #[serde(rename = "shortId")]
    pub short_id: Option<String>,

    /// Server name for client.
    #[serde(rename = "serverName")]
    pub server_name: Option<String>,

    /// Fingerprint.
    pub fingerprint: Option<String>,

    /// SpiderX path (accepted, not implemented; this implementation does
    /// not simulate browser traffic on fallback).
    #[serde(rename = "spiderX")]
    pub spider_x: Option<String>,

    /// Minimum allowed client version, `minClientVer` (server-side).
    ///
    /// Clients reporting a lower version in the session_id plaintext fail
    /// authentication and are served by the fallback target. Absent or empty
    /// disables the lower bound.
    #[serde(rename = "minClientVer")]
    pub min_client_ver: Option<String>,

    /// Maximum allowed client version, `maxClientVer` (server-side).
    ///
    /// Clients reporting a higher version fail authentication and are served
    /// by the fallback target. Absent or empty disables the upper bound.
    #[serde(rename = "maxClientVer")]
    pub max_client_ver: Option<String>,

    /// Maximum client clock difference for session_id timestamp validation
    /// (`maxTimeDiff`, in milliseconds; `0` disables the check).
    /// Absent also disables the check: the field passes through
    /// with no non-zero default.
    #[serde(rename = "maxTimeDiff", default)]
    pub max_time_diff: Option<u64>,

    /// Post-quantum X25519MLKEM768 key exchange (client-side).
    #[serde(rename = "postQuantum", default)]
    pub post_quantum: Option<bool>,

    /// ML-DSA-65 seed (server-side, base64url, 32 bytes decoded; xray
    /// `mldsa65Seed`). When set, the temporary certificate carries the
    /// post-quantum signature extension.
    #[serde(rename = "mldsa65Seed")]
    #[schemars(with = "Option<String>")]
    pub mldsa65_seed: Option<SecretString>,

    /// ML-DSA-65 verification key (client-side, base64url, 1952 bytes
    /// decoded; xray `mldsa65Verify`). When set, the server certificate must
    /// carry a valid post-quantum signature extension.
    #[serde(rename = "mldsa65Verify")]
    pub mldsa65_verify: Option<String>,

    /// Explicit TLS 1.3 record cipher preference (XUN extension,
    /// server-side). Values: "aes128gcm", "chacha20poly1305".
    /// Absent picks by CPU capability; the suite is still constrained to
    /// what the client offers. "aes256gcm" is rejected: its suite requires a
    /// SHA-384 key schedule this stack does not implement.
    #[serde(rename = "cipherPreference", default)]
    pub cipher_preference: Option<String>,

    /// Strict target handshake emulation for supported target record layouts.
    #[serde(rename = "strictTargetHandshake", default)]
    pub strict_target_handshake: bool,

    /// Upload rate limit for unauthenticated fallback traffic
    /// (`limitFallbackUpload`).
    #[serde(rename = "limitFallbackUpload", default)]
    pub limit_fallback_upload: Option<FallbackLimit>,

    /// Download rate limit for unauthenticated fallback traffic
    /// (`limitFallbackDownload`).
    #[serde(rename = "limitFallbackDownload", default)]
    pub limit_fallback_download: Option<FallbackLimit>,
}

impl WsSettings {
    /// Outbound dialer mapping (xray ws `Build`): a deprecated `host` header
    /// entry is adopted as the Host with a warning, `?ed=N` moves from the
    /// path into `max_early_data`, remaining headers pass through, and the
    /// heartbeat period carries over.
    pub fn to_client_config(&self) -> WebSocketConfig {
        let mut host = self.host.clone();
        for (name, value) in &self.headers {
            if name.eq_ignore_ascii_case("host") {
                tracing::warn!(
                    "wsSettings.headers contains \"host\" (deprecated); \
                     using it as the Host header"
                );
                host = value.clone();
            }
        }
        let (path, max_early_data) = xray_transport::websocket::parse_ed_query(&self.path);
        WebSocketConfig {
            path,
            host,
            headers: self
                .headers
                .iter()
                .filter(|(name, _)| !name.eq_ignore_ascii_case("host"))
                .map(|(n, v)| (n.clone(), v.clone()))
                .collect(),
            max_early_data,
            heartbeat_period: self.heartbeat_period.map(std::time::Duration::from_secs),
        }
    }

    /// Inbound acceptor mapping: the acceptor needs only the path (`?ed=`
    /// early data is decoded by the acceptor itself) and no headers; a
    /// configured `host` becomes the expected Host to validate.
    ///
    /// `heartbeatPeriod` is a dialer keepalive and stays unset on this side.
    pub fn to_server_acceptor(&self) -> (WebSocketConfig, Option<String>) {
        let config = WebSocketConfig {
            path: self.path.clone(),
            host: String::new(),
            headers: Vec::new(),
            max_early_data: 0,
            heartbeat_period: None,
        };
        let expected_host = (!self.host.is_empty()).then(|| self.host.clone());
        (config, expected_host)
    }
}

impl HttpUpgradeSettings {
    /// Outbound dialer mapping (xray httpupgrade `Build`). A `host` header
    /// entry is a config error there, so mapping fails instead of silently
    /// adopting it.
    pub fn to_client_config(&self) -> Result<HttpUpgradeConfig, String> {
        // xray httpupgrade Build: a `host` header entry is an error.
        if self.headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
            return Err("httpupgradeSettings.headers can't contain \"host\"".to_string());
        }
        Ok(HttpUpgradeConfig {
            path: self.path.clone(),
            host: self.host.clone(),
            headers: self
                .headers
                .iter()
                .map(|(n, v)| (n.clone(), v.clone()))
                .collect(),
        })
    }

    /// Inbound acceptor mapping; a configured `host` becomes the expected
    /// Host to validate.
    pub fn to_server_acceptor(&self) -> (HttpUpgradeConfig, Option<String>) {
        let config = HttpUpgradeConfig {
            path: self.path.clone(),
            host: String::new(),
            headers: Vec::new(),
        };
        let expected_host = (!self.host.is_empty()).then(|| self.host.clone());
        (config, expected_host)
    }
}

impl std::fmt::Debug for RealitySettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealitySettings")
            .field("show", &self.show)
            .field("dest", &self.dest)
            .field("server_names", &self.server_names)
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "[redacted]"),
            )
            .field("public_key", &self.public_key)
            .field("short_ids", &self.short_ids)
            .field("short_id", &self.short_id)
            .field("server_name", &self.server_name)
            .field("fingerprint", &self.fingerprint)
            .field("spider_x", &self.spider_x)
            .field("min_client_ver", &self.min_client_ver)
            .field("max_client_ver", &self.max_client_ver)
            .field("max_time_diff", &self.max_time_diff)
            .field("post_quantum", &self.post_quantum)
            .field(
                "mldsa65_seed",
                &self.mldsa65_seed.as_ref().map(|_| "[redacted]"),
            )
            .field("mldsa65_verify", &self.mldsa65_verify)
            .field("cipher_preference", &self.cipher_preference)
            .field("strict_target_handshake", &self.strict_target_handshake)
            .field("limit_fallback_upload", &self.limit_fallback_upload)
            .field("limit_fallback_download", &self.limit_fallback_download)
            .finish()
    }
}

impl RealitySettings {
    /// Map the server-side schema onto the internal [`RealityConfig`].
    ///
    /// The error is a plain message; startup code adds the inbound tag.
    pub fn to_internal(&self) -> Result<RealityConfig, String> {
        let private_key = self
            .private_key
            .as_ref()
            .ok_or_else(|| "missing privateKey".to_string())?;
        Ok(RealityConfig {
            server_names: self.server_names.clone().unwrap_or_default(),
            private_key: private_key.clone(),
            short_ids: self.short_ids.clone().unwrap_or_default(),
            dest: self
                .dest
                .clone()
                .unwrap_or_else(|| xray_reality::DEFAULT_REALITY_DEST.to_string()),
            strict_target_handshake: self.strict_target_handshake,
            max_time_diff: std::time::Duration::from_millis(self.max_time_diff.unwrap_or_default()),
            spider_x: false,
            max_client_ver: self.max_client_ver.clone(),
            min_client_ver: self.min_client_ver.clone(),
            mldsa65_seed: self.mldsa65_seed.clone(),
            cipher_preference: self.cipher_preference.clone(),

            limit_fallback_upload: self.limit_fallback_upload.unwrap_or_default(),
            limit_fallback_download: self.limit_fallback_download.unwrap_or_default(),
        })
    }
}

/// TCP settings.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TcpSettings {
    /// HTTP header settings.
    pub header: Option<TcpHeader>,
}

/// TCP header settings.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TcpHeader {
    /// Header type: none, http.
    #[serde(rename = "type", default)]
    pub header_type: String,
}

#[cfg(test)]
mod reality_tests {
    use super::RealitySettings;
    use std::time::Duration;

    #[test]
    fn reality_clock_window_preserves_milliseconds() {
        for millis in [None, Some(0), Some(1), Some(1001)] {
            let settings: RealitySettings = serde_json::from_value(serde_json::json!({
                "privateKey": "fixture", "maxTimeDiff": millis,
            }))
            .unwrap();
            assert_eq!(
                settings.to_internal().unwrap().max_time_diff,
                Duration::from_millis(millis.unwrap_or_default())
            );
        }
    }
}
