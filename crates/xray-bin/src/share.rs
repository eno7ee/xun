//! The VLESS share-link (`vless://`) format, in both directions.
//!
//! Parameter names follow the share-link standard proposal in XTLS/Xray-core
//! discussion #716 ("VMessAEAD / VLESS 分享链接标准提案"). Names are
//! case-sensitive; the REALITY post-quantum verification key rides `pqv`.
//!
//! Scope is VLESS plus the transport/security combinations XUN implements
//! (`tcp`/`ws`/`httpupgrade`/`xhttp` × `none`/`tls`/`reality`). Everything
//! else — another transport, another protocol, an unimplemented parameter —
//! is rejected with the offending feature named. A link that imports
//! "successfully" while silently dropping a security parameter is worse than
//! a clear failure: the user would believe the connection is protected when
//! it is not.

use anyhow::{Context, Result, anyhow, bail};
use serde_json::json;
use xray_proxy::config::{
    Config, HttpUpgradeSettings, InboundConfig, LogConfig, OutboundConfig, OutboundProtocol,
    RealitySettings, Security, StreamSettings, TlsSettings, Transport, WsSettings, XhttpSettings,
    parse_security,
};

/// Share-link query parameter names (XTLS/Xray-core discussion #716).
///
/// Kept as constants so the exporter and the parser cannot drift apart.
pub mod param {
    /// Transport kind (`network`).
    pub const TYPE: &str = "type";
    /// Security layer (`none`, `tls`, `reality`).
    pub const SECURITY: &str = "security";
    /// VLESS inner encryption.
    pub const ENCRYPTION: &str = "encryption";
    /// VLESS flow control (e.g. `xtls-rprx-vision`).
    pub const FLOW: &str = "flow";
    /// TLS/REALITY SNI (`serverName`).
    pub const SNI: &str = "sni";
    /// uTLS ClientHello fingerprint.
    pub const FP: &str = "fp";
    /// TLS ALPN list, comma-separated.
    pub const ALPN: &str = "alpn";
    /// REALITY public key (`publicKey`).
    pub const PBK: &str = "pbk";
    /// REALITY short id (`shortId`).
    pub const SID: &str = "sid";
    /// REALITY spider path (`spiderX`).
    pub const SPX: &str = "spx";
    /// REALITY ML-DSA-65 verification key (`mldsa65Verify`).
    pub const PQV: &str = "pqv";
    /// Transport request path (ws, httpupgrade, xhttp).
    pub const PATH: &str = "path";
    /// Transport Host header (ws, httpupgrade, xhttp).
    pub const HOST: &str = "host";
    /// XHTTP mode.
    pub const MODE: &str = "mode";
    /// TCP header type; only the default `none` is implemented.
    pub const HEADER_TYPE: &str = "headerType";
}

/// Resolve a link's `type` value to a transport.
///
/// A link has no `network` key, so an absent or empty `type` means the default
/// `tcp`; the config side expresses the same default by omitting the key. Every
/// non-empty value goes through [`Transport::parse`], which owns the vocabulary.
fn parse_type(value: &str) -> Result<Transport> {
    if value.is_empty() {
        Ok(Transport::Tcp)
    } else {
        Transport::parse(value).map_err(anyhow::Error::msg)
    }
}

/// A parsed `vless://` share link.
///
/// The fields mirror the URI parameters rather than the config schema, so one
/// value can be re-serialized ([`VlessLink::to_uri`]) or expanded into a
/// client configuration ([`VlessLink::to_client_config`]) without losing
/// information.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VlessLink {
    /// VLESS user id (UUID or a 1–30 byte custom id).
    pub id: String,
    /// Server address (domain, IPv4, or IPv6 without brackets).
    pub address: String,
    /// Server port.
    pub port: u16,
    /// Descriptive text (`#fragment`), the client-visible name.
    pub remark: String,
    /// Transport.
    pub network: Transport,
    /// Security layer.
    pub security: Security,
    /// VLESS inner encryption (`none` in every deployment XUN supports).
    pub encryption: String,
    /// VLESS flow control; empty for none.
    pub flow: String,
    /// TLS/REALITY SNI.
    pub server_name: Option<String>,
    /// uTLS fingerprint.
    pub fingerprint: Option<String>,
    /// TLS ALPN list.
    pub alpn: Vec<String>,
    /// REALITY public key.
    pub public_key: Option<String>,
    /// REALITY short id.
    pub short_id: Option<String>,
    /// REALITY spider path.
    pub spider_x: Option<String>,
    /// REALITY ML-DSA-65 verification key (`pqv`).
    pub mldsa65_verify: Option<String>,
    /// Transport request path.
    pub path: Option<String>,
    /// Transport Host header.
    pub host: Option<String>,
    /// XHTTP mode.
    pub mode: Option<String>,
}

impl VlessLink {
    /// Parse a `vless://` share link.
    ///
    /// Rejects rather than ignores anything XUN cannot honour: an
    /// unsupported transport, an unimplemented parameter, or a duplicate
    /// parameter (the standard forbids repeats).
    pub fn parse(link: &str) -> Result<Self> {
        let link = link.trim();
        let Some(rest) = link
            .strip_prefix("vless://")
            .or_else(|| link.strip_prefix("VLESS://"))
        else {
            bail!("not a vless:// share link");
        };

        // `#fragment` is the remark; it may contain `?` and `&`, so split it
        // first.
        let (rest, remark) = match rest.split_once('#') {
            Some((r, fragment)) => (r, percent_decode(fragment).context("invalid remark")?),
            None => (rest, String::new()),
        };

        // Then the query string; it may not contain `#` (already consumed).
        let (authority, query) = match rest.split_once('?') {
            Some((r, q)) => (r, q),
            None => (rest, ""),
        };

        // `id@host:port`. The id is a UUID in practice; use the last `@` so a
        // future userinfo form with an `@` inside still splits correctly.
        let Some((id, host_port)) = authority.rsplit_once('@') else {
            bail!("missing user id (expected vless://<id>@<host>:<port>)");
        };
        let id = percent_decode(id).context("invalid user id")?;
        if id.is_empty() {
            bail!("empty user id (expected vless://<id>@<host>:<port>)");
        }
        let (address, port) = split_host_port(host_port)?;

        let params = parse_query(query)?;

        let mut link = Self {
            id,
            address,
            port,
            remark,
            network: Transport::Tcp,
            security: Security::None,
            encryption: String::new(),
            flow: String::new(),
            server_name: None,
            fingerprint: None,
            alpn: Vec::new(),
            public_key: None,
            short_id: None,
            spider_x: None,
            mldsa65_verify: None,
            path: None,
            host: None,
            mode: None,
        };

        for (key, value) in params {
            match key.as_str() {
                param::TYPE => link.network = parse_type(&value)?,
                param::SECURITY => {
                    link.security = parse_security(&value).map_err(anyhow::Error::msg)?;
                }
                param::ENCRYPTION => link.encryption = value,
                param::FLOW => link.flow = value,
                param::SNI => link.server_name = non_empty(value),
                param::FP => link.fingerprint = non_empty(value),
                param::ALPN => {
                    link.alpn = value
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                }
                param::PBK => link.public_key = non_empty(value),
                param::SID => {
                    // Hex text of at most 8 bytes (the server compares
                    // zero-padded values, so an over-long id would silently
                    // match the all-zero one).
                    if let Some(id) = non_empty(value) {
                        xray_reality::config::parse_short_id(&id).map_err(anyhow::Error::msg)?;
                        link.short_id = Some(id);
                    }
                }
                param::SPX => link.spider_x = non_empty(value),
                param::PQV => link.mldsa65_verify = non_empty(value),
                param::PATH => link.path = non_empty(value),
                param::HOST => link.host = non_empty(value),
                param::MODE => link.mode = non_empty(value),
                param::HEADER_TYPE => {
                    // The default `none` needs no representation; anything
                    // else is TLS-in-TLS-shaped camouflage this build does not
                    // implement. Failing here beats importing a link whose
                    // transport silently differs from the server's.
                    if !value.is_empty() && value != "none" {
                        bail!(
                            "parameter {:?} = {value:?} is not supported \
                             (only the default \"none\" is implemented)",
                            param::HEADER_TYPE
                        );
                    }
                }
                other => bail!("unsupported share-link parameter {other:?}"),
            }
        }

        link.validate()?;
        Ok(link)
    }

    /// Check the invariants that make the link usable.
    pub fn validate(&self) -> Result<()> {
        if self.address.is_empty() {
            bail!("empty server address");
        }
        if self.port == 0 {
            bail!("invalid port 0 (expected 1-65535)");
        }
        match self.security {
            Security::Reality => {
                if self.public_key.is_none() {
                    bail!(
                        "security=reality requires a REALITY public key ({})",
                        param::PBK
                    );
                }
                if self.server_name.is_none() {
                    bail!("security=reality requires an SNI ({})", param::SNI);
                }
                if self.fingerprint.is_none() {
                    bail!(
                        "security=reality requires a client fingerprint ({})",
                        param::FP
                    );
                }
                if let Some(verify) = &self.mldsa65_verify {
                    xray_reality::config::validate_mldsa65_verify(verify)
                        .map_err(|e| anyhow!(e))?;
                }
                // REALITY cannot stack with ws or httpupgrade; say so here
                // instead of failing at compile time.
                if !self.network.supports_reality() {
                    bail!(
                        "security=reality cannot stack with network={} (use tcp or xhttp)",
                        self.network.as_str()
                    );
                }
            }
            Security::Tls | Security::None => {}
        }
        Ok(())
    }

    /// Serialize back to a `vless://` URI.
    ///
    /// Parameter order is fixed (the standard treats it as insignificant) and
    /// every populated field is emitted, so re-parsing a re-serialized link
    /// reproduces the same link.
    pub fn to_uri(&self) -> String {
        let mut out = String::from("vless://");
        out.push_str(&percent_encode(&self.id));
        out.push('@');
        out.push_str(&format_address(&self.address));
        out.push(':');
        out.push_str(&self.port.to_string());

        let mut params: Vec<(&str, String)> =
            vec![(param::TYPE, self.network.as_str().to_string())];
        if self.security != Security::None {
            params.push((param::SECURITY, self.security.as_str().to_string()));
        }
        if !self.encryption.is_empty() {
            params.push((param::ENCRYPTION, self.encryption.clone()));
        }
        if !self.flow.is_empty() {
            params.push((param::FLOW, self.flow.clone()));
        }
        if let Some(v) = &self.server_name {
            params.push((param::SNI, v.clone()));
        }
        if let Some(v) = &self.fingerprint {
            params.push((param::FP, v.clone()));
        }
        if !self.alpn.is_empty() {
            params.push((param::ALPN, self.alpn.join(",")));
        }
        if let Some(v) = &self.public_key {
            params.push((param::PBK, v.clone()));
        }
        if let Some(v) = &self.short_id {
            params.push((param::SID, v.clone()));
        }
        if let Some(v) = &self.spider_x {
            params.push((param::SPX, v.clone()));
        }
        if let Some(v) = &self.mldsa65_verify {
            params.push((param::PQV, v.clone()));
        }
        if let Some(v) = &self.path {
            params.push((param::PATH, v.clone()));
        }
        if let Some(v) = &self.host {
            params.push((param::HOST, v.clone()));
        }
        if let Some(v) = &self.mode {
            params.push((param::MODE, v.clone()));
        }

        if !params.is_empty() {
            out.push('?');
            let encoded: Vec<String> = params
                .iter()
                .map(|(key, value)| format!("{key}={}", percent_encode(value)))
                .collect();
            out.push_str(&encoded.join("&"));
        }
        if !self.remark.is_empty() {
            out.push('#');
            out.push_str(&percent_encode(&self.remark));
        }
        out
    }

    /// Expand into a runnable XUN client configuration: a local SOCKS
    /// inbound in front of a single VLESS outbound, plus `direct`.
    ///
    /// Run [`Config::compile`] afterwards to validate with the same authority
    /// startup and `validate` use.
    pub fn to_client_config(&self, socks_port: u16) -> Result<Config> {
        self.validate()?;

        Ok(Config {
            log: LogConfig {
                loglevel: "warning".to_string(),
            },
            inbounds: vec![InboundConfig {
                listen: "127.0.0.1".to_string(),
                port: socks_port,
                protocol: "socks".to_string(),
                settings: json!({ "udp": true }),
                stream_settings: None,
                sniffing: None,
                tag: "socks-in".to_string(),
            }],
            outbounds: vec![
                OutboundConfig {
                    protocol: OutboundProtocol::Vless.as_str().to_string(),
                    settings: json!({
                        "vnext": [{
                            "address": self.address,
                            "port": self.port,
                            "users": [{
                                "id": self.id,
                                "encryption": self.encryption,
                                "flow": self.flow,
                            }]
                        }]
                    }),
                    stream_settings: Some(self.stream_settings()?),
                    mux: None,
                    tag: self.outbound_tag(),
                },
                OutboundConfig {
                    protocol: OutboundProtocol::Freedom.as_str().to_string(),
                    settings: json!({}),
                    stream_settings: None,
                    mux: None,
                    tag: "direct".to_string(),
                },
            ],
            ..Default::default()
        })
    }

    /// Outbound tag: the link's remark when it is usable as a tag, otherwise a
    /// tag derived from the protocol and security layer.
    fn outbound_tag(&self) -> String {
        let remark = self.remark.trim();
        // `direct` and `block` are reserved by the generated config.
        if remark.is_empty()
            || remark.eq_ignore_ascii_case("direct")
            || remark.eq_ignore_ascii_case("block")
        {
            format!("vless-{}-out", self.security.as_str())
        } else {
            remark.to_string()
        }
    }

    fn stream_settings(&self) -> Result<StreamSettings> {
        let mut stream = StreamSettings {
            sockopt: None,
            network: self.network,
            security: self.security.as_str().to_string(),
            reality_settings: None,
            tls_settings: None,
            tcp_settings: None,
            ws_settings: None,
            httpupgrade_settings: None,
            xhttp_settings: None,
            address: None,
            port: None,
        };

        match self.network {
            Transport::Tcp => {}
            Transport::Ws => {
                stream.ws_settings = Some(WsSettings {
                    host: self.host.clone().unwrap_or_default(),
                    path: self.path.clone().unwrap_or_default(),
                    ..Default::default()
                });
            }
            Transport::HttpUpgrade => {
                stream.httpupgrade_settings = Some(HttpUpgradeSettings {
                    host: self.host.clone().unwrap_or_default(),
                    path: self.path.clone().unwrap_or_default(),
                    ..Default::default()
                });
            }
            Transport::Xhttp => {
                stream.xhttp_settings = Some(XhttpSettings {
                    host: self.host.clone().unwrap_or_default(),
                    path: self.path.clone().unwrap_or_default(),
                    mode: self.mode.clone().unwrap_or_else(|| "auto".to_string()),
                    ..Default::default()
                });
            }
        }

        match self.security {
            Security::None => {}
            Security::Tls => {
                stream.tls_settings = Some(TlsSettings {
                    server_name: self.server_name.clone().unwrap_or_default(),
                    alpn: self.alpn.clone(),
                    ..Default::default()
                });
            }
            Security::Reality => {
                stream.reality_settings = Some(RealitySettings {
                    show: false,
                    dest: None,
                    server_names: None,
                    private_key: None,
                    password: None,
                    public_key: self.public_key.clone(),
                    short_ids: None,
                    short_id: self.short_id.clone(),
                    server_name: self.server_name.clone(),
                    fingerprint: self.fingerprint.clone(),
                    spider_x: self.spider_x.clone(),
                    min_client_ver: None,
                    max_client_ver: None,
                    max_time_diff: None,
                    post_quantum: None,
                    mldsa65_seed: None,
                    mldsa65_verify: self.mldsa65_verify.clone(),
                    cipher_preference: None,
                    strict_target_handshake: false,
                    limit_fallback_upload: None,
                    limit_fallback_download: None,
                });
            }
        }

        Ok(stream)
    }
}

/// `Some(value)` unless the value is empty (an empty parameter means absent).
fn non_empty(value: String) -> Option<String> {
    if value.is_empty() { None } else { Some(value) }
}

/// Split `host:port`, `[IPv6]:port` or `[IPv6]`. The port is required: the
/// standard marks it mandatory and every generator emits it.
fn split_host_port(value: &str) -> Result<(String, u16)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("unterminated IPv6 brackets in {value:?}"))?;
        let port = match after.strip_prefix(':') {
            Some(port) => parse_port(port)?,
            None => bail!("missing port (expected [<ipv6>]:<port>)"),
        };
        return Ok((host.to_string(), port));
    }
    match value.rsplit_once(':') {
        Some((host, port)) => {
            if host.is_empty() {
                bail!("empty server address");
            }
            Ok((host.to_string(), parse_port(port)?))
        }
        None => bail!("missing port (expected <host>:<port>)"),
    }
}

fn parse_port(value: &str) -> Result<u16> {
    let port: u16 = value
        .parse()
        .map_err(|_| anyhow!("invalid port {value:?} (expected 1-65535)"))?;
    if port == 0 {
        bail!("invalid port 0 (expected 1-65535)");
    }
    Ok(port)
}

/// Wrap a bare IPv6 literal in brackets for the authority section.
fn format_address(address: &str) -> String {
    if address.contains(':') && !address.starts_with('[') {
        format!("[{address}]")
    } else {
        address.to_string()
    }
}

/// Parse the query string into ordered key/value pairs, rejecting duplicates.
fn parse_query(query: &str) -> Result<Vec<(String, String)>> {
    let mut params: Vec<(String, String)> = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| anyhow!("malformed parameter {pair:?} (expected key=value)"))?;
        let key = percent_decode(key).context("invalid parameter name")?;
        if params.iter().any(|(seen, _)| *seen == key) {
            // The standard proposal forbids duplicate fields: a field may not repeat.
            bail!("duplicate share-link parameter {key:?}");
        }
        let value = percent_decode(value)
            .with_context(|| format!("invalid value for parameter {key:?}"))?;
        params.push((key, value));
    }
    Ok(params)
}

/// Percent-decode a URI component.
///
/// `+` stays literal: the share-link standard specifies `encodeURIComponent`,
/// which does not encode spaces as `+`. Values that formatting layers turn
/// into `+` would otherwise decode differently here than in the clients.
pub fn percent_decode(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = bytes
                    .get(i + 1..i + 3)
                    .ok_or_else(|| anyhow!("truncated percent escape in {value:?}"))?;
                let text = std::str::from_utf8(hex)
                    .map_err(|_| anyhow!("invalid percent escape in {value:?}"))?;
                let byte = u8::from_str_radix(text, 16)
                    .map_err(|_| anyhow!("invalid percent escape %{text} in {value:?}"))?;
                out.push(byte);
                i += 3;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| anyhow!("percent escapes in {value:?} are not UTF-8"))
}

/// Percent-encode a URI component, leaving only RFC 3986 unreserved
/// characters intact.
///
/// base64url values (`pbk`, `sid`, `pqv`, …) pass through unchanged, matching
/// the standard's "no special handling" note for `pqv`: `<host>`, `<port>`,
/// and every generator's output are ASCII-safe.
pub fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~') {
            out.push(ch);
        } else {
            let mut buf = [0u8; 4];
            for byte in ch.encode_utf8(&mut buf).as_bytes() {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    out
}
