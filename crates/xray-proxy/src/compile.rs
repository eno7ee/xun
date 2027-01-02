//! Configuration compilation: from schema to validated runtime form.
//!
//! [`Config::compile`] is the single startup and validation path. The proxy
//! runtime ([`crate::ProxyServer`]) and the CLI `validate` subcommand both go
//! through it, so a configuration that validates is exactly one that boots.
//!
//! Compilation owns every derived runtime artifact:
//! - per-inbound VLESS client tables (parsed UUIDs, never re-walked per
//!   connection; malformed ids fail startup instead of being skipped),
//! - per-inbound REALITY servers, fallback tables and fallback destinations,
//! - the router and the outbound table ([`Dispatcher`]).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use xray_reality::server::RealityServer;
use xray_tls::tls_server::TlsServerConfig;
use xray_transport::{HttpUpgradeConfig, WebSocketConfig};
use xray_vless::addons::FLOW_VISION;
use xray_vless::ingress::{Client, ClientTable};
use xray_vless::protocol::Uuid;

use crate::config::{
    Config, DEFAULT_ALPN, DokodemoSettings, InboundConfig, NameServerConfig, NetworkSettings,
    RealitySettings, Security, StreamSettings, Transport,
};
use crate::dispatcher::Dispatcher;
use crate::dns::{DnsResolver, QueryStrategy};
use crate::error::{ProxyError, ProxyResult};
use crate::fakedns::{
    FAKE_IPV4_POOL, FAKE_IPV6_POOL, FAKE_POOL_DEFAULT_BOTH, FAKE_POOL_DEFAULT_SINGLE, FakeDnsEngine,
};
use crate::handler::reality::fallback_demux::{FallbackEntry, FallbackRouter};
use crate::handler::socks::SocksAuth;
use crate::handler::vless_outbound::OUTBOUND_FLOWS;
use crate::handler::{HttpAuth, HttpSettings, SocksSettings};
use crate::matcher::{GeoAssets, compile_domain_matcher, resolve_geo_asset_dir};
use crate::protocol::InboundProtocol;
use crate::sniff::{DestOverride, Sniffing};
use xray_transport::xhttp::server::XHttpServerConfig;

/// One problem found while validating a configuration, as produced by
/// [`Config::validate_detailed`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigIssue {
    /// Stable path of the failing section: `"config"`, `"fakeDns"`, `"dns"`,
    /// `"inbounds[<tag>]"`, `"routing"`. Section-level, mirroring the
    /// segments of [`Config::compile`]; outbound problems surface under
    /// `"routing"` because the outbound table is compiled there.
    pub path: String,
    /// What is wrong; identical to what `compile` fails with.
    pub message: String,
    /// Suggested fix for end users. Reserved; `None` in the first version.
    pub hint: Option<String>,
}

/// A configuration compiled into runtime form, reusable for the whole server
/// lifetime.
#[derive(Debug)]
pub struct CompiledConfig {
    /// Inbounds in configuration order.
    pub inbounds: Vec<CompiledInbound>,
    /// Router plus outbound table (the data path's decision point).
    pub dispatcher: Arc<Dispatcher>,
}

/// One inbound with its validated, derived state.
#[derive(Debug)]
pub struct CompiledInbound {
    /// The schema entry (kept for tags, listen addresses and handler config).
    pub config: InboundConfig,
    /// Transport upgrade applied to every accepted connection.
    pub(crate) upgrade: InboundUpgrade,
    /// Per-listener connection cap (`settings.maxConnections`).
    pub max_connections: Option<u64>,
    /// Parsed dokodemo-door settings; `None` for every other protocol.
    pub(crate) dokodemo: Option<DokodemoSettings>,
    /// VLESS accounts keyed by parsed UUID (empty for non-VLESS inbounds).
    pub clients: Arc<ClientTable>,
    /// Compiled XHTTP hub settings; present only for a plain VLESS xhttp
    /// inbound.
    pub(crate) vless_xhttp: Option<Arc<XHttpServerConfig>>,
    /// Compiled SOCKS5 authentication; empty (no-auth) for non-SOCKS inbounds.
    pub(crate) socks_auth: SocksAuth,
    /// Compiled SOCKS5 settings; default for non-SOCKS inbounds.
    pub(crate) socks: SocksSettings,
    /// Compiled HTTP settings; default (no-auth) for non-HTTP inbounds.
    pub(crate) http: HttpSettings,
    /// REALITY server state; present only for a VLESS-over-REALITY inbound.
    pub reality: Option<CompiledReality>,
}

/// Server-side REALITY state compiled once per inbound.
#[derive(Debug)]
pub struct CompiledReality {
    /// Configured REALITY server (owns the fallback target, `dest`).
    pub server: Arc<RealityServer>,
    /// Post-authentication fallback routing table (`settings.fallbacks`).
    pub(crate) fallbacks: Option<Arc<FallbackRouter>>,
}

/// Inbound transport upgrade applied to a freshly accepted TCP stream before
/// the protocol handler sees it (tls / ws / httpupgrade; REALITY keeps its
/// own handshake inside the handler).
#[derive(Debug, Clone)]
pub(crate) enum InboundUpgrade {
    /// Plain TCP — no upgrade.
    None,
    /// WebSocket upgrade; the optional host is validated when configured.
    Ws(WebSocketConfig, Option<String>),
    /// HTTPUpgrade pseudo-upgrade; optional validated host.
    HttpUpgrade(HttpUpgradeConfig, Option<String>),
    /// TLS termination (outermost) followed by the wrapped upgrade.
    Tls(TlsServerConfig, Box<InboundUpgrade>),
}

/// Derive the transport upgrade from an inbound `streamSettings`.
///
/// Fails loudly at compile time for unsupported combinations. `security: tls`
/// terminates TLS on the accepted connection before the transport upgrade.
pub(crate) fn build_inbound_upgrade(inbound: &InboundConfig) -> ProxyResult<InboundUpgrade> {
    let Some(stream) = inbound.stream_settings.as_ref() else {
        return Ok(InboundUpgrade::None);
    };
    stream
        .validate_transport(&format!("inbound [{}]", inbound.tag))
        .map_err(ProxyError::Config)?;

    // REALITY has exactly one implementation (the VLESS handler). Accepting
    // `security=reality` on another protocol would silently fall through to a
    // plaintext handler while the admin believes REALITY is in effect. An
    // unknown protocol never reaches here: `compile_inbound` rejects it before
    // deriving the transport.
    if stream.security_kind() == Ok(Security::Reality)
        && let Some(protocol) = InboundProtocol::of(inbound)
        && !matches!(
            protocol,
            InboundProtocol::Vless | InboundProtocol::RealityVless
        )
    {
        return Err(ProxyError::Config(format!(
            "inbound [{}]: security=reality is only implemented for VLESS, got {}",
            inbound.tag, inbound.protocol
        )));
    }
    let transport = match stream.network {
        Transport::Tcp => InboundUpgrade::None,
        Transport::Ws => {
            let ws = stream.ws_settings.as_ref().expect("validated above");
            let (config, expected_host) = ws.to_server_acceptor();
            InboundUpgrade::Ws(config, expected_host)
        }
        Transport::HttpUpgrade => {
            let hu = stream
                .httpupgrade_settings
                .as_ref()
                .expect("validated above");
            let (config, expected_host) = hu.to_server_acceptor();
            InboundUpgrade::HttpUpgrade(config, expected_host)
        }
        // XHTTP: no upgrade — the hub inside the VLESS handler sniffs h1/h2c
        // per connection (and the REALITY handler runs its own handshake).
        Transport::Xhttp => InboundUpgrade::None,
    };

    if stream.is_tls() {
        let tls = build_inbound_tls(inbound, stream)?;
        return Ok(InboundUpgrade::Tls(tls, Box::new(transport)));
    }
    Ok(transport)
}

/// Build the TLS termination parameters of an inbound.
///
/// The certificate is the first `certificates` entry whose usage is
/// `encipherment` (empty means the default) and that carries both a
/// certificate and a private key.
fn build_inbound_tls(
    inbound: &InboundConfig,
    stream: &StreamSettings,
) -> ProxyResult<TlsServerConfig> {
    let owner = format!("inbound [{}]", inbound.tag);
    let settings = stream.tls_settings.as_ref().ok_or_else(|| {
        ProxyError::Config(format!(
            "{owner}: security=tls requires tlsSettings with a certificate and key"
        ))
    })?;

    // verifyPeerCertByName is an outbound (client) verification face; the
    // inbound server never verifies client certificates (no mTLS surface).
    if settings
        .verify_peer_cert_by_name
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty())
    {
        return Err(ProxyError::Config(format!(
            "{owner}: tlsSettings.verifyPeerCertByName is an outbound face; \
             the inbound server does not verify client certificates"
        )));
    }

    let entry = settings
        .certificates
        .iter()
        .find(|certificate| {
            let usage = certificate.usage.trim();
            (usage.is_empty() || usage.eq_ignore_ascii_case("encipherment"))
                && !certificate.certificate.is_empty()
                && !certificate.key.is_empty()
        })
        .ok_or_else(|| {
            ProxyError::Config(format!(
                "{owner}: tlsSettings.certificates has no encipherment certificate \
                 with a private key"
            ))
        })?;

    let mut config = TlsServerConfig::from_pem(
        entry.certificate.as_str(),
        entry.cert_chain.as_str(),
        entry.key.as_str(),
    )
    .map_err(|e| ProxyError::Config(format!("{owner}: tlsSettings.certificates: {e}")))?;

    // The server ALPN defaults to h2 + http/1.1 when the
    // configuration sets none, for every transport. The server still
    // selects nothing when the client
    // offers no ALPN, which the server handshake mirrors.
    let alpn: Vec<String> = if settings.alpn.is_empty() {
        DEFAULT_ALPN.map(str::to_string).to_vec()
    } else {
        settings.alpn.clone()
    };
    config = config.with_alpn(alpn);
    Ok(config)
}

/// Parse the inbound's optional per-listener connection cap
/// (`settings.maxConnections`, M-6).
///
/// rs-own hardening: no equivalent knob exists in the reference config
/// surface. Absent or null means uncapped; anything but a positive integer
/// fails the start.
pub(crate) fn parse_max_connections(inbound: &InboundConfig) -> ProxyResult<Option<u64>> {
    match inbound.settings.get("maxConnections") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => {
            let limit = value.as_u64().ok_or_else(|| {
                ProxyError::Config(format!(
                    "inbound '{}': settings.maxConnections must be a positive integer",
                    inbound.tag
                ))
            })?;
            if limit == 0 {
                return Err(ProxyError::Config(format!(
                    "inbound '{}': settings.maxConnections must be positive",
                    inbound.tag
                )));
            }
            Ok(Some(limit))
        }
    }
}

/// Compile the SOCKS5 inbound authentication (`settings.auth` +
/// `settings.accounts` or its `settings.users` alias).
///
/// `accounts` accepts both config shapes: the array of `{user, pass}`
/// objects and the rs object map (username → password,
/// like the HTTP inbound).
///
/// Deliberate divergence (docs/06-compatibility.md §2.1 第 5 条): an
/// unknown `auth` value silently defaulting to no-auth (and accounts
/// ignored under no-auth) would let a config carrying credentials start as
/// an open proxy. rs fails the start loudly instead.
pub(crate) fn compile_socks_auth(inbound: &InboundConfig) -> ProxyResult<SocksAuth> {
    const AUTH_NONE: &str = "noauth";
    const AUTH_PASSWORD: &str = "password";

    let auth = match inbound.settings.get("auth") {
        None | Some(serde_json::Value::Null) => AUTH_NONE,
        Some(serde_json::Value::String(s)) => match s.as_str() {
            AUTH_NONE | AUTH_PASSWORD => s.as_str(),
            other => {
                return Err(ProxyError::Config(format!(
                    "inbound '{}': settings.auth must be \"noauth\" or \"password\", got {other:?}",
                    inbound.tag
                )));
            }
        },
        Some(other) => {
            return Err(ProxyError::Config(format!(
                "inbound '{}': settings.auth must be a string, got {other}",
                inbound.tag
            )));
        }
    };

    let (value, key) = match inbound.settings.get("accounts") {
        None | Some(serde_json::Value::Null) if inbound.settings.get("users").is_some() => {
            (inbound.settings.get("users"), "settings.users")
        }
        accounts => (accounts, "settings.accounts"),
    };
    let accounts = parse_accounts(value, &inbound.tag, key)?;

    match (auth, accounts.is_empty()) {
        (AUTH_NONE, false) => Err(ProxyError::Config(format!(
            "inbound '{}': {key} without \"auth\": \"password\" would start an unauthenticated proxy; set \"auth\": \"password\" or remove the accounts",
            inbound.tag
        ))),
        (AUTH_PASSWORD, true) => Err(ProxyError::Config(format!(
            "inbound '{}': settings.auth \"password\" requires non-empty {key}",
            inbound.tag
        ))),
        _ => Ok(SocksAuth::with_accounts(accounts)),
    }
}

/// A boolean `settings.{key}` field: absent or `null` means `default`,
/// `true`/`false` pass through, and any other value is a startup error.
fn bool_setting(
    settings: &serde_json::Value,
    tag: &str,
    key: &str,
    default: bool,
) -> ProxyResult<bool> {
    match settings.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(serde_json::Value::Bool(value)) => Ok(*value),
        Some(other) => Err(ProxyError::Config(format!(
            "inbound '{tag}': settings.{key} must be a boolean, got {other}"
        ))),
    }
}

/// Compile the optional UDP relay address and opt-in flag.
pub(crate) fn compile_socks_settings(inbound: &InboundConfig) -> ProxyResult<SocksSettings> {
    let udp_enabled = bool_setting(&inbound.settings, &inbound.tag, "udp", false)?;
    let ip: Option<std::net::IpAddr> = match inbound.settings.get("ip") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(value.as_str().and_then(|s| s.parse().ok()).ok_or_else(|| {
            ProxyError::Config(format!(
                "inbound '{}': settings.ip must be an IP address",
                inbound.tag
            ))
        })?),
    };
    let ip = ip
        .map(|ip| ip.to_canonical())
        .filter(|ip| !ip.is_unspecified());
    if let Some(advertised) = ip
        && !inbound.is_unix_socket()
    {
        let listen = inbound.socket_addr()?.ip().to_canonical();
        let v6only = inbound
            .stream_settings
            .as_ref()
            .and_then(|s| s.sockopt)
            .is_some_and(|s| s.v6only);
        if !(listen.is_ipv6() && listen.is_unspecified() && !v6only)
            && listen.is_ipv4() != advertised.is_ipv4()
        {
            return Err(ProxyError::Config(format!(
                "inbound '{}': settings.ip {advertised} does not match listen address family {listen}",
                inbound.tag
            )));
        }
    }
    Ok(SocksSettings { udp_enabled, ip })
}

/// Parse an account list in either accepted shape: the xray-core array of
/// `{user, pass}` objects or the rs object map (username → password).
///
/// Every value is type-checked here; a malformed entry is a startup error,
/// never a silently dropped account (dropping all accounts would leave the
/// inbound unauthenticated). Shared by the SOCKS and HTTP inbounds.
fn parse_accounts(
    value: Option<&serde_json::Value>,
    inbound_tag: &str,
    key: &str,
) -> ProxyResult<HashMap<String, String>> {
    match value {
        None | Some(serde_json::Value::Null) => Ok(HashMap::new()),
        Some(serde_json::Value::Array(list)) => {
            let mut accounts = HashMap::new();
            for entry in list {
                let string_field = |field: &str| -> ProxyResult<&str> {
                    entry
                        .get(field)
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            ProxyError::Config(format!(
                                "inbound '{inbound_tag}': {key} entries must carry string \"user\" and \"pass\" fields"
                            ))
                        })
                };
                let user = string_field("user")?;
                let pass = string_field("pass")?;
                if accounts
                    .insert(user.to_string(), pass.to_string())
                    .is_some()
                {
                    return Err(ProxyError::Config(format!(
                        "inbound '{inbound_tag}': {key} defines user {user:?} twice"
                    )));
                }
            }
            Ok(accounts)
        }
        Some(serde_json::Value::Object(map)) => {
            let mut accounts = HashMap::new();
            for (user, pass) in map {
                let pass = pass.as_str().ok_or_else(|| {
                    ProxyError::Config(format!(
                        "inbound '{inbound_tag}': {key} values must be strings"
                    ))
                })?;
                accounts.insert(user.clone(), pass.to_string());
            }
            Ok(accounts)
        }
        Some(other) => Err(ProxyError::Config(format!(
            "inbound '{inbound_tag}': {key} must be an array of {{user, pass}} objects or an object map, got {other}"
        ))),
    }
}

/// Compile a plain VLESS inbound's XHTTP server settings.
///
/// `network: "xhttp"` turns the handler into an XHTTP hub; every other
/// transport compiles to `None`. Parsed here so the handler never re-reads
/// `streamSettings` or panics on a shape `validate` already accepted.
pub(crate) fn compile_vless_xhttp(
    inbound: &InboundConfig,
) -> ProxyResult<Option<Arc<XHttpServerConfig>>> {
    let Some(stream) = inbound.stream_settings.as_ref() else {
        return Ok(None);
    };
    match stream
        .network_settings()
        .map_err(|e| ProxyError::Config(format!("inbound '{}': {e}", inbound.tag)))?
    {
        NetworkSettings::Xhttp(settings) => settings
            .to_server_config()
            .map(|config| Some(Arc::new(config)))
            .map_err(|e| {
                ProxyError::Config(format!(
                    "inbound '{}': invalid xhttpSettings: {e}",
                    inbound.tag
                ))
            }),
        _ => Ok(None),
    }
}

/// Compile the HTTP inbound's settings (`settings.accounts` /
/// `settings.users` and `settings.allowTransparent`).
///
/// xray-core's HTTP inbound uses the array shape `accounts: [{user, pass}]`
/// with `users` as the older alias; `accounts` wins when it is present and
/// non-null (core `HTTPServerConfig.Build`). The rs object map
/// (`{user: pass}`) is accepted too. Malformed accounts fail the start
/// instead of degrading to an unauthenticated proxy.
pub(crate) fn compile_http_settings(inbound: &InboundConfig) -> ProxyResult<HttpSettings> {
    let accounts = match inbound.settings.get("accounts") {
        Some(value) if !value.is_null() => {
            parse_accounts(Some(value), &inbound.tag, "settings.accounts")?
        }
        _ => parse_accounts(
            inbound.settings.get("users"),
            &inbound.tag,
            "settings.users",
        )?,
    };
    let allow_transparent =
        bool_setting(&inbound.settings, &inbound.tag, "allowTransparent", false)?;
    Ok(HttpSettings {
        auth: HttpAuth::with_accounts(accounts),
        allow_transparent,
    })
}

impl Config {
    /// Validate the configuration and build its runtime form.
    ///
    /// This is the only place startup checks happen: client tables,
    /// REALITY keys/short ids/cipher preference, fallback tables, the
    /// FakeDNS engine, the DNS module, the per-inbound sniffing gates, the
    /// router and every outbound. `ProxyServer::init` and the `validate`
    /// subcommand both call it.
    pub fn compile(&self) -> ProxyResult<CompiledConfig> {
        match self.compile_pipeline(false) {
            Ok(compiled) => Ok(compiled),
            Err(failures) => Err(failures
                .into_iter()
                .next()
                .expect("fail-fast pipeline returns one failure")
                .1),
        }
    }

    /// Validate the configuration and return every independent problem found,
    /// instead of stopping at the first one. The structured face of
    /// [`Config::compile`] for hosts that preview a configuration before
    /// importing it into a running process.
    ///
    /// The walk reuses the exact helpers `compile` runs, in the same order,
    /// so `validate_detailed().is_empty()` is equivalent to
    /// `compile().is_ok()` by construction — the single validation authority
    /// holds for both entry points, pinned by tests over the
    /// configuration corpus.
    ///
    /// Collection semantics:
    /// - Within one inbound the first failing check is reported (fail-fast);
    ///   across inbounds and across segments, problems are collected — one
    ///   inbound's problem never masks another's.
    /// - A segment whose dependencies failed is skipped, and a skip produces
    ///   no issue (an issue says "this configuration is wrong", never "not
    ///   evaluated"). The `routing` segment is only evaluated when every
    ///   earlier segment is clean, because it consumes the DNS module and
    ///   the inbound sniffing artifacts.
    pub fn validate_detailed(&self) -> Vec<ConfigIssue> {
        match self.compile_pipeline(true) {
            Ok(_) => Vec::new(),
            Err(failures) => failures
                .into_iter()
                .map(|(path, error)| ConfigIssue {
                    path,
                    message: error.to_string(),
                    hint: None,
                })
                .collect(),
        }
    }

    fn compile_pipeline(
        &self,
        collect_issues: bool,
    ) -> Result<CompiledConfig, Vec<(String, ProxyError)>> {
        let mut failures = Vec::new();

        if let Err(error) = self.effective_log_level() {
            failures.push(("log.loglevel".into(), ProxyError::Config(error.into())));
            if !collect_issues {
                return Err(failures);
            }
        }
        let structural = self
            .validate_endpoints()
            .map_err(|error| ProxyError::Config(error.to_string()))
            .and_then(|()| {
                crate::config::validate_inbound_tags(
                    self.inbounds.iter().map(|inbound| inbound.tag.as_str()),
                )
                .map_err(ProxyError::Config)
            })
            .and_then(|()| validate_listen_conflicts(self).map_err(ProxyError::Config));
        if let Err(error) = structural {
            failures.push(("config".to_string(), error));
            if !collect_issues {
                return Err(failures);
            }
        }

        // One GeoAssets instance serves the DNS module and every sniffing
        // gate (geosite patterns would otherwise reload the corpus per
        // inbound).
        let mut geo = GeoAssets::with_dir(self.routing.as_ref().and_then(resolve_geo_asset_dir));

        let fakedns = match compile_fakedns(self) {
            Ok(fakedns) => fakedns,
            Err(error) => {
                failures.push(("fakeDns".to_string(), error));
                return Err(failures);
            }
        };

        let dns = match self.dns.as_ref() {
            None => None,
            Some(dns_config) => match DnsResolver::from_config(
                dns_config,
                &mut geo,
                fakedns.clone(),
                xray_tls::x509::TrustStore::new(),
            ) {
                Ok(resolver) => Some(Arc::new(resolver)),
                Err(error) => {
                    failures.push(("dns".to_string(), error));
                    if !collect_issues {
                        return Err(failures);
                    }
                    None
                }
            },
        };

        let mut sniffings = HashMap::with_capacity(self.inbounds.len());
        let mut inbounds = Vec::with_capacity(self.inbounds.len());
        for inbound in &self.inbounds {
            match compile_inbound(inbound, &mut geo, fakedns.as_ref()) {
                Ok((compiled, sniffing)) => {
                    sniffings.insert(inbound.tag.clone(), sniffing);
                    inbounds.push(compiled);
                }
                Err(error) => {
                    failures.push((format!("inbounds[{}]", inbound.tag), error));
                    if !collect_issues {
                        return Err(failures);
                    }
                }
            }
        }

        if !failures.is_empty() {
            return Err(failures);
        }

        match Dispatcher::build_with_dns(
            self.routing.as_ref(),
            &self.inbounds,
            &self.outbounds,
            dns,
            sniffings,
            &mut geo,
        ) {
            Ok(dispatcher) => Ok(CompiledConfig {
                inbounds,
                dispatcher: Arc::new(dispatcher),
            }),
            Err(error) => Err(vec![("routing".to_string(), error)]),
        }
    }
}

/// Compile one inbound: transport upgrade, connection cap, sniffing gate,
/// dokodemo settings, client table and REALITY server state.
///
/// Shared by [`Config::compile`] and [`Config::validate_detailed`], so both
/// entry points run the same checks in the same order — the single
/// validation authority is preserved by construction and the two
/// callers cannot drift.
fn compile_inbound(
    inbound: &InboundConfig,
    geo: &mut GeoAssets,
    fakedns: Option<&Arc<FakeDnsEngine>>,
) -> ProxyResult<(CompiledInbound, Sniffing)> {
    let protocol = InboundProtocol::of(inbound).ok_or_else(|| {
        ProxyError::Config(format!(
            "inbound '{}': unsupported inbound protocol {:?} (supported: vless, socks, http, dokodemo-door)",
            inbound.tag, inbound.protocol
        ))
    })?;
    compile_unix_socket(inbound)?;
    if let Some(options) = inbound.stream_settings.as_ref().and_then(|s| s.sockopt) {
        if protocol == InboundProtocol::DokodemoDoor || inbound.is_unix_socket() {
            return Err(ProxyError::Config(format!(
                "inbound '{}': sockopt.v6only requires a SOCKS, HTTP or VLESS IPv6 listener",
                inbound.tag
            )));
        }
        let ip = inbound.socket_addr()?.ip().to_canonical();
        if !ip.is_ipv6() || (!options.v6only && !ip.is_unspecified()) {
            return Err(ProxyError::Config(format!(
                "inbound '{}': sockopt.v6only requires IPv6 and dual stack requires listen ::",
                inbound.tag
            )));
        }
    }
    // Transport/security combinations and, for `security: tls`, the
    // certificate and private key: derived here so the binder and the
    // `validate` subcommand share one outcome.
    let upgrade = build_inbound_upgrade(inbound)?;
    let max_connections = parse_max_connections(inbound)?;
    let sniffing = compile_sniffing(inbound, geo, fakedns)?;
    let dokodemo = if protocol == InboundProtocol::DokodemoDoor {
        Some(compile_dokodemo(inbound)?)
    } else {
        None
    };
    let clients = if protocol.uses_client_table() {
        Arc::new(compile_clients(inbound, protocol)?)
    } else {
        Arc::new(ClientTable::new())
    };
    let vless_xhttp = if protocol == InboundProtocol::Vless {
        compile_vless_xhttp(inbound)?
    } else {
        None
    };
    let socks_auth = if protocol == InboundProtocol::Socks {
        compile_socks_auth(inbound)?
    } else {
        SocksAuth::default()
    };
    let socks = if protocol == InboundProtocol::Socks {
        compile_socks_settings(inbound)?
    } else {
        SocksSettings::default()
    };
    let http = if protocol == InboundProtocol::Http {
        compile_http_settings(inbound)?
    } else {
        HttpSettings::default()
    };
    let reality = if protocol.is_reality() {
        Some(compile_reality(inbound, &clients)?)
    } else {
        None
    };
    let compiled = CompiledInbound {
        config: inbound.clone(),
        upgrade,
        max_connections,
        dokodemo,
        clients,
        vless_xhttp,
        socks_auth,
        socks,
        http,
        reality,
    };
    Ok((compiled, sniffing))
}

/// Compile the FakeDNS engine: an explicit top-level configuration, or the
/// default pools when a `"fakedns"` dns server requests the engine
/// (`UseIP` completes both pools at
/// 32768, a single-family strategy the matching pool at 65535).
fn compile_fakedns(config: &Config) -> ProxyResult<Option<Arc<FakeDnsEngine>>> {
    if let Some(fake_config) = &config.fake_dns {
        return Ok(Some(Arc::new(FakeDnsEngine::from_config(fake_config)?)));
    }
    let Some(dns) = &config.dns else {
        return Ok(None);
    };
    let has_fakedns_server = dns.servers.iter().any(|server| match server {
        NameServerConfig::Address(address) => crate::dns::is_fakedns_address(address),
        NameServerConfig::Object(object) => crate::dns::is_fakedns_address(&object.address),
    });
    if !has_fakedns_server {
        return Ok(None);
    }
    let pools: &[(&str, i64)] = match QueryStrategy::parse_lenient(dns.query_strategy.as_deref()) {
        QueryStrategy::V4Only => &[(FAKE_IPV4_POOL, FAKE_POOL_DEFAULT_SINGLE as i64)],
        QueryStrategy::V6Only => &[(FAKE_IPV6_POOL, FAKE_POOL_DEFAULT_SINGLE as i64)],
        QueryStrategy::Both => &[
            (FAKE_IPV4_POOL, FAKE_POOL_DEFAULT_BOTH as i64),
            (FAKE_IPV6_POOL, FAKE_POOL_DEFAULT_BOTH as i64),
        ],
    };
    Ok(Some(Arc::new(FakeDnsEngine::from_pools(
        pools.iter().copied(),
    )?)))
}

/// Compile the inbound's `sniffing` entry into its runtime gate: value
/// spellings are resolved by
/// [`DestOverride::parse`], unimplemented sniffers are rejected loudly instead of
/// being silently ignored, a FakeDNS spelling requires the engine (rs fails
/// where a missing engine would silently ignore the override), and
/// `domainsExcluded` patterns compile like routing rules.
fn compile_sniffing(
    inbound: &InboundConfig,
    geo: &mut GeoAssets,
    fakedns: Option<&Arc<FakeDnsEngine>>,
) -> ProxyResult<Sniffing> {
    let Some(sniffing) = &inbound.sniffing else {
        return Ok(Sniffing::disabled());
    };
    let mut wants_fakedns = false;
    for protocol in &sniffing.dest_override {
        match DestOverride::parse(protocol) {
            Some(DestOverride::FakeDns) => wants_fakedns = true,
            Some(_) => {}
            None => {
                return Err(ProxyError::Config(format!(
                    "inbound '{}': unknown sniffing.destOverride value {protocol:?} \
                     (supported: {})",
                    inbound.tag,
                    DestOverride::supported_spellings()
                )));
            }
        }
    }
    if wants_fakedns && fakedns.is_none() {
        return Err(ProxyError::Config(format!(
            "inbound '{}': sniffing.destOverride \"fakedns\" requires a fakeDns configuration \
             (top-level \"fakeDns\" or a \"fakedns\" dns server)",
            inbound.tag
        )));
    }
    let mut domains_excluded = Vec::with_capacity(sniffing.domains_excluded.len());
    for pattern in &sniffing.domains_excluded {
        domains_excluded.push(compile_domain_matcher(
            pattern,
            geo,
            "sniffing.domainsExcluded",
            false,
        )?);
    }
    Ok(Sniffing::from_config(
        Some(sniffing),
        fakedns.cloned(),
        domains_excluded,
    ))
}

/// Validate a unix domain socket inbound.
///
/// The listen value is a unix socket path with no port; only the dokodemo
/// rewrite/MITM path and SOCKS are served (the SOCKS unix inbound is an rs
/// extension, registered in the design doc). The dokodemo rewrite path
/// requires an explicit port: the unix listener has no local port to fall
/// back to, so a missing port would dial a port-0 destination and fail
/// every connection.
fn compile_unix_socket(inbound: &InboundConfig) -> ProxyResult<()> {
    if !inbound.is_unix_socket() {
        inbound.socket_addr()?;
        return Ok(());
    }

    #[cfg(not(unix))]
    {
        let _ = inbound;
        return Err(ProxyError::Config(
            "unix domain socket inbounds require a unix platform".to_string(),
        ));
    }
    #[cfg(unix)]
    {
        let protocol = InboundProtocol::of(inbound);
        if !protocol.is_some_and(InboundProtocol::supports_unix_socket) {
            return Err(ProxyError::Config(format!(
                "inbound '{}': unix socket inbounds support only dokodemo-door and socks \
                 (got {})",
                inbound.tag, inbound.protocol
            )));
        }

        if protocol == Some(InboundProtocol::DokodemoDoor) {
            let settings: crate::config::DokodemoSettings =
                serde_json::from_value(inbound.settings.clone()).map_err(|e| {
                    ProxyError::Config(format!(
                        "inbound '{}': dokodemo-door settings: {e}",
                        inbound.tag
                    ))
                })?;
            if settings.allowed_network.wants("udp") {
                return Err(ProxyError::Config(format!(
                    "inbound '{}': unix socket inbounds are stream-only (no UDP datagrams)",
                    inbound.tag
                )));
            }
            // The unix listener has no local port to compose the rewrite
            // fallback from; without an explicit port every connection
            // would dial a port-0 destination and fail.
            if !settings.follow_redirect && settings.rewrite_port == 0 {
                return Err(ProxyError::Config(format!(
                    "inbound '{}': unix dokodemo-door requires settings.port \
                     (there is no listener port to fall back to)",
                    inbound.tag
                )));
            }
        }
        Ok(())
    }
}

/// Validate the dokodemo-door inbound: settings shape, network scope and
/// the transparent-steering prerequisites (the config layer plus
/// the inbound sockopt layer). Transparent modes are Linux-only; the
/// failure surfaces at compile time so `validate` and startup agree.
///
/// Returns the parsed settings, which are the handler's validated state.
fn compile_dokodemo(inbound: &InboundConfig) -> ProxyResult<DokodemoSettings> {
    let settings: DokodemoSettings =
        serde_json::from_value(inbound.settings.clone()).map_err(|e| {
            ProxyError::Config(format!(
                "inbound '{}': dokodemo-door settings: {e}",
                inbound.tag
            ))
        })?;

    // Network scope: unknown names fail loudly instead
    // of silently degrading the inlet.
    for network in settings.allowed_network.values() {
        match network.as_str() {
            "tcp" | "udp" => {}
            other => {
                return Err(ProxyError::Config(format!(
                    "inbound '{}': unknown dokodemo-door allowedNetwork value \"{other}\" (supported: tcp, udp)",
                    inbound.tag
                )));
            }
        }
    }

    // portMap values: the "host:port" shape is checked here at
    // compile time, and a non-numeric
    // port must fail validation instead of panicking at runtime. The
    // numeric/range check is pulled into compile time here so a broken
    // value fails validation instead of live traffic.
    for (key, value) in &settings.port_map {
        if key.parse::<u16>().is_err() {
            return Err(ProxyError::Config(format!(
                "inbound '{}': invalid dokodemo-door portMap key \"{key}\" (expected a port number)",
                inbound.tag
            )));
        }
        let (_host, port) = crate::config::split_host_port(value).map_err(|e| {
            ProxyError::Config(format!(
                "inbound '{}': invalid dokodemo-door portMap value {e}",
                inbound.tag
            ))
        })?;
        if !port.is_empty() {
            let port: u16 = port.parse().map_err(|_| {
                ProxyError::Config(format!(
                    "inbound '{}': invalid dokodemo-door portMap value \"{value}\" (port \"{port}\" out of range)",
                    inbound.tag
                ))
            })?;
            if port == 0 {
                return Err(ProxyError::Config(format!(
                    "inbound '{}': invalid dokodemo-door portMap value \"{value}\" (port 0 never yields a valid destination)",
                    inbound.tag
                )));
            }
        }
        // The host side needs no shape check: it feeds
        // Destination::from_host, where an IP literal stays an IP and
        // anything else is a domain.
    }

    // Transparent UDP rides TPROXY control data (IP_RECVORIGDSTADDR); the
    // nat-table REDIRECT hides the original UDP destination with no way to
    // recover it (UDP has no SO_ORIGINAL_DST), so every datagram would die
    // at runtime — reject the combination at compile time instead.
    if settings.allowed_network.wants("udp")
        && settings.follow_redirect
        && settings.tproxy == crate::config::TproxyMode::Redirect
    {
        return Err(ProxyError::Config(format!(
            "inbound '{}': dokodemo-door transparent UDP requires tproxy \"tproxy\" (\"redirect\" cannot recover the original UDP destination)",
            inbound.tag
        )));
    }

    // MITM mode: followRedirect without
    // transparent steering is legal when the inbound terminates TLS — the
    // ClientHello SNI becomes the destination (a UDP datagram can never
    // carry that handshake, so the udp network stays rejected). Without
    // `security: tls` the combination has no fallback destination at all,
    // so rs keeps the startup-time rejection.
    let mitm_mode = settings.follow_redirect && settings.tproxy == crate::config::TproxyMode::Off;
    if mitm_mode {
        if !inbound.is_tls() {
            return Err(ProxyError::Config(format!(
                "inbound '{}': dokodemo-door followRedirect requires tproxy \"redirect\" or \"tproxy\", or MITM mode (streamSettings.security \"tls\")",
                inbound.tag
            )));
        }
        if settings.allowed_network.wants("udp") {
            return Err(ProxyError::Config(format!(
                "inbound '{}': dokodemo-door MITM mode is TCP-only (the SNI rewrite needs a TLS handshake)",
                inbound.tag
            )));
        }
        // An unset MITM destination port would fail every connection for
        // lack of a destination; rs rejects the dead configuration at
        // startup instead (registered divergence).
        if settings.rewrite_port == 0 {
            return Err(ProxyError::Config(format!(
                "inbound '{}': dokodemo-door MITM mode requires settings.port (the re-target destination port, typically 443)",
                inbound.tag
            )));
        }
    }

    #[cfg(not(target_os = "linux"))]
    // MITM mode rides a plain listener + TLS termination and works on every
    // platform; only the transparent steering path needs Linux sockopt.
    let transparent = settings.tproxy != crate::config::TproxyMode::Off;
    #[cfg(not(target_os = "linux"))]
    if transparent {
        return Err(ProxyError::Config(format!(
            "inbound '{}': dokodemo-door transparent mode requires Linux",
            inbound.tag
        )));
    }

    Ok(settings)
}

/// Parse `settings.clients` into the inbound's client table.
///
/// Every entry must carry a parseable `id`: a malformed account would
/// otherwise silently disappear from the table and only surface as a failed
/// authentication at request time. Duplicate UUIDs, unsupported flows and
/// non-string flow values fail validation with the entry index.
fn compile_clients(inbound: &InboundConfig, protocol: InboundProtocol) -> ProxyResult<ClientTable> {
    let Some(value) = inbound.settings.get("clients") else {
        return Ok(ClientTable::new());
    };
    if value.is_null() {
        return Ok(ClientTable::new());
    }
    let entries = value.as_array().ok_or_else(|| {
        ProxyError::Config(format!(
            "inbound '{}': settings.clients must be an array",
            inbound.tag
        ))
    })?;

    let vision_supported = protocol == InboundProtocol::RealityVless
        && inbound
            .stream_settings
            .as_ref()
            .is_none_or(|stream| stream.network == Transport::Tcp);
    let mut table = ClientTable::new();
    let mut seen: HashMap<Uuid, usize> = HashMap::new();
    for (i, entry) in entries.iter().enumerate() {
        let idx = i + 1;
        let id = entry.get("id").and_then(|v| v.as_str()).ok_or_else(|| {
            ProxyError::Config(format!(
                "inbound '{}': clients[{}] has no id",
                inbound.tag, idx
            ))
        })?;
        let uuid = Uuid::parse(id).map_err(|e| {
            ProxyError::Config(format!(
                "inbound '{}': clients[{}] invalid UUID: {e:?}",
                inbound.tag, idx
            ))
        })?;
        if let Some(first) = seen.insert(uuid, idx) {
            return Err(ProxyError::Config(format!(
                "inbound '{}': clients[{}] and clients[{}] have the same UUID; duplicate clients are not allowed",
                inbound.tag, first, idx
            )));
        }

        let flow = match entry.get("flow") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(value)) => match value.as_str() {
                "" | "none" => Some(value.clone()),
                FLOW_VISION if vision_supported => Some(value.clone()),
                FLOW_VISION => {
                    return Err(ProxyError::Config(format!(
                        "inbound '{}': clients[{}].flow {FLOW_VISION:?} is not supported on this inbound; Vision requires raw REALITY",
                        inbound.tag, idx
                    )));
                }
                other if OUTBOUND_FLOWS.contains(&other) => {
                    return Err(ProxyError::Config(format!(
                        "inbound '{}': clients[{}].flow {other:?} is only accepted on outbound users",
                        inbound.tag, idx
                    )));
                }
                other => {
                    return Err(ProxyError::Config(format!(
                        "inbound '{}': clients[{}].flow has unknown flow {other:?}",
                        inbound.tag, idx
                    )));
                }
            },
            Some(_) => {
                return Err(ProxyError::Config(format!(
                    "inbound '{}': clients[{}].flow must be a string or null",
                    inbound.tag, idx
                )));
            }
        };

        let mut client = Client::new(uuid);
        if let Some(email) = entry.get("email").and_then(|v| v.as_str()) {
            client = client.with_email(email);
        }
        if let Some(flow) = flow {
            client = client.with_flow(flow);
        }
        table.insert(client);
    }
    Ok(table)
}

/// Reject overlapping listen targets across inbounds and the control-plane API.
///
/// TCP and UDP listeners are tracked independently, with wildcard addresses
/// matching every concrete address in the same family. Explicit IPv6 dual
/// stack also covers IPv4 wildcard binds; omitted `v6only` keeps the OS
/// default out of static cross-family checks. Port 0 is ephemeral and never
/// conflicts, and Unix socket paths are compared verbatim.
fn validate_listen_conflicts(config: &Config) -> Result<(), String> {
    let mut tcp = ListenClaims::default();
    let mut udp = ListenClaims::default();
    let mut unix: HashMap<&str, usize> = HashMap::new();

    for (index, inbound) in config.inbounds.iter().enumerate() {
        if inbound.is_unix_socket() {
            if let Some(first) = unix.insert(inbound.listen.as_str(), index) {
                return Err(format!(
                    "duplicate unix socket path {:?} at inbounds[{first}] and inbounds[{index}]",
                    inbound.listen
                ));
            }
            continue;
        }
        let Some(protocol) = InboundProtocol::of(inbound) else {
            continue;
        };
        let Ok(addr) = inbound.socket_addr() else {
            continue;
        };
        if addr.port() == 0 {
            continue;
        }
        let (binds_tcp, binds_udp) = match protocol {
            InboundProtocol::DokodemoDoor => {
                let Ok(settings) =
                    serde_json::from_value::<DokodemoSettings>(inbound.settings.clone())
                else {
                    continue;
                };
                (
                    settings.allowed_network.wants("tcp"),
                    settings.allowed_network.wants("udp"),
                )
            }
            _ => (true, false),
        };
        if binds_tcp {
            tcp.claim(addr, index, "TCP")?;
            if addr.ip() == std::net::Ipv6Addr::UNSPECIFIED
                && protocol != InboundProtocol::DokodemoDoor
                && inbound
                    .stream_settings
                    .as_ref()
                    .and_then(|s| s.sockopt)
                    .is_some_and(|s| !s.v6only)
            {
                tcp.claim(SocketAddr::from(([0; 4], addr.port())), index, "TCP")?;
            }
        }
        if binds_udp {
            udp.claim(addr, index, "UDP")?;
        }
    }

    if let Some(api) = &config.api {
        let addr: SocketAddr = api
            .listen
            .parse()
            .map_err(|e| format!("invalid api.listen {}: {e}", api.listen))?;
        if addr.port() != 0
            && let Some(first) = tcp.conflict(addr)
        {
            return Err(format!(
                "api.listen {addr} conflicts with TCP listen address at inbounds[{first}]"
            ));
        }
    }
    Ok(())
}

#[derive(Default)]
struct ListenClaims {
    exact: HashMap<SocketAddr, usize>,
    first_by_family: HashMap<(u16, bool), usize>,
}

impl ListenClaims {
    fn conflict(&self, addr: SocketAddr) -> Option<usize> {
        let ip = addr.ip().to_canonical();
        if ip.is_unspecified() {
            return self
                .first_by_family
                .get(&(addr.port(), ip.is_ipv4()))
                .copied();
        }
        let wildcard = if ip.is_ipv4() {
            SocketAddr::from(([0; 4], addr.port()))
        } else {
            SocketAddr::from(([0; 16], addr.port()))
        };
        self.exact
            .get(&SocketAddr::new(ip, addr.port()))
            .or_else(|| self.exact.get(&wildcard))
            .copied()
    }

    fn claim(&mut self, addr: SocketAddr, index: usize, transport: &str) -> Result<(), String> {
        if let Some(first) = self.conflict(addr) {
            return Err(format!(
                "duplicate {transport} listen address {addr} at inbounds[{first}] and inbounds[{index}]"
            ));
        }
        let ip = addr.ip().to_canonical();
        self.first_by_family
            .entry((addr.port(), ip.is_ipv4()))
            .or_insert(index);
        self.exact.insert(SocketAddr::new(ip, addr.port()), index);
        Ok(())
    }
}

/// Compile the REALITY half of a VLESS inbound.
fn compile_reality(inbound: &InboundConfig, clients: &ClientTable) -> ProxyResult<CompiledReality> {
    // A REALITY inbound without configured clients would otherwise fall back
    // to a publicly known test UUID: refuse to start.
    if clients.is_empty() {
        return Err(ProxyError::Config(format!(
            "inbound '{}': no vless clients configured; refusing to start \
             (unauthenticated access would otherwise be possible)",
            inbound.tag
        )));
    }

    let reality_settings = inbound
        .stream_settings
        .as_ref()
        .and_then(|s| s.reality_settings.as_ref())
        .ok_or_else(|| {
            ProxyError::Config(format!(
                "inbound '{}': missing realitySettings",
                inbound.tag
            ))
        })?;
    let server = build_reality_server(&inbound.tag, reality_settings)?;
    let fallbacks = parse_fallback_router(inbound)?;

    Ok(CompiledReality {
        server: Arc::new(server),
        fallbacks: fallbacks.map(Arc::new),
    })
}

/// Build the REALITY server from inbound stream settings.
///
/// Startup-time checks: private key decoding, shortIds hex, cipherPreference,
/// version ranges. Returns the server and the fallback destination
/// (`realitySettings.dest`, default `www.microsoft.com:443`).
pub(crate) fn build_reality_server(
    tag: &str,
    reality_settings: &RealitySettings,
) -> ProxyResult<RealityServer> {
    // The schema→internal mapping lives on RealitySettings::to_internal;
    // startup adds the inbound tag to mapping errors.
    let reality_config = reality_settings
        .to_internal()
        .map_err(|e| ProxyError::Config(format!("inbound '{tag}': {e}")))?;
    let explicit_cipher = reality_config.decoded_cipher_preference();

    let mut reality = RealityServer::new(reality_config)
        .map_err(|e| ProxyError::Config(format!("failed to create REALITY server: {e:?}")))?;
    if let Some(Ok(algorithm)) = explicit_cipher {
        reality = reality
            .with_cipher_preference(algorithm)
            .map_err(|e| ProxyError::Config(format!("inbound '{tag}': {e}")))?;
    }
    Ok(reality)
}

/// Parse the VLESS inbound `settings.fallbacks` table
/// (`VLessInboundFallback` shape) into a [`FallbackRouter`].
///
/// Refused at startup with the entry index: unix-socket and `serve` style
/// destinations, a `type` other than tcp, and the legacy `from` port-range
/// field. Numeric `dest` values dial `localhost:<port>`.
fn parse_fallback_router(inbound: &InboundConfig) -> ProxyResult<Option<FallbackRouter>> {
    let Some(value) = inbound.settings.get("fallbacks") else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let entries_json = value.as_array().ok_or_else(|| {
        ProxyError::Config(format!(
            "inbound '{}': settings.fallbacks must be an array",
            inbound.tag
        ))
    })?;
    if entries_json.is_empty() {
        // An empty table would disconnect every fallback candidate;
        // treating it as absent is the sane reading.
        return Ok(None);
    }

    let mut entries = Vec::with_capacity(entries_json.len());
    for (i, item) in entries_json.iter().enumerate() {
        let idx = i + 1;
        let prefix = format!("inbound '{}': fallbacks[{}]", inbound.tag, idx);

        let string_field = |key: &str| -> ProxyResult<Option<String>> {
            match item.get(key) {
                None | Some(serde_json::Value::Null) => Ok(None),
                Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
                Some(other) => Err(ProxyError::Config(format!(
                    "{prefix}.{key} must be a string, got {other}"
                ))),
            }
        };
        let name = string_field("name")?.unwrap_or_default();
        let alpn = string_field("alpn")?.unwrap_or_default();
        let path = string_field("path")?.unwrap_or_default();
        if !path.is_empty() && !path.starts_with('/') {
            return Err(ProxyError::Config(format!(
                "{prefix}.path must be empty or start with '/'"
            )));
        }

        // A bare port number is accepted as dest and dials
        // localhost:<port>; unix and serve destinations are cut from scope.
        let dest = match item.get("dest") {
            Some(serde_json::Value::String(s)) => {
                if s == "serve-ws-none" {
                    return Err(ProxyError::Config(format!(
                        "{prefix}: serve-ws-none dest is not supported"
                    )));
                }
                if s.starts_with('/') || s.starts_with('@') {
                    return Err(ProxyError::Config(format!(
                        "{prefix}: unix socket dest is not supported"
                    )));
                }
                if s.parse::<u16>().is_ok() {
                    format!("localhost:{s}")
                } else {
                    s.clone()
                }
            }
            Some(serde_json::Value::Number(n)) => {
                let port = n
                    .as_u64()
                    .filter(|p| *p <= u64::from(u16::MAX))
                    .ok_or_else(|| {
                        ProxyError::Config(format!("{prefix}.dest port out of range"))
                    })?;
                format!("localhost:{port}")
            }
            other => {
                return Err(ProxyError::Config(format!(
                    "{prefix}.dest must be a string or port number, got {}",
                    other
                        .as_ref()
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "missing".to_string())
                )));
            }
        };
        if !dest.contains(':') {
            return Err(ProxyError::Config(format!(
                "{prefix}.dest {dest:?} is not host:port"
            )));
        }

        if let Some(t) = string_field("type")?
            && t != "tcp"
        {
            return Err(ProxyError::Config(format!(
                "{prefix}.type {t:?} is not supported (only tcp)"
            )));
        }
        if item.get("from").map(|f| !f.is_null()).unwrap_or(false) {
            return Err(ProxyError::Config(format!(
                "{prefix}.from (port ranges) is not supported"
            )));
        }

        let xver = match item.get("xver") {
            None | Some(serde_json::Value::Null) => 0,
            Some(serde_json::Value::Number(n)) => {
                let v = n.as_u64().unwrap_or(u64::MAX);
                u8::try_from(v).map_err(|_| {
                    ProxyError::Config(format!("{prefix}.xver only accepts 0, 1, 2"))
                })?
            }
            Some(other) => {
                return Err(ProxyError::Config(format!(
                    "{prefix}.xver must be a number, got {other}"
                )));
            }
        };
        if xver > 2 {
            return Err(ProxyError::Config(format!(
                "{prefix}.xver only accepts 0, 1, 2"
            )));
        }

        entries.push(FallbackEntry {
            name,
            alpn,
            path,
            dest,
            xver,
        });
    }

    Ok(Some(FallbackRouter::new(entries)))
}

#[cfg(test)]
mod tests;
