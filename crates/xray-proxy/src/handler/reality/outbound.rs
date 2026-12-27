//! VLESS+REALITY outbound: encrypted proxy connection to a remote REALITY
//! server, used e.g. as the upstream of the SOCKS5 inbound.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use crate::config::{DEFAULT_ALPN, NetworkSettings, OutboundConfig, Security};
use crate::error::{ErrorClass, ProxyError, ProxyResult, Stage};
use crate::handler::timeouts::OUTBOUND_ESTABLISH_TIMEOUT;
use crate::handler::tls::TlsClientSettings;
use crate::handler::traffic;
use crate::handler::vision::{DirectHook, VisionReader, VisionShared, VisionStream, VisionWriter};
use crate::handler::vless_outbound::{
    VlessResponseLayer, make_tcp_factory, make_tls_factory, parse_vnext,
};
use crate::inbound::AsyncStream;
use crate::outbound::Destination;
use xray_reality::config::RealityClientConfig;
use xray_reality::handshake::{HandshakeResult, RealityConnector};
use xray_reality::transport::{RealityTransport, TransportConfig};
use xray_transport::xhttp::client::{
    BoxDuplex, DownloadDialer, StreamFactory, XHttpDialPlan, XhttpStream, dial,
};
use xray_transport::xhttp::pool::XhttpStreamPool;
use xray_transport::xhttp::{HttpVersion, XHttpMode, decide_http_version};
use xray_vless::addons::{FLOW_VISION, VlessAddons};
use xray_vless::protocol::{Command, Uuid, VlessRequest};

/// REALITY outbound configuration.
#[derive(Clone)]
pub struct RealityOutboundConfig {
    /// Remote server address.
    pub server_addr: String,
    /// Remote server port.
    pub server_port: u16,
    /// Server public key (base64).
    pub public_key: String,
    /// Server name for SNI.
    pub server_name: String,
    /// Short ID (hex).
    pub short_id: String,
    /// Fingerprint type.
    pub fingerprint: String,
    /// VLESS UUID.
    pub uuid: String,
    /// XTLS flow for the user (empty, `none`, or `xtls-rprx-vision`).
    pub flow: String,
    /// The flow carried the `-udp443` suffix (outbound-only UDP/443 gate);
    /// never set on the inbound side.
    pub allow_udp443: bool,
    /// Deprecated: kept for config compatibility. The REALITY ClientHello
    /// always offers an X25519MLKEM768 (0x11ec) post-quantum key share
    /// (servers require it); the peer may still negotiate plain
    /// X25519.
    pub post_quantum: bool,
    /// Optional ML-DSA-65 verification key (`mldsa65Verify`, base64url).
    pub mldsa65_verify: Option<String>,
    /// XHTTP transport settings (`network: "xhttp"`); `None` rides the raw
    /// REALITY stream directly.
    pub xhttp: Option<xray_transport::xhttp::XHttpConfig>,
    /// Separate download dialer (`downloadSettings`); `None` rides the uplink.
    pub download: Option<DownloadOutboundConfig>,
}

/// One configured download dialer: its own dial address, security and xhttp
/// settings (`downloadSettings`).
#[derive(Clone, Debug)]
pub struct DownloadOutboundConfig {
    /// Dial address (`host:port`); required (validated at startup).
    pub addr: String,
    /// REALITY client config; `None` with no [`Self::tls`] dials plain TCP
    /// (`security: none`).
    pub reality: Option<RealityClientConfig>,
    /// The TLS layer of the download connection (`security: tls`); mutually
    /// exclusive with [`Self::reality`].
    pub(crate) tls: Option<TlsClientSettings>,
    /// Its own request authority (host → serverName → dial address).
    pub host: String,
    /// Its own xhttp settings (path, padding, mode...).
    pub xhttp: xray_transport::xhttp::XHttpConfig,
}

impl std::fmt::Debug for RealityOutboundConfig {
    /// Redacts credential-bearing fields (`public_key`, `short_id`, `uuid`,
    /// `mldsa65_verify`); the UUID is a credential by the same standard as
    /// `xray-vless::Uuid`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityOutboundConfig")
            .field("server_addr", &self.server_addr)
            .field("server_port", &self.server_port)
            .field("public_key", &"[redacted]")
            .field("server_name", &self.server_name)
            .field("short_id", &"[redacted]")
            .field("fingerprint", &self.fingerprint)
            .field("uuid", &"[redacted]")
            .field("flow", &self.flow)
            .field("allow_udp443", &self.allow_udp443)
            .field("post_quantum", &self.post_quantum)
            .field(
                "mldsa65_verify",
                &self.mldsa65_verify.as_ref().map(|_| "[redacted]"),
            )
            .field("xhttp", &self.xhttp.is_some())
            .field("download", &self.download.is_some())
            .finish()
    }
}

impl RealityOutboundConfig {
    /// Parse from OutboundConfig.
    pub fn from_config(config: &OutboundConfig) -> ProxyResult<Self> {
        let crate::handler::vless_outbound::VnextSettings {
            server_addr,
            server_port,
            uuid,
            flow,
            allow_udp443,
        } = parse_vnext(&config.settings)?;

        let stream_settings = config
            .stream_settings
            .as_ref()
            .ok_or_else(|| ProxyError::Outbound("missing streamSettings".into()))?;

        let reality_settings = stream_settings
            .reality_settings
            .as_ref()
            .ok_or_else(|| ProxyError::Outbound("missing realitySettings".into()))?;

        let RealityClientConfig {
            public_key,
            server_name,
            short_id,
            fingerprint,
            post_quantum,
            mldsa65_verify,
        } = reality_client_config_from(reality_settings)?;
        let xhttp = xhttp_config_from_stream(stream_settings)?;
        let download = download_config_from_stream(stream_settings)?;

        Ok(Self {
            server_addr,
            server_port,
            public_key,
            server_name,
            short_id,
            fingerprint,
            uuid,
            flow,
            allow_udp443,
            post_quantum,
            mldsa65_verify,
            xhttp,
            download,
        })
    }
}

/// Extract and parse the xhttp settings block from stream settings;
/// `None` for every other network.
fn xhttp_config_from_stream(
    stream_settings: &crate::config::StreamSettings,
) -> ProxyResult<Option<xray_transport::xhttp::XHttpConfig>> {
    match stream_settings
        .network_settings()
        .map_err(ProxyError::Outbound)?
    {
        NetworkSettings::Xhttp(settings) => settings
            .to_client_config()
            .map(Some)
            .map_err(ProxyError::Outbound),
        _ => Ok(None),
    }
}

/// Build the configured download dialer, if any (`downloadSettings`):
/// destination and security from the nested streamSettings, request
/// authority (config host → serverName → dial
/// address). `StreamSettings::validate_transport` already ran these
/// structural checks at startup; the lookups below stay fallible so the
/// constructor never panics on a config it is handed directly.
fn download_config_from_stream(
    stream_settings: &crate::config::StreamSettings,
) -> ProxyResult<Option<DownloadOutboundConfig>> {
    let Some(xhttp) = &stream_settings.xhttp_settings else {
        return Ok(None);
    };
    let Some(dl) = &xhttp.download_settings else {
        return Ok(None);
    };
    let (Some(address), Some(port)) = (dl.address.as_deref(), dl.port) else {
        return Err(ProxyError::Config(
            "downloadSettings requires address and port".into(),
        ));
    };
    let addr = format!("{address}:{port}");
    let Some(dl_xhttp) = dl
        .network_settings()
        .map_err(|e| ProxyError::Config(format!("downloadSettings: {e}")))?
        .xhttp()
    else {
        // `validate_download_settings` requires the download network to be
        // xhttp; a block on another network is a configuration error.
        return Err(ProxyError::Config(format!(
            "downloadSettings only supports network=xhttp, got {:?}",
            dl.network.as_str()
        )));
    };
    let cfg = dl_xhttp.to_client_config().map_err(ProxyError::Outbound)?;

    // Resolved once from the shared security vocabulary; the authority and
    // the security stack below match on the same value.
    let security = dl
        .security_kind()
        .map_err(|e| ProxyError::Outbound(format!("downloadSettings: {e}")))?;

    let host = if cfg.host.is_empty() {
        // Authority: config host → TLS server name →
        // REALITY server name → dial address.
        let configured = match security {
            Security::Reality => dl
                .reality_settings
                .as_ref()
                .and_then(|r| r.server_name.clone()),
            Security::Tls => dl
                .tls_settings
                .as_ref()
                .map(|tls| tls.server_name.clone())
                .filter(|name| !name.is_empty()),
            Security::None => None,
        };
        configured.unwrap_or_else(|| addr.clone())
    } else {
        cfg.host.clone()
    };

    let (reality, tls) = match security {
        Security::None => (None, None),
        Security::Reality => {
            let settings = dl.reality_settings.as_ref().ok_or_else(|| {
                ProxyError::Outbound(
                    "downloadSettings: security=reality without realitySettings".into(),
                )
            })?;
            (Some(reality_client_config_from(settings)?), None)
        }
        Security::Tls => {
            // The TLS client ALPN stays at its default (h2 +
            // http/1.1) when the configuration sets none; the HTTP version is
            // decided from the configured list, not by narrowing the offer.
            (
                None,
                Some(TlsClientSettings::resolve(
                    dl.tls_settings.as_ref(),
                    &addr,
                    &DEFAULT_ALPN,
                )?),
            )
        }
    };

    Ok(Some(DownloadOutboundConfig {
        addr,
        reality,
        tls,
        host,
        xhttp: cfg,
    }))
}

/// RealityClientConfig from a realitySettings block. Shared by the main
/// connection and the `downloadSettings` download connection; accepts the
/// outbound-style singular keys
/// with fallback to the plural server-side spellings.
fn reality_client_config_from(
    settings: &crate::config::RealitySettings,
) -> ProxyResult<RealityClientConfig> {
    let public_key = settings
        .password
        .as_ref()
        .filter(|key| !key.is_empty())
        .or(settings.public_key.as_ref())
        .filter(|key| !key.is_empty())
        .ok_or_else(|| ProxyError::Outbound("missing publicKey or password".into()))?
        .clone();
    let server_name = settings
        .server_name
        .clone()
        .or_else(|| {
            settings
                .server_names
                .as_ref()
                .and_then(|names| names.first())
                .cloned()
        })
        .unwrap_or_else(|| xray_reality::DEFAULT_REALITY_SNI.to_string());
    let short_id = settings
        .short_id
        .clone()
        .or_else(|| {
            settings
                .short_ids
                .as_ref()
                .and_then(|ids| ids.first())
                .cloned()
        })
        .unwrap_or_default();
    let fingerprint = settings
        .fingerprint
        .clone()
        .unwrap_or_else(|| "chrome".to_string());

    Ok(RealityClientConfig {
        public_key,
        server_name,
        short_id,
        fingerprint,
        post_quantum: settings.post_quantum.unwrap_or(false),
        mldsa65_verify: settings.mldsa65_verify.clone(),
    })
}

/// RealityClientConfig from the outbound's already-resolved flat fields.
/// Shared by the pooled stream factory (`new`) and the fallback dial
/// (`connect_with_command` → `dial_xhttp`) so both sides of the pool
/// handshake identically.
fn reality_client_config(config: &RealityOutboundConfig) -> RealityClientConfig {
    RealityClientConfig {
        public_key: config.public_key.clone(),
        server_name: config.server_name.clone(),
        short_id: config.short_id.clone(),
        fingerprint: config.fingerprint.clone(),
        post_quantum: config.post_quantum,
        mldsa65_verify: config.mldsa65_verify.clone(),
    }
}

/// Uplink dial plan of the REALITY xhttp shape. Shared by the pool (`new`)
/// and `dial_xhttp` so both build requests with the same authority rules.
fn xhttp_uplink_plan(config: &RealityOutboundConfig) -> XHttpDialPlan {
    let cfg = config
        .xhttp
        .as_ref()
        .expect("xhttp_uplink_plan called without xhttp settings");
    // Request authority: config host > serverName >
    // dial address.
    let host = if cfg.host.is_empty() {
        config.server_name.clone()
    } else {
        cfg.host.clone()
    };
    let host = if host.is_empty() {
        config.server_addr.clone()
    } else {
        host
    };
    XHttpDialPlan {
        cfg: cfg.clone(),
        host,
        mode: cfg.mode,
        version: HttpVersion::H2,
        reality: true,
    }
}

/// REALITY outbound - encrypted proxy connection.
#[derive(Clone)]
pub struct RealityOutbound {
    tag: String,
    config: RealityOutboundConfig,
    /// h2 session pool for the stream-one xhttp shape (`None` for every
    /// other xhttp shape and network). Shared by every connection this
    /// outbound establishes; see `xray_transport::xhttp::pool`.
    xhttp_pool: Option<std::sync::Arc<XhttpStreamPool>>,
}

impl std::fmt::Debug for RealityOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityOutbound")
            .field("tag", &self.tag)
            .field("config", &self.config)
            .field("xhttp_pool", &self.xhttp_pool.is_some())
            .finish()
    }
}

impl RealityOutbound {
    /// Create a new REALITY outbound.
    pub fn new(tag: impl Into<String>, config: RealityOutboundConfig) -> Self {
        // One h2 session pool per outbound, built when the xhttp shape
        // resolves to stream-one without a download dialer (auto's REALITY
        // default). Every other shape (stream-up, packet-up,
        // downloadSettings) keeps the per-session dial in `dial_xhttp`:
        // their session GET/POST pairing wants its own connection.
        let xhttp_pool = config
            .xhttp
            .as_ref()
            .filter(|_| config.download.is_none())
            .and_then(|cfg| {
                if cfg.mode.resolve(true, false) != XHttpMode::StreamOne {
                    return None;
                }
                let server_addr = format!("{}:{}", config.server_addr, config.server_port);
                Some(std::sync::Arc::new(XhttpStreamPool::new(
                    xhttp_uplink_plan(&config),
                    reality_stream_factory(server_addr, reality_client_config(&config)),
                )))
            });
        Self {
            tag: tag.into(),
            config,
            xhttp_pool,
        }
    }

    /// Create from OutboundConfig.
    pub fn from_config(config: &OutboundConfig) -> ProxyResult<Self> {
        let reality_config = RealityOutboundConfig::from_config(config)?;
        let tag = if config.tag.is_empty() {
            "reality-out".to_string()
        } else {
            config.tag.clone()
        };
        Ok(Self::new(tag, reality_config))
    }

    /// Get the outbound tag.
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// The configured VLESS flow (empty when none).
    pub(crate) fn flow(&self) -> &str {
        &self.config.flow
    }

    /// Establish the 666-form XUDP connection for a Vision UDP association
    /// (docs/01a §8.5; docs/design/udp-over-mux-xudp.md).
    ///
    /// Vision UDP rides `command = Mux` towards `v1.mux.cool:666` in
    /// packet mode; the request still carries the Vision addon,
    /// so the connection keeps Vision framing. UDP/443 is refused locally
    /// unless the flow carried the `-udp443` suffix (checked before the
    /// rewrite). The connection lives as long as the UDP
    /// association.
    pub(crate) async fn connect_xudp(
        &self,
        dest: &Destination,
        source: Option<std::net::SocketAddr>,
    ) -> ProxyResult<crate::handler::xudp::XudpFlow> {
        if dest.port == 443 && !self.config.allow_udp443 {
            return Err(xray_vless::VlessError::UnsupportedFlow(
                "XTLS rejected UDP/443 traffic".into(),
            )
            .into());
        }
        // Command::Mux headers carry no address/port on the wire; `dest` is
        // a formality here and the real target rides the opening New frame
        // (see `xudp::XudpFlow`).
        let mut conn = self.connect_with_command(dest, Command::Mux).await?;
        conn.send_vless_request().await?;
        let stream = conn.into_vision_stream().await?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(crate::handler::xudp::XudpFlow::new(
            Box::new(writer),
            Box::new(reader),
            dest.clone(),
            crate::handler::xudp::global_id(source, dest),
        ))
    }

    /// Connect to REALITY server and establish an encrypted channel for a
    /// TCP destination (the default VLESS command).
    pub async fn connect(&self, dest: &Destination) -> ProxyResult<RealityOutboundConnection> {
        self.connect_with_command(dest, Command::Tcp).await
    }

    /// Connect to REALITY server and establish an encrypted channel with an
    /// explicit VLESS command (TCP or UDP).
    pub async fn connect_with_command(
        &self,
        dest: &Destination,
        command: Command,
    ) -> ProxyResult<RealityOutboundConnection> {
        if command == Command::Udp && self.config.flow == FLOW_VISION {
            return Err(xray_vless::VlessError::UnsupportedFlow(format!(
                "{} does not support UDP",
                FLOW_VISION
            ))
            .into());
        }
        let server_addr = format!("{}:{}", self.config.server_addr, self.config.server_port);
        info!("[REALITY-OUT] Connecting to server: {}", server_addr);

        let client_config = reality_client_config(&self.config);

        // XHTTP requests ride self-contained streams: each factory call dials TCP
        // and performs its own REALITY handshake, so the outer connection
        // performs no handshake of its own (no wasted one). The per-connection
        // key_share_group is unknown here; it is per underlying connection.
        if self.config.xhttp.is_some() {
            let stream = match &self.xhttp_pool {
                // The stream-one shape rides the outbound's h2 session pool:
                // no per-session REALITY handshake.
                Some(pool) => pool
                    .dial_stream_one()
                    .await
                    .map_err(|e| ProxyError::Connection(format!("xhttp dial: {e}")))?,
                None => OutboundChannel::dial_xhttp(&self.config, client_config).await?,
            };
            return Ok(RealityOutboundConnection {
                channel: RequestChannel::Unsent(OutboundChannel::Xhttp(Box::new(stream))),
                uuid: self.config.uuid.clone(),
                flow: self.config.flow.clone(),
                dest: dest.clone(),
                command,
                key_share_group: 0,
            });
        }

        let connector =
            RealityConnector::new(client_config)?.with_timeout(OUTBOUND_ESTABLISH_TIMEOUT);
        let result = connector.connect_to(&server_addr).await.inspect_err(|e| {
            warn!(
                stage = %Stage::Dial,
                error_class = %ErrorClass::of_reality(e),
                dest = %server_addr,
                "reality outbound establishment failed: {e}"
            );
        })?;

        match result {
            HandshakeResult::Success {
                stream,
                auth_key: _,
                client_app_keys,
                server_app_keys,
                key_share_group,
                algorithm,
            } => {
                info!(
                    "[REALITY-OUT] Handshake successful (key share group 0x{:04x})",
                    key_share_group
                );

                // Client writes with client_app_keys, reads with server_app_keys
                let transport = RealityTransport::with_config(
                    stream,
                    &client_app_keys,
                    &server_app_keys,
                    TransportConfig {
                        aead_algorithm: algorithm,
                        ..Default::default()
                    },
                )
                .map_err(ProxyError::from)?;

                Ok(RealityOutboundConnection {
                    channel: RequestChannel::Unsent(OutboundChannel::Direct(Box::new(transport))),
                    uuid: self.config.uuid.clone(),
                    flow: self.config.flow.clone(),
                    dest: dest.clone(),
                    command,
                    key_share_group,
                })
            }
            HandshakeResult::RealCertificate => Err(ProxyError::Connection(
                "REALITY server returned a real certificate (fallback target); aborting".into(),
            )),
            HandshakeResult::Failed { reason } => Err(ProxyError::Connection(format!(
                "REALITY handshake failed: {reason}"
            ))),
        }
    }
}

/// Active REALITY outbound connection.
pub struct RealityOutboundConnection {
    /// Encrypted channel to the server: the raw REALITY stream or an XHTTP
    /// session multiplexed over per-request REALITY streams.
    channel: RequestChannel<OutboundChannel>,
    /// VLESS UUID.
    uuid: String,
    /// XTLS flow configured for the user.
    flow: String,
    /// Destination.
    dest: Destination,
    /// VLESS command this connection was established for.
    command: Command,
    /// Named group of the negotiated TLS key_share (direct mode only;
    /// 0 for XHTTP where each connection negotiates independently).
    key_share_group: u16,
}

enum RequestChannel<C> {
    Unsent(C),
    Interrupted,
    Sent(C),
}

impl<C> RequestChannel<C> {
    async fn send(&mut self, request: &[u8]) -> ProxyResult<()>
    where
        C: AsyncWrite + Unpin,
    {
        let mut channel = match std::mem::replace(self, Self::Interrupted) {
            Self::Interrupted => {
                return Err(ProxyError::Protocol("VLESS request interrupted".into()));
            }
            Self::Sent(channel) => {
                *self = Self::Sent(channel);
                return Err(ProxyError::Protocol("VLESS request already sent".into()));
            }
            Self::Unsent(channel) => channel,
        };
        channel.write_all(request).await?;
        channel.flush().await?;
        *self = Self::Sent(channel);
        Ok(())
    }

    fn into_sent(self) -> ProxyResult<C> {
        match self {
            Self::Unsent(_) => Err(ProxyError::Protocol("VLESS request not sent".into())),
            Self::Sent(channel) => Ok(channel),
            Self::Interrupted => Err(ProxyError::Protocol("VLESS request interrupted".into())),
        }
    }
}

/// The encrypted byte channel of one outbound connection.
enum OutboundChannel {
    /// One REALITY-encrypted TCP stream (direct mode).
    Direct(Box<RealityTransport<TcpStream>>),
    /// One XHTTP session over per-request REALITY streams (`network: "xhttp"`).
    Xhttp(Box<XhttpStream>),
}

impl AsyncRead for OutboundChannel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Direct(transport) => Pin::new(transport.as_mut()).poll_read(cx, buf),
            Self::Xhttp(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for OutboundChannel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Direct(transport) => Pin::new(transport.as_mut()).poll_write(cx, buf),
            Self::Xhttp(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Direct(transport) => Pin::new(transport.as_mut()).poll_flush(cx),
            Self::Xhttp(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Direct(transport) => Pin::new(transport.as_mut()).poll_shutdown(cx),
            Self::Xhttp(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

impl OutboundChannel {
    /// Dial one VLESS connection over REALITY+XHTTP. Every XHTTP request
    /// rides its own underlying stream: each factory call performs a fresh TCP dial
    /// plus REALITY handshake, one per request.
    async fn dial_xhttp(
        config: &RealityOutboundConfig,
        client_config: RealityClientConfig,
    ) -> ProxyResult<XhttpStream> {
        config
            .xhttp
            .as_ref()
            .expect("dial_xhttp called without xhttp settings");
        let server_addr = format!("{}:{}", config.server_addr, config.server_port);
        let plan = xhttp_uplink_plan(config);
        let factory = reality_stream_factory(server_addr, client_config);
        // Download dialer (`downloadSettings`, 01a §10.5): its own dial
        // address, security and request authority. The session id is shared
        // with the uplink and the server ties both connections together by
        // it, so a split deployment must land both on the same hub. With no
        // download dialer, auto resolves to stream-one
        // and an explicit stream-up keeps both directions on the one h2
        // connection (the h2 dialers fall back to the uplink factory when
        // None).
        let download = config.download.as_ref().map(|dl| DownloadDialer {
            plan: XHttpDialPlan {
                cfg: dl.xhttp.clone(),
                host: dl.host.clone(),
                mode: dl.xhttp.mode,
                // REALITY always speaks h2; a TLS download follows its
                // configured ALPN (01a §10.2/§11.4).
                version: decide_http_version(
                    dl.reality.is_some(),
                    dl.tls.as_ref().map(|tls| tls.alpn()),
                ),
                reality: dl.reality.is_some(),
            },
            factory: download_stream_factory(dl),
        });
        dial(plan, factory, download)
            .await
            .map_err(|e| ProxyError::Connection(format!("xhttp dial: {e}")))
    }
}

impl RealityOutboundConnection {
    /// Named group of the negotiated TLS key_share
    /// (0x001d X25519, 0x11ec X25519MLKEM768).
    pub fn key_share_group(&self) -> u16 {
        self.key_share_group
    }

    /// Send the VLESS request once. A failed or cancelled write closes the channel.
    ///
    /// Only the request is written. The 2-byte response header is consumed
    /// by the relay's downlink side (the private `VlessResponseLayer` adapter): official
    /// xray clients start the uplink without waiting for the response, and
    /// the response header is deferred until the first downlink data
    /// chunk — waiting for it here would deadlock against such
    /// servers until their connIdle teardown.
    pub async fn send_vless_request(&mut self) -> ProxyResult<()> {
        let uuid = Uuid::parse(&self.uuid)?;

        // Create VLESS request; a Vision flow travels in the header addons
        // (the addon is encoded only for the Vision flow).
        let addon = if self.flow == FLOW_VISION {
            bytes::Bytes::from(VlessAddons::flow(FLOW_VISION).encode())
        } else {
            bytes::Bytes::new()
        };
        let request = VlessRequest {
            version: 0,
            uuid,
            addon,
            command: self.command,
            port: self.dest.port,
            address: self.dest.address.clone(),
        };

        let request_bytes = request.to_bytes()?;
        self.channel.send(&request_bytes).await?;

        debug!(
            "[REALITY-OUT] Sent VLESS request to {}:{}",
            self.dest.address, self.dest.port
        );

        Ok(())
    }

    /// Whether this connection runs the Vision flow (per its config).
    pub fn uses_vision(&self) -> bool {
        self.flow == FLOW_VISION
    }

    /// Convert the connection into a Vision-framed duplex stream for TCP
    /// relay (call after [`Self::send_vless_request`]).
    ///
    /// The read side consumes the VLESS response header before the Vision
    /// frames; the write side emits the padding-only frame that hides the
    /// request header's length signature (the padding-only `[nil]` frame). The
    /// Direct hooks flip the transport's matching direction to raw copy.
    /// Vision requires the raw REALITY stream (it hooks the encrypted
    /// transport for direct copy), so XHTTP connections never take this
    /// path — the combination is rejected at startup.
    pub(crate) async fn into_vision_stream(self) -> ProxyResult<VisionTcpStream> {
        let OutboundChannel::Direct(transport) = self.channel.into_sent()? else {
            return Err(ProxyError::Protocol(
                "vision flow requires the raw REALITY transport".into(),
            ));
        };
        let uuid = Uuid::parse(&self.uuid)?;
        let switch = transport.direct_switch();
        let read_switch = switch.clone();
        let write_switch = switch.clone();
        let shared = VisionShared::new(uuid.0);
        let (transport_read, transport_write) = tokio::io::split(*transport);

        let read_hook: DirectHook = {
            let switch = read_switch;
            Arc::new(move || switch.start_read())
        };
        let write_hook: DirectHook = {
            let switch = write_switch;
            Arc::new(move || switch.start_write())
        };

        let reader = VisionReader::new(
            VlessResponseLayer::new(transport_read),
            shared.clone(),
            Some(read_hook),
        );
        let mut writer = VisionWriter::new(transport_write, shared, Some(write_hook));
        writer.write_padding_only_frame().await?;
        Ok(VisionStream::new(reader, writer))
    }

    /// Relay data after [`Self::send_vless_request`] succeeds.
    ///
    /// Same relay policy as the inbounds (`traffic::relay_with_idle`: the
    /// shared connIdle budget). Kept as the in-process entry for the
    /// integration tests, which inspect the negotiated connection
    /// (`uses_vision`, `key_share_group`) before relaying.
    pub async fn relay<S>(self, local: S) -> ProxyResult<(u64, u64)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let stats = if self.flow == FLOW_VISION {
            let vision = self.into_vision_stream().await?;
            traffic::relay_with_idle(local, vision).await?
        } else {
            // The read side consumes the VLESS response header lazily; both
            // channel shapes relay identically behind it.
            let channel = VlessResponseLayer::new(self.channel.into_sent()?);
            traffic::relay_with_idle(local, channel).await?
        };
        if !stats.completed {
            warn!(
                "[REALITY-OUT] relay ended with error: {}",
                stats.error.as_deref().unwrap_or("unknown")
            );
        }
        Ok((stats.bytes_up, stats.bytes_down))
    }

    /// Ready-to-relay plain (non-Vision) stream: the read side consumes the
    /// VLESS response header before payload bytes.
    pub(crate) fn into_plain_stream(self) -> ProxyResult<Box<dyn AsyncStream>> {
        Ok(Box::new(VlessResponseLayer::new(self.channel.into_sent()?)))
    }

    /// Take the direct transport before sending a request or after a complete
    /// request (mux tunnels). XHTTP and interrupted writes have no raw transport.
    pub fn into_transport(self) -> ProxyResult<RealityTransport<TcpStream>> {
        let channel = match self.channel {
            RequestChannel::Unsent(channel) | RequestChannel::Sent(channel) => channel,
            RequestChannel::Interrupted => {
                return Err(ProxyError::Protocol("VLESS request interrupted".into()));
            }
        };
        match channel {
            OutboundChannel::Direct(transport) => Ok(*transport),
            OutboundChannel::Xhttp(_) => Err(ProxyError::Connection(
                "mux.cool requires the raw REALITY transport; unsupported with xhttp".into(),
            )),
        }
    }

    /// Consume the connection into split halves for a UDP association route.
    ///
    /// Call after [`Self::send_vless_request`]: the returned reader consumes
    /// the VLESS response header before yielding framed datagram bytes, the
    /// writer carries framed uplink bytes.
    pub(crate) fn into_udp_parts(
        self,
    ) -> ProxyResult<(
        Box<dyn AsyncWrite + Unpin + Send>,
        Box<dyn AsyncRead + Unpin + Send>,
    )> {
        let (reader, writer) = match self.channel.into_sent()? {
            OutboundChannel::Direct(transport) => {
                let (reader, writer) = tokio::io::split(*transport);
                let reader: Box<dyn AsyncRead + Unpin + Send> = Box::new(reader);
                let writer: Box<dyn AsyncWrite + Unpin + Send> = Box::new(writer);
                (reader, writer)
            }
            OutboundChannel::Xhttp(stream) => {
                let (reader, writer) = tokio::io::split(stream);
                let reader: Box<dyn AsyncRead + Unpin + Send> = Box::new(reader);
                let writer: Box<dyn AsyncWrite + Unpin + Send> = Box::new(writer);
                (reader, writer)
            }
        };
        Ok((writer, Box::new(VlessResponseLayer::new(reader))))
    }
}

/// Vision-framed TCP relay stream of a REALITY outbound: the downlink side
/// consumes the VLESS response header before the Vision frames.
pub(crate) type VisionTcpStream = VisionStream<
    VlessResponseLayer<tokio::io::ReadHalf<RealityTransport<TcpStream>>>,
    tokio::io::WriteHalf<RealityTransport<TcpStream>>,
>;

/// Underlying-stream factory of one download dialer: its own dial address
/// plus the configured security layer — REALITY, standard TLS, or none.
fn download_stream_factory(dl: &DownloadOutboundConfig) -> StreamFactory {
    if let Some(reality) = &dl.reality {
        reality_stream_factory(dl.addr.clone(), reality.clone())
    } else if let Some(tls) = &dl.tls {
        make_tls_factory(dl.addr.clone(), tls.clone())
    } else {
        make_tcp_factory(dl.addr.clone())
    }
}

/// Underlying-stream factory for XHTTP: every call dials a fresh
/// TCP connection and performs a fresh REALITY handshake on it: one
/// REALITY connection per request.
fn reality_stream_factory(
    server_addr: String,
    client_config: RealityClientConfig,
) -> StreamFactory {
    let connector = match RealityConnector::new(client_config) {
        Ok(connector) => Arc::new(connector.with_timeout(OUTBOUND_ESTABLISH_TIMEOUT)),
        Err(e) => {
            let message = e.to_string();
            return Arc::new(move || {
                let message = message.clone();
                Box::pin(async move { Err(std::io::Error::other(message)) })
                    as Pin<Box<dyn Future<Output = std::io::Result<BoxDuplex>> + Send>>
            });
        }
    };
    Arc::new(move || {
        let server_addr = server_addr.clone();
        let connector = Arc::clone(&connector);
        Box::pin(async move {
            match connector.connect_to(&server_addr).await {
                Ok(HandshakeResult::Success {
                    stream,
                    client_app_keys,
                    server_app_keys,
                    algorithm,
                    ..
                }) => RealityTransport::with_config(
                    stream,
                    &client_app_keys,
                    &server_app_keys,
                    TransportConfig {
                        aead_algorithm: algorithm,
                        ..Default::default()
                    },
                )
                .map(|transport| Box::new(transport) as BoxDuplex)
                .map_err(|e| io_error_from_reality(&e)),
                Ok(HandshakeResult::RealCertificate) => Err(std::io::Error::other(
                    "REALITY server returned a real certificate (fallback target)",
                )),
                Ok(HandshakeResult::Failed { reason }) => Err(std::io::Error::other(format!(
                    "REALITY handshake failed: {reason}"
                ))),
                Err(xray_reality::RealityError::Io(e)) => Err(e),
                Err(e) => Err(io_error_from_reality(&e)),
            }
        }) as Pin<Box<dyn Future<Output = std::io::Result<BoxDuplex>> + Send>>
    })
}

/// One-line io::Error translation for REALITY-layer failures.
fn io_error_from_reality(error: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, duplex};

    async fn direct_pair() -> (RealityOutboundConnection, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let keys = xray_tls::tls13_key_schedule::TrafficKeys::new(vec![0x42; 16], [0; 12]);
        let transport = RealityTransport::new(socket, &keys, &keys).unwrap();
        (
            RealityOutboundConnection {
                channel: RequestChannel::Unsent(OutboundChannel::Direct(Box::new(transport))),
                uuid: "00000000-0000-4000-8000-000000000001".into(),
                flow: String::new(),
                dest: Destination::from_host("example.org", 443),
                command: Command::Tcp,
                key_share_group: 0x001d,
            },
            peer,
        )
    }

    #[tokio::test]
    async fn raw_access_is_valid_before_and_after_send_but_relay_requires_send() {
        let (conn, _peer) = direct_pair().await;
        assert!(conn.into_transport().is_ok());
        let (conn, peer) = direct_pair().await;
        drop(peer);
        let (local, other) = duplex(1);
        drop(other);
        assert!(matches!(
            conn.relay(local).await,
            Err(ProxyError::Protocol(_))
        ));
        let (mut conn, _peer) = direct_pair().await;
        conn.send_vless_request().await.unwrap();
        assert!(conn.send_vless_request().await.is_err());
        assert!(conn.into_transport().is_ok());
    }

    #[tokio::test]
    async fn only_one_request_can_precede_relay() {
        assert!(
            RequestChannel::Unsent(tokio::io::sink())
                .into_sent()
                .is_err()
        );
        let (writer, mut peer) = duplex(64);
        let mut channel = RequestChannel::Unsent(writer);
        channel.send(b"request").await.unwrap();
        assert!(channel.send(b"duplicate").await.is_err());
        channel
            .into_sent()
            .unwrap()
            .write_all(b"data")
            .await
            .unwrap();
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"requestdata");
    }

    #[tokio::test]
    async fn cancelled_partial_request_drops_transport_and_blocks_retry() {
        let (writer, mut peer) = duplex(1);
        let mut channel = RequestChannel::Unsent(writer);
        tokio::select! {
            biased;
            _ = channel.send(b"request") => panic!("one byte cannot hold a request"),
            byte = peer.read_u8() => assert_eq!(byte.unwrap(), b'r'),
        }
        assert!(channel.send(b"retry").await.is_err());
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert!(channel.into_sent().is_err());
    }

    #[tokio::test]
    async fn failed_request_is_not_reusable() {
        let (writer, peer) = duplex(1);
        drop(peer);
        let mut channel = RequestChannel::Unsent(writer);
        assert!(channel.send(b"request").await.is_err());
        assert!(matches!(channel, RequestChannel::Interrupted));
        assert!(channel.into_sent().is_err());
    }

    #[test]
    fn reality_password_precedes_public_key_when_nonempty() {
        for (fields, expected) in [
            (serde_json::json!({"password":"new"}), "new"),
            (serde_json::json!({"publicKey":"old"}), "old"),
            (
                serde_json::json!({"publicKey":"old","password":"new"}),
                "new",
            ),
            (serde_json::json!({"publicKey":"old","password":""}), "old"),
        ] {
            let settings = serde_json::from_value(fields).unwrap();
            assert_eq!(
                reality_client_config_from(&settings).unwrap().public_key,
                expected
            );
        }
    }
}
