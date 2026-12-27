//! Plain VLESS outbound (no REALITY): VLESS over TCP, WebSocket, HTTPUpgrade
//! or XHTTP with `security = none` or `security = tls`.
//!
//! Transport choice follows the outbound `streamSettings.network`. On the
//! stream transports the VLESS request header rides the first write after the
//! (optional) transport handshake — servers accept it either
//! pipelined into the handshake (ws early data) or as the first payload, and
//! we use the plain first-payload form. XHTTP carries the request in its own
//! HTTP streams instead (see `xray_transport::xhttp`).
//!
//! `security = tls` puts the TLS handshake on the TCP connection and the
//! transport upgrade on top of the encrypted stream.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};
use xray_transport::xhttp::pool::XhttpStreamPool;
use xray_transport::{HttpUpgradeConfig, HttpUpgradeStream, WebSocketConfig, WebSocketStream};
use xray_vless::PROTOCOL_VERSION;
use xray_vless::protocol::{Command, Uuid, VlessRequest};

use crate::error::{ErrorClass, ProxyError, ProxyResult, Stage};

use crate::config::{DEFAULT_ALPN, NetworkSettings, OutboundConfig, Security, Transport};
use crate::handler::timeouts::OUTBOUND_ESTABLISH_TIMEOUT;
use crate::handler::tls::TlsClientSettings;
use crate::inbound::AsyncStream;
use crate::outbound::Destination;
use xray_vless::addons::FLOW_VISION;

/// Extracted `vnext` fields: server address/port plus the single user's
/// UUID and normalized flow.
#[derive(Debug)]
pub(crate) struct VnextSettings {
    /// Server address.
    pub(crate) server_addr: String,
    /// Server port.
    pub(crate) server_port: u16,
    /// User UUID.
    pub(crate) uuid: String,
    /// Normalized flow: `""`, `none`, or [`FLOW_VISION`] (the `-udp443`
    /// suffix is folded into [`Self::allow_udp443`]).
    pub(crate) flow: String,
    /// The flow carried the `-udp443` suffix: the suffix is truncated
    /// back to Vision and `allowUDP443` set on the outbound;
    /// only the outbound UDP/443 gate consumes it.
    pub(crate) allow_udp443: bool,
}

/// Outbound-only flow suffix granting UDP/443; the
/// inbound whitelist never accepts it.
const FLOW_VISION_UDP443: &str = "xtls-rprx-vision-udp443";

/// Flow values accepted on a VLESS outbound user, shared with the JSON schema.
pub(crate) const OUTBOUND_FLOWS: &[&str] = &["", "none", FLOW_VISION, FLOW_VISION_UDP443];

fn parse_flow(user: &serde_json::Value) -> ProxyResult<(String, bool)> {
    let raw = match user.get("flow") {
        None | Some(serde_json::Value::Null) => "",
        Some(serde_json::Value::String(flow)) => flow.as_str(),
        Some(_) => {
            return Err(ProxyError::Outbound(
                "settings.vnext[0].users[0].flow: expected string or null".into(),
            ));
        }
    };
    if !OUTBOUND_FLOWS.contains(&raw) {
        return Err(ProxyError::Outbound(format!(
            "settings.vnext[0].users[0].flow: unknown flow '{raw}' in outbound user"
        )));
    }
    if raw == FLOW_VISION_UDP443 {
        Ok((FLOW_VISION.to_string(), true))
    } else {
        Ok((raw.to_string(), false))
    }
}

/// Validate that `container[key]` is a single-element array and return that
/// member.
fn only_member<'a>(
    container: &'a serde_json::Value,
    key: &str,
    path: &str,
) -> ProxyResult<&'a serde_json::Value> {
    let members = container.get(key).and_then(serde_json::Value::as_array);
    let found = members.map_or(0, Vec::len);
    match members.map(Vec::as_slice) {
        Some([only]) => Ok(only),
        Some([_, _, ..]) => Err(ProxyError::Outbound(format!(
            "{path}.{key}: \"{key}\" should have one and only one member (found {found}); \
             multiple entries in \"{key}\" require multiple VLESS outbounds and routing \
             balancer instead"
        ))),
        _ => Err(ProxyError::Outbound(format!(
            "{path}.{key}: \"{key}\" must contain exactly one member (found {found})"
        ))),
    }
}

/// Extract the shared `vnext` fields — server address/port and the single
/// user's UUID and flow — from outbound settings, validating the flow
/// against the whitelist (`""`, `none`, `xtls-rprx-vision`,
/// `xtls-rprx-vision-udp443`). Whether Vision is allowed is a transport
/// decision and stays with the caller (plain VLESS rejects it, REALITY
/// supports it).
pub(crate) fn parse_vnext(settings: &serde_json::Value) -> ProxyResult<VnextSettings> {
    let vnext = only_member(settings, "vnext", "settings")?;

    let server_addr = vnext
        .get("address")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ProxyError::Outbound("settings.vnext[0].address: missing server address".into())
        })?
        .to_string();
    let server_port_raw = vnext.get("port").and_then(|v| v.as_u64()).ok_or_else(|| {
        ProxyError::Outbound("settings.vnext[0].port: missing server port".into())
    })?;
    // Reject out-of-range ports instead of silently truncating
    // (`70000 as u16` would dial 4464).
    let server_port = u16::try_from(server_port_raw).map_err(|_| {
        ProxyError::Outbound(format!(
            "settings.vnext[0].port: server port {server_port_raw} out of range"
        ))
    })?;

    let user = only_member(vnext, "users", "settings.vnext[0]")?;
    let uuid = user
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ProxyError::Outbound("settings.vnext[0].users[0].id: missing user UUID".into())
        })?
        .to_string();
    let (flow, allow_udp443) = parse_flow(user)?;

    Ok(VnextSettings {
        server_addr,
        server_port,
        uuid,
        flow,
        allow_udp443,
    })
}

/// Transport dialer selected from `streamSettings`.
#[derive(Clone, Debug)]
enum TransportDialer {
    /// Raw TCP (no transport upgrade).
    Tcp,
    /// WebSocket upgrade (RFC 6455, xray `wsSettings` semantics).
    Ws(WebSocketConfig),
    /// HTTPUpgrade pseudo-upgrade (xray `httpupgradeSettings` semantics).
    HttpUpgrade(HttpUpgradeConfig),
    /// XHTTP session transport (xray `xhttpSettings` semantics); every
    /// request dials its own TCP connection (with security=none the auto
    /// rules resolve to h1 packet-up). Boxed: the dial plans are enum-sized
    /// state and the dialer rides in [`crate::dispatcher::OutboundRef`]
    /// clones on every relay.
    Xhttp(Box<XhttpDialer>),
}

/// Resolved dial shapes for the XHTTP transport: the uplink plan plus the
/// optional separate download dialer (`downloadSettings`).
#[derive(Clone)]
struct XhttpDialer {
    plan: xray_transport::xhttp::client::XHttpDialPlan,
    /// `None` rides the uplink connections.
    download: Option<XhttpDownloadDialer>,
    /// Uplink stream factory, lifted out of `establish` so the session
    /// pool and the plain dial share the same dial behavior.
    factory: xray_transport::xhttp::client::StreamFactory,
    /// h2 session pool for the stream-one shape; `None` for every other
    /// shape. See `xray_transport::xhttp::pool`.
    pool: Option<Arc<XhttpStreamPool>>,
}

impl std::fmt::Debug for XhttpDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpDialer")
            .field("plan", &self.plan)
            .field("download", &self.download)
            .field("pool", &self.pool.is_some())
            .finish()
    }
}

/// Download dialer resolved from `downloadSettings` for the plain VLESS
/// outbound (security=none or tls): its own dial address, request plan and
/// TLS layer; the factory is the same plain TCP dialer as the uplink's.
#[derive(Clone, Debug)]
struct XhttpDownloadDialer {
    addr: String,
    plan: xray_transport::xhttp::client::XHttpDialPlan,
    /// The TLS layer of the download connection, when it speaks TLS.
    tls: Option<TlsClientSettings>,
}

/// Plain VLESS outbound.
#[derive(Clone, Debug)]
pub(crate) struct VlessOutbound {
    server_addr: String,
    server_port: u16,
    uuid: String,
    transport: TransportDialer,
    /// The TLS layer, when `security = tls`.
    tls: Option<TlsClientSettings>,
}

impl VlessOutbound {
    /// Parse from an outbound config whose `streamSettings` select a
    /// non-REALITY transport. `security: tls` runs the standard TLS client
    /// on the TCP connection; `security: reality` is handled by
    /// [`crate::handler::reality::outbound::RealityOutbound`] before this
    /// constructor is reached.
    pub fn from_config(config: &OutboundConfig) -> ProxyResult<Self> {
        let vnext = parse_vnext(&config.settings)?;
        let (server_addr, server_port, uuid, flow) =
            (vnext.server_addr, vnext.server_port, vnext.uuid, vnext.flow);

        // Vision rides the REALITY transport's direct switch; reject it for
        // plain transports at config time.
        ensure_no_vision(&flow)?;

        let stream = config
            .stream_settings
            .as_ref()
            .ok_or_else(|| ProxyError::Outbound("missing streamSettings".into()))?;
        // The security layer comes from the shared vocabulary so an odd
        // spelling cannot be accepted by validation yet rejected here.
        let tls_requested = match stream.security_kind().map_err(ProxyError::Outbound)? {
            Security::Tls => true,
            Security::None => false,
            Security::Reality => {
                // Dispatch builds `RealityOutbound` for REALITY, so this is
                // unreachable from the compiled config path.
                return Err(ProxyError::Outbound(
                    "unsupported security \"reality\" for plain VLESS".into(),
                ));
            }
        };
        // The ALPN the configuration sets, if any; the HTTP version of the
        // XHTTP transport follows it.
        let configured_alpn: &[String] = stream
            .tls_settings
            .as_ref()
            .map(|tls| tls.alpn.as_slice())
            .unwrap_or(&[]);

        // The ALPN the transport needs when the configuration does not set
        // one: ws/httpupgrade speak
        // http/1.1, everything else offers the h2 + http/1.1 default.
        let default_alpn: &[&str] = match stream.network {
            Transport::Ws | Transport::HttpUpgrade => &["http/1.1"],
            Transport::Tcp | Transport::Xhttp => &DEFAULT_ALPN,
        };

        // The TLS layer sits on the TCP connection, below the transport;
        // resolved once here so the transport dialers and the xhttp session
        // pool share it.
        let tls = if tls_requested {
            Some(TlsClientSettings::resolve(
                stream.tls_settings.as_ref(),
                &format!("{}:{}", server_addr, server_port),
                default_alpn,
            )?)
        } else {
            None
        };

        let transport = match stream.network_settings().map_err(ProxyError::Outbound)? {
            NetworkSettings::Tcp => TransportDialer::Tcp,
            NetworkSettings::Ws(ws) => TransportDialer::Ws(ws.to_client_config()),
            NetworkSettings::HttpUpgrade(hu) => {
                TransportDialer::HttpUpgrade(hu.to_client_config().map_err(ProxyError::Outbound)?)
            }
            NetworkSettings::Xhttp(settings) => {
                let cfg = settings.to_client_config().map_err(ProxyError::Outbound)?;
                // The HTTP version follows the configured ALPN when the
                // connection speaks TLS.
                // The client leaves the TLS ALPN at the default
                // (h2 + http/1.1) when the configuration sets none; the
                // offer is not narrowed to the decided version.
                let version = xray_transport::xhttp::decide_http_version(
                    false,
                    tls_requested.then_some(configured_alpn),
                );
                // Request authority: config host > TLS
                // server name > dial address.
                let host = if cfg.host.is_empty() {
                    let server_name = stream
                        .tls_settings
                        .as_ref()
                        .map(|tls| tls.server_name.as_str())
                        .unwrap_or_default();
                    if server_name.is_empty() {
                        server_addr.clone()
                    } else {
                        server_name.to_string()
                    }
                } else {
                    cfg.host.clone()
                };
                let mode = cfg.mode;
                let plan = xray_transport::xhttp::client::XHttpDialPlan {
                    host,
                    cfg,
                    mode,
                    version,
                    reality: false,
                };
                // `downloadSettings` (client-only, 01a §10.5): the download
                // connection has its own address, authority and security.
                // Destination fields are validated at startup
                // (`validate_download_settings`).
                let download = settings
                    .download_settings
                    .as_deref()
                    .map(|dl| {
                        let dl_tls = match dl
                            .security_kind()
                            .map_err(|e| ProxyError::Outbound(format!("downloadSettings: {e}")))?
                        {
                            Security::None => None,
                            Security::Tls => Some(TlsClientSettings::resolve(
                                dl.tls_settings.as_ref(),
                                &format!(
                                    "{}:{}",
                                    dl.address.as_deref().expect("validated at startup"),
                                    dl.port.expect("validated at startup")
                                ),
                                default_alpn,
                            )?),
                            Security::Reality => {
                                return Err(ProxyError::Outbound(
                                    "downloadSettings: unsupported security \"reality\" for plain \
                                     VLESS (none, tls)"
                                        .into(),
                                ));
                            }
                        };
                        // `validate_download_settings` requires the download
                        // network to be xhttp; a block on another network is a
                        // configuration error.
                        let Some(dl_xhttp) = dl
                            .network_settings()
                            .map_err(|e| ProxyError::Outbound(format!("downloadSettings: {e}")))?
                            .xhttp()
                        else {
                            return Err(ProxyError::Outbound(format!(
                                "downloadSettings only supports network=xhttp, got {:?}",
                                dl.network.as_str()
                            )));
                        };
                        let dl_cfg = dl_xhttp.to_client_config().map_err(ProxyError::Outbound)?;
                        let addr = format!(
                            "{}:{}",
                            dl.address.as_deref().expect("validated at startup"),
                            dl.port.expect("validated at startup")
                        );
                        // Authority: config host > TLS
                        // server name > dial address.
                        let dl_host = if dl_cfg.host.is_empty() {
                            let server_name = dl
                                .tls_settings
                                .as_ref()
                                .map(|tls| tls.server_name.as_str())
                                .unwrap_or_default();
                            if server_name.is_empty() {
                                addr.clone()
                            } else {
                                server_name.to_string()
                            }
                        } else {
                            dl_cfg.host.clone()
                        };
                        let dl_mode = dl_cfg.mode;
                        let dl_version = xray_transport::xhttp::decide_http_version(
                            false,
                            dl_tls.as_ref().map(|_| {
                                dl.tls_settings
                                    .as_ref()
                                    .map(|tls| tls.alpn.as_slice())
                                    .unwrap_or(&[])
                            }),
                        );
                        Ok(XhttpDownloadDialer {
                            addr,
                            plan: xray_transport::xhttp::client::XHttpDialPlan {
                                host: dl_host,
                                cfg: dl_cfg,
                                mode: dl_mode,
                                version: dl_version,
                                reality: false,
                            },
                            tls: dl_tls,
                        })
                    })
                    .transpose()?;
                xray_transport::xhttp::validate_xhttp_mode(
                    plan.mode,
                    plan.version,
                    plan.reality,
                    download.is_some(),
                )
                .map_err(ProxyError::Outbound)?;
                // Uplink stream factory, lifted here so the session pool
                // and the plain dial share the exact same dial behavior.
                let uplink_addr = format!("{}:{}", server_addr, server_port);
                let factory = match &tls {
                    Some(tls) => make_tls_factory(uplink_addr, tls.clone()),
                    None => make_tcp_factory(uplink_addr),
                };
                // Pool only the sessionless stream-one shape on h2 without a
                // download dialer: the session GET/POST pairing of packet-up
                // / stream-up and split downloadSettings want their own
                // per-session connections (see `xray_transport::xhttp::pool`).
                // Without TLS plain xhttp stays h1; auto resolves to
                // packet-up, so only an explicit stream-one lands here.
                let pool = (download.is_none()
                    && version == xray_transport::xhttp::HttpVersion::H2
                    && mode.resolve(false, false) == xray_transport::xhttp::XHttpMode::StreamOne)
                    .then(|| {
                        std::sync::Arc::new(XhttpStreamPool::new(plan.clone(), factory.clone()))
                    });
                TransportDialer::Xhttp(Box::new(XhttpDialer {
                    plan,
                    download,
                    factory,
                    pool,
                }))
            }
        };

        Ok(Self {
            server_addr,
            server_port,
            uuid,
            transport,
            tls,
        })
    }

    /// Connect and establish the VLESS channel for a TCP destination.
    pub async fn connect(
        &self,
        dest: &Destination,
    ) -> ProxyResult<VlessResponseLayer<Box<dyn AsyncStream>>> {
        self.connect_with_command(dest, Command::Tcp).await
    }

    /// Connect with an explicit VLESS command (TCP or UDP).
    pub async fn connect_with_command(
        &self,
        dest: &Destination,
        command: Command,
    ) -> ProxyResult<VlessResponseLayer<Box<dyn AsyncStream>>> {
        self.establish(dest, command, OUTBOUND_ESTABLISH_TIMEOUT)
            .await
    }

    /// Establish the transport (TCP dial plus optional ws/httpupgrade
    /// upgrade) under one wall-clock budget. The VLESS response header
    /// stays outside the window: it is consumed lazily by the relay's
    /// downlink side (`VlessResponseLayer`) — awaiting it here would
    /// deadlock against servers that defer the response until the first
    /// downlink chunk.
    async fn establish(
        &self,
        dest: &Destination,
        command: Command,
        establish_timeout: Duration,
    ) -> ProxyResult<VlessResponseLayer<Box<dyn AsyncStream>>> {
        let server_addr = format!("{}:{}", self.server_addr, self.server_port);
        info!("[VLESS-OUT] Connecting to server: {}", server_addr);

        let mut stream = tokio::time::timeout(establish_timeout, async {
            // XHTTP dials its own TCP connections (one per request),
            // so the pre-dialed socket below would be wasted.
            if let TransportDialer::Xhttp(xhttp) = &self.transport {
                // The stream-one shape rides the outbound's h2 session pool
                // (no per-session TCP+TLS dial); every other shape dials
                // fresh, as before.
                let stream = match (&xhttp.pool, &xhttp.download) {
                    (Some(pool), None) => pool
                        .dial_stream_one()
                        .await
                        .map_err(|e| ProxyError::Connection(format!("xhttp dial: {e}")))?,
                    _ => {
                        // The download dialer (`downloadSettings`) dials its own
                        // plain TCP address; without it every connection shares the
                        // uplink factory (DisableKeepAlives semantics still give
                        // the GET its own connection).
                        let download = xhttp.download.as_ref().map(|dl| {
                            let factory = match &dl.tls {
                                Some(tls) => make_tls_factory(dl.addr.clone(), tls.clone()),
                                None => make_tcp_factory(dl.addr.clone()),
                            };
                            xray_transport::xhttp::client::DownloadDialer {
                                plan: dl.plan.clone(),
                                factory,
                            }
                        });
                        xray_transport::xhttp::client::dial(
                            xhttp.plan.clone(),
                            xhttp.factory.clone(),
                            download,
                        )
                        .await
                        .map_err(|e| ProxyError::Connection(format!("xhttp dial: {e}")))?
                    }
                };
                return Ok::<_, ProxyError>(Box::new(stream) as Box<dyn AsyncStream>);
            }

            let tcp = TcpStream::connect(&server_addr).await.inspect_err(|e| {
                warn!(
                    stage = %Stage::Dial,
                    error_class = %ErrorClass::of_io(e),
                    dest = %server_addr,
                    "vless outbound dial failed: {e}"
                );
            })?;
            debug!("[VLESS-OUT] TCP connected to {}", server_addr);
            // Dial with TCP_NODELAY: small interactive writes (the
            // VLESS header, ws/httpupgrade request) never wait on Nagle +
            // delayed ACK. REALITY dials set it in the handshake layer.
            tcp.set_nodelay(true)
                .map_err(|e| ProxyError::Connection(e.to_string()))?;

            // The TLS handshake runs on the TCP connection; the transport
            // upgrade rides on top of the encrypted stream.
            let secured: Box<dyn AsyncStream> = match &self.tls {
                Some(tls) => {
                    debug!(
                        "[VLESS-OUT] TLS handshake with {} (SNI {}, ALPN {:?})",
                        server_addr,
                        tls.server_name(),
                        tls.alpn()
                    );
                    Box::new(tls.connect(tcp).await.inspect_err(|e| {
                        warn!(
                            stage = %Stage::Dial,
                            error_class = %ErrorClass::of_proxy(e),
                            dest = %server_addr,
                            "vless outbound TLS handshake failed: {e}"
                        );
                    })?)
                }
                None => Box::new(tcp),
            };

            Ok::<_, ProxyError>(match &self.transport {
                TransportDialer::Tcp => secured,
                TransportDialer::Ws(config) => {
                    // xray Host priority: settings host > serverName (n/a
                    // without TLS) > dial address.
                    let host = if config.host.is_empty() {
                        self.server_addr.clone()
                    } else {
                        config.host.clone()
                    };
                    let (stream, _leftover) =
                        WebSocketStream::connect(secured, config, &host, None).await?;
                    Box::new(stream)
                }
                TransportDialer::HttpUpgrade(config) => {
                    let host = if config.host.is_empty() {
                        self.server_addr.clone()
                    } else {
                        config.host.clone()
                    };
                    let (stream, _leftover) =
                        HttpUpgradeStream::connect(secured, config, &host).await?;
                    Box::new(stream)
                }
                TransportDialer::Xhttp { .. } => unreachable!("handled above"),
            })
        })
        .await
        .map_err(|_| ProxyError::Timeout)??;

        let request = VlessRequest {
            version: PROTOCOL_VERSION,
            uuid: Uuid::parse(&self.uuid)?,
            addon: bytes::Bytes::new(),
            command,
            port: dest.port,
            address: dest.address.clone(),
        };
        write_request_header(&mut stream, &request).await?;
        debug!(
            "[VLESS-OUT] Sent VLESS request to {}:{}",
            dest.address, dest.port
        );
        Ok(VlessResponseLayer::new(stream))
    }
}

async fn write_request_header(
    stream: &mut (impl AsyncWrite + Unpin),
    request: &VlessRequest,
) -> ProxyResult<()> {
    stream.write_all(&request.to_bytes()?).await?;
    stream.flush().await?;
    Ok(())
}

/// TCP stream factory for XHTTP (one fresh connection per request; the
/// auto rules give security=none the h1 packet-up shape). Shared by the
/// plain VLESS outbound and the REALITY outbound's plain download
/// connections.
pub(crate) fn make_tcp_factory(
    server_addr: String,
) -> xray_transport::xhttp::client::StreamFactory {
    Arc::new(move || {
        let server_addr = server_addr.clone();
        Box::pin(async move {
            let tcp = TcpStream::connect(&server_addr).await?;
            // Nagle off on every dial: packet-up POSTs are small and
            // latency-sensitive.
            tcp.set_nodelay(true)?;
            Ok(Box::new(tcp) as xray_transport::xhttp::client::BoxDuplex)
        }) as Pin<Box<dyn std::future::Future<Output = std::io::Result<_>> + Send>>
    })
}

/// TCP stream factory for XHTTP over TLS (one fresh connection and one
/// handshake per request). Shared by the plain VLESS outbound and the
/// REALITY outbound's TLS download connections.
pub(crate) fn make_tls_factory(
    server_addr: String,
    tls: TlsClientSettings,
) -> xray_transport::xhttp::client::StreamFactory {
    Arc::new(move || {
        let server_addr = server_addr.clone();
        let tls = tls.clone();
        Box::pin(async move {
            let tcp = TcpStream::connect(&server_addr).await?;
            tcp.set_nodelay(true)?;
            let stream = tls
                .connect(tcp)
                .await
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
            Ok(Box::new(stream) as xray_transport::xhttp::client::BoxDuplex)
        }) as Pin<Box<dyn std::future::Future<Output = std::io::Result<_>> + Send>>
    })
}

/// Reject Vision flows for plain VLESS at config time (helper kept next to
/// the outbound so the error message names the transport constraint).
pub(crate) fn ensure_no_vision(flow: &str) -> ProxyResult<()> {
    if flow == FLOW_VISION {
        return Err(xray_vless::VlessError::UnsupportedFlow(format!(
            "{} requires the REALITY transport; plain VLESS does not support it",
            FLOW_VISION
        ))
        .into());
    }
    Ok(())
}

/// Downlink wrapper around the outbound transport: consumes and validates
/// the VLESS response header (2 bytes + addons) from the read side before
/// yielding payload bytes. Writes pass through untouched, so the uplink is
/// never gated on the response. Shared by the plain-VLESS and REALITY
/// outbounds (the response framing is plain VLESS protocol, not a REALITY
/// concern).
pub(crate) struct VlessResponseLayer<S> {
    inner: S,
    /// First two consumed bytes (the response header).
    header: [u8; 2],
    /// Total header+addon bytes consumed so far.
    consumed: usize,
    state: LayerState,
}

enum LayerState {
    /// Header/addons not yet fully consumed.
    Reading,
    /// Header consumed; reads pass through.
    Passing,
    /// Invalid response; reads fail from here on.
    Failed,
}

impl<S> VlessResponseLayer<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            header: [0; 2],
            consumed: 0,
            state: LayerState::Reading,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessResponseLayer<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.state {
            LayerState::Failed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VLESS response already rejected",
            ))),
            LayerState::Passing => Pin::new(&mut self.inner).poll_read(cx, buf),
            LayerState::Reading => {
                while self.consumed
                    < if self.consumed < 2 {
                        2
                    } else {
                        2 + self.header[1] as usize
                    }
                {
                    let mut byte = [0u8; 1];
                    let mut tmp = ReadBuf::new(&mut byte);
                    ready!(Pin::new(&mut self.inner).poll_read(cx, &mut tmp))?;
                    if tmp.filled().is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "connection closed inside the VLESS response header",
                        )));
                    }
                    let consumed = self.consumed;
                    if consumed < 2 {
                        self.header[consumed] = byte[0];
                    }
                    self.consumed = consumed + 1;

                    if self.consumed == 2 {
                        // Fixed header complete: validate the version now,
                        // before the addon bytes are consumed, and schedule
                        // those bytes for consumption; plain VLESS discards
                        // them.
                        let (version, addon_len) = (self.header[0], self.header[1]);
                        if version != PROTOCOL_VERSION {
                            self.state = LayerState::Failed;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "unexpected VLESS response version {version}, expected {PROTOCOL_VERSION}"
                                ),
                            )));
                        }
                        debug!(
                            "[VLESS-OUT] Received VLESS response: version={} addon_len={}",
                            version, addon_len
                        );
                    }
                }

                self.state = LayerState::Passing;
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessResponseLayer<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn buffered_request_header_reaches_peer_without_payload() {
        let (client, mut peer) = tokio::io::duplex(256);
        let mut stream = tokio::io::BufStream::with_capacity(256, 256, client);
        let request = VlessRequest {
            version: PROTOCOL_VERSION,
            uuid: Uuid::parse("00112233-4455-6677-8899-aabbccddeeff").unwrap(),
            addon: bytes::Bytes::new(),
            command: Command::Tcp,
            port: 443,
            address: Destination::domain("test", 443).address,
        };
        write_request_header(&mut stream, &request).await.unwrap();
        let expected = b"\0\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\0\x01\x01\xbb\x02\x04test";
        let mut received = vec![0; expected.len()];
        tokio::time::timeout(Duration::from_secs(1), peer.read_exact(&mut received))
            .await
            .expect("peer must receive the header without another write")
            .unwrap();
        assert_eq!(received, expected);
    }

    #[test]
    fn parse_vnext_requires_one_vnext_and_one_user() {
        let user = serde_json::json!({"id": "00112233-4455-6677-8899-aabbccddeeff"});
        let vnext = serde_json::json!({"address": "127.0.0.1", "port": 443, "users": [user]});
        let parsed = parse_vnext(&serde_json::json!({"vnext": [vnext.clone()]})).unwrap();
        assert_eq!(parsed.server_addr, "127.0.0.1");
        assert_eq!(parsed.server_port, 443);
        assert_eq!(parsed.uuid, "00112233-4455-6677-8899-aabbccddeeff");

        let multiple_vnext = serde_json::json!({"vnext": [vnext.clone(), vnext.clone()]});
        let err = parse_vnext(&multiple_vnext).unwrap_err().to_string();
        assert!(err.contains("settings.vnext"), "{err}");
        assert!(err.contains("one and only one"), "{err}");
        assert!(err.contains("multiple VLESS outbounds"), "{err}");
        assert!(err.contains("routing balancer"), "{err}");

        for missing in [serde_json::json!({}), serde_json::json!({"vnext": []})] {
            let err = parse_vnext(&missing).unwrap_err().to_string();
            assert!(err.contains("settings.vnext"), "{err}");
            assert!(err.contains("exactly one"), "{err}");
            assert!(!err.contains("balancer"), "{err}");
        }

        let multiple_users = serde_json::json!({
            "vnext": [{"address": "127.0.0.1", "port": 443, "users": [
                {"id": "00112233-4455-6677-8899-aabbccddeeff"},
                {"id": "00112233-4455-6677-8899-aabbccddeeff"}
            ]}]
        });
        let err = parse_vnext(&multiple_users).unwrap_err().to_string();
        assert!(err.contains("settings.vnext[0].users"), "{err}");
        assert!(err.contains("one and only one"), "{err}");
        assert!(err.contains("multiple VLESS outbounds"), "{err}");
        assert!(err.contains("routing balancer"), "{err}");

        let empty_users = serde_json::json!({
            "vnext": [{"address": "127.0.0.1", "port": 443, "users": []}]
        });
        let err = parse_vnext(&empty_users).unwrap_err().to_string();
        assert!(err.contains("settings.vnext[0].users"), "{err}");
        assert!(err.contains("exactly one"), "{err}");
        assert!(!err.contains("balancer"), "{err}");
    }

    #[test]
    fn parse_vnext_validates_flow_whitelist_and_type() {
        let settings = |flow: Option<serde_json::Value>| {
            let mut user = serde_json::json!({"id": "00112233-4455-6677-8899-aabbccddeeff"});
            if let Some(flow) = flow {
                user["flow"] = flow;
            }
            serde_json::json!({
                "vnext": [{"address": "127.0.0.1", "port": 443, "users": [user]}]
            })
        };
        assert_eq!(parse_vnext(&settings(None)).unwrap().flow, "");
        assert_eq!(
            parse_vnext(&settings(Some(serde_json::json!(null))))
                .unwrap()
                .flow,
            ""
        );
        for flow in OUTBOUND_FLOWS {
            let parsed = parse_vnext(&settings(Some(serde_json::json!(flow)))).unwrap();
            let (expected, allow_udp443) = if *flow == FLOW_VISION_UDP443 {
                (FLOW_VISION, true)
            } else {
                (*flow, false)
            };
            assert_eq!(parsed.flow, expected);
            assert_eq!(parsed.allow_udp443, allow_udp443);
        }
        for invalid in [
            serde_json::json!(42),
            serde_json::json!(true),
            serde_json::json!([]),
        ] {
            let err = parse_vnext(&settings(Some(invalid)))
                .unwrap_err()
                .to_string();
            assert!(err.contains("settings.vnext[0].users[0].flow"), "{err}");
            assert!(err.contains("string or null"), "{err}");
        }
        let err = parse_vnext(&settings(Some(serde_json::json!("bad-flow"))))
            .unwrap_err()
            .to_string();
        assert!(err.contains("settings.vnext[0].users[0].flow"), "{err}");
        assert!(err.contains("unknown flow"), "{err}");
    }

    #[tokio::test]
    async fn connect_sends_one_request_without_waiting_for_a_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let outbound = VlessOutbound {
            server_addr: "127.0.0.1".into(),
            server_port: listener.local_addr().unwrap().port(),
            uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
            transport: TransportDialer::Tcp,
            tls: None,
        };
        let dest = Destination::domain("test", 443);
        for (command, wire_command) in [(Command::Tcp, 1), (Command::Udp, 2)] {
            let mut connection = tokio::time::timeout(
                Duration::from_secs(2),
                outbound.connect_with_command(&dest, command),
            )
            .await
            .expect("connect must not wait for a response")
            .unwrap();
            connection.write_all(b"up").await.unwrap();
            connection.shutdown().await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            peer.read_to_end(&mut bytes).await.unwrap();
            let mut expected =
                b"\0\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\0".to_vec();
            expected.push(wire_command);
            expected.extend_from_slice(b"\x01\xbb\x02\x04testup");
            assert_eq!(bytes, expected);
            peer.write_all(b"\0\x01\xffdown").await.unwrap();
            peer.shutdown().await.unwrap();
            bytes.clear();
            connection.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"down");
        }
    }

    fn xhttp_outbound(mode: &str, security: &str, tls_alpn: Option<&[&str]>) -> OutboundConfig {
        let mut stream = serde_json::json!({
            "network": "xhttp",
            "security": security,
            "xhttpSettings": {"path": "/xhttp", "mode": mode}
        });
        if let Some(alpn) = tls_alpn {
            stream["tlsSettings"] = serde_json::json!({"alpn": alpn});
        }
        serde_json::from_value(serde_json::json!({
            "protocol": "vless",
            "tag": "xhttp-out",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": 443,
                    "users": [{"id": "00112233-4455-6677-8899-aabbccddeeff"}]
                }]
            },
            "streamSettings": stream
        }))
        .unwrap()
    }

    #[test]
    fn xhttp_stream_modes_reject_http11_transports_at_compile_time() {
        for mode in ["stream-one", "stream-up"] {
            let plaintext = VlessOutbound::from_config(&xhttp_outbound(mode, "none", None))
                .unwrap_err()
                .to_string();
            let tls_h1 =
                VlessOutbound::from_config(&xhttp_outbound(mode, "tls", Some(&["http/1.1"])))
                    .unwrap_err()
                    .to_string();
            for message in [plaintext, tls_h1] {
                assert!(message.contains("HTTP/2"), "{message}");
                assert!(message.contains("http/1.1"), "{message}");
                assert!(message.contains("plaintext"), "{message}");
                assert!(message.contains("TLS"), "{message}");
                assert!(message.contains(mode), "{message}");
                assert!(message.contains("\"auto\""), "{message}");
                assert!(message.contains("\"packet-up\""), "{message}");
                assert!(!message.contains("security=reality"), "{message}");
            }
        }
    }

    #[test]
    fn xhttp_http11_transports_accept_auto_and_packet_up() {
        for mode in ["", "auto", "packet-up"] {
            for (security, alpn) in [("none", None), ("tls", Some(&["http/1.1"][..]))] {
                let outbound = VlessOutbound::from_config(&xhttp_outbound(mode, security, alpn))
                    .unwrap_or_else(|e| panic!("{mode}/{security} must compile: {e}"));
                let TransportDialer::Xhttp(dialer) = outbound.transport else {
                    panic!("expected xhttp dialer");
                };
                assert_eq!(dialer.plan.version, xray_transport::xhttp::HttpVersion::H1);
                assert!(dialer.pool.is_none());
            }
        }
    }

    #[test]
    fn xhttp_stream_modes_accept_h2_transports_at_compile_time() {
        for (mode, alpn) in [
            ("stream-one", None),
            ("stream-up", None),
            ("stream-one", Some(&["h2", "http/1.1"][..])),
            ("stream-up", Some(&["h2", "http/1.1"][..])),
        ] {
            let outbound = VlessOutbound::from_config(&xhttp_outbound(mode, "tls", alpn))
                .unwrap_or_else(|e| panic!("{mode} over TLS h2 must compile: {e}"));
            let TransportDialer::Xhttp(dialer) = outbound.transport else {
                panic!("expected xhttp dialer");
            };
            assert_eq!(dialer.plan.version, xray_transport::xhttp::HttpVersion::H2);
        }
    }
}
