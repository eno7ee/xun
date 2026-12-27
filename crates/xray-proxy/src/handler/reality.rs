//! VLESS-over-REALITY inbound handler.
//!
//! Owns the per-inbound state and drives the two connection phases:
//! [`xray_reality::server_handshake`] performs the server-side REALITY
//! handshake (or relays the connection to the fallback target when
//! authentication fails), and `vless` serves the authenticated
//! connection — fallback routing first, then the shared post-authentication
//! pipeline in `crate::handler::session`.

pub(crate) mod fallback_demux;
pub(crate) mod outbound;
mod vless;

use std::sync::Arc;

use async_trait::async_trait;
use tracing::debug;

use fallback_demux::FallbackRouter;
use xray_reality::server::RealityServer;
use xray_transport::xhttp::server::{SessionTable, XHttpServerConfig, XHttpServerStream};
use xray_vless::ingress::ClientTable;

use crate::compile::CompiledInbound;
use crate::config::{InboundConfig, NetworkSettings};
use crate::dispatcher::Dispatcher;
use crate::error::{ProxyError, ProxyResult};
use crate::handler::xudp_registry::XudpRegistry;
use crate::inbound::{InboundConnection, InboundHandler};
use crate::stats::StatsRegistry;

use vless::{RealityVlessContext, handle_vless_over_reality, handle_vless_over_xhttp};
use xray_reality::server_handshake::establish_reality_session;

/// VLESS-over-REALITY inbound handler.
pub(crate) struct RealityVlessInbound {
    /// REALITY server built once from configuration (owns the fallback
    /// target, `dest`).
    reality: Arc<RealityServer>,
    /// Post-authentication fallback routing table (`settings.fallbacks`).
    fallbacks: Option<Arc<FallbackRouter>>,
    /// Inbound configuration (settings carry the allowed clients and flows).
    inbound: InboundConfig,
    /// Compiled VLESS account table (shared with the compiled config).
    clients: Arc<ClientTable>,
    /// Router plus outbound table; selects the outbound per connection.
    dispatcher: Arc<Dispatcher>,
    /// Stats registry for traffic counters and the online gauge.
    stats: Arc<StatsRegistry>,
    /// Handler-level XUDP registry (shared across tunnels; docs/design/udp-over-mux-xudp.md).
    xudp: Arc<XudpRegistry>,
    /// XHTTP hub settings (`network: "xhttp"`); `None` serves VLESS
    /// directly on the REALITY transport.
    xhttp: Option<Arc<XHttpServerConfig>>,
    /// Session table shared by every underlying connection of the XHTTP
    /// hub.
    xhttp_sessions: Arc<SessionTable>,
}

impl RealityVlessInbound {
    /// Create a handler from the compiled inbound and the dispatcher.
    ///
    /// The REALITY server, fallback table and client table were validated
    /// and built once by [`crate::config::Config::compile`].
    pub fn new(
        compiled: &CompiledInbound,
        dispatcher: Arc<Dispatcher>,
        stats: Arc<StatsRegistry>,
    ) -> ProxyResult<Self> {
        let reality = compiled.reality.as_ref().ok_or_else(|| {
            ProxyError::Config(format!(
                "inbound '{}': missing realitySettings",
                compiled.config.tag
            ))
        })?;

        let xudp = Arc::new(XudpRegistry::new());

        // `network: "xhttp"` turns the inbound into an XHTTP hub after the
        // REALITY handshake; every other network keeps the direct VLESS
        // serving path.
        let xhttp = match compiled.config.stream_settings.as_ref() {
            Some(stream) => match stream.network_settings().map_err(|e| {
                ProxyError::Config(format!("inbound '{}': {e}", compiled.config.tag))
            })? {
                NetworkSettings::Xhttp(settings) => {
                    let server_config = settings.to_server_config().map_err(|e| {
                        ProxyError::Config(format!("inbound '{}': {e}", compiled.config.tag))
                    })?;
                    Some(Arc::new(server_config))
                }
                _ => None,
            },
            None => None,
        };

        let xhttp_sessions = SessionTable::new(
            xhttp
                .as_ref()
                .map_or(30, |cfg| cfg.cfg.sc_max_buffered_posts),
        );

        Ok(Self {
            reality: Arc::clone(&reality.server),
            fallbacks: reality.fallbacks.clone(),
            inbound: compiled.config.clone(),
            clients: Arc::clone(&compiled.clients),
            dispatcher,
            stats,
            xudp,
            xhttp,
            xhttp_sessions,
        })
    }

    /// Handle a single REALITY connection end to end.
    async fn handle_connection<S>(
        &self,
        socket: S,
        peer_addr: std::net::SocketAddr,
        local_addr: Option<std::net::SocketAddr>,
    ) -> ProxyResult<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        debug!("REALITY connection from {}", peer_addr);

        // Two boxed phases: the handshake phase (TLS key schedule,
        // transcript, ephemeral keys, ClientHello buffer) is freed as soon
        // as it completes instead of staying pinned in the connection task
        // for the whole relay lifetime.
        let (transport, meta) =
            Box::pin(establish_reality_session(&self.reality, socket, peer_addr)).await?;
        match transport {
            Some(transport) => {
                // REALITY+XHTTP: the hub reassembles HTTP sessions on this
                // authenticated connection and each one runs its own VLESS
                // request (no post-auth fallback demux, no Vision — see
                // `handle_vless_over_xhttp`).
                if let Some(cfg) = &self.xhttp {
                    let inbound = self.inbound.clone();
                    let clients = Arc::clone(&self.clients);
                    let dispatcher = Arc::clone(&self.dispatcher);
                    let registry = Arc::clone(&self.stats);
                    let xudp = Arc::clone(&self.xudp);
                    let accept = Arc::new(
                        move |stream: XHttpServerStream, peer_addr: std::net::SocketAddr| {
                            let inbound = inbound.clone();
                            let clients = Arc::clone(&clients);
                            let dispatcher = Arc::clone(&dispatcher);
                            let registry = Arc::clone(&registry);
                            let xudp = Arc::clone(&xudp);
                            async move {
                                let ctx = RealityVlessContext {
                                    inbound: &inbound,
                                    clients: &clients,
                                    dispatcher: &dispatcher,
                                    registry: &registry,
                                    xudp: &xudp,
                                    fallbacks: None,
                                    handshake_timeout: super::timeouts::HANDSHAKE_TIMEOUT,
                                };
                                if let Err(e) =
                                    handle_vless_over_xhttp(stream, peer_addr, ctx).await
                                {
                                    debug!("[REALITY] xhttp vless session ended: {e}");
                                }
                            }
                        },
                    );
                    let drain = crate::inbound::DRAIN
                        .try_with(Clone::clone)
                        .unwrap_or_default();
                    return xray_transport::xhttp::server::serve_with_drain(
                        transport,
                        Arc::clone(cfg),
                        Arc::clone(&self.xhttp_sessions),
                        peer_addr,
                        accept,
                        drain,
                    )
                    .await
                    .map_err(|e| ProxyError::Connection(format!("xhttp hub: {e}")));
                }
                Box::pin(handle_vless_over_reality(
                    transport,
                    peer_addr,
                    local_addr,
                    meta,
                    RealityVlessContext {
                        inbound: &self.inbound,
                        clients: &self.clients,
                        dispatcher: &self.dispatcher,
                        registry: &self.stats,
                        xudp: &self.xudp,
                        fallbacks: self.fallbacks.as_deref(),
                        handshake_timeout: super::timeouts::HANDSHAKE_TIMEOUT,
                    },
                ))
                .await
            }
            // Auth-failure fallback already handled the connection end to end.
            None => Ok(()),
        }
    }
}

#[async_trait]
impl InboundHandler for RealityVlessInbound {
    async fn handle(&self, conn: InboundConnection) -> ProxyResult<()> {
        self.handle_connection(conn.stream, conn.source, conn.local_addr)
            .await
    }

    fn tag(&self) -> &str {
        &self.inbound.tag
    }
}
