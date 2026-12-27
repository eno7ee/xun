//! VLESS inbound handler (plain TCP, no stream security).
//!
//! Processes the VLESS request header directly on the accepted stream,
//! connects to the requested destination and relays bidirectionally.

use crate::config::InboundConfig;
use crate::dispatcher::Dispatcher;
use crate::error::{ProxyError, ProxyResult};
use crate::handler::flow::{FlowCarrier, FlowRequest};
use crate::handler::session::{self, SessionContext};
use crate::handler::xudp_registry::XudpRegistry;
use crate::inbound::{InboundConnection, InboundHandler};
use crate::stats::StatsRegistry;

use async_trait::async_trait;
use bytes::Bytes;
use std::sync::Arc;
use std::time::Duration;
use tracing::debug;
use xray_transport::xhttp::server::{SessionTable, XHttpServerConfig, XHttpServerStream};
use xray_vless::ingress::{ClientTable, accept_request};
use xray_vless::mux::TargetNetwork;

use super::timeouts::HANDSHAKE_TIMEOUT;

/// Shared dependencies of one VLESS session, grouped because the direct
/// path and the XHTTP hub's acceptor both hand them to [`VlessInbound::serve_session`].
struct VlessSessionDeps {
    inbound_tag: Arc<str>,
    clients: Arc<ClientTable>,
    dispatcher: Arc<Dispatcher>,
    stats: Arc<StatsRegistry>,
    xudp: Arc<XudpRegistry>,
    /// Compiled traffic-sniffing gate (`sniffing`).
    sniffing: crate::sniff::Sniffing,
}

/// VLESS inbound handler.
pub(crate) struct VlessInbound {
    /// Inbound tag, shared so per-connection dependency bundles clone a
    /// refcount instead of the tag text.
    tag: Arc<str>,
    /// Compiled VLESS account table (shared with the compiled config).
    clients: Arc<ClientTable>,
    /// Router plus outbound table; selects the outbound per connection.
    dispatcher: Arc<Dispatcher>,
    /// Stats registry for traffic counters and the online gauge.
    stats: Arc<StatsRegistry>,
    /// Handler-level XUDP registry (shared across tunnels; docs/design/udp-over-mux-xudp.md).
    xudp: Arc<XudpRegistry>,
    /// Compiled traffic-sniffing gate (`sniffing`).
    sniffing: crate::sniff::Sniffing,
    /// XHTTP hub settings (`network: "xhttp"`); `None` serves VLESS
    /// directly on the accepted stream.
    xhttp: Option<Arc<XHttpServerConfig>>,
    /// Session table shared by every underlying connection of the XHTTP
    /// hub.
    xhttp_sessions: Arc<SessionTable>,
}

impl VlessInbound {
    /// Create a handler from the inbound configuration, its compiled XHTTP
    /// server settings and the dispatcher.
    ///
    /// `xhttp` comes from `compile_vless_xhttp`; the handler never re-parses
    /// `streamSettings`.
    pub fn new(
        inbound: InboundConfig,
        xhttp: Option<Arc<XHttpServerConfig>>,
        clients: Arc<ClientTable>,
        dispatcher: Arc<Dispatcher>,
        stats: Arc<StatsRegistry>,
    ) -> Self {
        let xudp = Arc::new(XudpRegistry::new());

        // `network: "xhttp"` turns the inbound into an XHTTP hub over raw
        // TCP (h1/h2c sniffed per connection); every other network keeps the
        // direct VLESS serving path.
        let xhttp_sessions = SessionTable::new(
            xhttp
                .as_ref()
                .map_or(30, |cfg| cfg.cfg.sc_max_buffered_posts),
        );

        Self {
            sniffing: dispatcher.sniffing_for(&inbound),
            tag: inbound.tag.as_str().into(),
            clients,
            dispatcher,
            stats,
            xudp,
            xhttp,
            xhttp_sessions,
        }
    }

    /// Serve one VLESS session end to end. Shared by the direct path and
    /// the XHTTP hub's per-session acceptor.
    ///
    /// `mux_network_limit` is the transport-level cap on the network a mux
    /// New frame may target: `Some(Udp)` on the xhttp path (every
    /// splithttp inbound allows UDP only), `None` on the
    /// direct path.
    async fn serve_session<S>(
        deps: &VlessSessionDeps,
        mut socket: S,
        peer_addr: std::net::SocketAddr,
        handshake_timeout: Duration,
        mux_network_limit: Option<TargetNetwork>,
    ) -> ProxyResult<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        // Read, frame, parse and authenticate the request header. Bytes
        // beyond the header are payload and are forwarded below. One
        // wall-clock deadline spans the whole pre-authentication handshake
        // (first block plus fragmented header, whatever the read count):
        // one read deadline before decoding, cleared afterwards.
        let accepted = match tokio::time::timeout(
            handshake_timeout,
            accept_request(&mut socket, Bytes::new(), &deps.clients),
        )
        .await
        {
            Ok(Ok(accepted)) => accepted,
            Ok(Err(e)) => return Err(session::shutdown_on_error(socket, e).await),
            Err(_) => return Err(session::shutdown_on_error(socket, ProxyError::Timeout).await),
        };

        debug!(
            "VLESS request from {}: {:?} -> {}",
            peer_addr, accepted.destination.command, accepted.destination
        );

        // Plain VLESS never negotiates a flow; a Vision-configured account is
        // refused (anti-downgrade) before any routing happens.
        if let Err(e) = FlowRequest::of(&accepted.destination)
            .resolve(accepted.destination.command, FlowCarrier::Flowless)
        {
            return Err(session::shutdown_on_error(socket, e).await);
        }

        session::serve(
            socket,
            accepted,
            SessionContext {
                dispatcher: Arc::clone(&deps.dispatcher),
                inbound_tag: &deps.inbound_tag,
                stats: Arc::clone(&deps.stats),
                peer_addr,
                xudp: Arc::clone(&deps.xudp),
                mux_network_limit,
                sniffing: deps.sniffing.clone(),
            },
            None,
            |stream, _payload| stream,
        )
        .await
    }

    /// Run the XHTTP hub on one underlying connection until it dies; every
    /// reassembled session goes through the plain VLESS session path.
    async fn handle_xhttp_connection<S>(
        &self,
        socket: S,
        peer_addr: std::net::SocketAddr,
    ) -> ProxyResult<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let Some(cfg) = &self.xhttp else {
            return Ok(());
        };
        let deps = Arc::new(VlessSessionDeps {
            inbound_tag: Arc::clone(&self.tag),
            clients: Arc::clone(&self.clients),
            dispatcher: Arc::clone(&self.dispatcher),
            stats: Arc::clone(&self.stats),
            xudp: Arc::clone(&self.xudp),
            sniffing: self.sniffing.clone(),
        });
        let accept = Arc::new(
            move |stream: XHttpServerStream, peer_addr: std::net::SocketAddr| {
                let deps = Arc::clone(&deps);
                async move {
                    if let Err(e) = Self::serve_session(
                        &deps,
                        stream,
                        peer_addr,
                        HANDSHAKE_TIMEOUT,
                        Some(TargetNetwork::Udp),
                    )
                    .await
                    {
                        debug!("[XHTTP] vless session ended: {e}");
                    }
                }
            },
        );
        let drain = crate::inbound::DRAIN
            .try_with(Clone::clone)
            .unwrap_or_default();
        xray_transport::xhttp::server::serve_with_drain(
            socket,
            Arc::clone(cfg),
            Arc::clone(&self.xhttp_sessions),
            peer_addr,
            accept,
            drain,
        )
        .await
        .map_err(|e| ProxyError::Connection(format!("xhttp hub: {e}")))
    }
}

#[async_trait]
impl InboundHandler for VlessInbound {
    async fn handle(&self, conn: InboundConnection) -> ProxyResult<()> {
        // XHTTP hub: the underlying connection multiplexes HTTP sessions,
        // each carrying its own VLESS request.
        if self.xhttp.is_some() {
            return self.handle_xhttp_connection(conn.stream, conn.source).await;
        }
        let deps = VlessSessionDeps {
            inbound_tag: Arc::clone(&self.tag),
            clients: Arc::clone(&self.clients),
            dispatcher: Arc::clone(&self.dispatcher),
            stats: Arc::clone(&self.stats),
            xudp: Arc::clone(&self.xudp),
            sniffing: self.sniffing.clone(),
        };
        Self::serve_session(&deps, conn.stream, conn.source, HANDSHAKE_TIMEOUT, None).await
    }

    fn tag(&self) -> &str {
        &self.tag
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use xray_vless::protocol::Uuid;

    fn inbound_config() -> InboundConfig {
        InboundConfig {
            listen: "127.0.0.1".to_string(),
            port: 443,
            protocol: "vless".to_string(),
            settings: json!({"decryption": "none"}),
            stream_settings: None,
            sniffing: None,
            tag: "in".to_string(),
        }
    }

    fn test_uuid() -> Uuid {
        Uuid::parse("12345678-1234-1234-1234-123456789abc").unwrap()
    }

    fn client_table(flow: Option<&str>) -> Arc<xray_vless::ingress::ClientTable> {
        let mut client = xray_vless::ingress::Client::new(test_uuid());
        if let Some(flow) = flow {
            client = client.with_flow(flow);
        }
        Arc::new(xray_vless::ingress::ClientTable::from_clients([client]))
    }

    #[test]
    fn test_new_from_config() {
        let inbound = VlessInbound::new(
            inbound_config(),
            None,
            client_table(None),
            Arc::new(Dispatcher::empty()),
            Arc::new(StatsRegistry::new()),
        );
        assert_eq!(inbound.tag(), "in");
    }

    #[test]
    fn test_flow_lookup_via_client_table() {
        let clients = client_table(Some("xtls-rprx-vision"));
        let client = clients.get(&test_uuid());
        assert_eq!(
            client.and_then(|c| c.flow.as_deref()),
            Some("xtls-rprx-vision")
        );
    }

    /// A silent (slowloris-style) client must not hold the handler task
    /// past the handshake budget; the handler ends with a timeout error.
    #[tokio::test]
    async fn silent_handshake_times_out() {
        use crate::error::ProxyError;

        let handler = VlessInbound::new(
            inbound_config(),
            None,
            client_table(None),
            Arc::new(Dispatcher::empty()),
            Arc::new(StatsRegistry::new()),
        );
        let (_client, server) = tokio::io::duplex(4096);

        let result = tokio::time::timeout(
            Duration::from_secs(2),
            VlessInbound::serve_session(
                &VlessSessionDeps {
                    inbound_tag: "in".into(),
                    clients: Arc::clone(&handler.clients),
                    dispatcher: Arc::clone(&handler.dispatcher),
                    stats: Arc::clone(&handler.stats),
                    xudp: Arc::clone(&handler.xudp),
                    sniffing: crate::sniff::Sniffing::disabled(),
                },
                server,
                "127.0.0.1:9999".parse().unwrap(),
                Duration::from_millis(50),
                None,
            ),
        )
        .await
        .expect("handshake timeout not enforced")
        .unwrap_err();

        assert!(matches!(result, ProxyError::Timeout));
    }
}

#[cfg(test)]
mod split_header_tests {
    use super::*;
    use crate::stats::{StatsRegistry, names};
    use tokio::io::AsyncReadExt;

    /// A VLESS request header split across two writes (as TCP may deliver
    /// it) must be buffered until parseable, and the connection must relay
    /// with traffic attributed to the account and the online gauge balanced.
    #[tokio::test]
    async fn split_vless_header_is_buffered_and_relayed() {
        // Real echo server so the freedom outbound can dial the target.
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = echo.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let outbounds = vec![
            serde_json::from_value(serde_json::json!({
                "protocol": "freedom",
                "tag": "direct"
            }))
            .unwrap(),
        ];
        let dispatcher = Arc::new(Dispatcher::build(None, &[], &outbounds).unwrap());
        let inbound = InboundConfig {
            listen: "127.0.0.1".to_string(),
            port: 443,
            protocol: "vless".to_string(),
            settings: serde_json::json!({"decryption": "none"}),
            stream_settings: None,
            sniffing: None,
            tag: "in".to_string(),
        };
        let clients = Arc::new(xray_vless::ingress::ClientTable::from_clients([
            xray_vless::ingress::Client::from_uuid_str("11111111-2222-3333-4444-555555555555")
                .unwrap()
                .with_email("alice@stats.test"),
        ]));
        let registry = Arc::new(StatsRegistry::new());
        let handler = VlessInbound::new(inbound, None, clients, dispatcher, Arc::clone(&registry));
        let (client, server) = tokio::io::duplex(4096);
        let (mut client_rx, mut client_tx) = tokio::io::split(client);
        let task = tokio::spawn(async move {
            let conn = InboundConnection {
                source: "127.0.0.1:9999".parse().unwrap(),
                local_addr: None,
                original_dest: None,
                tls_info: None,
                stream: Box::new(crate::inbound::WorkerTeardown::new(Box::new(server))),
            };
            handler.handle(conn).await
        });

        let mut req = vec![0u8];
        let raw = "11111111-2222-3333-4444-555555555555".replace('-', "");
        for i in 0..16 {
            req.push(u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).unwrap());
        }
        req.push(0x00); // addon len
        req.push(0x01); // tcp
        req.extend_from_slice(&echo_port.to_be_bytes());
        req.push(0x02); // ATYP: domain (VLESS address types)
        req.push(9);
        req.extend_from_slice(b"127.0.0.1");
        use tokio::io::AsyncWriteExt;
        req.extend_from_slice(b"seed");
        let (first, second) = req.split_at(11);
        client_tx.write_all(first).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        client_tx.write_all(second).await.unwrap();

        let mut response = [0u8; 2];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client_rx.read_exact(&mut response),
        )
        .await
        .expect("response timeout")
        .expect("read response");
        assert_eq!(response, [0x00, 0x00], "unexpected VLESS response");

        // The tunnel relays and the traffic lands in the counters.
        client_tx.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 8];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client_rx.read_exact(&mut echoed),
        )
        .await
        .expect("echo timeout")
        .expect("read echo");
        assert_eq!(&echoed, b"seedping");

        drop(client_tx);
        drop(client_rx);
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("handler must finish")
            .expect("join");
        assert!(result.is_ok(), "handler failed: {result:?}");
        for prefix in [
            names::user("alice@stats.test"),
            names::inbound("in"),
            "outbound>>>direct".to_owned(),
        ] {
            for direction in ["uplink", "downlink"] {
                let counter = format!("{prefix}>>>traffic>>>{direction}");
                assert_eq!(registry.get(&counter), Some(8), "{counter}");
            }
        }
        assert_eq!(
            registry.get(&names::user_online("alice@stats.test")),
            Some(0)
        );
    }
}
