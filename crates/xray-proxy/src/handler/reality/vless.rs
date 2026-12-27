//! VLESS over the REALITY encrypted transport.
//!
//! Once the handshake produced a [`RealityTransport`], the connection is
//! either fallback-table traffic (a post-handshake block that is not a VLESS
//! request) or a VLESS request that goes through the shared
//! [`session::serve`] pipeline. The only transport-specific part is Vision:
//! the framing wrapper is assembled here and handed to `session::serve` as a
//! closure.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tracing::{debug, error, info, warn};

use xray_reality::transport::RealityTransport;
use xray_vless::addons::FLOW_VISION;
use xray_vless::ingress::{ClientTable, FirstBlockVerdict, accept_request};
use xray_vless::mux::TargetNetwork;

use crate::config::InboundConfig;
use crate::dispatcher::Dispatcher;
use crate::error::{ProxyError, ProxyResult};
use crate::handler::flow::{FlowCarrier, FlowDecision, FlowRequest};
use crate::handler::reality::fallback_demux::FallbackRouter;
use crate::handler::session::{self, SessionContext};
use crate::handler::traffic::{Attribution, attribute};
use crate::handler::vision::{DirectHook, VisionReader, VisionShared, VisionStream, VisionWriter};
use crate::handler::xudp_registry::XudpRegistry;
use crate::stats::StatsRegistry;
use xray_reality::server_handshake::HandshakeMeta;

/// Per-inbound services and parameters the VLESS-over-REALITY entry point
/// needs, bundled like [`SessionContext`]. The handshake timeout stays a
/// field (not a constant) because tests vary it.
/// The compiled sniffing gate for this inbound (compile.rs keys it by tag);
/// hand-built contexts in tests fall back to compiling the schema entry.
fn sniffing_from(ctx: &RealityVlessContext<'_>) -> crate::sniff::Sniffing {
    ctx.dispatcher.sniffing_for(ctx.inbound)
}

pub(super) struct RealityVlessContext<'a> {
    /// Inbound configuration (the tag names the traffic counters).
    pub(super) inbound: &'a InboundConfig,
    /// Compiled VLESS account table.
    pub(super) clients: &'a ClientTable,
    /// Router plus outbound table; selects the outbound per request.
    pub(super) dispatcher: &'a Arc<Dispatcher>,
    /// Traffic counters and the online gauge.
    pub(super) registry: &'a Arc<StatsRegistry>,
    /// Handler-level XUDP registry (shared across tunnels; docs/design/udp-over-mux-xudp.md).
    pub(super) xudp: &'a Arc<XudpRegistry>,
    /// Post-handshake fallback routing table, if configured.
    pub(super) fallbacks: Option<&'a FallbackRouter>,
    /// Budget for reading the VLESS request header after admission.
    pub(super) handshake_timeout: std::time::Duration,
}

/// Handle VLESS protocol over REALITY encrypted transport.
pub(super) async fn handle_vless_over_reality<S>(
    mut transport: RealityTransport<S>,
    peer_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    meta: HandshakeMeta,
    ctx: RealityVlessContext<'_>,
) -> ProxyResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // With a fallback table configured, prefetch the first decrypted block:
    // non-VLESS traffic is routed through the table from these bytes.
    let first = if ctx.fallbacks.is_some() {
        prefetch_first_block(&mut transport).await?
    } else {
        Bytes::new()
    };

    // Fallback routing applies whenever the first block fails
    // pre-decode admission: fewer than 18 bytes, a non-zero version byte, or
    // a version-0 block whose UUID is not registered (the `isfb`
    // pass-through).
    // Failures AFTER the UUID check (addons/command/address, mid-parse
    // timeouts) disconnect instead — they stay on the decoder path below.
    if let Some(router) = ctx.fallbacks
        && ctx.clients.classify_first_block(&first) == FirstBlockVerdict::Fallback
    {
        // The ALPN routing key is always empty: the REALITY
        // server config never negotiates ALPN, so
        // the negotiated protocol — and with it the fallback ALPN match — is
        // always ""; only the SNI key is live.
        match router
            .relay(
                transport,
                local_addr,
                peer_addr,
                &meta.server_name,
                "",
                first,
            )
            .await
        {
            Ok(Some(stats)) => {
                debug!(
                    "[REALITY] fallback relay closed for {}: up={} down={}",
                    peer_addr, stats.bytes_to_target, stats.bytes_from_target
                );
                // Unauthenticated traffic: only the inbound tag is known.
                attribute(
                    ctx.registry,
                    Attribution {
                        inbound: &ctx.inbound.tag,
                        outbound: None,
                        user: None,
                    },
                    stats.bytes_to_target,
                    stats.bytes_from_target,
                );
                return Ok(());
            }
            Ok(None) => {
                warn!(
                    "[REALITY] no fallback route for sni {:?}; closing",
                    meta.server_name
                );
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    }

    // Handle the VLESS request; the prefetched block seeds the header parse,
    // and any bytes past it are payload. The handshake budget starts after
    // the prefetch window (a configured fallbacks table gives the client
    // 10s for the first block, then `handshake_timeout` for the header;
    // without fallbacks only the handshake budget applies).
    let accepted = match tokio::time::timeout(
        ctx.handshake_timeout,
        accept_request(&mut transport, first, ctx.clients),
    )
    .await
    {
        Ok(result) => match result {
            Ok(accepted) => accepted,
            Err(e) => {
                error!("[VLESS] Failed to handle request: {:?}", e);
                return Err(session::shutdown_on_error(transport, e).await);
            }
        },
        Err(_) => {
            // Pre-auth budget exhausted: disconnect. Every decode-stage read
            // error bypasses the fallback and closes the connection.
            return Err(session::shutdown_on_error(transport, ProxyError::Timeout).await);
        }
    };

    // Route the request's flow (Vision path vs plain relay); the validation
    // follows inbound semantics (account match, TCP-only, and
    // anti-downgrade refusal for flow-less TCP on Vision accounts).
    let vision = {
        let destination = &accepted.destination;
        let vision =
            match FlowRequest::of(destination).resolve(destination.command, FlowCarrier::Reality) {
                Ok(vision) => vision,
                Err(e) => return Err(session::shutdown_on_error(transport, e).await),
            };
        let vision = matches!(vision, FlowDecision::Vision);
        if vision {
            info!(
                "[VLESS] Vision flow active for {} -> {}:{}",
                peer_addr, destination.address, destination.port
            );
        }
        info!(
            "[VLESS] Request: {} -> {}:{} ({:?})",
            peer_addr, destination.address, destination.port, destination.command
        );
        vision
    };

    // The Vision reader consumes the payload coalesced behind the request
    // header (Vision frames on this path) and both halves flip to raw copy
    // when the inner TLS handshake completes.
    let vision_uuid = vision.then(|| {
        accepted
            .destination
            .user
            .as_ref()
            .map(|user| user.uuid.0)
            .unwrap_or([0u8; 16])
    });

    // Boxed like the handshake phase: the routing/relay path below
    // (including the Vision framing types) would otherwise dominate the
    // connection future; one allocation per connection keeps it lean
    // (size_probe).
    Box::pin(session::serve(
        transport,
        accepted,
        SessionContext {
            dispatcher: Arc::clone(ctx.dispatcher),
            inbound_tag: &ctx.inbound.tag,
            stats: Arc::clone(ctx.registry),
            peer_addr,
            xudp: Arc::clone(ctx.xudp),
            mux_network_limit: None,
            sniffing: sniffing_from(&ctx),
        },
        vision_uuid,
        move |transport, prefix| {
            let shared = VisionShared::new(vision_uuid.unwrap_or([0u8; 16]));
            let switch = transport.direct_switch();
            let read_switch = switch.clone();
            let write_switch = switch;
            let (transport_read, transport_write) = tokio::io::split(transport);

            let read_hook: DirectHook = {
                let switch = read_switch;
                Arc::new(move || switch.start_read())
            };
            let write_hook: DirectHook = {
                let switch = write_switch;
                Arc::new(move || switch.start_write())
            };

            let reader =
                VisionReader::with_prefix(transport_read, prefix, shared.clone(), Some(read_hook));
            let writer = VisionWriter::new(transport_write, shared, Some(write_hook));
            VisionStream::new(reader, writer)
        },
    ))
    .await
}

/// Read the first post-handshake application-data block with a single read
/// (up to 4 KiB). A read that
/// produces nothing (timeout, clean EOF) yields an empty block, which keeps
/// a silent client on the normal decoder path; transport errors surface to
/// the caller.
async fn prefetch_first_block<S>(transport: &mut RealityTransport<S>) -> ProxyResult<Bytes>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(
        tokio::time::Duration::from_secs(10),
        transport.read(&mut buf),
    )
    .await
    {
        Ok(Ok(0)) | Err(_) => Ok(Bytes::new()),
        Ok(Ok(n)) => Ok(Bytes::copy_from_slice(&buf[..n])),
        Ok(Err(e)) => Err(e.into()),
    }
}

/// Serve one VLESS session arriving over an XHTTP session stream on the
/// REALITY inbound (`network: "xhttp"`): the REALITY handshake already
/// authenticated the underlying connection, and each reassembled HTTP
/// session carries its own VLESS request.
///
/// No fallback demux here: the byte stream is an HTTP request body, never a
/// bare VLESS header, so a post-auth fallback table cannot classify it (the
/// auth-failure fallback already ran inside the REALITY handshake). No
/// Vision either: Vision hooks the raw encrypted transport for direct copy,
/// which an HTTP body cannot offer.
pub(super) async fn handle_vless_over_xhttp<S>(
    mut stream: S,
    peer_addr: SocketAddr,
    ctx: RealityVlessContext<'_>,
) -> ProxyResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let accepted = match tokio::time::timeout(
        ctx.handshake_timeout,
        accept_request(&mut stream, Bytes::new(), ctx.clients),
    )
    .await
    {
        Ok(result) => result.map_err(|e| {
            error!("[VLESS] Failed to handle xhttp session request: {e:?}");
            e
        })?,
        // Pre-auth budget exhausted: disconnect.
        Err(_) => return Err(ProxyError::Timeout),
    };

    let destination = &accepted.destination;
    info!(
        "[VLESS] XHTTP session: {} -> {}:{} ({:?})",
        peer_addr, destination.address, destination.port, destination.command
    );

    match FlowRequest::of(destination).resolve(destination.command, FlowCarrier::RealityXhttp) {
        // The carrier rejects Vision itself, so a plain relay is all that is
        // left to serve.
        Ok(FlowDecision::Plain) => {
            Box::pin(session::serve(
                stream,
                accepted,
                SessionContext {
                    dispatcher: Arc::clone(ctx.dispatcher),
                    inbound_tag: &ctx.inbound.tag,
                    stats: Arc::clone(ctx.registry),
                    peer_addr,
                    xudp: Arc::clone(ctx.xudp),
                    // A splithttp inbound only carries UDP sessions, so a
                    // mux tunnel riding on xhttp carries UDP sessions only.
                    mux_network_limit: Some(TargetNetwork::Udp),
                    sniffing: sniffing_from(&ctx),
                },
                None,
                |stream, _prefix| stream,
            ))
            .await
        }
        Ok(FlowDecision::Vision) => {
            // Unreachable: the carrier errors on Vision in `resolve`. Treated
            // as a refusal rather than a panic so a future carrier change
            // cannot silently serve an unsupported flow.
            let e = xray_vless::VlessError::UnsupportedFlow(format!(
                "{FLOW_VISION} requires the raw REALITY transport; unsupported over xhttp"
            ));
            Err(session::shutdown_on_error(stream, ProxyError::from(e)).await)
        }
        Err(e) => Err(session::shutdown_on_error(stream, e).await),
    }
}

#[cfg(test)]
mod size_probe {
    use super::*;
    use crate::inbound::AsyncStream;
    use xray_vless::ingress::ClientTable as VlessClientTable;

    /// The boxed relay-phase future is one allocation per connection and
    /// stays live (and resident) for the whole connection lifetime. Guard
    /// its size so the plain (non-Vision) path does not silently grow back
    /// to handshake-era proportions.
    #[test]
    fn relay_phase_future_stays_lean() {
        let keys = xray_tls::tls13_key_schedule::TrafficKeys::new(vec![0x42u8; 16], [0u8; 12]);
        let (client, _peer) = tokio::io::duplex(64);
        let transport =
            RealityTransport::new(Box::new(client) as Box<dyn AsyncStream>, &keys, &keys)
                .expect("transport");

        let inbound = InboundConfig {
            listen: "127.0.0.1".to_string(),
            port: 443,
            protocol: "vless".to_string(),
            settings: serde_json::json!({"clients": [{"id": "12345678-1234-1234-1234-123456789abc"}]}),
            stream_settings: None,
            sniffing: None,
            tag: "t".to_string(),
        };
        let clients = VlessClientTable::new();
        let dispatcher = Arc::new(Dispatcher::empty());
        let registry = Arc::new(StatsRegistry::new());
        let xudp = Arc::new(XudpRegistry::new());

        let fut = handle_vless_over_reality(
            transport,
            "127.0.0.1:1".parse().unwrap(),
            None,
            HandshakeMeta::default(),
            RealityVlessContext {
                inbound: &inbound,
                clients: &clients,
                dispatcher: &dispatcher,
                registry: &registry,
                xudp: &xudp,
                fallbacks: None,
                handshake_timeout: std::time::Duration::from_secs(60),
            },
        );
        let size = std::mem::size_of_val(&fut);
        println!("relay-phase future size: {size} bytes");

        assert!(
            size <= 8192,
            "relay-phase future grew to {size} bytes; \
             move oversized locals (stack arrays in async fns) out of the state machine"
        );
    }

    /// A silent client must not hold the post-handshake VLESS request
    /// decode past the handshake budget.
    #[tokio::test]
    async fn silent_reality_vless_handshake_times_out() {
        let keys = xray_tls::tls13_key_schedule::TrafficKeys::new(vec![0x42u8; 16], [0u8; 12]);
        let (client, _peer) = tokio::io::duplex(64);
        let transport =
            RealityTransport::new(Box::new(client) as Box<dyn AsyncStream>, &keys, &keys)
                .expect("transport");

        let inbound = InboundConfig {
            listen: "127.0.0.1".to_string(),
            port: 443,
            protocol: "vless".to_string(),
            settings: serde_json::json!({"clients": [{"id": "12345678-1234-1234-1234-123456789abc"}]}),
            stream_settings: None,
            sniffing: None,
            tag: "t".to_string(),
        };
        let clients = VlessClientTable::new();
        let dispatcher = Arc::new(Dispatcher::empty());
        let registry = Arc::new(StatsRegistry::new());

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            handle_vless_over_reality(
                transport,
                "127.0.0.1:1".parse().unwrap(),
                None,
                HandshakeMeta::default(),
                RealityVlessContext {
                    inbound: &inbound,
                    clients: &clients,
                    dispatcher: &dispatcher,
                    registry: &registry,
                    xudp: &Arc::new(XudpRegistry::new()),
                    fallbacks: None,
                    handshake_timeout: std::time::Duration::from_millis(50),
                },
            ),
        )
        .await
        .expect("handshake timeout not enforced")
        .unwrap_err();

        assert!(matches!(result, ProxyError::Timeout));
    }

    // ---- M-10: post-admission fallback for unknown-UUID first blocks ----

    const TEST_CLIENT: &str = "12345678-1234-1234-1234-123456789abc";

    /// Wire a fake client to a server-side transport: one TrafficKeys in both
    /// directions, so the client's writes decrypt as the server's reads.
    fn wired_transports() -> (
        RealityTransport<tokio::io::DuplexStream>,
        RealityTransport<Box<dyn AsyncStream>>,
    ) {
        let keys = xray_tls::tls13_key_schedule::TrafficKeys::new(vec![0x42u8; 16], [0u8; 12]);
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client = RealityTransport::new(client_io, &keys, &keys).expect("client transport");
        let server =
            RealityTransport::new(Box::new(server_io) as Box<dyn AsyncStream>, &keys, &keys)
                .expect("server transport");
        (client, server)
    }

    /// Collect everything one fallback target receives until EOF.
    async fn spawn_target(
        listener: tokio::net::TcpListener,
    ) -> (String, tokio::task::JoinHandle<Vec<u8>>) {
        let dest = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while let Ok(n) = sock.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            buf
        });
        (dest, task)
    }

    fn test_inbound() -> InboundConfig {
        InboundConfig {
            listen: "127.0.0.1".to_string(),
            port: 443,
            protocol: "vless".to_string(),
            settings: serde_json::json!({"clients": [{"id": TEST_CLIENT}]}),
            stream_settings: None,
            sniffing: None,
            tag: "t".to_string(),
        }
    }

    async fn run_handler(
        transport: RealityTransport<Box<dyn AsyncStream>>,
        fallbacks: Option<&FallbackRouter>,
        clients: &VlessClientTable,
    ) -> ProxyResult<()> {
        let dispatcher = Arc::new(Dispatcher::empty());
        let registry = Arc::new(StatsRegistry::new());
        let inbound = test_inbound();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            handle_vless_over_reality(
                transport,
                "127.0.0.1:1".parse().unwrap(),
                None,
                HandshakeMeta::default(),
                RealityVlessContext {
                    inbound: &inbound,
                    clients,
                    dispatcher: &dispatcher,
                    registry: &registry,
                    xudp: &Arc::new(XudpRegistry::new()),
                    fallbacks,
                    handshake_timeout: std::time::Duration::from_secs(2),
                },
            ),
        )
        .await
        .expect("handler must finish")
    }

    /// A version-0 block carrying an unregistered UUID must be routed through
    /// the fallback table, replaying the first block byte-for-byte (M-10;
    /// unknown users take the `isfb` pass-through).
    #[tokio::test]
    async fn bad_uuid_first_block_falls_back_byte_identical() {
        use tokio::io::AsyncWriteExt;

        let (dest, target) =
            spawn_target(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap()).await;
        let router = FallbackRouter::new(vec![
            crate::handler::reality::fallback_demux::FallbackEntry {
                name: String::new(),
                alpn: String::new(),
                path: String::new(),
                dest,
                xver: 0,
            },
        ]);

        let (mut client, server) = wired_transports();
        let mut block = vec![0u8; 18];
        block[1..17].copy_from_slice(&[0xab; 16]);
        block.extend_from_slice(b"trailing-bytes");
        client.write_all(&block).await.unwrap();
        // Closing the client end ends the fallback relay's copy loop.
        drop(client);

        let clients = VlessClientTable::from_clients([xray_vless::ingress::Client::from_uuid_str(
            TEST_CLIENT,
        )
        .unwrap()]);
        run_handler(server, Some(&router), &clients)
            .await
            .expect("fallback relay must succeed");

        assert_eq!(
            target.await.unwrap(),
            block,
            "target must receive the first block byte-for-byte"
        );
    }

    /// A registered UUID must reach the normal decoder even with a fallback
    /// table configured; a post-UUID decode failure disconnects instead of
    /// falling back.
    #[tokio::test]
    async fn known_uuid_first_block_never_hits_fallback() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router = FallbackRouter::new(vec![
            crate::handler::reality::fallback_demux::FallbackEntry {
                name: String::new(),
                alpn: String::new(),
                path: String::new(),
                dest: format!("127.0.0.1:{}", listener.local_addr().unwrap().port()),
                xver: 0,
            },
        ]);

        let (mut client, server) = wired_transports();
        let known = xray_vless::ingress::Client::from_uuid_str(TEST_CLIENT)
            .unwrap()
            .uuid
            .0;
        let mut block = vec![0u8; 18];
        block[1..17].copy_from_slice(&known);
        // Garbage tail: accept_request fails after the UUID check.
        block.extend_from_slice(&[0xff, 0xff, 0xff]);
        client.write_all(&block).await.unwrap();
        drop(client);

        let clients = VlessClientTable::from_clients([xray_vless::ingress::Client::from_uuid_str(
            TEST_CLIENT,
        )
        .unwrap()]);
        let result = run_handler(server, Some(&router), &clients).await;
        assert!(
            result.is_err(),
            "decode failure after a known UUID must disconnect, not fall back"
        );

        // The fallback target must never have been dialed.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
            "fallback target must not be dialed for a known UUID"
        );
    }

    /// The REALITY fallback ALPN routing key is always the empty default
    /// (REALITY never negotiates ALPN): an entry
    /// keyed on a concrete ALPN must never capture traffic — the default
    /// bucket receives it instead.
    #[tokio::test]
    async fn alpn_keyed_fallback_entry_never_captures_reality_traffic() {
        use tokio::io::AsyncWriteExt;

        let (h2_dest, mut h2_collector) =
            spawn_target(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap()).await;
        let (default_dest, default_target) =
            spawn_target(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap()).await;
        let router = FallbackRouter::new(vec![
            crate::handler::reality::fallback_demux::FallbackEntry {
                name: String::new(),
                alpn: "h2".to_string(),
                path: String::new(),
                dest: h2_dest,
                xver: 0,
            },
            crate::handler::reality::fallback_demux::FallbackEntry {
                name: String::new(),
                alpn: String::new(),
                path: String::new(),
                dest: default_dest,
                xver: 0,
            },
        ]);

        let (mut client, server) = wired_transports();
        let mut block = vec![0u8; 18];
        block[1..17].copy_from_slice(&[0xab; 16]);
        block.extend_from_slice(b"trailing-bytes");
        client.write_all(&block).await.unwrap();
        drop(client);

        let clients = VlessClientTable::from_clients([xray_vless::ingress::Client::from_uuid_str(
            TEST_CLIENT,
        )
        .unwrap()]);
        run_handler(server, Some(&router), &clients)
            .await
            .expect("fallback relay must succeed");

        assert_eq!(
            default_target.await.unwrap(),
            block,
            "default bucket must receive the block"
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), &mut h2_collector)
                .await
                .is_err(),
            "the ALPN-keyed bucket must never be dialed"
        );
    }
}
