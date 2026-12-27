//! Serving path shared by the VLESS inbounds.
//!
//! Plain VLESS and VLESS-over-REALITY authenticate through the same
//! `xray_vless::ingress::accept_request` seam. Everything after that is
//! identical: reply with the VLESS response header, branch on the command
//! (UDP association, mux demux, routed TCP relay) and attribute the relay
//! totals to the inbound/outbound/user counters. The only transport-specific
//! part is Vision framing, which the caller supplies as a wrap closure; a
//! plain inbound never reaches it.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tracing::debug;
use xray_vless::ingress::AcceptedRequest;
use xray_vless::mux::TargetNetwork;
use xray_vless::protocol::{Command, VlessResponse};

use crate::dispatcher::Dispatcher;
use crate::error::{ProxyError, ProxyResult};
use crate::handler::flow::{FlowRequest, MuxAdmission};
use crate::handler::traffic;
use crate::handler::xudp_registry::XudpRegistry;
use crate::handler::{mux_inbound, udp_datagram};
use crate::stats::{OnlineGuard, StatsRegistry};

/// Per-connection services and identity the serving path needs.
pub(crate) struct SessionContext<'a> {
    /// Router plus outbound table.
    pub(crate) dispatcher: Arc<Dispatcher>,
    /// Inbound tag (routing context and counter names).
    pub(crate) inbound_tag: &'a str,
    /// Traffic counters and the online gauge.
    pub(crate) stats: Arc<StatsRegistry>,
    /// Peer address (routing context, online table, logs).
    pub(crate) peer_addr: SocketAddr,
    /// Handler-level XUDP registry (shared across tunnels; docs/design/udp-over-mux-xudp.md).
    pub(crate) xudp: Arc<XudpRegistry>,
    /// Transport-level cap on the network a mux New frame may target.
    ///
    /// The cap rides on the inbound context; a splithttp inbound sets
    /// `UDP`, so a mux tunnel
    /// riding on xhttp only ever carries UDP sessions — a TCP target breaks
    /// the whole tunnel. `None` is the
    /// unrestricted path (tcp / ws / httpupgrade).
    pub(crate) mux_network_limit: Option<TargetNetwork>,
    /// Compiled traffic-sniffing gate (`sniffing`).
    pub(crate) sniffing: crate::sniff::Sniffing,
}

/// Serve one authenticated VLESS request end to end.
///
/// `vision` carries the account UUID when the request negotiated the Vision
/// flow; `wrap_vision` then turns the transport into a Vision-framed stream
/// using the payload that arrived with the request header. Inbounds that
/// cannot carry Vision pass `None` and an identity closure.
pub(crate) async fn serve<S, V>(
    mut stream: S,
    accepted: AcceptedRequest,
    ctx: SessionContext<'_>,
    vision: Option<[u8; 16]>,
    wrap_vision: impl FnOnce(S, Bytes) -> V,
) -> ProxyResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    V: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let AcceptedRequest {
        destination,
        payload,
    } = accepted;

    // Auth succeeded: attribute the connection to its account (only when the
    // client has an email configured — no user stats for
    // email-less accounts) and register the client IP in the user's online
    // table; the guard removes it on every exit path below.
    let email = destination
        .user
        .as_ref()
        .and_then(|client| client.email.clone());
    let _online = OnlineGuard::maybe(&ctx.stats, email.as_deref(), ctx.peer_addr.ip());

    let route_dest = destination.target();

    match destination.command {
        // UDP association: the destination is fixed by the request header and
        // datagrams are framed on the stream (see `udp_datagram`).
        Command::Udp => {
            // The request-adjacent payload already holds the first framed
            // datagram when the client sent one; it seeds the UDP sniff
            // (see `Dispatcher::open_udp`).
            let seed = first_framed_datagram(&payload);
            let outbound = match ctx
                .dispatcher
                .open_udp(
                    ctx.inbound_tag,
                    &route_dest,
                    Some(ctx.peer_addr),
                    false,
                    seed.as_deref(),
                )
                .await
            {
                Ok(outbound) => outbound,
                Err(e) => return Err(shutdown_on_error(stream, e).await),
            };
            write_response(&mut stream).await?;
            debug!(
                "VLESS UDP association to {} from {}",
                route_dest, ctx.peer_addr
            );
            // Same connIdle budget as the TCP relay: total silence ends
            // the association instead of parking its pumps forever.
            udp_datagram::relay_vless_udp(
                stream,
                outbound,
                &payload,
                xray_transport::relay::CONN_IDLE,
            )
            .await
        }

        // Mux demultiplexing: the response header is the only non-frame byte
        // on this path; the rest of the connection is a mux.cool frame stream
        // (docs/01a §8.1). Vision accounts restrict the tunnel to UDP (XUDP)
        // sessions and refuse flow-less non-XUDP entrants (anti-downgrade,
        // docs/design/udp-over-mux-xudp.md); non-Vision accounts are unrestricted.
        Command::Mux => {
            let admission = match FlowRequest::of(&destination).admit_mux(&payload) {
                Ok(admission) => admission,
                Err(e) => return Err(shutdown_on_error(stream, e).await),
            };
            // Two independent gates apply here: the account one
            // (a Vision tunnel carries UDP sessions only) and the transport
            // one (an xhttp-borne mux tunnel carries UDP sessions only).
            // The effective cap is the tighter of the two.
            let account_limit = match admission {
                MuxAdmission::Open => None,
                MuxAdmission::UdpOnly => Some(TargetNetwork::Udp),
            };
            let allowed_network = match (account_limit, ctx.mux_network_limit) {
                (Some(account), Some(transport)) if account != transport => {
                    return Err(shutdown_on_error(
                        stream,
                        ProxyError::Connection(
                            "mux tunnel has conflicting target-network caps".into(),
                        ),
                    )
                    .await);
                }
                (account, transport) => account.or(transport),
            };
            write_response(&mut stream).await?;
            debug!(
                "VLESS mux demux tunnel from {} (allowed network: {})",
                ctx.peer_addr,
                match allowed_network {
                    Some(network) => format!("{network:?}"),
                    None => "any".to_string(),
                }
            );
            // Vision framing follows the *request* flow: a Vision-requested
            // tunnel is Vision-framed on the wire, so demultiplexing only
            // sees decoded bytes (the link is wrapped in Vision framing
            // before the mux server worker). The
            // payload behind the request header is the first Vision frame(s)
            // then — it feeds the reader prefix, and the mux seed is empty.
            if vision.is_some() {
                let framed = wrap_vision(stream, payload.freeze());
                mux_inbound::serve(
                    framed,
                    Arc::clone(&ctx.dispatcher),
                    ctx.inbound_tag,
                    ctx.peer_addr,
                    Bytes::new(),
                    allowed_network,
                    Arc::clone(&ctx.xudp),
                    ctx.sniffing.clone(),
                )
                .await
            } else {
                mux_inbound::serve(
                    stream,
                    Arc::clone(&ctx.dispatcher),
                    ctx.inbound_tag,
                    ctx.peer_addr,
                    payload.freeze(),
                    allowed_network,
                    Arc::clone(&ctx.xudp),
                    ctx.sniffing.clone(),
                )
                .await
            }
        }

        Command::Tcp => {
            if vision.is_some() {
                // Vision path: no sniffing — the payload is Vision ciphertext
                // until the framing layer decodes it, and the response header
                // must precede wrapping, so the gate cannot sit between them
                // (sniffing applies to the decoded link; registered in the design doc).
                let (outbound_tag, remote) = match ctx
                    .dispatcher
                    .connect_tcp(ctx.inbound_tag, &route_dest, Some(ctx.peer_addr))
                    .await
                {
                    Ok(established) => established,
                    Err(e) => return Err(shutdown_on_error(stream, e).await),
                };
                write_response(&mut stream).await?;
                let framed = wrap_vision(stream, payload.freeze());
                return relay_and_log(&ctx, &outbound_tag, email.as_deref(), framed, remote).await;
            }

            // Plain path (plain VLESS, or REALITY without Vision): the sniff
            // gate probes the payload behind the request header plus the
            // stream; a hit routes (and unless routeOnly, dials) by
            // the sniffed domain. The gate replays everything it consumed.
            let (sniffed, mut client) =
                crate::sniff::sniff_tcp(stream, payload.freeze(), &ctx.sniffing, &route_dest).await;
            let (outbound_tag, remote) = match ctx
                .dispatcher
                .connect_tcp_routed(
                    ctx.inbound_tag,
                    &sniffed.dial,
                    &sniffed.route,
                    Some(ctx.peer_addr),
                    sniffed.protocol_str(),
                    None,
                )
                .await
            {
                Ok(established) => established,
                Err(e) => return Err(shutdown_on_error(client, e).await),
            };
            write_response(&mut client).await?;
            relay_and_log(&ctx, &outbound_tag, email.as_deref(), client, remote).await
        }
    }
}

/// Relay the established outbound and the client stream, attribute the
/// totals, and log the closed relay.
async fn relay_and_log<C, R>(
    ctx: &SessionContext<'_>,
    outbound_tag: &str,
    email: Option<&str>,
    client: C,
    remote: R,
) -> ProxyResult<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    let relay_stats = traffic::relay_and_attribute(
        &ctx.stats,
        traffic::Attribution {
            inbound: ctx.inbound_tag,
            outbound: Some(outbound_tag),
            user: email,
        },
        client,
        remote,
    )
    .await?;
    debug!(
        "VLESS relay closed from {}: up={} down={}",
        ctx.peer_addr, relay_stats.bytes_up, relay_stats.bytes_down
    );
    Ok(())
}

/// Mirror the worker teardown on the VLESS error paths: the
/// worker closes the client conn after `Process` returns,
/// which on a WebSocket inbound emits the close
/// frame (code 1000) before the TCP close, and on raw TCP is equivalent to
/// dropping the socket. Relay-stage teardowns already shut the write halves
/// down inside the relay.
///
/// Every inbound connection gets that ending through the
/// [`crate::inbound::WorkerTeardown`] guard wrapped around the accepted
/// stream at the accept boundary: a handler that exits without an explicit
/// shutdown — the pre-relay error paths of SOCKS (which first writes its
/// REP failure reply), HTTP (503/400) and dokodemo-door (no reply; the
/// client is the transparent inbound socket itself) — is torn down by the
/// guard instead. What remains protocol-specific here: the VLESS client
/// has already sent its request header and waits for a response that will
/// never come, so these paths shut down explicitly, in place, instead of
/// relying on the guard's deferred task.
pub(crate) async fn shutdown_on_error<S: AsyncWrite + Unpin>(
    mut stream: S,
    err: impl Into<ProxyError>,
) -> ProxyError {
    let _ = stream.shutdown().await;
    err.into()
}

/// Send the VLESS response header.
///
/// Written once the outbound is ready (or, for mux, once the header is the
/// only non-frame byte left), so a failed route never reports success.
async fn write_response<S: AsyncWrite + Unpin>(stream: &mut S) -> ProxyResult<()> {
    stream
        .write_all(&VlessResponse::new().to_bytes())
        .await
        .map_err(Into::into)
}

/// The first framed datagram inside the request-adjacent payload, for the
/// UDP sniff gate ([`crate::sniff::Sniffing::udp_route`]); `None` when the
/// client sent no complete first datagram with the request header.
fn first_framed_datagram(payload: &[u8]) -> Option<Vec<u8>> {
    let mut buf = BytesMut::from(payload);
    xray_vless::udp::parse_datagram(&mut buf)
        .ok()
        .flatten()
        .map(|datagram| datagram.to_vec())
}
