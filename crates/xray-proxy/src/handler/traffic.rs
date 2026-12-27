//! Relay finishing shared by the TCP inbounds.
//!
//! Every inbound ends a proxied TCP connection the same way: bidirectional
//! relay, then the relay totals go to the traffic counters — the inbound tag
//! always, the routed outbound tag, and for VLESS the authenticated user.
//! Funneling the pair through one function keeps the counter set (and the
//! attribute-once-at-connection-end invariant) from drifting per protocol.

use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::ProxyResult;
use crate::handler::timeouts::CONN_IDLE;
use crate::stats::{StatsRegistry, TrafficDimension};

/// The proxy's relay policy for one proxied TCP connection: the shared
/// connIdle budget, no traffic attribution.
/// [`relay_and_attribute`] adds the counters on top.
pub(crate) async fn relay_with_idle<L, R>(
    client: L,
    remote: R,
) -> ProxyResult<xray_transport::relay::RelayResult>
where
    L: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    // The shared idle deadline bounds how long a fully silent relayed
    // connection pins the task; either direction's progress resets it
    // (xray-transport `SharedIdleTimer`).
    Ok(xray_transport::relay::relay_with_config(
        client,
        remote,
        xray_transport::relay::RelayConfig::default().with_idle_timeout(CONN_IDLE),
    )
    .await?)
}

/// The counter set one finished relay must update: the inbound tag always,
/// the routed outbound tag when one was involved, and the authenticated
/// user when the session had an email. Constructing one of these is the
/// only way to attribute relay bytes, so a new counter dimension lands here
/// instead of drifting per handler.
pub(crate) struct Attribution<'a> {
    /// Inbound tag; unauthenticated fallback traffic has only this.
    pub(crate) inbound: &'a str,
    /// Routed outbound tag; `None` when no outbound was involved (REALITY
    /// fallback traffic never reaches an outbound).
    pub(crate) outbound: Option<&'a str>,
    /// Authenticated user email, when the account carries one.
    pub(crate) user: Option<&'a str>,
}

/// Add `up`/`down` to every counter `whom` names. One relay's bytes hit
/// each dimension exactly once, at connection end.
pub(crate) fn attribute(stats: &StatsRegistry, whom: Attribution<'_>, up: u64, down: u64) {
    stats.add_traffic(TrafficDimension::Inbound(whom.inbound), up, down);
    if let Some(tag) = whom.outbound {
        stats.add_traffic(TrafficDimension::Outbound(tag), up, down);
    }
    if let Some(user) = whom.user {
        stats.add_traffic(TrafficDimension::User(user), up, down);
    }
}

/// Relay `client <-> remote` and attribute the totals to the traffic
/// counters. Returns the relay totals for logging.
pub(crate) async fn relay_and_attribute<L, R>(
    stats: &StatsRegistry,
    whom: Attribution<'_>,
    client: L,
    remote: R,
) -> ProxyResult<xray_transport::relay::RelayResult>
where
    L: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    let relay = relay_with_idle(client, remote).await?;
    attribute(stats, whom, relay.bytes_up, relay.bytes_down);
    Ok(relay)
}
