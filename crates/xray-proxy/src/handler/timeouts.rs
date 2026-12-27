//! Connection lifetime constants shared by the inbounds and outbounds
//! (docs/design/handshake-idle-timeouts.md). Values mirror the
//! default policy; the policy configuration
//! surface is a registered non-goal, so these are hardcoded.

use std::time::Duration;

/// Wall-clock budget for the pre-authentication handshake on every inbound
/// (VLESS, REALITY's VLESS request, SOCKS5, HTTP, ws/httpupgrade
/// upgrade heads). Mirrors the default 60s handshake timeout, which
/// aligns with nginx's `client_header_timeout` so the value itself does not
/// fingerprint the server.
///
/// The budget starts once the handshake bytes are in hand. The REALITY
/// inbound's first-block prefetch runs its own 10s window before that, so
/// with a configured fallbacks table the inbound's worst case is 10s + 60s
/// rather than a single 60s window (docs/design/handshake-idle-timeouts.md
/// §4).
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// Idle cap for relayed connections; re-exported from the transport layer,
/// where it is defined next to the shared-timer semantics it names.
pub(crate) use xray_transport::relay::CONN_IDLE;

/// Whole wall-clock budget for outbound establishment (dial + transport
/// upgrade). The VLESS response header is deliberately excluded: it is
/// consumed lazily by the relay's downlink side, and awaiting it here would
/// deadlock against servers that defer the response.
pub(crate) const OUTBOUND_ESTABLISH_TIMEOUT: Duration = Duration::from_secs(30);
