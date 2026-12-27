//! Shared VLESS flow vocabulary and admission rules.
//!
//! Two flows are in play on every request: the one the client sent in its
//! request header and the one configured on its account. What a pairing may
//! deliver also depends on the inbound that carried the request, which is
//! why [`FlowRequest::resolve`] takes a [`FlowCarrier`] instead of each
//! inbound re-implementing its own check.

use tracing::error;
use xray_vless::VlessError;
use xray_vless::addons::FLOW_VISION;
use xray_vless::ingress::VlessDestination;
use xray_vless::mux::is_mux_and_not_xudp;
use xray_vless::protocol::Command;

/// Transport-level answer for a request's flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlowDecision {
    /// No flow: plain relay.
    Plain,
    /// Vision flow: route through the Vision data path with raw copy.
    Vision,
}

/// Admission decision for a `command = Mux` request (docs/design/udp-over-mux-xudp.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MuxAdmission {
    /// Unrestricted tunnel: no Vision account involved (the mux server
    /// serves TCP and UDP sessions alike).
    Open,
    /// Vision-account tunnel: only UDP (XUDP) sessions are served; a
    /// TCP-target New frame tears the tunnel down
    /// (Vision tunnels serve UDP only).
    UdpOnly,
}

/// The inbound that carried the request. The policy inputs (account flow,
/// request flow, command) are the same everywhere; this is the only one that
/// varies by inbound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlowCarrier {
    /// An inbound that negotiates no flow at all: plain VLESS over tcp, ws,
    /// httpupgrade or xhttp.
    Flowless,
    /// Raw REALITY, the only carrier of the Vision framing.
    Reality,
    /// REALITY over XHTTP. The transport reassembles its streams, so the
    /// Vision framing cannot ride it even though flows validate normally.
    RealityXhttp,
}

/// The flow pair behind one request: what the client asked for and what its
/// account is configured with. The single place that reads them off a
/// [`VlessDestination`].
pub(crate) struct FlowRequest<'a> {
    request: &'a str,
    account: &'a str,
}

impl<'a> FlowRequest<'a> {
    /// Read the flow pair off an authenticated request.
    pub(crate) fn of(destination: &'a VlessDestination) -> Self {
        Self {
            request: destination.flow.as_deref().unwrap_or_default(),
            account: destination
                .user
                .as_ref()
                .and_then(|user| user.flow.as_deref())
                .unwrap_or_default(),
        }
    }

    /// Decide whether this request may carry a flow, and which one, on
    /// `carrier` (inbound semantics):
    ///
    /// - `xtls-rprx-vision` must match the account flow and is TCP-only;
    /// - an empty request flow is refused on TCP accounts configured with
    ///   Vision (anti-downgrade: an unflowed client is a pure TLS proxy with
    ///   visible TLS-in-TLS characteristics);
    /// - any other flow value is unknown and refused;
    /// - a flow-less inbound refuses any account that asks for a flow;
    /// - XHTTP refuses Vision because the framing needs the raw stream.
    pub(crate) fn resolve(
        &self,
        command: Command,
        carrier: FlowCarrier,
    ) -> Result<FlowDecision, VlessError> {
        if carrier == FlowCarrier::Flowless {
            if !self.account.is_empty() && self.account != "none" {
                error!(
                    "Client requests unsupported flow '{}'; refusing connection",
                    self.account
                );
                return Err(VlessError::UnsupportedFlow(format!(
                    "unsupported flow '{}': not supported on this inbound",
                    self.account
                )));
            }
            return Ok(FlowDecision::Plain);
        }

        match self.request {
            "" => {
                if self.account == FLOW_VISION && command == Command::Tcp {
                    return Err(plain_tls_proxy_refused());
                }
                Ok(FlowDecision::Plain)
            }
            FLOW_VISION => {
                if self.account != FLOW_VISION {
                    return Err(VlessError::UnsupportedFlow(format!(
                        "account is not able to use the flow '{}'",
                        self.request
                    )));
                }
                if command == Command::Udp {
                    return Err(VlessError::UnsupportedFlow(format!(
                        "{FLOW_VISION} doesn't support UDP"
                    )));
                }
                if carrier == FlowCarrier::RealityXhttp {
                    return Err(VlessError::UnsupportedFlow(format!(
                        "{FLOW_VISION} requires the raw REALITY transport; unsupported over xhttp"
                    )));
                }
                Ok(FlowDecision::Vision)
            }
            other => Err(VlessError::UnsupportedFlow(format!(
                "unknown request flow '{other}'"
            ))),
        }
    }

    /// Admit (or reject) a mux request against the account and request flows
    /// and the seed bytes that arrived behind the request header.
    ///
    /// The subject of the Vision gates is the *account* flow, not the request
    /// flow: a flow-less client on a Vision account is only
    /// admitted when its first frame announces an XUDP frame stream (SessionID
    /// 0, UDP network — see [`is_mux_and_not_xudp`]); anything else would be a
    /// plain TLS proxy showing TLS-in-TLS characteristics.
    ///
    /// The carrier does not enter here: every carrier that reaches the mux
    /// server has already validated its flow in [`FlowRequest::resolve`].
    pub(crate) fn admit_mux(&self, seed: &[u8]) -> Result<MuxAdmission, VlessError> {
        if self.account != FLOW_VISION {
            return Ok(MuxAdmission::Open);
        }
        if self.request.is_empty() && is_mux_and_not_xudp(seed) {
            return Err(plain_tls_proxy_refused());
        }
        Ok(MuxAdmission::UdpOnly)
    }
}

/// The anti-downgrade refusal shared by the TCP and mux paths: a flow-less
/// client on a Vision account would be a plain TLS proxy.
fn plain_tls_proxy_refused() -> VlessError {
    VlessError::UnsupportedFlow(format!(
        "account requests flow '{FLOW_VISION}' but the client flow is empty; \
         refusing a plain TLS proxy connection"
    ))
}
