//! HTTP/1 proxy inbound with one independent upstream connection per request.

mod forward;
#[cfg(test)]
mod tests;
mod tracked;

use super::timeouts::{CONN_IDLE, HANDSHAKE_TIMEOUT};
use crate::config::InboundConfig;
use crate::dispatcher::Dispatcher;
use crate::error::{ProxyError, ProxyResult};
use crate::handler::socks::account_matches;
use crate::inbound::{AsyncStream, InboundConnection, InboundHandler};
use crate::outbound::Destination;
use crate::stats::StatsRegistry;
use async_trait::async_trait;
use base64::Engine as _;
use forward::{Body, empty};
use http::{Method, Request, Response, StatusCode, header};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use parking_lot::Mutex;
use std::{collections::HashMap, fmt, net::SocketAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tracing::debug;
use tracked::Tracked;
use xray_transport::{Prefixed, relay::SharedIdleTimer};

const MAX_HEAD_BYTES: usize = 16 * 1024;

enum Tunnel {
    Connected(String, Box<dyn AsyncStream>),
    Sniff(Destination),
}

/// Compiled HTTP inbound authentication (`settings.accounts` /
/// `settings.users`; validated by [`crate::compile::compile_http_settings`]).
///
/// Empty accounts mean no-auth; non-empty accounts require
/// `Proxy-Authorization: Basic`.
#[derive(Clone, Default)]
pub(crate) struct HttpAuth {
    accounts: HashMap<String, String>,
}

impl HttpAuth {
    /// Build from accounts validated by `compile_http_settings`.
    pub(crate) fn with_accounts(accounts: HashMap<String, String>) -> Self {
        Self { accounts }
    }

    /// Whether a request must carry credentials.
    pub(crate) fn is_required(&self) -> bool {
        !self.accounts.is_empty()
    }

    /// Constant-time credential check via the shared
    /// [`account_matches`] authority (same discipline as the SOCKS5
    /// user-pass subnegotiation).
    fn verify(&self, user: &str, password: &str) -> bool {
        account_matches(&self.accounts, user.as_bytes(), password.as_bytes())
    }
}

/// Redacted `Debug`: account passwords must never reach a log line through
/// `{:?}` (same rule as `SocksAuth`).
impl fmt::Debug for HttpAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpAuth")
            .field("accounts", &self.accounts.len())
            .finish()
    }
}

/// The HTTP inbound's compiled settings: everything `HttpInbound` needs from
/// `settings`, parsed and validated once at startup.
#[derive(Clone, Debug, Default)]
pub(crate) struct HttpSettings {
    /// Compiled `Proxy-Authorization` accounts.
    pub(crate) auth: HttpAuth,
    /// `settings.allowTransparent`: accept origin-form targets via `Host`.
    pub(crate) allow_transparent: bool,
}

/// HTTP inbound handler.
pub(crate) struct HttpInbound {
    dispatcher: Arc<Dispatcher>,
    /// Inbound tag.
    tag: String,
    /// Compiled `settings.accounts` / `settings.users`.
    auth: HttpAuth,
    /// `settings.allowTransparent`: accept origin-form targets via Host header.
    allow_transparent: bool,
    /// Compiled traffic-sniffing gate (`sniffing`); CONNECT only.
    sniffing: crate::sniff::Sniffing,
    /// Stats registry for inbound/outbound traffic counters.
    stats: Arc<StatsRegistry>,
}

impl HttpInbound {
    /// Create a handler from the inbound configuration and its compiled
    /// settings.
    ///
    /// `settings` comes from [`crate::compile::compile_http_settings`]; the
    /// handler never reads `InboundConfig::settings` itself.
    pub(crate) fn new(
        inbound: &InboundConfig,
        settings: HttpSettings,
        dispatcher: Arc<Dispatcher>,
        stats: Arc<StatsRegistry>,
    ) -> Self {
        let HttpSettings {
            auth,
            allow_transparent,
        } = settings;
        let sniffing = dispatcher.sniffing_for(inbound);
        Self {
            dispatcher,
            tag: inbound.tag.clone(),
            auth,
            allow_transparent,
            sniffing,
            stats,
        }
    }

    async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut socket: S,
        peer: SocketAddr,
        handshake_timeout: Duration,
    ) -> ProxyResult<()> {
        let tunnel = Mutex::new(None);
        let idle = Arc::new(SharedIdleTimer::new(CONN_IDLE));
        let service = hyper::service::service_fn(|req| self.request(req, peer, &tunnel, &idle));
        let mut io = Tracked::client(&mut socket, &idle);
        let conn = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(handshake_timeout)
            .max_header_size(MAX_HEAD_BYTES)
            .max_buf_size(MAX_HEAD_BYTES)
            .half_close(true)
            .auto_date_header(false)
            .title_case_headers(true)
            .serve_connection(TokioIo::new(&mut io), service);
        let parts = tokio::select! {
            result = conn.without_shutdown() => result.map_err(|e| {
                if e.is_timeout() {
                    ProxyError::Timeout
                } else {
                    ProxyError::Protocol(format!("[HTTP] {e}"))
                }
            })?,
            () = tracked::expired(&idle) => return Err(ProxyError::Timeout),
        };
        let prefix = parts.read_buf;
        drop(io);
        tokio::time::timeout(CONN_IDLE, socket.flush())
            .await
            .map_err(|_| ProxyError::Timeout)??;
        match tunnel.into_inner() {
            None => Ok(()),
            Some(Tunnel::Connected(tag, remote)) => {
                self.finish_relay(Prefixed::from_bytes(prefix, socket), remote, &tag)
                    .await
            }
            Some(Tunnel::Sniff(destination)) => {
                let (sniffed, client) =
                    crate::sniff::sniff_tcp(socket, prefix, &self.sniffing, &destination).await;
                let (tag, remote) = self
                    .dispatcher
                    .connect_tcp_routed(
                        &self.tag,
                        &sniffed.dial,
                        &sniffed.route,
                        Some(peer),
                        sniffed.protocol_str(),
                        None,
                    )
                    .await?;
                self.finish_relay(client, remote, &tag).await
            }
        }
    }

    async fn request(
        &self,
        req: Request<Incoming>,
        peer: SocketAddr,
        tunnel: &Mutex<Option<Tunnel>>,
        idle: &Arc<SharedIdleTimer>,
    ) -> ProxyResult<Response<Body>> {
        let headers = req.headers();
        if self.auth.is_required()
            && !headers
                .get(header::PROXY_AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_basic_auth)
                .is_some_and(|(user, pass)| self.auth.verify(&user, &pass))
        {
            let mut response = empty(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
            response.headers_mut().insert(
                header::PROXY_AUTHENTICATE,
                header::HeaderValue::from_static("Basic realm=\"proxy\""),
            );
            return Ok(response);
        }
        if headers.get_all(header::HOST).iter().count() > 1 || !forward::valid_encoding(headers) {
            return Ok(empty(StatusCode::BAD_REQUEST));
        }
        if headers.contains_key(header::UPGRADE) || forward::connection_token(headers, "upgrade") {
            return Ok(empty(StatusCode::NOT_IMPLEMENTED));
        }
        if req.method() != Method::CONNECT {
            return Ok(self.forward(req, peer, idle).await);
        }
        let Some(dest) = req
            .uri()
            .authority()
            .filter(|_| req.uri().scheme().is_none() && req.uri().path_and_query().is_none())
            .and_then(|a| forward::destination(a, None))
        else {
            return Ok(empty(StatusCode::BAD_REQUEST));
        };
        if headers.contains_key(header::TRANSFER_ENCODING)
            || headers
                .get(header::CONTENT_LENGTH)
                .is_some_and(|n| n != "0")
        {
            return Ok(empty(StatusCode::BAD_REQUEST));
        }
        let action = if self.sniffing.is_disabled() {
            let (tag, remote) = self
                .dispatcher
                .connect_tcp(&self.tag, &dest, Some(peer))
                .await?;
            Tunnel::Connected(tag, remote)
        } else {
            Tunnel::Sniff(dest)
        };
        *tunnel.lock() = Some(action);
        let mut response = empty(StatusCode::OK);
        response
            .extensions_mut()
            .insert(hyper::ext::ReasonPhrase::from_static(
                b"Connection established",
            ));
        Ok(response)
    }

    /// Relay both directions and aggregate traffic counters once, at the end.
    async fn finish_relay(
        &self,
        client: impl AsyncRead + AsyncWrite + Unpin,
        remote: impl AsyncRead + AsyncWrite + Unpin,
        outbound_tag: &str,
    ) -> ProxyResult<()> {
        let relay_stats = super::traffic::relay_and_attribute(
            &self.stats,
            super::traffic::Attribution {
                inbound: &self.tag,
                outbound: Some(outbound_tag),
                user: None,
            },
            client,
            remote,
        )
        .await?;
        debug!(
            "[HTTP] Relay closed: up={} down={}",
            relay_stats.bytes_up, relay_stats.bytes_down
        );
        Ok(())
    }
}

#[async_trait]
impl InboundHandler for HttpInbound {
    async fn handle(&self, conn: InboundConnection) -> ProxyResult<()> {
        self.handle_connection(conn.stream, conn.source, HANDSHAKE_TIMEOUT)
            .await
    }

    fn tag(&self) -> &str {
        &self.tag
    }
}

/// Decode a `Basic` proxy-authorization value into `(user, password)`.
fn parse_basic_auth(value: &str) -> Option<(String, String)> {
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim_start_matches(' '))
        .ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}
