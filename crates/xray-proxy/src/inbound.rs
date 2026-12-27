//! Inbound connection manager.

use crate::compile::CompiledConfig;
use crate::error::{ProxyError, ProxyResult};
use crate::handler::{
    DokodemoInbound, HttpInbound, RealityVlessInbound, SocksInbound, VlessInbound,
};
use crate::protocol::InboundProtocol;
use crate::stats::StatsRegistry;
use async_trait::async_trait;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

tokio::task_local! {
    /// Shutdown drain token scoped to an inbound connection task; cancelled
    /// when the server begins draining.
    pub(crate) static DRAIN: tokio_util::sync::CancellationToken;
}

/// Object-safe duplex stream carried by an inbound connection.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// The accepted client stream with the worker teardown guard.
///
/// The worker closes the client connection unconditionally once
/// the proxy handler returns, and the websocket transport's `Close`
/// writes the close frame before the TCP close. Wrapping the
/// accepted stream in this guard gives every inbound connection that same
/// ending, whatever the protocol:
///
/// - handlers or their relay that shut the stream down explicitly (the
///   TCP relay engine, the VLESS error paths through
///   `session::shutdown_on_error`) keep exactly that behavior;
/// - a handler that exits without one — the pre-relay error paths of the
///   reply-speaking inbounds (SOCKS failure reply, HTTP 503/400) and
///   dokodemo-door's silent drop — gets a deferred shutdown, so a
///   ws/httpupgrade-borne connection still ends with its close frame
///   instead of a bare TCP close.
///
/// The deferred shutdown is best effort: it runs on a spawned task, and it
/// is skipped when the drop happens outside a runtime context (tasks
/// aborted by process shutdown) — the OS close still ends the connection.
pub(crate) struct WorkerTeardown {
    phase: TeardownPhase,
}

/// Phase of [`WorkerTeardown`]: the live stream, the stream after an
/// explicit shutdown (drop has nothing to mirror), or the empty shell
/// left behind once drop has taken the stream for the deferred shutdown.
enum TeardownPhase {
    /// The handler is consuming the stream.
    Live(Box<dyn AsyncStream>),
    /// Shutdown already ran through `poll_shutdown`.
    ShutDown(Box<dyn AsyncStream>),
    /// Drop already took the stream.
    Gone,
}

impl WorkerTeardown {
    /// Wrap the accepted stream: the returned value is the stream the
    /// handler consumes.
    pub(crate) fn new(stream: Box<dyn AsyncStream>) -> Self {
        Self {
            phase: TeardownPhase::Live(stream),
        }
    }

    fn stream_mut(&mut self) -> Option<&mut (dyn AsyncStream + 'static)> {
        match &mut self.phase {
            TeardownPhase::Live(stream) | TeardownPhase::ShutDown(stream) => Some(stream.as_mut()),
            TeardownPhase::Gone => None,
        }
    }
}

impl AsyncRead for WorkerTeardown {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let Some(stream) = self.get_mut().stream_mut() else {
            return Poll::Ready(Ok(()));
        };
        std::pin::Pin::new(stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for WorkerTeardown {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let Some(stream) = self.get_mut().stream_mut() else {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "inbound stream already torn down",
            )));
        };
        std::pin::Pin::new(stream).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let Some(stream) = self.get_mut().stream_mut() else {
            return Poll::Ready(Ok(()));
        };
        std::pin::Pin::new(stream).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let result = match this.stream_mut() {
            Some(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            None => return Poll::Ready(Ok(())),
        };
        if matches!(result, Poll::Ready(_)) {
            this.phase = match std::mem::replace(&mut this.phase, TeardownPhase::Gone) {
                TeardownPhase::Live(stream) => TeardownPhase::ShutDown(stream),
                other => other,
            };
        }
        result
    }
}

impl Drop for WorkerTeardown {
    fn drop(&mut self) {
        // The relay and the explicit error paths already shut the stream
        // down (see `poll_shutdown`); nothing to mirror.
        let mut stream = match std::mem::replace(&mut self.phase, TeardownPhase::Gone) {
            TeardownPhase::Live(stream) => stream,
            TeardownPhase::ShutDown(_) | TeardownPhase::Gone => return,
        };
        if DRAIN
            .try_with(|drain| drain.is_cancelled())
            .unwrap_or(false)
        {
            drop(stream);
            return;
        }
        // Drop runs inside the connection task, on the runtime. During a
        // runtime shutdown a dropped task has no runtime context; the OS
        // close on the socket still ends the connection.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                // Best effort: the socket is dead either way; the shutdown
                // only upgrades the ending to the transport's close
                // semantics (the ws/httpupgrade close frame).
                let _ = stream.shutdown().await;
            });
        }
    }
}

/// Inbound handler trait.
// async_trait stamps `#[must_use]` on its generated boxed-future signature;
// the returned `Pin<Box<dyn Future>>` is already `#[must_use]`, and clippy
// >= 1.99 flags the duplication inside macro output we do not author.
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait InboundHandler: Send + Sync {
    /// Handle an incoming connection.
    async fn handle(&self, conn: InboundConnection) -> ProxyResult<()>;

    /// Get the handler tag.
    fn tag(&self) -> &str;
}

/// Inbound connection handed to an inbound handler.
pub struct InboundConnection {
    /// Source address.
    pub source: std::net::SocketAddr,
    /// Local address the connection was accepted on (PROXY protocol
    /// fallback headers need it; unavailable on some transports).
    pub local_addr: Option<std::net::SocketAddr>,
    /// Original destination extracted by the accept layer for transparent
    /// inbounds (dokodemo-door redirect mode: `SO_ORIGINAL_DST`). The tproxy
    /// mode needs no extraction — `local_addr` already carries the original
    /// destination there.
    pub original_dest: Option<std::net::SocketAddr>,
    /// TLS handshake facts observed by the accept layer when the inbound is
    /// TLS-terminated (`security: tls`): the ClientHello SNI and the
    /// negotiated ALPN. The dokodemo-door MITM path re-targets the
    /// connection with the SNI; every other handler ignores it.
    pub tls_info: Option<TlsHandshakeInfo>,
    /// The accepted client stream.
    pub stream: Box<dyn AsyncStream>,
}

/// TLS handshake facts of a terminated inbound connection.
///
/// The server name and negotiated protocol that dokodemo-door consults.
#[derive(Debug, Clone)]
pub struct TlsHandshakeInfo {
    /// The server name the client offered in its ClientHello SNI extension.
    pub server_name: Option<String>,
    /// The ALPN protocol the server selected, if any.
    pub alpn: Option<String>,
}

impl std::fmt::Debug for InboundConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundConnection")
            .field("source", &self.source)
            .field("local_addr", &self.local_addr)
            .field("original_dest", &self.original_dest)
            .finish()
    }
}

pub(crate) type HandlerTable = HashMap<String, Arc<dyn InboundHandler>>;

/// Manages all inbound handlers.
pub struct InboundManager {
    handlers: RwLock<HandlerTable>,
}

impl InboundManager {
    /// Create a new inbound manager.
    pub fn new() -> Self {
        Self {
            handlers: RwLock::new(HashMap::new()),
        }
    }

    /// Add an inbound handler.
    pub async fn add_handler(&self, handler: Arc<dyn InboundHandler>) {
        let tag = handler.tag().to_string();
        self.handlers.write().insert(tag, handler);
    }

    /// Get an inbound handler by tag.
    pub async fn get_handler(&self, tag: &str) -> Option<Arc<dyn InboundHandler>> {
        self.handlers.read().get(tag).cloned()
    }

    /// Get all handler tags.
    pub async fn tags(&self) -> Vec<String> {
        self.handlers.read().keys().cloned().collect()
    }

    /// Build concrete handlers from a compiled configuration and register
    /// them by tag.
    ///
    /// Compilation ([`crate::config::Config::compile`]) validates every
    /// inbound and rejects unsupported protocols, so this only errors when a
    /// caller hand-builds a [`CompiledConfig`] that `compile` would have
    /// rejected.
    pub async fn init(
        &self,
        compiled: &CompiledConfig,
        stats: Arc<StatsRegistry>,
    ) -> ProxyResult<()> {
        self.publish(Self::prepare(compiled, &stats)?);
        Ok(())
    }

    pub(crate) fn publish(&self, handlers: HandlerTable) {
        self.handlers.write().extend(handlers);
    }

    pub(crate) fn prepare(
        compiled: &CompiledConfig,
        stats: &Arc<StatsRegistry>,
    ) -> ProxyResult<HandlerTable> {
        let mut handlers = HashMap::with_capacity(compiled.inbounds.len());
        crate::config::validate_inbound_tags(
            compiled
                .inbounds
                .iter()
                .map(|inbound| inbound.config.tag.as_str()),
        )
        .map_err(ProxyError::Config)?;
        for inbound in &compiled.inbounds {
            let config = &inbound.config;
            tracing::info!(
                "Initializing inbound: {} ({} on {}:{})",
                config.tag,
                config.protocol,
                config.listen,
                config.port
            );

            let dispatcher = Arc::clone(&compiled.dispatcher);
            let protocol = InboundProtocol::of(config).ok_or_else(|| {
                ProxyError::Config(format!(
                    "inbound '{}': unsupported inbound protocol {:?}",
                    config.tag, config.protocol
                ))
            })?;
            let handler: Arc<dyn InboundHandler> = match protocol {
                InboundProtocol::Socks => Arc::new(SocksInbound::new(
                    config,
                    inbound.socks.clone(),
                    inbound.socks_auth.clone(),
                    dispatcher,
                    Arc::clone(stats),
                )),
                InboundProtocol::Http => Arc::new(HttpInbound::new(
                    config,
                    inbound.http.clone(),
                    dispatcher,
                    Arc::clone(stats),
                )),
                InboundProtocol::DokodemoDoor => Arc::new(DokodemoInbound::new(
                    config,
                    inbound.dokodemo.clone().ok_or_else(|| {
                        ProxyError::Config(format!(
                            "inbound '{}': missing compiled dokodemo settings",
                            config.tag
                        ))
                    })?,
                    dispatcher,
                    Arc::clone(stats),
                )?),
                InboundProtocol::RealityVless => Arc::new(RealityVlessInbound::new(
                    inbound,
                    dispatcher,
                    Arc::clone(stats),
                )?),
                InboundProtocol::Vless => Arc::new(VlessInbound::new(
                    config.clone(),
                    inbound.vless_xhttp.clone(),
                    Arc::clone(&inbound.clients),
                    dispatcher,
                    Arc::clone(stats),
                )),
            };

            handlers.insert(config.tag.clone(), handler);
        }
        Ok(handlers)
    }
}

impl Default for InboundManager {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for InboundManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundManager").finish()
    }
}
