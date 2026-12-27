//! Proxy server module.
//!
//! [`ProxyServer`] owns the runtime: it builds the inbound handlers from
//! configuration, binds the configured listeners, dispatches every accepted
//! connection to the matching inbound handler and tracks lifecycle state.

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod idle_heap;
mod shutdown;

use crate::compile::{CompiledConfig, InboundUpgrade};
use crate::config::Config;
use crate::dispatcher::Dispatcher;
use crate::dispatcher::{ExplainInput, RouteExplanation};
use crate::error::{ErrorClass, ProxyError, ProxyResult, Stage};
use crate::inbound::{AsyncStream, HandlerTable, InboundConnection, InboundManager};
use crate::stats::StatsRegistry;
use crate::status::{ConfigState, RuntimeStatus, ServerStatus};

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, RwLock, broadcast};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, error, info, warn};
use xray_transport::TransportError;
use xray_transport::tcp::TcpServer;
use xray_transport::udp::UdpSocket as TransportUdpSocket;
use xray_transport::{HttpUpgradeStream, WebSocketStream};

#[cfg(target_os = "linux")]
use xray_transport::TransparentUdpListener;

use crate::handler::{DokodemoInbound, DokodemoUdpListener};

#[cfg(unix)]
use tokio::signal::unix::{Signal, SignalKind, signal};

#[cfg(unix)]
use crate::status::ReloadOutcome;

#[cfg(unix)]
struct RoutingCandidate {
    routing: Option<crate::config::RoutingConfig>,
    commit: Box<dyn FnOnce() + Send>,
}

#[cfg(unix)]
type RoutingLoader = Arc<dyn Fn() -> ProxyResult<RoutingCandidate> + Send + Sync>;

/// How a graceful shutdown ended; maps to the process exit code.
///
/// - [`ShutdownOutcome::Clean`] → exit 0: every tracked connection task
///   finished inside the drain budget;
/// - [`ShutdownOutcome::Forced`] → exit 2: the drain ended early — the
///   budget expired or a second stop request truncated the wait — with
///   connections still active; the server cancels and reaps those tasks
///   before returning, so all sockets and ports are already released;
/// - [`ShutdownOutcome::Aborted`] → exit 2: a second signal truncated the
///   drain; the shutdown sequence itself ran to completion and the server
///   is fully stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownOutcome {
    /// All tracked connection tasks finished within the drain budget.
    Clean,
    /// The drain ended early (expired budget or truncated wait) with
    /// connections still active.
    Forced,
    /// A second signal truncated the drain mid-way; the shutdown still
    /// ran to completion.
    Aborted,
}

/// Proxy server lifecycle state.
///
/// The legal edges are the ones `transition` accepts:
///
/// | from       | event            | to         |
/// |------------|------------------|------------|
/// | `Stopped`  | `Init`           | `Stopped`  |
/// | `Starting` | `Init`           | `Starting` |
/// | `Stopped`  | `Start`          | `Starting` |
/// | `Starting` | `StartSucceeded` | `Running`  |
/// | `Starting` | `StartFailed`    | `Stopped`  |
/// | `Running`  | `Stop`           | `Stopping` |
/// | `Stopping` | `StopFinished`   | `Stopped`  |
///
/// `/readyz` derives its answer from this value (`Running` only), so
/// `Starting` and `Stopping` both read as not ready.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerState {
    /// Server is stopped: no listener is bound and no startup is in flight.
    Stopped,
    /// A startup is in flight: listeners are being bound.
    Starting,
    /// Server is running: every configured listener is bound.
    Running,
    /// Shutdown is in flight: listeners are closed, connections drain.
    Stopping,
}

/// Inputs that drive [`ServerState`]; one per transition edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServerEvent {
    /// `init()` admission check. It never changes the observable state, but
    /// going through the table keeps its admissible states with the edges.
    Init,
    /// An operator asked the server to start.
    Start,
    /// Startup bound every listener and installed the runtime.
    StartSucceeded,
    /// Startup failed, or its future was dropped before committing.
    StartFailed,
    /// An operator asked the server to stop.
    Stop,
    /// Shutdown released the runtime and closed the control-plane API.
    StopFinished,
}

impl ServerEvent {
    /// The verb the rejection message uses, derived from the event so a
    /// caller cannot label a rejected transition as something else.
    fn verb(self) -> &'static str {
        match self {
            ServerEvent::Init => "initialize",
            ServerEvent::Start | ServerEvent::StartSucceeded | ServerEvent::StartFailed => "start",
            ServerEvent::Stop | ServerEvent::StopFinished => "stop",
        }
    }
}

/// Pure lifecycle transition. `Ok` carries the next state, which is `state`
/// itself for `Init` (admission without a change).
pub(crate) fn transition(state: ServerState, event: ServerEvent) -> ProxyResult<ServerState> {
    use ServerEvent::*;
    use ServerState::*;
    match (state, event) {
        (Stopped | Starting, Init) => Ok(state),
        (Stopped, Start) => Ok(Starting),
        (Starting, StartSucceeded) => Ok(Running),
        (Starting, StartFailed) => Ok(Stopped),
        (Running, Stop) => Ok(Stopping),
        (Stopping, StopFinished) => Ok(Stopped),
        _ => Err(ProxyError::Config(format!(
            "Cannot {} server in {state:?} state",
            event.verb()
        ))),
    }
}

/// Proxy server statistics.
#[derive(Clone, Debug, Default)]
pub struct ServerStats {
    /// Total connections handled.
    pub connections_total: u64,
    /// Active connections.
    pub connections_active: u64,
    /// Bytes uploaded.
    pub bytes_up: u64,
    /// Bytes downloaded.
    pub bytes_down: u64,
}

/// Lock-free counters behind the [`ServerStats`] snapshot: per-connection
/// updates used to contend on one global write lock, serialising every
/// connection's stat touches on a single lock.
///
/// Division of labor: these serve the process-local [`ServerStats`] health
/// snapshot only; the xray-compatible named counters and the online IP
/// tables live in [`crate::stats::StatsRegistry`].
#[derive(Debug, Default)]
pub(crate) struct ServerStatsCounters {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    drained: Notify,
    connections_total: AtomicU64,
    connections_active: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

impl ServerStatsCounters {
    fn connection_finished(&self) {
        let _previous = self.connections_active.fetch_sub(1, Ordering::Relaxed);
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        if _previous == 1 {
            self.drained.notify_one();
        }
    }

    pub(crate) fn snapshot(&self) -> ServerStats {
        ServerStats {
            connections_total: self.connections_total.load(Ordering::Relaxed),
            connections_active: self.connections_active.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
        }
    }
}

struct AdmittedConnection {
    stats: Arc<ServerStatsCounters>,
    active_gate: Arc<AtomicU64>,
}

impl Drop for AdmittedConnection {
    fn drop(&mut self) {
        self.active_gate.fetch_sub(1, Ordering::Relaxed);
        self.stats.connection_finished();
    }
}

/// Per-inbound runtime resources created by [`ProxyServer::start`].
struct InboundRuntime {
    tag: String,
    /// The accept loop task; owning the server keeps the port bound.
    task: JoinHandle<()>,
}

/// Running resources taken over by `ProxyServer::stop_with_grace`.
struct Runtime {
    /// Listeners (accept loops + dokodemo UDP inlets): signalled first so
    /// no new connection arrives during the drain.
    listener_shutdown: broadcast::Sender<()>,
    /// Per-run handler stop notification cancelled with the listeners.
    drain: CancellationToken,
    listen_addrs: Vec<SocketAddr>,
    inbounds: Vec<InboundRuntime>,
    /// UDP route subtasks inside dokodemo-door inlets, tracked so shutdown
    /// waits for their sockets to drop even when the inlet task is aborted.
    udp_tasks: TaskTracker,
    /// Per-run TCP relay tasks, tracked so a forced stop can cancel and reap
    /// them without touching a later run.
    tasks: TaskTracker,
    /// Per-run forced cancellation used only when the drain is truncated.
    force: CancellationToken,
    /// Per-run control-plane API connections.
    api_connections: TaskTracker,
    /// Per-run control-plane API connection cancellation.
    api_cancel: CancellationToken,
    /// Control-plane API task (present only when `api.listen` is set).
    api_task: Option<JoinHandle<()>>,
}

/// Listener resources bound before any task is spawned, so a failed bind
/// drops every earlier listener and unix socket guard synchronously.
enum StagedInbound {
    #[cfg(unix)]
    Unix {
        listener: tokio::net::UnixListener,
        cleanup: UnixSocketGuard,
        params: AcceptLoopParams,
    },
    Udp {
        handler: Arc<DokodemoInbound>,
        listener: DokodemoUdpListener,
        tag: String,
    },
    Tcp {
        server: TcpServer,
        local_addr: SocketAddr,
        params: AcceptLoopParams,
    },
}

/// Control-plane API listener bound before any inbound task is spawned.
struct StagedApi {
    listener: tokio::net::TcpListener,
    token: Option<String>,
}

/// One generation, private to the binder until all listeners are staged.
struct PreparedConfig {
    compiled: CompiledConfig,
    handlers: HandlerTable,
    elapsed: Duration,
}

/// Roll back an unpublished startup synchronously, even outside Tokio.
struct StartAttempt<'a>(Option<&'a RuntimeStatus>);

impl<'a> StartAttempt<'a> {
    fn begin(status: &'a RuntimeStatus) -> ProxyResult<Self> {
        status.apply(ServerEvent::Start)?;
        Ok(Self(Some(status)))
    }

    fn commit(mut self) -> ProxyResult<()> {
        self.0
            .take()
            .expect("uncommitted startup")
            .apply(ServerEvent::StartSucceeded)
    }
}

impl Drop for StartAttempt<'_> {
    fn drop(&mut self) {
        if let Some(status) = self.0 {
            let _ = status.apply(ServerEvent::StartFailed);
        }
    }
}

/// Main proxy server.
pub struct ProxyServer {
    #[cfg(unix)]
    routing_loader: Option<RoutingLoader>,
    /// Server configuration.
    config: Config,
    /// Inbound manager.
    inbound_manager: Arc<InboundManager>,
    /// Router plus outbound table (the data path's decision point).
    dispatcher: RwLock<Arc<Dispatcher>>,
    /// Server statistics (lock-free counters; see [`ServerStatsCounters`]).
    stats: Arc<ServerStatsCounters>,
    /// Named stats registry behind the control-plane API and the per-user
    /// / per-tag traffic counters.
    stats_registry: Arc<StatsRegistry>,
    /// Runtime metadata and snapshot source behind the control-plane
    /// `/status` endpoint and [`ProxyServer::status`].
    status: Arc<RuntimeStatus>,
    /// Hook run only after a routing reload is installed.
    #[cfg(unix)]
    config_applied: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Running resources (present between `start` and `stop`).
    runtime: Arc<RwLock<Option<Runtime>>>,
}

impl ProxyServer {
    /// Create a new proxy server with the given configuration.
    pub fn new(config: Config) -> Self {
        let stats = Arc::new(ServerStatsCounters::default());
        let stats_registry = Arc::new(StatsRegistry::new());
        let status = Arc::new(RuntimeStatus::new(
            Arc::clone(&stats),
            Arc::clone(&stats_registry),
        ));
        Self {
            #[cfg(unix)]
            routing_loader: None,
            config,
            inbound_manager: Arc::new(InboundManager::new()),
            dispatcher: RwLock::new(Arc::new(Dispatcher::empty())),
            stats,
            stats_registry,
            status,
            #[cfg(unix)]
            config_applied: None,
            runtime: Arc::new(RwLock::new(None)),
        }
    }

    /// Set the initial configuration state reported before any probe.
    pub fn with_config_state(self, initial: ConfigState) -> Self {
        self.status.set_config_state(initial);
        self
    }

    /// Register the blocking probe run on demand by authorized `/status`
    /// requests, bounded and off the async runtime.
    pub fn with_config_probe(
        self,
        probe: impl Fn() -> ConfigState + Send + Sync + 'static,
    ) -> Self {
        self.status.set_config_probe(Arc::new(probe));
        self
    }

    /// Attach a hook invoked only after a routing reload has been installed.
    #[cfg(unix)]
    pub fn with_config_applied(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.config_applied = Some(Arc::new(hook));
        self
    }

    /// Create a new proxy server with default configuration.
    pub fn with_defaults() -> Self {
        Self::new(Config::default())
    }

    /// Get the current server state.
    pub async fn state(&self) -> ServerState {
        self.status.state()
    }

    /// Get server statistics.
    pub async fn stats(&self) -> ServerStats {
        self.stats.snapshot()
    }

    /// Get a read-only runtime status snapshot for this server instance.
    pub async fn status(&self) -> ServerStatus {
        self.status.snapshot().await
    }

    /// Get the inbound manager (e2e test driver seam).
    pub fn inbound_manager(&self) -> &Arc<InboundManager> {
        &self.inbound_manager
    }

    /// Addresses the server is listening on (empty when not running).
    pub async fn listen_addrs(&self) -> Vec<SocketAddr> {
        match self.runtime.read().await.as_ref() {
            Some(rt) => rt.listen_addrs.clone(),
            None => Vec::new(),
        }
    }

    /// Initialize the server from configuration.
    ///
    /// Builds the router and the inbound handlers. Misconfigured inbounds
    /// (for example a REALITY inbound without `privateKey`) fail here, so the
    /// error surfaces before any listener is bound.
    ///
    /// Admissible in `Stopped` (eager init before [`Self::start`], also used
    /// by the `explain` path) and in `Starting` (startup publishes its own
    /// generation at commit). It is rejected in `Running` and `Stopping`: it replaces
    /// the dispatcher and the inbound handler table, which live listeners
    /// and `/readyz` (still answering 200) would otherwise keep using as if
    /// nothing changed.
    pub async fn init(&self) -> ProxyResult<()> {
        self.status.apply(ServerEvent::Init)?;
        let prepared = self.prepare()?;
        let mut dispatcher = self.dispatcher.write().await;
        self.status.apply(ServerEvent::Init)?;
        self.publish(prepared, &mut dispatcher);
        Ok(())
    }

    fn prepare(&self) -> ProxyResult<PreparedConfig> {
        let init_started = std::time::Instant::now();
        let compiled = self.config.compile()?;
        let handlers = InboundManager::prepare(&compiled, &self.stats_registry)?;
        Ok(PreparedConfig {
            compiled,
            handlers,
            elapsed: init_started.elapsed(),
        })
    }

    fn publish(&self, prepared: PreparedConfig, dispatcher: &mut Arc<Dispatcher>) {
        *dispatcher = prepared.compiled.dispatcher;
        self.inbound_manager.publish(prepared.handlers);
        self.status.record_config_load(prepared.elapsed);
        info!("Proxy server initialized");
    }

    /// Start the proxy server: initialize, bind all configured inbounds and
    /// begin dispatching accepted connections to their handlers.
    ///
    /// Returns once every listener is bound; connection handling continues in
    /// background tasks until [`ProxyServer::stop`] is called.
    ///
    /// Concurrent callers are serialized: exactly one performs the
    /// `Stopped → Starting` transition, and every other caller fails with the
    /// state error instead of running the startup sequence twice. If the
    /// returned future is dropped before the runtime is published (timeout
    /// wrapper, `select!`, abort), the attempt guard rolls the state back to
    /// `Stopped` so the server stays startable. Runtime publication and the
    /// `Running` transition complete in the same poll.
    pub async fn start(&self) -> ProxyResult<()> {
        let attempt = StartAttempt::begin(&self.status)?;
        info!("Starting proxy server");
        let prepared = self.prepare()?;

        let (listener_shutdown, _) = broadcast::channel::<()>(1);
        let drain = CancellationToken::new();
        let force = CancellationToken::new();
        let tasks = TaskTracker::new();
        let api_connections = TaskTracker::new();
        let api_cancel = CancellationToken::new();
        let udp_tasks = TaskTracker::new();
        let mut staged_inbounds = Vec::new();

        let compiled = &prepared.compiled;

        for compiled_inbound in &compiled.inbounds {
            let inbound = &compiled_inbound.config;
            let handler = prepared.handlers.get(&inbound.tag).ok_or_else(|| {
                ProxyError::Config(format!("missing prepared handler for {}", inbound.tag))
            })?;
            // Derived once by `Config::compile`; the binder only consumes them.
            let upgrade = Arc::new(compiled_inbound.upgrade.clone());
            let max_connections = compiled_inbound.max_connections;
            let dokodemo = compiled_inbound.dokodemo.as_ref();
            let accept_params = |handler, extract_original_dest| AcceptLoopParams {
                handler,
                tag: inbound.tag.clone().into(),
                stats: self.stats.clone(),
                upgrade: Arc::clone(&upgrade),
                max_connections,
                extract_original_dest,
                tasks: tasks.clone(),
                drain: drain.clone(),
                force: force.clone(),
            };
            // Unix domain socket inbound: the
            // listen value is a socket path and no port was set. The
            // accepted stream flows through the same handler/upgrade path;
            // there is no local port, so dokodemo resolves its rewrite
            // fallback from the settings only (compile enforces it).
            if inbound.is_unix_socket() {
                #[cfg(unix)]
                {
                    let path = inbound.listen.clone();
                    let listener = tokio::net::UnixListener::bind(&path).map_err(|e| {
                        ProxyError::Connection(format!("failed to bind unix socket {}: {e}", path))
                    })?;
                    let cleanup = UnixSocketGuard::new(path.clone());
                    info!(
                        "Inbound [{}] listening on unix:{} ({})",
                        inbound.tag, path, inbound.protocol
                    );
                    if let Some(limit) = max_connections {
                        info!("Inbound [{}] connection limit: {limit}", inbound.tag);
                    }

                    staged_inbounds.push(StagedInbound::Unix {
                        listener,
                        cleanup,
                        params: accept_params(Arc::clone(handler), false),
                    });
                    continue;
                }
                #[cfg(not(unix))]
                {
                    // Unreachable: compile rejects unix inbounds off unix
                    // platforms; keep the loop shape defensively.
                    return Err(ProxyError::Config(
                        "unix domain socket inbounds require a unix platform".to_string(),
                    ));
                }
            }

            let addr = inbound.socket_addr()?;

            // dokodemo-door UDP inlet: the datagram listener shares
            // the inbound's address:port with the TCP listener. Transparent
            // inbounds bind a TPROXY listener; compile rejects transparent
            // configs off Linux and the redirect+UDP combination everywhere.
            let transparent = dokodemo.is_some_and(|s| s.tproxy != crate::config::TproxyMode::Off);
            if dokodemo.is_some_and(|s| s.allowed_network.wants("udp")) {
                let listener = match transparent {
                    #[cfg(target_os = "linux")]
                    true => DokodemoUdpListener::Transparent(Arc::new(
                        TransparentUdpListener::bind(&addr.to_string())
                            .await
                            .map_err(|e| {
                                ProxyError::Connection(format!(
                                    "failed to bind transparent UDP listener on {addr}: {e}"
                                ))
                            })?,
                    )),
                    #[cfg(not(target_os = "linux"))]
                    true => {
                        // Unreachable: compile rejects transparent dokodemo
                        // off Linux; keep the plain bind defensively.
                        bind_udp_plain(&addr).await?
                    }
                    false => bind_udp_plain(&addr).await?,
                };
                let settings = dokodemo.cloned().ok_or_else(|| {
                    ProxyError::Config(format!(
                        "inbound '{}': missing compiled dokodemo settings",
                        inbound.tag
                    ))
                })?;
                let handler = DokodemoInbound::new(
                    inbound,
                    settings,
                    Arc::clone(&compiled.dispatcher),
                    Arc::clone(&self.stats_registry),
                )
                .map_err(|e| {
                    ProxyError::Config(format!("inbound '{}': UDP inlet: {e}", inbound.tag))
                })?;
                info!(
                    "Inbound [{}] UDP listening on {} ({})",
                    inbound.tag, addr, inbound.protocol
                );
                staged_inbounds.push(StagedInbound::Udp {
                    handler: Arc::new(handler),
                    listener,
                    tag: inbound.tag.clone(),
                });
            }

            // A udp-only dokodemo-door inbound binds no TCP listener.
            if dokodemo.is_some_and(|s| !s.allowed_network.wants("tcp")) {
                continue;
            }

            // Transport-managed listener: applies nodelay/keepalive to every
            // accepted connection. Transparent dokodemo inbounds claim
            // foreign addresses, so the listener needs IP_TRANSPARENT
            // (Linux only; compile rejects transparent inbounds elsewhere).
            let server = match transparent {
                #[cfg(target_os = "linux")]
                true => TcpServer::bind_transparent(&addr.to_string())
                    .await
                    .map_err(|e| {
                        ProxyError::Connection(format!(
                            "failed to bind transparent listener on {addr}: {e}"
                        ))
                    })?,
                #[cfg(not(target_os = "linux"))]
                true => {
                    // Unreachable: compile_dokodemo rejects transparent
                    // inbounds off Linux; keep the plain bind defensively.
                    TcpServer::bind(&addr.to_string()).await.map_err(|e| {
                        ProxyError::Connection(format!("failed to bind to {addr}: {e}"))
                    })?
                }
                false => match inbound.stream_settings.as_ref().and_then(|s| s.sockopt) {
                    Some(options) => TcpServer::bind_ipv6(&addr.to_string(), options.v6only).await,
                    None => TcpServer::bind(&addr.to_string()).await,
                }
                .map_err(|e| ProxyError::Connection(format!("failed to bind to {addr}: {e}")))?,
            };

            let local_addr = server
                .local_addr()
                .map_err(|e| ProxyError::Connection(format!("local_addr: {e}")))?;

            info!(
                "Inbound [{}] listening on {} ({})",
                inbound.tag, local_addr, inbound.protocol
            );
            if let Some(limit) = max_connections {
                info!("Inbound [{}] connection limit: {limit}", inbound.tag);
            }

            staged_inbounds.push(StagedInbound::Tcp {
                server,
                local_addr,
                params: accept_params(
                    Arc::clone(handler),
                    dokodemo.is_some_and(|s| s.tproxy == crate::config::TproxyMode::Redirect),
                ),
            });
        }

        // Control-plane API: bind before the runtime snapshot so a bad
        // `api.listen` fails the start loudly (state is rolled back).
        let staged_api = match &self.config.api {
            Some(api) => {
                let addr: SocketAddr = api.listen.parse().map_err(|e| {
                    ProxyError::Config(format!("invalid api.listen {}: {e}", api.listen))
                })?;
                let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| {
                    ProxyError::Config(format!("failed to bind API on {addr}: {e}"))
                })?;
                info!("API listening on {addr}");
                Some(StagedApi {
                    listener,
                    token: api.token.clone(),
                })
            }
            None => None,
        };

        let mut runtime_guard = self.runtime.write().await;
        let mut dispatcher = self.dispatcher.write().await;
        let mut runtime_inbounds = Vec::new();
        let mut listen_addrs = Vec::new();
        for staged in staged_inbounds {
            match staged {
                #[cfg(unix)]
                StagedInbound::Unix {
                    listener,
                    cleanup,
                    params,
                } => {
                    let tag = params.tag.to_string();
                    let task = spawn_unix_accept_loop(
                        listener,
                        cleanup,
                        params,
                        listener_shutdown.subscribe(),
                    );
                    runtime_inbounds.push(InboundRuntime { tag, task });
                }
                StagedInbound::Udp {
                    handler,
                    listener,
                    tag,
                } => {
                    let shutdown_rx = listener_shutdown.subscribe();
                    let task_udp_tasks = udp_tasks.clone();
                    let task = tokio::spawn(async move {
                        if let Err(e) = handler
                            .serve_udp(listener, shutdown_rx, task_udp_tasks)
                            .await
                        {
                            error!("Inbound UDP task failed: {e}");
                        }
                    });
                    runtime_inbounds.push(InboundRuntime { tag, task });
                }
                StagedInbound::Tcp {
                    server,
                    local_addr,
                    params,
                } => {
                    let tag = params.tag.to_string();
                    let task = spawn_accept_loop(
                        AcceptListener::Tcp(server),
                        params,
                        listener_shutdown.subscribe(),
                    );
                    listen_addrs.push(local_addr);
                    runtime_inbounds.push(InboundRuntime { tag, task });
                }
            }
        }

        let api_task = match staged_api {
            Some(api) => Some(tokio::spawn(crate::api::serve(
                api.listener,
                Arc::clone(&self.stats_registry),
                Arc::clone(&self.status),
                api.token,
                api_connections.clone(),
                api_cancel.clone(),
            ))),
            None => None,
        };

        *runtime_guard = Some(Runtime {
            listener_shutdown,
            drain,
            listen_addrs,
            inbounds: runtime_inbounds,
            udp_tasks,
            tasks,
            force,
            api_connections,
            api_cancel,
            api_task,
        });
        self.publish(prepared, &mut dispatcher);
        if let Some(dns) = dispatcher.dns() {
            dns.spawn_sweeper();
        }
        attempt.commit()?;
        info!("Proxy server started");
        Ok(())
    }

    /// Stop the proxy server without a drain budget (legacy semantics).
    ///
    /// Listeners and the API close immediately; tracked connection tasks are
    /// cancelled and reaped before this returns. For graceful-drain semantics
    /// use [`ProxyServer::stop_with_grace`].
    pub async fn stop(&self) -> ProxyResult<()> {
        self.stop_with_grace(Duration::ZERO).await.map(|_| ())
    }

    /// Graceful shutdown: stop the listeners, drain the tracked
    /// connection tasks within `grace`, then close the API.
    ///
    /// Ordering matters for observability: the API stays up for the whole
    /// drain window, serving `/readyz` as `503` (stopping), and closes only
    /// after the drain is decided. The outcome maps to the process exit code
    /// (see [`ShutdownOutcome`]): the caller decides whether to force-exit.
    ///
    /// State transitions mirror [`ProxyServer::stop`]: only a `Running`
    /// server can be stopped, and the end state is `Stopped`.
    /// Once the server enters `Stopping`, dropping this future cancels only
    /// the caller's wait; shutdown continues on the Tokio runtime.
    ///
    /// Public because a caller that owns its own signal handling has no
    /// other path to a graceful drain: [`ProxyServer::run_until_signal`]
    /// installs the process signal handlers itself.
    pub async fn stop_with_grace(&self, grace: Duration) -> ProxyResult<ShutdownOutcome> {
        self.stop_with_grace_inner(grace, None).await
    }

    /// [`Self::stop_with_grace`] with an optional drain-truncation signal.
    ///
    /// A notification on `abort` shortens the drain wait exactly like an
    /// expired budget (forced-close accounting, [`ShutdownOutcome::Forced`])
    /// but never skips the rest of the sequence: listeners close, the API
    /// closes, and the end state is `Stopped`. [`Self::run_until_signal`]
    /// wires a second stop signal into it; the public
    /// [`Self::stop_with_grace`] passes `None` and keeps its documented
    /// semantics.
    async fn stop_with_grace_inner(
        &self,
        grace: Duration,
        abort: Option<Arc<Notify>>,
    ) -> ProxyResult<ShutdownOutcome> {
        shutdown::stop_with_grace_inner(self, grace, abort).await
    }

    /// Enable Unix SIGHUP routing reload. The loader must reject changes to
    /// non-routing settings. A dedicated thread prepares one snapshot at a time.
    #[cfg(unix)]
    pub fn with_routing_loader(
        self,
        loader: impl Fn() -> ProxyResult<Option<crate::config::RoutingConfig>> + Send + Sync + 'static,
    ) -> Self {
        self.with_routing_candidate(move || Ok((loader()?, || {})))
    }

    /// Load a routing snapshot with its own one-shot baseline update.
    /// The update runs only after installation, before the general applied
    /// hook. Rejecting or abandoning a candidate drops its update uncalled.
    #[cfg(unix)]
    pub fn with_routing_candidate<F>(
        mut self,
        loader: impl Fn() -> ProxyResult<(Option<crate::config::RoutingConfig>, F)>
        + Send
        + Sync
        + 'static,
    ) -> Self
    where
        F: FnOnce() + Send + 'static,
    {
        self.routing_loader = Some(Arc::new(move || {
            let (routing, commit) = loader()?;
            Ok(RoutingCandidate {
                routing,
                commit: Box::new(commit),
            })
        }));
        self
    }

    #[cfg(unix)]
    async fn receive_hangups(&self, mut sighup: Signal) {
        while sighup.recv().await.is_some() {
            let Some(loader) = self.routing_loader.clone() else {
                warn!("SIGHUP received, ignoring (routing reload not enabled)");
                continue;
            };
            let dispatcher = Arc::clone(&*self.dispatcher.read().await);
            let worker = Arc::clone(&dispatcher);
            let (tx, rx) = tokio::sync::oneshot::channel();
            let thread = std::thread::Builder::new()
                .name("xun-reload".into())
                .spawn(move || {
                    let result =
                        loader().and_then(|candidate| {
                            let plan = worker.prepare_routing(candidate.routing.as_ref()).map_err(
                                |_| ProxyError::Config("invalid routing; run xun validate".into()),
                            )?;
                            Ok((plan, candidate.commit))
                        });
                    let _ = tx.send(result);
                });
            if thread.is_err() {
                self.status.record_routing_reload(ReloadOutcome::Failed);
                warn!("Cannot start routing reload worker; keeping previous rules");
                continue;
            }
            match rx.await {
                Ok(Ok((plan, commit))) => {
                    dispatcher.install_routing(plan);
                    commit();
                    if let Some(hook) = &self.config_applied {
                        hook();
                    }
                    self.status.record_routing_reload(ReloadOutcome::Applied);
                    info!("SIGHUP routing reload applied");
                    continue;
                }
                Ok(Err(error)) => {
                    warn!("SIGHUP routing reload rejected; keeping previous rules: {error}")
                }
                Err(_) => warn!("SIGHUP routing reload worker failed; keeping previous rules"),
            }
            self.status.record_routing_reload(ReloadOutcome::Failed);
        }
        std::future::pending().await
    }

    /// Run until a stop signal, then shut down gracefully.
    ///
    /// The first SIGINT/SIGTERM (Ctrl+C on other platforms) starts the
    /// shutdown with the given drain budget; a second signal truncates the
    /// remaining drain wait but does not abandon the shutdown — the full
    /// sequence (listeners closed, forced-close accounting, API closed)
    /// always runs to completion, so the state is `Stopped`
    /// when this returns (a failed start is the only other exit). Unix
    /// SIGHUP is ignored unless a routing loader was supplied.
    ///
    /// The returned outcome maps to the process exit code (see
    /// [`ShutdownOutcome`]): a truncated drain still reports `Aborted` so
    /// the caller's exit-code contract holds (second signal → exit 2);
    /// otherwise the outcome is whatever the shutdown decided (`Clean` or
    /// `Forced`).
    pub async fn run_until_signal(&self, grace: Duration) -> ProxyResult<ShutdownOutcome> {
        #[cfg(unix)]
        let sighup = signal(SignalKind::hangup())?;
        let mut signals = StopSignals::new()?;
        self.start().await?;
        #[cfg(unix)]
        let first = tokio::select! {
            biased;
            signal = signals.next() => signal,
            () = self.receive_hangups(sighup) => unreachable!(),
            () = async {
                #[cfg(all(target_os = "linux", target_env = "gnu"))]
                idle_heap::reclaim(&self.stats).await;
                #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
                std::future::pending::<()>().await;
            } => unreachable!(),
        };
        #[cfg(not(unix))]
        let first = signals.next().await;
        info!("Shutdown signal ({first}) received, stopping server...");

        let abort = Arc::new(Notify::new());
        let stop = self.stop_with_grace_inner(grace, Some(Arc::clone(&abort)));
        tokio::pin!(stop);
        let mut truncated = false;
        let outcome = loop {
            tokio::select! {
                result = &mut stop => break result?,
                _ = signals.next(), if !truncated => {
                    warn!("Second shutdown signal received, truncating the drain wait");
                    truncated = true;
                    abort.notify_one();
                }
            }
        };

        // The server is fully stopped by now; a truncated drain still
        // reports `Aborted` so the exit-code mapping in the caller holds.
        Ok(if truncated {
            ShutdownOutcome::Aborted
        } else {
            outcome
        })
    }

    /// Explain the routing decision for a simulated connection against the
    /// configuration this server was initialized with — the same walk and
    /// verdict the `explain` subcommand produces from a fresh compile.
    ///
    /// The dispatcher arc is cloned and the read guard released before the
    /// walk runs: an explanation may resolve DNS, so it must not hold the
    /// lock across `.await` and stall a concurrent [`Self::init`] writer.
    pub async fn explain_route(&self, input: ExplainInput) -> ProxyResult<RouteExplanation> {
        let dispatcher = Arc::clone(&*self.dispatcher.read().await);
        dispatcher.explain_route(input).await
    }
}

/// OS stop-signal source for [`ProxyServer::run_until_signal`].
///
/// Unix listens for SIGINT and SIGTERM; other platforms fall back to
/// Ctrl+C only (best-effort on Windows). SIGHUP is deliberately absent:
/// `run_until_signal` hands it a dedicated consumer so the OS default
/// action (terminate) never fires.
struct StopSignals {
    #[cfg(unix)]
    sigint: Signal,
    #[cfg(unix)]
    sigterm: Signal,
}

impl StopSignals {
    fn new() -> ProxyResult<Self> {
        #[cfg(unix)]
        {
            let sigint = signal(SignalKind::interrupt())
                .map_err(|e| ProxyError::Connection(format!("failed to listen for SIGINT: {e}")))?;
            let sigterm = signal(SignalKind::terminate()).map_err(|e| {
                ProxyError::Connection(format!("failed to listen for SIGTERM: {e}"))
            })?;
            Ok(Self { sigint, sigterm })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }

    /// Wait for the next stop signal; returns its name for logging.
    async fn next(&mut self) -> &'static str {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = self.sigint.recv() => "SIGINT",
                _ = self.sigterm.recv() => "SIGTERM",
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            "Ctrl+C"
        }
    }
}

/// Bind the plain (non-transparent) UDP listener of a dokodemo-door inlet:
/// rewrite mode and the defensive non-Linux fallback path.
async fn bind_udp_plain(addr: &SocketAddr) -> ProxyResult<DokodemoUdpListener> {
    let socket = TransportUdpSocket::bind_reuse(&addr.to_string())
        .await
        .map_err(|e| {
            ProxyError::Connection(format!("failed to bind UDP listener on {addr}: {e}"))
        })?;
    Ok(DokodemoUdpListener::Plain(Arc::new(socket)))
}

/// Per-inbound parameters of an accept loop, bundled to keep the spawn
/// signature within the argument-count lint budget.
struct AcceptLoopParams {
    handler: Arc<dyn crate::inbound::InboundHandler>,
    tag: Arc<str>,
    stats: Arc<ServerStatsCounters>,
    upgrade: Arc<InboundUpgrade>,
    max_connections: Option<u64>,
    /// Transparent dokodemo redirect mode: recover the original
    /// destination per accepted connection (`SO_ORIGINAL_DST`).
    extract_original_dest: bool,
    /// Tracker the connection tasks are spawned onto (graceful drain).
    tasks: TaskTracker,
    /// Per-run handler stop notification forwarded into `InboundConnection`.
    drain: CancellationToken,
    /// Per-run forced cancellation that stops task relays when the drain is
    /// truncated.
    force: CancellationToken,
}

/// An accepted socket plus the facts its listener can report about it.
///
/// The unix loop has no IP peer and no local address: it passes the
/// unspecified placeholder for `source` and `None` for the rest, which is
/// what downstream reads (the dokodemo unix rewrite triggers on
/// `local_addr: None`).
struct AcceptedSocket {
    stream: Box<dyn AsyncStream>,
    source: SocketAddr,
    local_addr: Option<SocketAddr>,
    original_dest: Option<SocketAddr>,
}

/// Count, admit and dispatch one accepted connection on its own task.
///
/// This is the pipeline both listeners share: the process-wide total is
/// bumped for every accepted socket (including the ones the per-inbound cap
/// rejects), the cap gates a per-inbound counter, then the transport upgrade
/// and the handler run on a spawned task that releases both counters on every
/// exit path.
fn admit_connection(
    accepted: AcceptedSocket,
    params: &AcceptLoopParams,
    active_gate: &Arc<AtomicU64>,
) {
    params
        .stats
        .connections_total
        .fetch_add(1, Ordering::Relaxed);

    let prev = active_gate.fetch_add(1, Ordering::Relaxed);
    if let Some(limit) = params.max_connections
        && prev >= limit
    {
        active_gate.fetch_sub(1, Ordering::Relaxed);
        warn!(
            stage = %Stage::ListenerLimit,
            error_class = %ErrorClass::Limit,
            inbound = %params.tag,
            "connection limit {limit} reached, rejecting"
        );
        return;
    }

    let handler = Arc::clone(&params.handler);
    let tag = Arc::clone(&params.tag);
    params
        .stats
        .connections_active
        .fetch_add(1, Ordering::Relaxed);
    let admission = AdmittedConnection {
        stats: Arc::clone(&params.stats),
        active_gate: Arc::clone(active_gate),
    };
    let upgrade = Arc::clone(&params.upgrade);
    let tasks = params.tasks.clone();
    let drain = params.drain.clone();
    let force = params.force.clone();
    let AcceptedSocket {
        stream,
        source,
        local_addr,
        original_dest,
    } = accepted;

    tasks.spawn(async move {
        let _admission = admission;
        let relay = async move {
            match apply_inbound_upgrade(
                stream,
                &upgrade,
                crate::handler::timeouts::HANDSHAKE_TIMEOUT,
            )
            .await
            {
                Ok((stream, tls_info)) => {
                    let conn = InboundConnection {
                        source,
                        local_addr,
                        original_dest,
                        tls_info,
                        stream: Box::new(crate::inbound::WorkerTeardown::new(stream)),
                    };
                    if let Err(e) = crate::inbound::DRAIN
                        .scope(drain, handler.handle(conn))
                        .await
                    {
                        debug!(
                            stage = %Stage::Relay,
                            error_class = %ErrorClass::of_proxy(&e),
                            inbound = %tag,
                            "connection ended with error: {e}"
                        );
                    }
                }
                Err(e) => {
                    // A rejected ws handshake was already answered with a bare
                    // 404 inside the acceptor; httpupgrade writes nothing. Either
                    // way: just close the connection.
                    debug!(
                        stage = %Stage::HandshakeFallback,
                        error_class = %ErrorClass::of_io(&e),
                        inbound = %tag,
                        peer = %source,
                        "transport upgrade failed, closing: {e}"
                    );
                }
            }
        };
        tokio::select! {
            biased;
            _ = force.cancelled() => {}
            _ = relay => {}
        }
    });
}

/// Listener accepted by the shared accept loop.
enum AcceptListener {
    #[cfg(unix)]
    Unix {
        listener: tokio::net::UnixListener,
        _cleanup: UnixSocketGuard,
    },
    Tcp(TcpServer),
}

impl AcceptListener {
    async fn accept(&self, extract_original_dest: bool) -> Result<AcceptedSocket, TransportError> {
        match self {
            #[cfg(unix)]
            Self::Unix { listener, .. } => {
                let (socket, _) = listener
                    .accept()
                    .await
                    .map_err(|source| TransportError::AcceptFailed { source })?;
                Ok(AcceptedSocket {
                    stream: Box::new(socket),
                    source: SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 0),
                    local_addr: None,
                    original_dest: None,
                })
            }
            Self::Tcp(server) => {
                let (socket, source) = server.accept().await?;
                debug!("New connection from {}", source);
                let local_addr = socket.local_addr().ok();
                let original_dest = if extract_original_dest {
                    #[cfg(target_os = "linux")]
                    {
                        xray_transport::tcp::original_destination(socket.inner()).ok()
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        None
                    }
                } else {
                    None
                };
                Ok(AcceptedSocket {
                    stream: Box::new(socket),
                    source,
                    local_addr,
                    original_dest,
                })
            }
        }
    }
}

/// Unix domain socket accept loop: same
/// admission/stats/upgrade pipeline as the TCP loop, minus nodelay and
/// transparent-destination extraction (a unix socket has neither). The
/// peer address has no IP representation, so the source is the
/// unspecified placeholder; `local_addr` stays `None` (that is the
/// dokodemo unix rewrite signal). On shutdown the socket file is
/// unlinked so a restart can rebind the same path.
#[cfg(unix)]
fn spawn_unix_accept_loop(
    listener: tokio::net::UnixListener,
    cleanup: UnixSocketGuard,
    params: AcceptLoopParams,
    shutdown_rx: broadcast::Receiver<()>,
) -> JoinHandle<()> {
    spawn_accept_loop(
        AcceptListener::Unix {
            listener,
            _cleanup: cleanup,
        },
        params,
        shutdown_rx,
    )
}

fn spawn_accept_loop(
    listener: AcceptListener,
    params: AcceptLoopParams,
    mut shutdown_rx: broadcast::Receiver<()>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut backoff = AcceptBackoff::new(ACCEPT_BACKOFF_INITIAL, ACCEPT_BACKOFF_CAP);
        // Per-inbound admission counter (M-6): process-level stats are shared
        // across inbounds, so the cap gates on its own counter. Counted
        // unconditionally (even without a limit) so the task-side decrement
        // always has a matching increment.
        let active_gate = Arc::new(AtomicU64::new(0));
        let mut last_transient_log = tokio::time::Instant::now();
        let mut transient_since_log: u64 = 0;

        loop {
            let result = tokio::select! {
                result = listener.accept(params.extract_original_dest) => result,
                _ = shutdown_rx.recv() => break,
            };
            match result {
                Ok(accepted) => {
                    backoff.on_success();
                    admit_connection(accepted, &params, &active_gate);
                }
                Err(error) => {
                    let source = match error {
                        TransportError::AcceptFailed { source } => source,
                        other => {
                            error!("Accept error: {other}");
                            continue;
                        }
                    };
                    let is_tcp = matches!(&listener, AcceptListener::Tcp(_));
                    if AcceptBackoff::is_transient(&source) {
                        if is_tcp {
                            transient_since_log += 1;
                            let now = tokio::time::Instant::now();
                            if now.duration_since(last_transient_log) >= TRANSIENT_LOG_INTERVAL {
                                warn!(
                                    "[{}] transient accept errors ({transient_since_log} in the last window), retrying immediately",
                                    params.tag
                                );
                                last_transient_log = now;
                                transient_since_log = 0;
                            }
                        }
                        continue;
                    }
                    let delay = backoff.on_error();
                    let label = if is_tcp { "accept" } else { "unix accept" };
                    error!(
                        "[{}] {label} error: {source}; backing off for {delay:?}",
                        params.tag
                    );
                    if backoff_pause(&mut shutdown_rx, delay).await {
                        break;
                    }
                }
            }
        }
        info!("Inbound [{}] shutting down", params.handler.tag());
    })
}

/// Initial pause after a non-transient accept error (M-6).
const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(100);

/// Ceiling for the accept error backoff (0.2 wakeups/s at the cap).
const ACCEPT_BACKOFF_CAP: Duration = Duration::from_secs(5);

/// Minimum spacing of transient-accept-error log lines.
const TRANSIENT_LOG_INTERVAL: Duration = Duration::from_secs(1);

/// Exponential backoff state for the accept loop's error path (M-6).
///
/// The loop calls [`Self::on_error`] on every
/// non-transient accept failure to learn how long to pause, and
/// [`Self::on_success`] after a healthy accept. The pause itself must await
/// the delay *outside* any `select!` that also polls accept: a permanently
/// failing accept is always immediately ready and would win the random branch
/// poll every round, so a sleep sharing that `select!` would never fire
/// (docs/design/accept-loop-hardening.md).
#[derive(Debug)]
struct AcceptBackoff {
    initial: Duration,
    cap: Duration,
    delay: Duration,
}

impl AcceptBackoff {
    fn new(initial: Duration, cap: Duration) -> Self {
        Self {
            initial,
            cap,
            delay: initial,
        }
    }

    /// Record one non-transient accept failure; returns how long to pause.
    fn on_error(&mut self) -> Duration {
        let delay = self.delay;
        self.delay = (self.delay * 2).min(self.cap);
        delay
    }

    /// Record a healthy accept; the next failure restarts from the initial delay.
    fn on_success(&mut self) {
        self.delay = self.initial;
    }

    /// Transient accept errors: the peer reset between handshake and accept
    /// (`ECONNABORTED`) or the syscall was interrupted. Neither persists, so
    /// the loop retries immediately instead of backing off; only the log is
    /// rate-limited.
    fn is_transient(source: &std::io::Error) -> bool {
        matches!(
            source.kind(),
            std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::Interrupted
        )
    }
}

/// Await one backoff delay, preempted by shutdown. Returns `true` when the
/// accept loop must exit (shutdown signal or the runtime dropped the sender).
async fn backoff_pause(shutdown_rx: &mut broadcast::Receiver<()>, delay: Duration) -> bool {
    tokio::select! {
        _ = shutdown_rx.recv() => true,
        _ = tokio::time::sleep(delay) => false,
    }
}

/// Apply the inbound transport upgrade to an accepted TCP stream. The
/// upgrade handshake (TLS handshake, then the client's request head) gets one
/// wall-clock budget: a client that stalls mid-handshake must not pin the
/// connection task.
async fn apply_inbound_upgrade(
    stream: Box<dyn AsyncStream>,
    upgrade: &InboundUpgrade,
    handshake_timeout: std::time::Duration,
) -> std::io::Result<(
    Box<dyn AsyncStream>,
    Option<crate::inbound::TlsHandshakeInfo>,
)> {
    fn invalid(e: xray_transport::TransportError) -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
    }
    fn timed_out() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "upgrade handshake timeout")
    }

    let (stream, tls_info, remaining): (
        Box<dyn AsyncStream>,
        Option<crate::inbound::TlsHandshakeInfo>,
        Option<&InboundUpgrade>,
    ) = match upgrade {
        InboundUpgrade::Tls(config, inner) => {
            // The timeout covers the TLS handshake; the transport head below
            // gets its own budget, matching the no-TLS path.
            let tls = tokio::time::timeout(
                handshake_timeout,
                xray_tls::tls_server::accept(stream, config.clone(), None),
            )
            .await
            .map_err(|_| timed_out())?
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
            let info = crate::inbound::TlsHandshakeInfo {
                server_name: tls.server_name().map(str::to_string),
                alpn: tls.alpn_protocol().map(str::to_string),
            };
            (Box::new(tls), Some(info), Some(inner.as_ref()))
        }
        other => (Box::new(stream), None, Some(other)),
    };

    let stream: Box<dyn AsyncStream> = match remaining {
        Some(InboundUpgrade::Ws(config, expected_host)) => {
            let (ws, _early, _leftover) = tokio::time::timeout(
                handshake_timeout,
                WebSocketStream::accept(stream, config, expected_host.as_deref()),
            )
            .await
            .map_err(|_| timed_out())?
            .map_err(invalid)?;
            Box::new(ws)
        }
        Some(InboundUpgrade::HttpUpgrade(config, expected_host)) => {
            let (hu, _leftover) = tokio::time::timeout(
                handshake_timeout,
                HttpUpgradeStream::accept(stream, config, expected_host.as_deref()),
            )
            .await
            .map_err(|_| timed_out())?
            .map_err(invalid)?;
            Box::new(hu)
        }
        // No transport upgrade left (plain TCP, or TLS was the outermost).
        _ => stream,
    };

    Ok((stream, tls_info))
}

impl std::fmt::Debug for ProxyServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyServer")
            .field("inbounds", &self.config.inbounds.len())
            .field("outbounds", &self.config.outbounds.len())
            .finish()
    }
}

/// Remove the unix socket file on shutdown (best effort; the bind side
/// never unlinks pre-existing files).
#[cfg(unix)]
fn unlink_unix_socket(path: &str) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => warn!("failed to unlink unix socket {path}: {e}"),
    }
}

#[cfg(unix)]
struct UnixSocketGuard {
    path: String,
}

#[cfg(unix)]
impl UnixSocketGuard {
    fn new(path: String) -> Self {
        Self { path }
    }
}

#[cfg(unix)]
impl Drop for UnixSocketGuard {
    fn drop(&mut self) {
        unlink_unix_socket(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_start_preserves_last_generation_and_retry_publishes_time() {
        let server = ProxyServer::new(
            serde_json::from_value(serde_json::json!({
                "inbounds": [{"protocol":"socks","tag":"in","listen":"127.0.0.1","port":0}],
                "outbounds": [{"protocol":"freedom","tag":"direct"}]
            }))
            .unwrap(),
        );
        server.init().await.unwrap();
        let previous = server.inbound_manager.get_handler("in").await.unwrap();
        let old_dispatcher = server.dispatcher.read().await;
        {
            let mut attempt = std::pin::pin!(server.start());
            tokio::select! {
                result = &mut attempt => panic!("published without dispatcher lock: {result:?}"),
                () = async {
                    while server.runtime.try_read().is_ok() {
                        tokio::task::yield_now().await;
                    }
                } => {}
            }
            assert_eq!(server.state().await, ServerState::Starting);
            assert!(server.start().await.is_err());
            assert_eq!(server.state().await, ServerState::Starting);
        }
        drop(old_dispatcher);
        assert_eq!(server.state().await, ServerState::Stopped);
        assert!(server.status().await.started_at.is_none());
        assert!(server.runtime.read().await.is_none());
        assert!(Arc::ptr_eq(
            &previous,
            &server.inbound_manager.get_handler("in").await.unwrap()
        ));
        server.start().await.unwrap();
        let status = server.status().await;
        assert!(status.ready && status.started_at.is_some() && status.startup_ms.is_some());
        assert!(server.init().await.is_err());
        assert!(server.start().await.is_err());
        assert_eq!(server.state().await, ServerState::Running);
        assert_eq!(server.status().await.started_at, status.started_at);
        assert!(!Arc::ptr_eq(
            &previous,
            &server.inbound_manager.get_handler("in").await.unwrap()
        ));
        server.stop().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn audit_five_dropping_stop_with_grace_during_drain_eventually_stops_server() {
        let server = ProxyServer::with_defaults();
        let (listener_shutdown, mut closing) = broadcast::channel(1);
        let tasks = TaskTracker::new();
        let force = CancellationToken::new();
        StartAttempt::begin(&server.status)
            .unwrap()
            .commit()
            .unwrap();
        *server.runtime.write().await = Some(Runtime {
            listener_shutdown,
            drain: CancellationToken::new(),
            listen_addrs: Vec::new(),
            inbounds: Vec::new(),
            udp_tasks: TaskTracker::new(),
            tasks: tasks.clone(),
            force,
            api_connections: TaskTracker::new(),
            api_cancel: CancellationToken::new(),
            api_task: None,
        });
        let (release, gate) = tokio::sync::oneshot::channel::<()>();
        let task = tasks.spawn(gate);
        let grace = Duration::from_secs(2);
        {
            let stop = server.stop_with_grace(grace);
            tokio::pin!(stop);
            tokio::select! {
                biased;
                result = &mut stop => panic!("shutdown finished before drain: {result:?}"),
                result = tokio::time::timeout(grace, closing.recv()) => result.unwrap().unwrap(),
            }
            assert!(tasks.is_closed());
            assert_eq!(server.state().await, ServerState::Stopping);
        }
        release.send(()).unwrap();
        tokio::time::timeout(grace, task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        tokio::time::advance(grace).await;
        assert_eq!(server.state().await, ServerState::Stopped);
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_pause_is_preempted_by_shutdown() {
        let (shutdown, mut rx) = broadcast::channel(1);
        let started = tokio::time::Instant::now();
        let pause = tokio::spawn(async move { backoff_pause(&mut rx, ACCEPT_BACKOFF_CAP).await });
        tokio::task::yield_now().await;
        shutdown.send(()).unwrap();
        let stopped = tokio::time::timeout(Duration::from_millis(1), pause)
            .await
            .expect("shutdown must preempt the backoff delay")
            .unwrap();
        assert!(stopped);
        assert!(started.elapsed() < ACCEPT_BACKOFF_CAP);
    }
}
