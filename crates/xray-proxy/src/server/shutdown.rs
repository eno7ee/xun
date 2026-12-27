//! Graceful shutdown sequence shared by the server lifecycle entry points.

use super::{InboundRuntime, ProxyServer, Runtime, ServerEvent, ShutdownOutcome};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{error, info, warn};

enum WaitEnd {
    Finished,
    TimedOut,
    Aborted,
}

enum JoinEnd {
    Joined(Result<(), tokio::task::JoinError>),
    Aborted,
}

/// Upper bound used when a requested drain budget overflows `Instant`.
const MAX_SHUTDOWN_BUDGET: Duration = Duration::from_secs(24 * 60 * 60);

fn shutdown_deadline(now: tokio::time::Instant, grace: Duration) -> tokio::time::Instant {
    now.checked_add(grace)
        .or_else(|| now.checked_add(MAX_SHUTDOWN_BUDGET))
        .unwrap_or(now)
}

pub(super) async fn stop_with_grace_inner(
    server: &ProxyServer,
    grace: Duration,
    abort: Option<Arc<Notify>>,
) -> Result<ShutdownOutcome, crate::ProxyError> {
    server.status.apply(ServerEvent::Stop)?;

    let runtime = Arc::clone(&server.runtime);
    let stats = Arc::clone(&server.stats);
    let stats_registry = Arc::clone(&server.stats_registry);
    let status = Arc::clone(&server.status);
    let shutdown = async move {
        info!("Stopping proxy server (drain budget {grace:?})");

        let runtime = runtime.write().await.take();
        let mut outcome = ShutdownOutcome::Clean;
        if let Some(runtime) = runtime {
            let Runtime {
                listener_shutdown,
                drain,
                listen_addrs: _,
                inbounds: mut inbound_tasks,
                udp_tasks,
                tasks,
                force,
                api_connections,
                api_cancel,
                api_task,
            } = runtime;
            let _ = listener_shutdown.send(());
            drain.cancel();
            let deadline = shutdown_deadline(tokio::time::Instant::now(), grace);
            if grace.is_zero() {
                abort_inbounds_from(&mut inbound_tasks, 0).await;
                tasks.close();
                let active = stats.connections_active.load(Ordering::Relaxed);
                if active > 0 {
                    warn!("No drain budget, forcing {active} connection(s) closed");
                    stats_registry.add(
                        &crate::stats::names::shutdown_forced_closes(),
                        active as i64,
                    );
                    outcome = ShutdownOutcome::Forced;
                }
                force_cancel_tasks(&tasks, &force).await;
            } else {
                let listeners = wait_inbounds(&mut inbound_tasks, deadline, abort.as_ref()).await;
                match listeners {
                    WaitEnd::Finished => {
                        tasks.close();
                        let drain = wait_drain(&tasks, deadline, abort.as_ref()).await;
                        if !matches!(drain, WaitEnd::Finished) {
                            let active = stats.connections_active.load(Ordering::Relaxed);
                            let why = wait_reason(drain);
                            warn!(
                                "Drain budget {grace:?} {why} with {active} connection(s) still active, forcing close"
                            );
                            stats_registry.add(
                                &crate::stats::names::shutdown_forced_closes(),
                                active as i64,
                            );
                            outcome = ShutdownOutcome::Forced;
                            force_cancel_tasks(&tasks, &force).await;
                        }
                    }
                    WaitEnd::TimedOut | WaitEnd::Aborted => {
                        tasks.close();
                        let active = stats.connections_active.load(Ordering::Relaxed);
                        let why = wait_reason(listeners);
                        warn!(
                            "Listener shutdown within drain budget {grace:?} {why} with {active} connection(s) still active, forcing close"
                        );
                        stats_registry.add(
                            &crate::stats::names::shutdown_forced_closes(),
                            active as i64,
                        );
                        outcome = ShutdownOutcome::Forced;
                        force_cancel_tasks(&tasks, &force).await;
                    }
                }
            }

            udp_tasks.close();
            udp_tasks.wait().await;

            api_cancel.cancel();
            api_connections.close();
            if let Some(api_task) = api_task {
                let stopped = close_api(
                    api_task,
                    &api_connections,
                    deadline,
                    abort.as_ref(),
                    grace.is_zero(),
                )
                .await;
                if !stopped && !grace.is_zero() && outcome == ShutdownOutcome::Clean {
                    outcome = ShutdownOutcome::Forced;
                }
            } else {
                api_connections.wait().await;
            }
        }

        status.apply(ServerEvent::StopFinished)?;

        info!("Proxy server stopped ({outcome:?})");
        Ok(outcome)
    };
    tokio::spawn(shutdown).await.map_err(std::io::Error::from)?
}

async fn force_cancel_tasks(tasks: &TaskTracker, force: &CancellationToken) {
    tasks.close();
    force.cancel();
    tasks.wait().await;
}

fn wait_reason(end: WaitEnd) -> &'static str {
    match end {
        WaitEnd::Aborted => "was truncated by a second stop request",
        WaitEnd::Finished | WaitEnd::TimedOut => "expired",
    }
}

async fn join_or_abort(task: &mut JoinHandle<()>, abort: Option<&Arc<Notify>>) -> JoinEnd {
    match abort {
        Some(abort) => tokio::select! {
            biased;
            _ = abort.notified() => {
                abort.notify_one();
                JoinEnd::Aborted
            }
            result = &mut *task => JoinEnd::Joined(result),
        },
        None => JoinEnd::Joined((&mut *task).await),
    }
}

async fn wait_inbounds(
    inbounds: &mut [InboundRuntime],
    deadline: tokio::time::Instant,
    abort: Option<&Arc<Notify>>,
) -> WaitEnd {
    let mut completed = 0;
    while completed < inbounds.len() {
        let tag = inbounds[completed].tag.clone();
        let step = tokio::time::timeout_at(
            deadline,
            join_or_abort(&mut inbounds[completed].task, abort),
        )
        .await;
        match step {
            Ok(JoinEnd::Joined(Ok(()))) => completed += 1,
            Ok(JoinEnd::Joined(Err(e))) => {
                error!("Inbound [{}] task failed: {}", tag, e);
                completed += 1;
            }
            Ok(JoinEnd::Aborted) => {
                abort_inbounds_from(inbounds, completed).await;
                return WaitEnd::Aborted;
            }
            Err(_) => {
                abort_inbounds_from(inbounds, completed).await;
                return WaitEnd::TimedOut;
            }
        }
    }
    WaitEnd::Finished
}

async fn abort_inbounds_from(inbounds: &mut [InboundRuntime], start: usize) {
    for inbound in &mut inbounds[start..] {
        inbound.task.abort();
    }
    for inbound in &mut inbounds[start..] {
        let tag = inbound.tag.clone();
        match (&mut inbound.task).await {
            Ok(()) => {}
            Err(e) if e.is_cancelled() => {}
            Err(e) => error!("Inbound [{}] task failed: {}", tag, e),
        }
    }
}

async fn wait_drain(
    tasks: &TaskTracker,
    deadline: tokio::time::Instant,
    abort: Option<&Arc<Notify>>,
) -> WaitEnd {
    let wait = async {
        match abort {
            Some(abort) => tokio::select! {
                biased;
                _ = abort.notified() => {
                    abort.notify_one();
                    WaitEnd::Aborted
                }
                _ = tasks.wait() => WaitEnd::Finished,
            },
            None => {
                tasks.wait().await;
                WaitEnd::Finished
            }
        }
    };
    match tokio::time::timeout_at(deadline, wait).await {
        Ok(end) => end,
        Err(_) => WaitEnd::TimedOut,
    }
}

async fn close_api(
    mut api_task: JoinHandle<()>,
    api_connections: &TaskTracker,
    deadline: tokio::time::Instant,
    abort: Option<&Arc<Notify>>,
    zero_grace: bool,
) -> bool {
    if zero_grace {
        api_task.abort();
        reap_api(api_task).await;
        api_connections.wait().await;
        return true;
    }
    let task_end =
        match tokio::time::timeout_at(deadline, join_or_abort(&mut api_task, abort)).await {
            Ok(end) => end,
            Err(_) => {
                warn!("API task did not stop within the shutdown budget; aborting");
                api_task.abort();
                reap_api(api_task).await;
                api_connections.wait().await;
                return false;
            }
        };
    let mut stopped = true;
    match task_end {
        JoinEnd::Joined(Ok(())) => {}
        JoinEnd::Joined(Err(e)) => {
            error!("API task failed: {e}");
        }
        JoinEnd::Aborted => {
            warn!("API task did not stop within the shutdown budget; aborting");
            api_task.abort();
            reap_api(api_task).await;
            stopped = false;
        }
    }
    match wait_drain(api_connections, deadline, abort).await {
        WaitEnd::Finished => {}
        end => {
            warn!(
                "API connection(s) did not stop within the shutdown budget ({})",
                wait_reason(end)
            );
            api_connections.wait().await;
            stopped = false;
        }
    }
    stopped
}

async fn reap_api(task: JoinHandle<()>) {
    if let Err(e) = task.await
        && !e.is_cancelled()
    {
        error!("API task failed: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::ServerState;
    use tokio::sync::{broadcast, oneshot};

    fn runtime_with_tasks(
        listener_shutdown: broadcast::Sender<()>,
        inbounds: Vec<InboundRuntime>,
    ) -> Runtime {
        Runtime {
            listener_shutdown,
            drain: CancellationToken::new(),
            listen_addrs: Vec::new(),
            inbounds,
            udp_tasks: TaskTracker::new(),
            tasks: TaskTracker::new(),
            force: CancellationToken::new(),
            api_connections: TaskTracker::new(),
            api_cancel: CancellationToken::new(),
            api_task: None,
        }
    }

    async fn ready_server(runtime: Runtime) -> ProxyServer {
        let server = ProxyServer::with_defaults();
        server.status.apply(ServerEvent::Start).unwrap();
        server.status.apply(ServerEvent::StartSucceeded).unwrap();
        *server.runtime.write().await = Some(runtime);
        server
    }

    #[tokio::test(start_paused = true)]
    async fn zero_budget_without_activity_is_clean_and_releases_the_port() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (listener_shutdown, mut rx) = broadcast::channel(1);
        let task = tokio::spawn(async move {
            let _listener = listener;
            let _ = rx.recv().await;
        });
        let server = ready_server(runtime_with_tasks(
            listener_shutdown,
            vec![InboundRuntime {
                tag: "tcp".into(),
                task,
            }],
        ))
        .await;

        let outcome = server.stop_with_grace(Duration::ZERO).await.unwrap();
        assert_eq!(outcome, ShutdownOutcome::Clean);
        assert_eq!(server.state().await, ServerState::Stopped);
        tokio::net::TcpListener::bind(addr).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn listener_wait_is_bounded_by_the_total_budget_and_releases_the_port() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (listener_shutdown, mut rx) = broadcast::channel(1);
        let task = tokio::spawn(async move {
            let _listener = listener;
            let _ = rx.recv().await;
            std::future::pending::<()>().await;
        });
        let server = ready_server(runtime_with_tasks(
            listener_shutdown,
            vec![InboundRuntime {
                tag: "stuck".into(),
                task,
            }],
        ))
        .await;
        let budget = Duration::from_millis(100);
        let started = tokio::time::Instant::now();
        let outcome = server.stop_with_grace(budget).await.unwrap();
        assert_eq!(outcome, ShutdownOutcome::Forced);
        assert!(started.elapsed() >= budget);
        assert_eq!(server.state().await, ServerState::Stopped);
        tokio::net::TcpListener::bind(addr).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn listener_exit_shares_the_budget_with_the_connection_drain() {
        let (listener_shutdown, mut rx) = broadcast::channel(1);
        let task = tokio::spawn(async move {
            let _ = rx.recv().await;
            tokio::time::sleep(Duration::from_millis(60)).await;
        });
        let runtime = runtime_with_tasks(
            listener_shutdown,
            vec![InboundRuntime {
                tag: "slow".into(),
                task,
            }],
        );
        let task_force = runtime.force.clone();
        let tasks = runtime.tasks.clone();
        let (release, gate) = oneshot::channel::<()>();
        let connection = tasks.spawn(async move {
            tokio::select! {
                biased;
                _ = task_force.cancelled() => {}
                _ = gate => {}
            }
        });
        let server = ready_server(runtime).await;
        let budget = Duration::from_millis(100);
        let started = tokio::time::Instant::now();
        let outcome = server.stop_with_grace(budget).await.unwrap();
        assert_eq!(outcome, ShutdownOutcome::Forced);
        assert!(started.elapsed() >= budget);
        assert!(started.elapsed() < budget + Duration::from_millis(60));
        let joined = tokio::time::timeout(Duration::from_millis(100), connection)
            .await
            .expect("forced stop must reap the gate task");
        assert!(joined.is_ok());
        assert!(
            release.send(()).is_err(),
            "force must drop the gate receiver"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn second_signal_truncates_the_listener_wait_and_reaps_it() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (listener_shutdown, mut rx) = broadcast::channel(1);
        let (signalled, started) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _listener = listener;
            let _ = rx.recv().await;
            let _ = signalled.send(());
            std::future::pending::<()>().await;
        });
        let server = ready_server(runtime_with_tasks(
            listener_shutdown,
            vec![InboundRuntime {
                tag: "stuck".into(),
                task,
            }],
        ))
        .await;
        let abort = Arc::new(Notify::new());
        let stop =
            stop_with_grace_inner(&server, Duration::from_secs(30), Some(Arc::clone(&abort)));
        tokio::pin!(stop);
        tokio::select! {
            biased;
            result = &mut stop => panic!("shutdown finished before second signal: {result:?}"),
            result = started => result.unwrap(),
        }
        abort.notify_one();
        let outcome = tokio::time::timeout(Duration::from_secs(1), stop)
            .await
            .expect("second signal must truncate the listener wait")
            .unwrap();
        assert_eq!(outcome, ShutdownOutcome::Forced);
        assert_eq!(server.state().await, ServerState::Stopped);
        tokio::net::TcpListener::bind(addr).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn forced_timeout_cancels_reaps_and_counts_active_tasks() {
        let (listener_shutdown, mut rx) = broadcast::channel(1);
        let listener_task = tokio::spawn(async move {
            let _ = rx.recv().await;
        });
        let runtime = runtime_with_tasks(
            listener_shutdown,
            vec![InboundRuntime {
                tag: "tcp".into(),
                task: listener_task,
            }],
        );
        let tasks = runtime.tasks.clone();
        let force = runtime.force.clone();
        let server = ready_server(runtime).await;
        let admission = crate::server::AdmittedConnection {
            stats: Arc::clone(&server.stats),
            active_gate: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        };
        server
            .stats
            .connections_active
            .fetch_add(1, Ordering::Relaxed);
        let connection = tasks.spawn(async move {
            let _admission = admission;
            force.cancelled().await;
        });

        let outcome = server
            .stop_with_grace(Duration::from_millis(100))
            .await
            .unwrap();
        assert_eq!(outcome, ShutdownOutcome::Forced);
        assert_eq!(server.stats.snapshot().connections_active, 0);
        assert_eq!(
            server
                .stats_registry
                .get(&crate::stats::names::shutdown_forced_closes()),
            Some(1)
        );
        let joined = tokio::time::timeout(Duration::from_millis(100), connection)
            .await
            .unwrap();
        assert!(joined.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn overflowing_grace_caps_the_deadline_and_stops_the_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (listener_shutdown, mut rx) = broadcast::channel(1);
        let task = tokio::spawn(async move {
            let _listener = listener;
            let _ = rx.recv().await;
            std::future::pending::<()>().await;
        });
        let server = ready_server(runtime_with_tasks(
            listener_shutdown,
            vec![InboundRuntime {
                tag: "stuck".into(),
                task,
            }],
        ))
        .await;
        let outcome = server
            .stop_with_grace(Duration::from_secs(u64::MAX))
            .await
            .unwrap();
        assert_eq!(outcome, ShutdownOutcome::Forced);
        assert_eq!(server.state().await, ServerState::Stopped);
        tokio::net::TcpListener::bind(addr).await.unwrap();
    }

    #[cfg(unix)]
    struct UnixTestHandler;

    #[cfg(unix)]
    #[async_trait::async_trait]
    impl crate::inbound::InboundHandler for UnixTestHandler {
        async fn handle(&self, _conn: crate::inbound::InboundConnection) -> crate::ProxyResult<()> {
            Ok(())
        }

        fn tag(&self) -> &str {
            "unix-test"
        }
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn unix_guard_unlinks_when_real_accept_loop_is_aborted() {
        use super::super::{
            AcceptLoopParams, ServerStatsCounters, UnixSocketGuard, spawn_unix_accept_loop,
        };
        use crate::compile::InboundUpgrade;
        let dir = std::env::temp_dir().join(format!(
            "xun-shutdown-unix-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("listener.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let cleanup = UnixSocketGuard::new(path.to_string_lossy().into_owned());
        let (_listener_shutdown, listener_rx) = broadcast::channel(1);
        let handler: Arc<dyn crate::inbound::InboundHandler> = Arc::new(UnixTestHandler);
        let task = spawn_unix_accept_loop(
            listener,
            cleanup,
            AcceptLoopParams {
                handler,
                tag: Arc::from("unix-test"),
                stats: Arc::new(ServerStatsCounters::default()),
                upgrade: Arc::new(InboundUpgrade::None),
                max_connections: None,
                extract_original_dest: false,
                tasks: TaskTracker::new(),
                drain: CancellationToken::new(),
                force: CancellationToken::new(),
            },
            listener_rx,
        );
        task.abort();
        let joined = task.await.unwrap_err();
        assert!(joined.is_cancelled());
        assert!(
            !path.exists(),
            "aborting the accept loop must unlink its socket path"
        );
        let rebound = tokio::net::UnixListener::bind(&path).unwrap();
        drop(rebound);
        let _ = std::fs::remove_dir_all(dir);
    }
}
