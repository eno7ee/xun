//! Read-only runtime status snapshot served by `GET /status` and queried by
//! the `xun status` CLI.
//!
//! The snapshot aggregates the server lifecycle state, process-local
//! connection counters and the inbound-dimension traffic counters. It never
//! carries configuration values, credentials, paths, peer addresses, user
//! identities or tag names; `instance_id` is a random opaque identifier for
//! this process.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::server::{ServerEvent, ServerState, ServerStatsCounters, transition};
use crate::stats::StatsRegistry;

const CONFIG_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_INFLIGHT_CONFIG_PROBES: usize = 4;

/// Snapshot of the running instance exposed on the management API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerStatus {
    /// Version of the proxy crate serving this instance.
    pub version: String,
    /// Random opaque per-process identifier, unrelated to configuration or
    /// secrets.
    pub instance_id: String,
    /// Unix time in milliseconds when the server received its loaded config.
    pub config_loaded_at: u64,
    /// Successful routing switches since process start.
    #[serde(default)]
    pub routing_reloads: u64,
    /// Rejected routing switches since process start.
    #[serde(default)]
    pub routing_reload_failures: u64,
    /// Unix time in milliseconds when the server last reached `running`;
    /// `None` before the first successful start.
    pub started_at: Option<u64>,
    /// Monotonic milliseconds from server construction to `running`;
    /// `None` before the first successful start.
    pub startup_ms: Option<u64>,
    /// Milliseconds spent compiling and initializing the config during the
    /// latest init.
    pub config_load_ms: u64,
    /// Lifecycle state: `stopped`, `starting`, `running` or `stopping`.
    pub state: String,
    /// True only in the `running` state.
    pub ready: bool,
    /// True while a graceful shutdown is draining active connections.
    pub draining: bool,
    /// Relationship between the on-disk configuration and the configuration
    /// snapshot the server is running with.
    #[serde(default)]
    pub config_state: ConfigState,
    /// Seconds since the server runtime was created.
    pub uptime: u64,
    /// Connection counters.
    pub connections: ConnectionStatus,
    /// Aggregate completed-relay traffic counters.
    pub statistics: StatisticsStatus,
    /// Field definitions and measurement scope.
    pub definitions: BTreeMap<String, String>,
}

/// Outcome of the latest routing reload attempt.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ReloadOutcome {
    /// The latest routing reload was applied.
    Applied,
    /// The latest routing reload was rejected or failed.
    Failed,
}

impl std::fmt::Display for ReloadOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Applied => "applied",
            Self::Failed => "failed",
        })
    }
}

/// Configuration state derived from the on-disk configuration file.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfigState {
    /// Whether the on-disk raw configuration matches the runtime snapshot;
    /// `None` when the file cannot be read or parsed or was not probed.
    #[serde(default)]
    pub disk_matches_runtime: Option<bool>,
    /// Whether routing reload is enabled for this server; `None` when the
    /// server did not report this field.
    #[serde(default)]
    pub reload_enabled: Option<bool>,
    /// Outcome of the latest routing reload attempt; `None` before any
    /// attempt.
    #[serde(default)]
    pub last_reload: Option<ReloadOutcome>,
    /// Unix time in milliseconds when a routing reload was last applied
    /// successfully; `None` before any successful reload.
    #[serde(default)]
    pub last_applied_at: Option<u64>,
    /// Whether the on-disk configuration differs in a way that requires a
    /// process restart; `None` when the file cannot be read or parsed or was
    /// not probed.
    #[serde(default)]
    pub restart_required: Option<bool>,
}

/// Process-local connection counters.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionStatus {
    /// Admitted inbound connections currently executing.
    pub active: u64,
    /// Cumulative accepted inbound sockets.
    pub total: u64,
}

/// Aggregate traffic counters derived from the inbound-dimension counters;
/// these follow the compatible counters and can decrease after a counter
/// reset.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatisticsStatus {
    /// Uplink bytes summed over inbound-dimension counters.
    pub uplink_bytes: u64,
    /// Downlink bytes summed over inbound-dimension counters.
    pub downlink_bytes: u64,
}

#[derive(Clone, Copy)]
struct StartTime {
    unix_ms: u64,
    elapsed_ms: u64,
}

#[derive(Clone, Copy)]
struct Lifecycle {
    state: ServerState,
    last_start: Option<StartTime>,
}

#[derive(Default)]
struct ConfigHistory {
    state: ConfigState,
    issued: u64,
    settled: u64,
    applied: u64,
    failures: u64,
}

impl ConfigHistory {
    fn begin_probe(&mut self) -> u64 {
        self.issued += 1;
        self.issued
    }

    /// An installed baseline or a newer completed probe supersedes this result.
    fn finish_probe(&mut self, ticket: u64, result: Option<ConfigState>) {
        if ticket <= self.settled {
            return;
        }
        self.settled = ticket;
        if let Some(disk) = result {
            self.state.disk_matches_runtime = disk.disk_matches_runtime;
            self.state.restart_required = disk.restart_required;
            self.state.reload_enabled = disk.reload_enabled;
        } else {
            self.state.disk_matches_runtime = None;
            self.state.restart_required = None;
        }
    }

    #[cfg(unix)]
    fn reload(&mut self, outcome: ReloadOutcome, tracked: bool) {
        self.state.last_reload = Some(outcome);
        match outcome {
            ReloadOutcome::Failed => self.failures += 1,
            ReloadOutcome::Applied => {
                self.applied += 1;
                self.settled = self.issued;
                self.state.last_applied_at = Some(unix_now_ms());
                if tracked {
                    self.state.disk_matches_runtime = Some(true);
                    self.state.restart_required = Some(false);
                }
            }
        }
    }
}

/// Shared runtime metadata and handles used to build [`ServerStatus`]
/// snapshots.
pub(crate) struct RuntimeStatus {
    instance_id: String,
    config_loaded_at: u64,
    created: Instant,
    lifecycle: RwLock<Lifecycle>,
    config_load_ms: AtomicU64,
    history: RwLock<ConfigHistory>,
    config_probe: OnceLock<Arc<dyn Fn() -> ConfigState + Send + Sync>>,
    probe_slots: Arc<Semaphore>,
    stats: Arc<ServerStatsCounters>,
    stats_registry: Arc<StatsRegistry>,
}

impl RuntimeStatus {
    /// Create the status source for one server instance.
    pub(crate) fn new(stats: Arc<ServerStatsCounters>, stats_registry: Arc<StatsRegistry>) -> Self {
        Self {
            instance_id: format!("xun-{:032x}", rand::random::<u128>()),
            config_loaded_at: unix_now_ms(),
            created: Instant::now(),
            lifecycle: RwLock::new(Lifecycle {
                state: ServerState::Stopped,
                last_start: None,
            }),
            config_load_ms: AtomicU64::new(0),
            history: RwLock::default(),
            config_probe: OnceLock::new(),
            probe_slots: Arc::new(Semaphore::new(MAX_INFLIGHT_CONFIG_PROBES)),
            stats,
            stats_registry,
        }
    }

    /// Record the duration of the latest config compile/init step.
    pub(crate) fn record_config_load(&self, elapsed: Duration) {
        self.config_load_ms
            .store(millis(elapsed.as_millis()), Ordering::Relaxed);
    }

    /// Replace the initial configuration state.
    pub(crate) fn set_config_state(&self, state: ConfigState) {
        self.history.write().state = state;
    }

    /// Register the blocking probe used by authorized `/status` requests.
    pub(crate) fn set_config_probe(&self, probe: Arc<dyn Fn() -> ConfigState + Send + Sync>) {
        let _ = self.config_probe.set(probe);
    }

    /// Probe the on-disk configuration on demand, bounded and off the async
    /// runtime. Timeouts, errors and slot exhaustion report unknown fields.
    pub(crate) async fn refresh_config_state(&self) {
        let Some(probe) = self.config_probe.get().cloned() else {
            return;
        };
        let ticket = self.history.write().begin_probe();
        let result = self.run_probe(probe).await;
        self.history.write().finish_probe(ticket, result);
    }

    async fn run_probe(
        &self,
        probe: Arc<dyn Fn() -> ConfigState + Send + Sync>,
    ) -> Option<ConfigState> {
        let permit = Arc::clone(&self.probe_slots).try_acquire_owned().ok()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("xun-config-probe".into())
            .spawn(move || {
                let state = probe();
                let _ = tx.send(state);
                drop(permit);
            })
            .ok()?;
        tokio::time::timeout(CONFIG_PROBE_TIMEOUT, rx)
            .await
            .ok()?
            .ok()
    }

    #[cfg(unix)]
    pub(crate) fn record_routing_reload(&self, outcome: ReloadOutcome) {
        self.history
            .write()
            .reload(outcome, self.config_probe.get().is_some());
    }

    pub(crate) fn state(&self) -> ServerState {
        self.lifecycle.read().state
    }

    /// Publish readiness and its start time in the same critical section.
    pub(crate) fn apply(&self, event: ServerEvent) -> crate::ProxyResult<()> {
        let mut lifecycle = self.lifecycle.write();
        lifecycle.state = transition(lifecycle.state, event)?;
        if event == ServerEvent::StartSucceeded {
            lifecycle.last_start = Some(StartTime {
                unix_ms: unix_now_ms(),
                elapsed_ms: millis(self.created.elapsed().as_millis()),
            });
        }
        Ok(())
    }

    /// Build a point-in-time status snapshot.
    pub(crate) async fn snapshot(&self) -> ServerStatus {
        let Lifecycle { state, last_start } = *self.lifecycle.read();
        let stats = self.stats.snapshot();
        let (uplink_bytes, downlink_bytes) = self.stats_registry.inbound_traffic_totals();
        let (config_state, routing_reloads, routing_reload_failures) = {
            let history = self.history.read();
            (history.state.clone(), history.applied, history.failures)
        };
        ServerStatus {
            version: env!("CARGO_PKG_VERSION").to_string(),
            instance_id: self.instance_id.clone(),
            config_loaded_at: self.config_loaded_at,
            routing_reloads,
            routing_reload_failures,
            started_at: last_start.map(|time| time.unix_ms),
            startup_ms: last_start.map(|time| time.elapsed_ms),
            config_load_ms: self.config_load_ms.load(Ordering::Relaxed),
            state: state_name(state).to_string(),
            ready: state == ServerState::Running,
            draining: state == ServerState::Stopping,
            config_state,
            uptime: self.stats_registry.uptime_secs(),
            connections: ConnectionStatus {
                active: stats.connections_active,
                total: stats.connections_total,
            },
            statistics: StatisticsStatus {
                uplink_bytes,
                downlink_bytes,
            },
            definitions: definitions(),
        }
    }
}

fn state_name(state: ServerState) -> &'static str {
    match state {
        ServerState::Stopped => "stopped",
        ServerState::Starting => "starting",
        ServerState::Running => "running",
        ServerState::Stopping => "stopping",
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| millis(duration.as_millis()))
        .unwrap_or(0)
}

fn millis(value: u128) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn definitions() -> BTreeMap<String, String> {
    let entries = [
        (
            "routing_reloads",
            "Successful routing switches since process start.",
        ),
        (
            "routing_reload_failures",
            "Rejected routing switches since process start.",
        ),
        (
            "version",
            "Version of the proxy crate serving this instance.",
        ),
        (
            "instance_id",
            "Random opaque per-process identifier not derived from configuration, paths, keys, tokens or peers.",
        ),
        (
            "config_loaded_at",
            "Unix time in milliseconds when the server received its loaded configuration.",
        ),
        (
            "started_at",
            "Unix time in milliseconds when the server last reached the running state; null before first start.",
        ),
        (
            "startup_ms",
            "Monotonic milliseconds from server construction to running; null before first start.",
        ),
        (
            "config_load_ms",
            "Milliseconds spent compiling and initializing the configuration during the latest init.",
        ),
        (
            "state",
            "Lifecycle state: stopped, starting, running or stopping.",
        ),
        (
            "ready",
            "True only in the running state; same readiness rule as /readyz.",
        ),
        (
            "draining",
            "True while shutting down and draining active connections.",
        ),
        (
            "config_state.disk_matches_runtime",
            "Whether the on-disk configuration matches the runtime snapshot; null when the file cannot be read or parsed.",
        ),
        (
            "config_state.reload_enabled",
            "Whether routing reload is enabled for this server.",
        ),
        (
            "config_state.last_reload",
            "Outcome of the latest routing reload attempt: applied, failed or null before any attempt.",
        ),
        (
            "config_state.last_applied_at",
            "Unix time in milliseconds when a routing reload last applied successfully; null before any successful reload.",
        ),
        (
            "config_state.restart_required",
            "Whether the on-disk configuration differs in a way that requires a process restart; null when the file cannot be read or parsed.",
        ),
        (
            "uptime",
            "Seconds since the server runtime stats registry was created.",
        ),
        (
            "connections.active",
            "Admitted inbound connections currently executing, from socket admission through handler completion; rejected connections excluded.",
        ),
        (
            "connections.total",
            "Cumulative accepted inbound sockets, including connections later rejected by an inbound connection limit.",
        ),
        (
            "statistics.uplink_bytes",
            "Sum of completed-relay inbound-dimension compatible traffic uplink counters (bytes client to proxy target); a relay contributes when it finishes, so active relays are excluded. The underlying counters can be reset through the management API, so this value is not monotonic and may decrease.",
        ),
        (
            "statistics.downlink_bytes",
            "Sum of completed-relay inbound-dimension compatible traffic downlink counters (bytes proxy target to client); a relay contributes when it finishes, so active relays are excluded. The underlying counters can be reset through the management API, so this value is not monotonic and may decrease.",
        ),
    ];
    entries
        .into_iter()
        .map(|(name, definition)| (name.to_string(), definition.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::TrafficDimension;

    fn runtime_with(registry: Arc<StatsRegistry>) -> RuntimeStatus {
        RuntimeStatus::new(Arc::new(ServerStatsCounters::default()), registry)
    }

    #[tokio::test]
    async fn snapshot_before_start_reports_metadata_and_definitions() {
        let registry = Arc::new(StatsRegistry::new());
        let runtime = runtime_with(registry);
        let status = runtime.snapshot().await;
        assert_eq!(status.version, env!("CARGO_PKG_VERSION"));
        assert!(status.instance_id.starts_with("xun-"));
        assert!(status.instance_id.len() > 8);
        assert!(status.config_loaded_at > 0);
        assert_eq!(status.started_at, None);
        assert_eq!(status.startup_ms, None);
        assert_eq!(status.state, "stopped");
        assert!(!status.ready);
        assert!(!status.draining);
        assert_eq!(status.connections.active, 0);
        assert_eq!(status.connections.total, 0);
        assert_eq!(status.statistics.uplink_bytes, 0);
        assert_eq!(status.statistics.downlink_bytes, 0);
        for key in [
            "version",
            "instance_id",
            "config_loaded_at",
            "started_at",
            "connections.active",
            "connections.total",
            "statistics.uplink_bytes",
            "statistics.downlink_bytes",
        ] {
            assert!(status.definitions.contains_key(key), "missing {key}");
        }
    }

    #[tokio::test]
    async fn snapshot_tracks_lifecycle_and_aggregates_inbound_only() {
        let registry = Arc::new(StatsRegistry::new());
        registry.add_traffic(TrafficDimension::Inbound("in"), 120, 340);
        registry.add_traffic(TrafficDimension::Outbound("out"), 120, 340);
        registry.add_traffic(TrafficDimension::User("user@example.test"), 120, 340);
        let runtime = runtime_with(registry);
        runtime.apply(ServerEvent::Start).unwrap();
        runtime.record_config_load(Duration::from_millis(7));

        let status = runtime.snapshot().await;
        assert_eq!(status.state, "starting");
        assert!(!status.ready);
        assert!(!status.draining);
        assert_eq!(status.config_load_ms, 7);
        assert_eq!(status.statistics.uplink_bytes, 120);
        assert_eq!(status.statistics.downlink_bytes, 340);
        for key in ["statistics.uplink_bytes", "statistics.downlink_bytes"] {
            let definition = &status.definitions[key];
            assert!(definition.contains("reset"), "{key}: {definition}");
            assert!(definition.contains("decrease"), "{key}: {definition}");
        }

        runtime.apply(ServerEvent::StartSucceeded).unwrap();
        let status = runtime.snapshot().await;
        assert_eq!(status.state, "running");
        assert!(status.ready);
        assert!(!status.draining);
        assert!(status.started_at.is_some());
        assert!(status.startup_ms.is_some());

        runtime.apply(ServerEvent::Stop).unwrap();
        let status = runtime.snapshot().await;
        assert_eq!(status.state, "stopping");
        assert!(!status.ready);
        assert!(status.draining);
    }

    #[tokio::test]
    async fn legacy_status_payload_without_config_state_deserializes_with_defaults() {
        let registry = Arc::new(StatsRegistry::new());
        let runtime = runtime_with(registry);
        let mut value = serde_json::to_value(runtime.snapshot().await).unwrap();
        value
            .as_object_mut()
            .expect("status object")
            .remove("config_state");
        let decoded: ServerStatus = serde_json::from_value(value).expect("legacy status");
        assert_eq!(decoded.config_state, ConfigState::default());
        assert_eq!(decoded.config_state.disk_matches_runtime, None);
        assert_eq!(decoded.config_state.reload_enabled, None);
        assert_eq!(decoded.config_state.last_reload, None);
        assert_eq!(decoded.config_state.last_applied_at, None);
        assert_eq!(decoded.config_state.restart_required, None);
    }

    #[test]
    fn a_late_probe_cannot_overwrite_a_newer_result_or_timeout() {
        for latest in [
            Some(ConfigState {
                disk_matches_runtime: Some(true),
                ..ConfigState::default()
            }),
            None,
        ] {
            let mut history = ConfigHistory::default();
            let first = history.begin_probe();
            let second = history.begin_probe();
            history.finish_probe(second, latest.clone());
            history.finish_probe(
                first,
                Some(ConfigState {
                    disk_matches_runtime: Some(false),
                    ..ConfigState::default()
                }),
            );
            assert_eq!(history.state, latest.unwrap_or_default());
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_an_installed_candidate_invalidates_inflight_probes() {
        let mut history = ConfigHistory::default();
        let old = history.begin_probe();
        history.reload(ReloadOutcome::Applied, true);
        history.finish_probe(old, None);
        assert_eq!(history.state.disk_matches_runtime, Some(true));
        let applied_at = history.state.last_applied_at.unwrap();
        let new = history.begin_probe();
        history.reload(ReloadOutcome::Failed, true);
        history.finish_probe(new, None);
        assert_eq!(history.state.disk_matches_runtime, None);
        assert_eq!(history.state.last_reload, Some(ReloadOutcome::Failed));
        assert_eq!(history.state.last_applied_at, Some(applied_at));
        assert_eq!((history.applied, history.failures), (1, 1));
    }

    #[tokio::test]
    async fn config_state_probe_updates_preserve_last_reload_and_timestamp() {
        let registry = Arc::new(StatsRegistry::new());
        let runtime = runtime_with(registry);
        runtime.set_config_state(ConfigState {
            disk_matches_runtime: Some(true),
            reload_enabled: Some(true),
            last_reload: Some(ReloadOutcome::Applied),
            last_applied_at: Some(42),
            restart_required: Some(false),
        });
        let ticket = runtime.history.write().begin_probe();
        runtime.history.write().finish_probe(
            ticket,
            Some(ConfigState {
                disk_matches_runtime: None,
                reload_enabled: Some(true),
                last_reload: Some(ReloadOutcome::Failed),
                last_applied_at: Some(123),
                restart_required: None,
            }),
        );
        let status = runtime.snapshot().await;
        assert_eq!(status.config_state.disk_matches_runtime, None);
        assert_eq!(status.config_state.restart_required, None);
        assert_eq!(
            status.config_state.last_reload,
            Some(ReloadOutcome::Applied)
        );
        assert_eq!(status.config_state.last_applied_at, Some(42));
        assert_eq!(status.config_state.reload_enabled, Some(true));
    }

    #[tokio::test(start_paused = true)]
    async fn config_probe_timeout_reports_unknown_without_blocking() {
        let registry = Arc::new(StatsRegistry::new());
        let runtime = runtime_with(registry);
        runtime.set_config_state(ConfigState {
            disk_matches_runtime: Some(true),
            reload_enabled: Some(false),
            ..ConfigState::default()
        });
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let wait = std::sync::Mutex::new(wait);
        runtime.set_config_probe(Arc::new(move || {
            let _ = wait.lock().unwrap().recv();
            ConfigState {
                disk_matches_runtime: Some(true),
                reload_enabled: Some(false),
                ..ConfigState::default()
            }
        }));
        runtime.refresh_config_state().await;
        let status = runtime.snapshot().await;
        assert_eq!(status.config_state.disk_matches_runtime, None);
        assert_eq!(status.config_state.restart_required, None);
        drop(release);
    }

    #[tokio::test]
    async fn instance_ids_are_random_and_do_not_repeat() {
        let registry = Arc::new(StatsRegistry::new());
        let first = runtime_with(Arc::clone(&registry));
        let second = runtime_with(registry);
        let first_status = first.snapshot().await;
        let second_status = second.snapshot().await;
        assert_ne!(first_status.instance_id, second_status.instance_id);
        let suffix = first_status
            .instance_id
            .strip_prefix("xun-")
            .expect("instance id prefix");
        assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
