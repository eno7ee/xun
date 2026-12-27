//! Stats registry backing the control-plane API (see
//! `docs/design/control-plane-api.md`).
//!
//! Counter names: `user>>>EMAIL>>>traffic>>>uplink|downlink`,
//! `user>>>EMAIL>>>online`, and `inbound>>>TAG>>>traffic>>>uplink|downlink`
//! / `outbound>>>TAG>>>traffic>>>uplink|downlink`. Aggregation happens per
//! connection: the data path performs no per-chunk atomic operations —
//! relay totals are added once when a relay finishes — and the online
//! gauge reflects the user's online table, whose deduplicated IP count it
//! mirrors (see `OnlineGuard`).
//!
//! Two counter sets live in this crate with distinct jobs: [`StatsRegistry`]
//! (this module) holds the xray-compatible named counters and the online IP
//! tables backing the control-plane/gRPC API; `ServerStatsCounters`
//! (`server.rs`) is the process-local connection/bytes snapshot behind
//! `ServerStats`, never exposed by name.

mod online;

// The codec surface is symmetric — encode/decode for every message of the
// proto — while the live wire face only uses one direction per side; the
// counterpart is exercised by the golden tests and upcoming RPC methods.
#[allow(dead_code)]
pub(crate) mod stats_proto;

/// xray-compatible gRPC StatsService wire face (see
/// `docs/design/grpc-stats-service.md`).
pub(crate) mod grpc_stats;

pub(crate) use online::{OnlineGuard, OnlineUserReport};

use online::OnlineTables;

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Instant;

use parking_lot::RwLock;
use regex::Regex;

/// Canonical counter name builders (`>>>`-joined segments).
pub(crate) mod names {
    /// `user>>>EMAIL` — prefix of the per-user traffic counters.
    #[cfg(test)]
    pub fn user(email: &str) -> String {
        format!("user>>>{email}")
    }

    /// `user>>>EMAIL>>>online` — per-user online connection gauge.
    pub fn user_online(email: &str) -> String {
        format!("user>>>{email}>>>online")
    }

    /// `inbound>>>TAG` — prefix of the per-inbound traffic counters.
    #[cfg(test)]
    pub fn inbound(tag: &str) -> String {
        format!("inbound>>>{tag}")
    }

    /// `shutdown>>>forced_closes` — connections still active when the drain
    /// budget expired (or was zero) and were force-closed. XUN
    /// extension with no gRPC-surface equivalent: exposed on the HTTP/JSON
    /// face only (the gRPC StatsService surface stays at parity).
    pub fn shutdown_forced_closes() -> String {
        "shutdown>>>forced_closes".to_string()
    }
}

/// Process-wide counters and gauges addressed by canonical name, plus the
/// per-user online IP tables behind the gRPC online methods.
///
/// Values are stored as `i64` so the online gauge can be synced from the
/// online tables; traffic counters only ever receive non-negative adds.
/// Shared uplink/downlink counter cell pair behind one traffic prefix.
type TrafficCellPair = (Arc<AtomicI64>, Arc<AtomicI64>);

/// One traffic counter dimension. The borrowed name keys the per-kind
/// lookup table directly, so a finished connection adds straight through
/// a cached pair without formatting `kind>>>name` first.
#[derive(Clone, Copy)]
pub(crate) enum TrafficDimension<'a> {
    /// Per-inbound tag (`inbound>>>TAG`).
    Inbound(&'a str),
    /// Per-outbound tag (`outbound>>>TAG`).
    Outbound(&'a str),
    /// Authenticated user email (`user>>>EMAIL`).
    User(&'a str),
}

impl<'a> TrafficDimension<'a> {
    fn kind(self) -> &'static str {
        match self {
            Self::Inbound(_) => "inbound",
            Self::Outbound(_) => "outbound",
            Self::User(_) => "user",
        }
    }

    fn name(self) -> &'a str {
        match self {
            Self::Inbound(name) | Self::Outbound(name) | Self::User(name) => name,
        }
    }
}

/// The three lazily populated per-dimension lookup tables. Each is keyed by
/// the bare tag or email, so lookups borrow the caller's already-owned text
/// and only the first use of a name formats its counter keys.
#[derive(Default)]
struct TrafficCells {
    inbound: RwLock<HashMap<String, TrafficCellPair>>,
    outbound: RwLock<HashMap<String, TrafficCellPair>>,
    user: RwLock<HashMap<String, TrafficCellPair>>,
}

impl TrafficCells {
    fn table(&self, kind: &str) -> &RwLock<HashMap<String, TrafficCellPair>> {
        match kind {
            "inbound" => &self.inbound,
            "outbound" => &self.outbound,
            _ => &self.user,
        }
    }
}

/// Process-wide counters and gauges addressed by canonical name, plus the
/// per-user online IP tables behind the gRPC online methods.
///
/// Values are stored as `i64` so the online gauge can be synced from the
/// online tables; traffic counters only ever receive non-negative adds.
pub struct StatsRegistry {
    cells: RwLock<HashMap<String, Arc<AtomicI64>>>,
    /// Traffic counter pairs by dimension name, created lazily on first
    /// use. The per-connection close path then costs one borrowed-key
    /// lookup and two atomic adds instead of formatting a prefix and
    /// hashing a fresh string just to find the cached pair. Cells are
    /// shared with `cells` (query/reset semantics unchanged); these tables
    /// are a lookup cache, so they never need eviction beyond the
    /// dimension count itself.
    traffic_cells: TrafficCells,
    /// Online IP tables (the onlineMap registry); see [`online`].
    online: OnlineTables,
    started: Instant,
}

/// Split a `user>>>EMAIL>>>traffic>>>uplink|downlink` counter name into
/// `(email, is_uplink)`; `None` for every other shape. The `user>>>` prefix
/// is checked rather than sliced at a blind offset — behaviorally
/// identical for reachable counter names.
fn split_user_traffic(name: &str) -> Option<(&str, bool)> {
    if let Some(rest) = name.strip_suffix(">>>traffic>>>uplink") {
        return rest.strip_prefix("user>>>").map(|email| (email, true));
    }
    if let Some(rest) = name.strip_suffix(">>>traffic>>>downlink") {
        return rest.strip_prefix("user>>>").map(|email| (email, false));
    }
    None
}

impl StatsRegistry {
    /// Create an empty registry; the uptime clock starts now.
    pub fn new() -> Self {
        Self {
            cells: RwLock::new(HashMap::new()),
            traffic_cells: TrafficCells::default(),
            online: OnlineTables::new(),
            started: Instant::now(),
        }
    }

    /// Fetch (or create) the cell for `name`.
    fn cell(&self, name: &str) -> Arc<AtomicI64> {
        let cells = self.cells.read();
        if let Some(cell) = cells.get(name) {
            return Arc::clone(cell);
        }
        drop(cells);
        let mut cells = self.cells.write();
        cells
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(AtomicI64::new(0)))
            .clone()
    }

    /// Add `delta` to the named counter/gauge, creating it if needed.
    pub fn add(&self, name: &str, delta: i64) {
        self.cell(name).fetch_add(delta, Ordering::Relaxed);
    }

    /// Record a finished relay under `kind>>>name>>>traffic>>>uplink` and
    /// `...>>>downlink`.
    ///
    /// The first use of a name formats both keys and caches their cells;
    /// later relays add straight through the cached pair (one borrowed-key
    /// lookup, two atomic adds — no per-connection allocation). Cached
    /// cells are the same objects `get`/`query` see, so resets stay
    /// effective.
    pub(crate) fn add_traffic(&self, dimension: TrafficDimension<'_>, up: u64, down: u64) {
        let kind = dimension.kind();
        let name = dimension.name();
        let table = self.traffic_cells.table(kind);
        {
            let cached = table.read();
            if let Some((up_cell, down_cell)) = cached.get(name) {
                up_cell.fetch_add(up as i64, Ordering::Relaxed);
                down_cell.fetch_add(down as i64, Ordering::Relaxed);
                return;
            }
        }
        let mut cached = table.write();
        // Re-check under the write lock (another thread may have inserted).
        let pair = cached.entry(name.to_string()).or_insert_with(|| {
            let prefix = format!("{kind}>>>{name}");
            (
                self.cell(&format!("{prefix}>>>traffic>>>uplink")),
                self.cell(&format!("{prefix}>>>traffic>>>downlink")),
            )
        });
        pair.0.fetch_add(up as i64, Ordering::Relaxed);
        pair.1.fetch_add(down as i64, Ordering::Relaxed);
    }

    /// Current value of `name`, if it was ever created.
    pub fn get(&self, name: &str) -> Option<i64> {
        let cells = self.cells.read();
        cells.get(name).map(|cell| cell.load(Ordering::Relaxed))
    }

    /// Read `name` and clear it (StatsService reset semantics: read then
    /// zero). Absent names stay absent.
    pub fn get_and_reset(&self, name: &str) -> Option<i64> {
        let cells = self.cells.read();
        cells.get(name).map(|cell| cell.swap(0, Ordering::Relaxed))
    }

    /// Values of every counter whose name matches `pattern` (all when
    /// `None`), sorted by name; with `reset` each matched cell is cleared
    /// after its value is read. Only pre-existing cells are touched.
    pub fn query(&self, pattern: Option<&Regex>, reset: bool) -> Vec<(String, i64)> {
        self.query_matching(|name| pattern.is_none_or(|re| re.is_match(name)), reset)
    }

    /// Values of every counter whose name contains `substring` (all when
    /// `None`), sorted by name; reset semantics as in [`Self::query`]. This
    /// is the gRPC QueryStats face, where the pattern is a literal
    /// substring (literal substring matching) — unlike the regex
    /// HTTP/JSON face.
    pub fn query_substring(&self, substring: Option<&str>, reset: bool) -> Vec<(String, i64)> {
        self.query_matching(
            |name| substring.is_none_or(|needle| name.contains(needle)),
            reset,
        )
    }

    fn query_matching(&self, matches: impl Fn(&str) -> bool, reset: bool) -> Vec<(String, i64)> {
        let cells = self.cells.read();
        let mut matched: Vec<(String, i64)> = cells
            .iter()
            .filter(|(name, _)| matches(name))
            .map(|(name, cell)| {
                let value = if reset {
                    cell.swap(0, Ordering::Relaxed)
                } else {
                    cell.load(Ordering::Relaxed)
                };
                (name.clone(), value)
            })
            .collect();
        drop(cells);
        matched.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        matched
    }

    /// Seconds since the registry was created.
    pub fn uptime_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    /// Sum of the inbound-dimension traffic counters as `(uplink, downlink)`.
    ///
    /// Every finished relay attributes its bytes to its inbound tag once;
    /// outbound and user dimensions are excluded so the totals are not
    /// double-counted.
    pub(crate) fn inbound_traffic_totals(&self) -> (u64, u64) {
        let cells = self.cells.read();
        let mut uplink = 0u64;
        let mut downlink = 0u64;
        for (name, cell) in cells.iter() {
            let Some(rest) = name.strip_prefix("inbound>>>") else {
                continue;
            };
            let value = u64::try_from(cell.load(Ordering::Relaxed).max(0)).unwrap_or(0);
            if rest.ends_with(">>>traffic>>>uplink") {
                uplink = uplink.saturating_add(value);
            } else if rest.ends_with(">>>traffic>>>downlink") {
                downlink = downlink.saturating_add(value);
            }
        }
        (uplink, downlink)
    }

    /// Register an authenticated connection under the user's online table
    /// (`user>>>EMAIL>>>online`); see `online::OnlineTables::connect`.
    pub fn online_connect(&self, name: &str, ip: IpAddr) {
        self.online
            .connect(name, ip, &|name, count| self.sync_online_gauge(name, count));
    }

    /// Connection teardown; see `online::OnlineTables::disconnect`.
    pub fn online_disconnect(&self, name: &str, ip: IpAddr) {
        self.online
            .disconnect(name, ip, &|name, count| self.sync_online_gauge(name, count));
    }

    /// `GetOnlineMap(name).Count()` — the deduplicated online IP count;
    /// `None` when the user has no online table (a NotFound answer).
    pub fn online_count(&self, name: &str) -> Option<i64> {
        self.online.count(name)
    }

    /// `GetOnlineMap(name).IPTimeMap()` — tracked IPs with last-seen unix
    /// seconds, sorted by rendered IP string for deterministic encoding;
    /// `None` when the user has no online table.
    pub fn online_ip_map(&self, name: &str) -> Option<Vec<(String, i64)>> {
        self.online.ip_map(name)
    }

    /// `GetAllOnlineUsers()` — full online counter names whose table has a
    /// live IP, sorted (committed to sorted output for deterministic
    /// responses).
    pub fn online_users(&self) -> Vec<String> {
        self.online.users()
    }

    /// `GetUsersStats` — every user whose online table has a live IP, with
    /// the tracked IPs and, when `include_traffic`, the
    /// `user>>>EMAIL>>>traffic>>>uplink|downlink` counters. Tables without
    /// live IPs (e.g. loopback-only connections) are skipped entirely, and
    /// `reset` zeroes exactly the traffic counters reported here — it has
    /// no effect without `include_traffic`. Users are sorted by email for
    /// deterministic output.
    pub(crate) fn online_users_stats(
        &self,
        include_traffic: bool,
        reset: bool,
    ) -> Vec<OnlineUserReport> {
        let mut by_email: BTreeMap<String, OnlineUserReport> = BTreeMap::new();
        for (name, ips) in self.online.live_ips() {
            // Email is the middle segment of `user>>>EMAIL>>>online`,
            // the standard two-cut split of the name.
            let email = name.split(">>>").nth(1).unwrap_or_default().to_string();
            let report = by_email
                .entry(email.clone())
                .or_insert_with(|| OnlineUserReport {
                    email,
                    ips: Vec::new(),
                    traffic: None,
                });
            report.ips.extend(ips);
        }

        if include_traffic {
            for report in by_email.values_mut() {
                // Present (zeroed) even when the counters were never
                // created — the message is assigned before the cells are
                // visited.
                report.traffic = Some((0, 0));
            }
            let cells = self.cells.read();
            for (name, cell) in cells.iter() {
                let Some((email, is_uplink)) = split_user_traffic(name) else {
                    continue;
                };
                let Some(report) = by_email.get_mut(email) else {
                    continue;
                };
                let value = if reset {
                    cell.swap(0, Ordering::Relaxed)
                } else {
                    cell.load(Ordering::Relaxed)
                };
                if let Some((uplink, downlink)) = report.traffic.as_mut() {
                    if is_uplink {
                        *uplink = value;
                    } else {
                        *downlink = value;
                    }
                }
            }
        }

        by_email.into_values().collect()
    }

    /// Keep the gauge cell of the same name equal to the table's IP count.
    /// Called while the online-table inner mutex is held (lock order:
    /// online-map inner mutex → cells write; nothing takes them in the
    /// opposite order).
    fn sync_online_gauge(&self, name: &str, count: usize) {
        self.cell(name).store(count as i64, Ordering::Relaxed);
    }
}

impl Default for StatsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::online::unix_now;
    use super::*;

    #[test]
    fn add_and_get_creates_on_first_use() {
        let registry = StatsRegistry::new();
        assert_eq!(registry.get("user>>>a@x>>>traffic>>>uplink"), None);
        registry.add("user>>>a@x>>>traffic>>>uplink", 7);
        registry.add("user>>>a@x>>>traffic>>>uplink", 3);
        assert_eq!(registry.get("user>>>a@x>>>traffic>>>uplink"), Some(10));
    }

    #[test]
    fn add_traffic_writes_uplink_and_downlink() {
        let registry = StatsRegistry::new();
        registry.add_traffic(TrafficDimension::Inbound("socks-in"), 11, 22);
        assert_eq!(
            registry.get(&format!(
                "{}>>>traffic>>>uplink",
                names::inbound("socks-in")
            )),
            Some(11)
        );
        assert_eq!(
            registry.get(&format!(
                "{}>>>traffic>>>downlink",
                names::inbound("socks-in")
            )),
            Some(22)
        );
    }

    /// A finished connection reuses cached counter pairs: the attribution
    /// path performs no allocation once each dimension has been seen.
    #[test]
    fn cached_traffic_attribution_allocates_nothing() {
        let registry = StatsRegistry::new();
        registry.add_traffic(TrafficDimension::Inbound("in"), 0, 0);
        registry.add_traffic(TrafficDimension::Outbound("out"), 0, 0);
        registry.add_traffic(TrafficDimension::User("a@x"), 0, 0);

        let (_, allocations) = crate::test_alloc::allocations_during(|| {
            registry.add_traffic(TrafficDimension::Inbound("in"), 1, 2);
            registry.add_traffic(TrafficDimension::Outbound("out"), 3, 4);
            registry.add_traffic(TrafficDimension::User("a@x"), 5, 6);
        });
        assert_eq!(allocations, 0, "cached timing pairs must not allocate");
    }

    #[test]
    fn concurrent_query_resets_account_for_every_increment() {
        let registry = StatsRegistry::new();
        registry.add("traffic", 0);
        let start = std::sync::Barrier::new(2);
        let mut observed = 0;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                for _ in 0..10_000 {
                    registry.add("traffic", 1);
                }
            });
            start.wait();
            for _ in 0..1_000 {
                observed += registry.query_substring(Some("traffic"), true)[0].1;
            }
        });
        assert_eq!(observed + registry.get("traffic").unwrap(), 10_000);
    }

    #[test]
    fn get_and_reset_zeroes_but_keeps_the_cell() {
        let registry = StatsRegistry::new();
        registry.add("counter", 5);
        assert_eq!(registry.get_and_reset("counter"), Some(5));
        assert_eq!(registry.get("counter"), Some(0));
        assert_eq!(registry.get_and_reset("absent"), None);
    }

    #[test]
    fn query_filters_by_pattern_and_resets_only_matches() {
        let registry = StatsRegistry::new();
        registry.add("user>>>a>>>traffic>>>uplink", 1);
        registry.add("user>>>b>>>traffic>>>uplink", 2);
        registry.add("inbound>>>in>>>traffic>>>uplink", 3);

        let all = registry.query(None, false);
        assert_eq!(all.len(), 3);
        // Sorted by name.
        assert!(all.windows(2).all(|w| w[0].0 <= w[1].0));

        let re = Regex::new("^user>>>").unwrap();
        let users = registry.query(Some(&re), false);
        assert_eq!(users.len(), 2);

        let users_reset = registry.query(Some(&re), true);
        assert_eq!(users_reset.iter().map(|(_, v)| *v).sum::<i64>(), 3);
        // Matched cells cleared, unmatched untouched.
        assert_eq!(registry.get("user>>>a>>>traffic>>>uplink"), Some(0));
        assert_eq!(registry.get("inbound>>>in>>>traffic>>>uplink"), Some(3));
    }

    #[test]
    fn online_guard_tracks_deduplicated_ips() {
        let registry = Arc::new(StatsRegistry::new());
        let alice = names::user_online("a@x");
        let peer = "203.0.113.7".parse().unwrap();

        assert!(OnlineGuard::maybe(&registry, None, peer).is_none());
        assert!(OnlineGuard::maybe(&registry, Some(""), peer).is_none());
        assert_eq!(registry.get(&alice), None);

        {
            let _guard = OnlineGuard::maybe(&registry, Some("a@x"), peer);
            assert_eq!(registry.get(&alice), Some(1));
            // Same IP again: refcounted, deduplicated to one.
            let _second = OnlineGuard::maybe(&registry, Some("a@x"), peer);
            assert_eq!(registry.get(&alice), Some(1));
            assert_eq!(registry.online_count(&alice), Some(1));
            let _third =
                OnlineGuard::maybe(&registry, Some("a@x"), "198.51.100.9".parse().unwrap());
            assert_eq!(registry.get(&alice), Some(2));
        }
        // Every guard dropped: refcounts fell to zero, entries gone.
        assert_eq!(registry.get(&alice), Some(0));
        assert_eq!(registry.online_count(&alice), Some(0));
        assert!(registry.online_users().is_empty());
    }

    #[test]
    fn loopback_is_not_tracked_but_registers_the_table() {
        let registry = Arc::new(StatsRegistry::new());
        let alice = names::user_online("a@x");

        // Exact-match loopback pair: table registered, no IP entry.
        let _guard = OnlineGuard::maybe(&registry, Some("a@x"), "127.0.0.1".parse().unwrap());
        assert_eq!(registry.get(&alice), Some(0));
        assert_eq!(registry.online_count(&alice), Some(0));
        assert!(registry.online_users().is_empty());
        let _v6 = OnlineGuard::maybe(&registry, Some("a@x"), "::1".parse().unwrap());
        assert_eq!(registry.online_count(&alice), Some(0));

        // The rest of 127/8 IS tracked (compared as literal strings).
        let _other = OnlineGuard::maybe(&registry, Some("a@x"), "127.0.0.2".parse().unwrap());
        assert_eq!(registry.online_count(&alice), Some(1));
    }

    #[test]
    fn gauge_resets_self_heal_on_the_next_lifecycle_event() {
        // Known boundary: a reset zeroes the gauge cell, which then lags the
        // IP table until the next connect/disconnect re-syncs it from the
        // table's deduplicated count (the registered semantics).
        let registry = StatsRegistry::new();
        let alice = names::user_online("a@x");
        let ip: IpAddr = "203.0.113.7".parse().unwrap();

        registry.online_connect(&alice, ip);
        assert_eq!(registry.get(&alice), Some(1));

        assert_eq!(registry.get_and_reset(&alice), Some(1));
        assert_eq!(registry.get(&alice), Some(0));

        registry.online_connect(&alice, ip);
        assert_eq!(registry.get(&alice), Some(1));
        registry.online_disconnect(&alice, ip);
        registry.online_disconnect(&alice, ip);
        assert_eq!(registry.get(&alice), Some(0));
        assert_eq!(registry.online_count(&alice), Some(0));
    }

    #[test]
    fn online_ip_map_renders_core_style_and_last_seen() {
        let registry = Arc::new(StatsRegistry::new());
        let alice = names::user_online("a@x");
        let before = unix_now();
        let _guard = OnlineGuard::maybe(&registry, Some("a@x"), "2001:db8::1".parse().unwrap());
        let _v4 = OnlineGuard::maybe(&registry, Some("a@x"), "203.0.113.7".parse().unwrap());

        let ips = registry.online_ip_map(&alice).expect("table exists");
        assert_eq!(
            ips.iter().map(|(ip, _)| ip.as_str()).collect::<Vec<_>>(),
            vec!["203.0.113.7", "[2001:db8::1]"],
            "v6 bracketed (core net.Address.String form), sorted"
        );
        assert!(ips.iter().all(|(_, seen)| *seen >= before));

        // Absent user: None, the gRPC NotFound path.
        assert_eq!(registry.online_ip_map(&names::user_online("nobody")), None);
        assert_eq!(registry.online_count(&names::user_online("nobody")), None);
    }

    #[test]
    fn online_users_lists_live_tables_by_full_name() {
        let registry = Arc::new(StatsRegistry::new());
        let _a = OnlineGuard::maybe(&registry, Some("a@x"), "203.0.113.7".parse().unwrap());
        let _b = OnlineGuard::maybe(&registry, Some("b@x"), "203.0.113.8".parse().unwrap());
        drop(_b); // b's table stays registered but empty.

        assert_eq!(
            registry.online_users(),
            vec![names::user_online("a@x")],
            "live tables only, full counter names"
        );
    }
}
