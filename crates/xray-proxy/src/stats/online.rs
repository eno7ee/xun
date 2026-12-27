//! Online IP tracking (the onlineMap), split out of the counter
//! registry: per-user IP tables keyed by the full online counter name
//! (`user>>>EMAIL>>>online`), the connection guard, and the reporting types
//! for the gRPC online queries. Aggregation that joins the online tables
//! with traffic counters stays in [`StatsRegistry`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};

use crate::stats::names;

/// One tracked IP inside an online table: live reference count and the
/// last-seen timestamp (unix seconds, refreshed on every AddIP).
#[derive(Debug, Clone, Copy)]
struct OnlineIp {
    refs: u64,
    last_seen: i64,
}

/// One user's IP table (deduplicated by IP, refcounted per connection).
type OnlineTable = Arc<Mutex<HashMap<IpAddr, OnlineIp>>>;

/// Per-user online IP tables, keyed by the full online counter name
/// (`user>>>EMAIL>>>online`), the onlineMap registry.
pub(super) struct OnlineTables {
    maps: RwLock<HashMap<String, OnlineTable>>,
}

impl OnlineTables {
    /// Create empty tables.
    pub(super) fn new() -> Self {
        Self {
            maps: RwLock::new(HashMap::new()),
        }
    }

    /// Register an authenticated connection under the user's online table
    /// (the full online counter name, `user>>>EMAIL>>>online`). The table
    /// itself is created for every authenticated connection (registered
    /// at dispatch, before the loopback check), while the
    /// exact-match loopback pair never produces an IP entry. The gauge cell
    /// of the same name is kept in sync with the deduplicated IP count —
    /// registered behavior change: the gauge used to count connections.
    ///
    /// `sync_gauge` runs while the table's inner mutex is held (lock order:
    /// online-table inner mutex → cells write; nothing takes them in the
    /// opposite order).
    pub(super) fn connect(&self, name: &str, ip: IpAddr, sync_gauge: &dyn Fn(&str, usize)) {
        let existing = self.maps.read().get(name).cloned();
        let map = existing.unwrap_or_else(|| {
            let mut maps = self.maps.write();
            maps.entry(name.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(HashMap::new())))
                .clone()
        });
        let mut entries = map.lock();
        if !is_untracked_loopback(ip) {
            let entry = entries.entry(ip).or_insert(OnlineIp {
                refs: 0,
                last_seen: 0,
            });
            entry.refs += 1;
            entry.last_seen = unix_now();
        }
        sync_gauge(name, entries.len());
    }

    /// Connection teardown: RemoveIP semantics — decrement the reference
    /// count and drop the entry when it reaches zero, then re-sync the
    /// gauge. Loopback addresses were never added, so this no-ops.
    pub(super) fn disconnect(&self, name: &str, ip: IpAddr, sync_gauge: &dyn Fn(&str, usize)) {
        let Some(map) = self.maps.read().get(name).cloned() else {
            return;
        };
        let mut entries = map.lock();
        if let Some(entry) = entries.get_mut(&ip) {
            entry.refs -= 1;
            if entry.refs == 0 {
                entries.remove(&ip);
            }
            sync_gauge(name, entries.len());
        }
    }

    /// `GetOnlineMap(name).Count()` — the deduplicated online IP count;
    /// `None` when the user has no online table (a NotFound answer).
    pub(super) fn count(&self, name: &str) -> Option<i64> {
        let map = self.maps.read().get(name).cloned()?;
        Some(map.lock().len() as i64)
    }

    /// `GetOnlineMap(name).IPTimeMap()` — tracked IPs with last-seen unix
    /// seconds, sorted by rendered IP string for deterministic encoding;
    /// `None` when the user has no online table.
    pub(super) fn ip_map(&self, name: &str) -> Option<Vec<(String, i64)>> {
        let map = self.maps.read().get(name).cloned()?;
        let entries = map.lock();
        let mut ips: Vec<(String, i64)> = entries
            .iter()
            .map(|(ip, entry)| (render_ip(*ip), entry.last_seen))
            .collect();
        drop(entries);
        ips.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Some(ips)
    }

    /// `GetAllOnlineUsers()` — full online counter names whose table has a
    /// live IP, sorted (committed to sorted output for deterministic
    /// responses).
    pub(super) fn users(&self) -> Vec<String> {
        let maps = self.maps.read();
        let mut users: Vec<String> = maps
            .iter()
            .filter(|(_, map)| !map.lock().is_empty())
            .map(|(name, _)| name.clone())
            .collect();
        drop(maps);
        users.sort_unstable();
        users
    }

    /// `(full online counter name, sorted rendered ips)` for every table
    /// with a live IP. The traffic-counter join lives in the registry
    /// ([`StatsRegistry::online_users_stats`]).
    pub(super) fn live_ips(&self) -> Vec<(String, Vec<(String, i64)>)> {
        let maps = self.maps.read();
        let mut out: Vec<(String, Vec<(String, i64)>)> = maps
            .iter()
            .filter_map(|(name, map)| {
                let entries = map.lock();
                if entries.is_empty() {
                    return None;
                }
                let ips: Vec<(String, i64)> = entries
                    .iter()
                    .map(|(ip, entry)| (render_ip(*ip), entry.last_seen))
                    .collect();
                Some((name.clone(), ips))
            })
            .collect();
        drop(maps);
        for (_, ips) in &mut out {
            ips.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        }
        out.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// The exact-match loopback pair the onlineMap refuses to track
/// (compares the string forms `127.0.0.1` and `[::1]`);
/// notably `127.0.0.2` and the rest of the loopback range ARE tracked.
fn is_untracked_loopback(ip: IpAddr) -> bool {
    ip == IpAddr::from([127, 0, 0, 1]) || ip == IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1])
}

/// Unix seconds now, for online-table last-seen stamps.
pub(super) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Render an IP in the form
/// online-table keys and `GetStatsOnlineIpList` responses carry: dotted
/// quad for v4, bracketed for v6.
fn render_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

/// One `GetUsersStats` entry: the email cut from the full online counter
/// name, the tracked IPs (rendered, sorted), and the traffic totals when
/// requested (`None` when traffic was not asked for).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OnlineUserReport {
    /// The middle `>>>` segment of the full online counter name.
    pub email: String,
    /// `(rendered IP, last-seen unix seconds)` pairs, sorted by IP string.
    pub ips: Vec<(String, i64)>,
    /// `(uplink, downlink)` when `include_traffic` was requested.
    pub traffic: Option<(i64, i64)>,
}

/// Tracks one online user connection: registers the client IP in the
/// user's online table when created and removes it when dropped, covering
/// every early return of the hosting connection task. The gauge cell
/// (`user>>>EMAIL>>>online`) is synced by the registry, not by the guard.
pub(crate) struct OnlineGuard {
    registry: Arc<super::StatsRegistry>,
    name: String,
    ip: IpAddr,
}

impl OnlineGuard {
    /// Start tracking when the authenticated client has an email. Clients
    /// without one produce no user counters (no email,
    /// no per-user stats).
    pub fn maybe(
        registry: &Arc<super::StatsRegistry>,
        email: Option<&str>,
        ip: IpAddr,
    ) -> Option<Self> {
        let email = email?;
        if email.is_empty() {
            return None;
        }
        let name = names::user_online(email);
        registry.online_connect(&name, ip);
        Some(Self {
            registry: Arc::clone(registry),
            name,
            ip,
        })
    }
}

impl Drop for OnlineGuard {
    fn drop(&mut self) {
        self.registry.online_disconnect(&self.name, self.ip);
    }
}
