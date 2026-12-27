//! Server-side XUDP upstream registry (docs/design/udp-over-mux-xudp.md; the
//! registry lives at the inbound-handler level, shared
//! across VLESS connections).
//!
//! A non-empty Global ID on a UDP-target New mounts the session onto the
//! upstream UDP link recorded for that ID: a hit reuses the existing
//! upstream (the previous mux session is evicted with an End), a miss
//! dispatches a new one. A session that ends without a replacement puts
//! its upstream into the `Expiring` state for 60 seconds, during which a
//! remount reuses it; the sweeper closes expired upstreams.
//!
//! Every mount attempt is minted a token at [`XudpRegistry::begin_mount`]
//! and only the mount holding the entry's token may [`XudpRegistry::activate`]
//! it: an entry that vanished, or whose placeholder was re-claimed by a
//! newer mount, rejects the stale mount instead of letting it write.
//!
//! Two phases have no deadline and are released only by the owning relay (or
//! the mount's guard): `Active` waits for a detach, `Initializing` for its
//! mount to finish. Giving either a timeout changes what clients observe, so
//! it needs a product decision rather than a mechanical one.
//!
//! The registry also owns each Global ID's downlink pump task, at most one per
//! entry: a re-mount replaces (and aborts) the pump of the session it evicts,
//! and removing an entry aborts its pump. The entry's own drop is not enough:
//! the pump holds a snapshot of the upstream and parks in `recv_from` —
//! indefinitely for a blackhole upstream — so only an abort releases the
//! socket.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::Mutex;
use tokio::sync::mpsc;
use tracing::debug;

use crate::handler::mux_common::{FrameCmd, ServerShared, SessionCmd, SessionLease};
use crate::handler::udp_datagram::UdpOutbound;

/// Outcome of mounting a New frame with a non-empty Global ID
/// (docs/design/udp-over-mux-xudp.md).
pub(crate) enum XudpMount {
    /// No prior entry: the caller must dispatch the upstream and then call
    /// [`XudpRegistry::activate`] with the token (or [`XudpRegistry::remove`]
    /// on failure).
    New { mount: XudpMountToken },
    /// An entry is dispatching; the frame is dropped and the client gets an
    /// End.
    Initializing,
    /// Reuse: `route` describes the *previous* session — the caller must
    /// End it before mounting the new one. `upstream` is the live upstream
    /// to reuse once the aborted `retiring` pump has exited. `mount` completes this mount.
    Hit {
        mount: XudpMountToken,
        route: Option<XudpRoute>,
        upstream: Arc<UdpOutbound>,
        retiring: Option<tokio::task::JoinHandle<()>>,
    },
    /// An `Expiring` entry is being revived: same contract as [`XudpMount::Hit`].
    Revive {
        mount: XudpMountToken,
        route: Option<XudpRoute>,
        upstream: Arc<UdpOutbound>,
        retiring: Option<tokio::task::JoinHandle<()>>,
    },
    /// The registry is at its entry limit and holds no expiring entry to
    /// recycle: the caller must refuse the new association (End with the
    /// error bit) without touching the registry.
    Rejected,
}

/// Identifies one mount attempt across the registry: minted by
/// [`XudpRegistry::begin_mount`] and recorded on the entry's placeholder,
/// so only the mount that owns the placeholder may complete it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct XudpMountToken(u64);

/// Outcome of completing a mount with [`XudpRegistry::activate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum XudpActivate {
    /// The entry's placeholder belonged to this mount: the upstream and
    /// route are recorded and the entry is `Active`.
    Activated,
    /// The placeholder no longer belongs to this mount — the entry was
    /// removed meanwhile (e.g. failed re-dispatch bookkeeping), its
    /// placeholder was re-claimed by a newer mount, or this mount already
    /// completed it. The caller must treat its session as failed and must not
    /// write into the registry.
    Rejected,
}

/// How long a detached upstream stays reusable.
pub(crate) const XUDP_EXPIRE: std::time::Duration = std::time::Duration::from_secs(60);

/// Per-process limit on distinct Global IDs: the 1 GiB envelope's N_udp is
/// 1,024 UDP associations. At the limit an expiring entry is recycled first;
/// if every entry is live, a new mount is refused rather than evicting an
/// active session.
pub(crate) const XUDP_ENTRY_LIMIT: usize = 1024;

/// One registry entry: the lifecycle of the upstream link recorded for one
/// Global ID (Initializing/Active/Expiring). The entry *is*
/// its state — each variant carries exactly the data that is valid in it, so
/// combinations such as "Active without a route", "Expiring without a
/// deadline" or "Initializing with a route" cannot be represented, and a
/// mount token exists only while a placeholder does.
enum XudpEntry {
    /// A mount is dispatching; concurrent mounts are refused with an End.
    Initializing(Initializing),
    /// Upstream live and mounted by a mux session.
    Active(Active),
    /// Upstream kept for reuse until `expire_at`.
    Expiring(Expiring),
}

/// `Initializing`: one mount is dispatching and owns the placeholder. A
/// concurrent New for the same Global ID is refused with an End, and the
/// placeholder is released either by that
/// mount (`activate`/`remove`) or by its [`XudpMountGuard`] being dropped.
struct Initializing {
    /// The mount that owns the placeholder: only this token may `activate` or
    /// `remove` it, so a stale mount can never write (or hijack).
    mount: XudpMountToken,
    /// Upstream carried over from the entry this placeholder replaced (the
    /// `Hit`/`Revive` paths), together with the generation of the route
    /// whose pump is retiring; `None` for a fresh mount.
    carried: Option<Carried>,
}

/// Upstream and pump generation carried over from a replaced entry: the
/// pair moves together, so a placeholder can never expose one without
/// the other.
struct Carried {
    upstream: Arc<UdpOutbound>,
    /// Generation of the route whose downlink pump drains `upstream`.
    generation: u64,
}

/// `Active`: the upstream is mounted by the mux session behind `route`. This
/// variant has no deadline — it is released only when that session's relay
/// detaches it (`detach_if_owner`) or a newer mount takes it over.
struct Active {
    upstream: Arc<UdpOutbound>,
    /// The mounted session. Its generation is the detach ownership witness: a
    /// relay that wound down before a newer mount must not detach it.
    route: XudpRoute,
}

/// `Expiring`: the upstream is detached and reusable until `expire_at`.
/// The deadline lives here and
/// nowhere else, so no other phase can be swept.
struct Expiring {
    upstream: Arc<UdpOutbound>,
    /// Generation of the route whose downlink pump keeps draining this link.
    generation: u64,
    expire_at: tokio::time::Instant,
}

/// A placeholder for `mount`, optionally carrying the upstream and pump
/// generation it replaced.
fn placeholder(mount: XudpMountToken, carried: Option<Carried>) -> Initializing {
    Initializing { mount, carried }
}

/// One downlink pump registered for a route generation.
struct XudpDownlink {
    generation: u64,
    task: tokio::task::JoinHandle<()>,
}

/// The mux session currently mounted on an entry's upstream. Cloned into
/// the downlink task so it can address frames at the right tunnel/session.
#[derive(Clone)]
pub(crate) struct XudpRoute {
    pub(crate) session_id: u16,
    generation: u64,
    pub(crate) frame_tx: mpsc::Sender<FrameCmd>,
    sessions: std::sync::Weak<ServerShared>,
    lease: SessionLease,
    uplink: mpsc::WeakSender<SessionCmd>,
    /// Shared last-activity stamp (ms on the transport relay clock): uplink
    /// and downlink both refresh it, the uplink relay enforces the idle
    /// deadline against it.
    pub(crate) last_active: std::sync::Arc<AtomicU64>,
    /// Whether the entry is still mounted by this route. The downlink pump
    /// captures its route once instead of snapshotting the registry per
    /// datagram, and this word is the cheap check that the entry has not
    /// moved on (detached, replaced or removed) since.
    active: std::sync::Arc<AtomicBool>,
}

impl XudpRoute {
    /// Registry generation this route was mounted under: lets a winding
    /// down relay tell replacement from ownership without dereferencing
    /// private state.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// The mounted session's uplink command channel (detach notifications),
    /// `None` once the session's tunnel dropped its sender.
    pub(crate) fn uplink(&self) -> Option<mpsc::Sender<SessionCmd>> {
        self.uplink.upgrade()
    }

    pub(crate) fn touch(&self) {
        self.last_active.store(now_millis(), Ordering::Relaxed);
    }

    /// Both the registry generation and the tunnel registration must be live.
    pub(crate) fn is_active(&self) -> bool {
        self.mounted() && self.lease.registered()
    }

    pub(crate) fn mounted(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    pub(crate) async fn end_if_owner(&self, error: bool) {
        let owns_id = || {
            self.lease.registered()
                || self
                    .sessions
                    .upgrade()
                    .is_some_and(|sessions| sessions.is_session_owner(self.session_id, &self.lease))
        };
        if owns_id()
            && let Ok(permit) = self.frame_tx.reserve().await
            && owns_id()
        {
            permit.send(FrameCmd::End {
                id: self.session_id,
                error,
            });
        }
    }

    /// Mark the route's entry as no longer mounted by it.
    fn deactivate(&self) {
        self.active.store(false, Ordering::Relaxed);
    }
}

pub(crate) use xray_transport::relay::{instant_from_millis, now_millis};

/// Server-side XUDP session registry (see module docs).
pub(crate) struct XudpRegistry {
    entries: Mutex<HashMap<[u8; 8], XudpEntry>>,
    /// Monotonic tag source for route generations and mount tokens: lets a
    /// winding-down relay tell replacement from ownership and lets
    /// `activate` tell a mount's own placeholder from a newer one, without
    /// holding the lock across await points.
    next_generation: AtomicU64,
    /// Guards the single expire-sweeper task (docs/design/udp-over-mux-xudp.md).
    sweeper: std::sync::OnceLock<tokio::task::JoinHandle<()>>,
    /// The downlink pump of each Global ID (see the module docs), at most one
    /// per entry: keeping the handle here is what ties the pump's lifetime to
    /// the entry's.
    downlinks: Mutex<HashMap<[u8; 8], XudpDownlink>>,
}

impl XudpRegistry {
    pub(crate) fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            next_generation: AtomicU64::new(0),
            sweeper: std::sync::OnceLock::new(),
            downlinks: Mutex::new(HashMap::new()),
        }
    }

    fn next_generation(&self) -> u64 {
        self.next_generation.fetch_add(1, Ordering::Relaxed)
    }

    /// Mint a mount token: a nonce no other mount attempt shares.
    fn mint_mount(&self) -> XudpMountToken {
        XudpMountToken(self.next_generation())
    }

    /// Begin a mount for `global_id` (docs/design/udp-over-mux-xudp.md). The
    /// returned token must be handed back to
    /// [`XudpRegistry::activate`] to complete the mount.
    pub(crate) fn begin_mount(&self, global_id: [u8; 8]) -> XudpMount {
        let mut recycle = None;
        let outcome = {
            let mut entries = self.entries.lock();
            // Take the previous phase out, then install this mount's placeholder.
            // The lock is held throughout, so no observer sees the gap.
            match entries.remove(&global_id) {
                None => {
                    if entries.len() >= XUDP_ENTRY_LIMIT {
                        let victim = entries.iter().find_map(|(id, entry)| match entry {
                            XudpEntry::Expiring(expiring) => Some((*id, expiring.generation)),
                            _ => None,
                        });
                        match victim {
                            Some((victim_id, generation)) => {
                                entries.remove(&victim_id);
                                recycle = Some((victim_id, generation));
                            }
                            None => return XudpMount::Rejected,
                        }
                    }
                    let mount = self.mint_mount();
                    entries.insert(global_id, XudpEntry::Initializing(placeholder(mount, None)));
                    XudpMount::New { mount }
                }
                // A mount is already dispatching: refuse without disturbing it.
                Some(entry @ XudpEntry::Initializing(_)) => {
                    entries.insert(global_id, entry);
                    XudpMount::Initializing
                }
                Some(XudpEntry::Active(active)) => {
                    let mount = self.mint_mount();
                    let upstream = active.upstream;
                    let generation = active.route.generation();
                    active.route.deactivate();
                    let carried = Carried {
                        upstream: Arc::clone(&upstream),
                        generation,
                    };
                    let retiring = self.abort_downlink(global_id, carried.generation);
                    entries.insert(
                        global_id,
                        XudpEntry::Initializing(placeholder(mount, Some(carried))),
                    );
                    XudpMount::Hit {
                        mount,
                        // `Active` always has a route: it is handed out for the
                        // End + Detach handshake of the session it evicts.
                        route: Some(active.route),
                        upstream,
                        retiring,
                    }
                }
                Some(XudpEntry::Expiring(expiring)) => {
                    let mount = self.mint_mount();
                    let upstream = expiring.upstream;
                    let generation = expiring.generation;
                    let carried = Carried {
                        upstream: Arc::clone(&upstream),
                        generation,
                    };
                    let retiring = self.abort_downlink(global_id, carried.generation);
                    entries.insert(
                        global_id,
                        XudpEntry::Initializing(placeholder(mount, Some(carried))),
                    );
                    // The old relay already unwound: no route to evict.
                    XudpMount::Revive {
                        mount,
                        route: None,
                        upstream,
                        retiring,
                    }
                }
            }
        };
        if let Some((victim_id, generation)) = recycle {
            self.stop_downlink(victim_id, generation);
        }
        outcome
    }

    /// Complete a successful mount: record the upstream and the mux route,
    /// marking the entry `Active`. Only the mount that owns the entry's
    /// placeholder may complete it: [`XudpActivate::Rejected`] means the entry
    /// was removed meanwhile or its placeholder was re-claimed by a newer
    /// mount, and the caller must fail its session instead of spawning relays
    /// (a rejected mount never writes). An `Active` or `Expiring` entry holds
    /// no placeholder, so a token that already completed is rejected rather
    /// than rewriting a live registration.
    pub(crate) fn activate(
        &self,
        global_id: [u8; 8],
        mount: XudpMountToken,
        upstream: Arc<UdpOutbound>,
        route: XudpRoute,
    ) -> XudpActivate {
        let mut entries = self.entries.lock();
        let Some(entry) = entries.get_mut(&global_id) else {
            return XudpActivate::Rejected;
        };
        match entry {
            XudpEntry::Initializing(initializing) if initializing.mount == mount => {}
            // The entry is gone, or its placeholder belongs to another mount,
            // or this mount already completed.
            _ => return XudpActivate::Rejected,
        }
        *entry = XudpEntry::Active(Active { upstream, route });
        XudpActivate::Activated
    }

    /// Mount failed at dispatch: drop this mount's placeholder so later New
    /// frames start over.
    /// Only the mount that owns the placeholder may drop it — a stale token
    /// leaves the entry alone, so a mount that failed after its entry was
    /// re-placed cannot delete the replacement's placeholder. A completed
    /// mount holds no placeholder, so calling this after `activate` leaves the
    /// live entry (and its upstream) alone.
    pub(crate) fn remove(&self, global_id: [u8; 8], mount: XudpMountToken) {
        let mut entries = self.entries.lock();
        if matches!(entries.get(&global_id), Some(XudpEntry::Initializing(entry)) if entry.mount == mount)
        {
            entries.remove(&global_id);
        }
    }

    /// A failed stream writer cannot be reused, even during the expiry window.
    pub(crate) fn discard_if_owner(&self, global_id: [u8; 8], generation: u64) -> bool {
        let mut entries = self.entries.lock();
        let Some(XudpEntry::Active(active)) = entries.get(&global_id) else {
            return false;
        };
        if active.route.generation() != generation {
            return false;
        }
        active.route.deactivate();
        entries.remove(&global_id);
        drop(entries);
        self.stop_downlink(global_id, generation);
        true
    }

    /// The winding-down relay still owns the mount: detach it and put the
    /// upstream into `Expiring`. A `false` return means a newer session
    /// took over (or the entry vanished); the upstream is left alone.
    pub(crate) fn detach_if_owner(
        &self,
        global_id: [u8; 8],
        generation: u64,
        now: tokio::time::Instant,
    ) -> bool {
        let mut entries = self.entries.lock();
        match entries.remove(&global_id) {
            Some(XudpEntry::Active(active)) if active.route.generation() == generation => {
                active.route.deactivate();
                entries.insert(
                    global_id,
                    XudpEntry::Expiring(Expiring {
                        upstream: active.upstream,
                        generation,
                        expire_at: now + XUDP_EXPIRE,
                    }),
                );
                true
            }
            // Not the owner (a newer mount replaced this route, or the entry
            // is Initializing/Expiring/gone): leave it exactly as it was.
            other => {
                if let Some(entry) = other {
                    entries.insert(global_id, entry);
                }
                false
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn route(
        &self,
        session_id: u16,
        frame_tx: mpsc::Sender<FrameCmd>,
        uplink: mpsc::Sender<SessionCmd>,
    ) -> XudpRoute {
        let sessions = Arc::new(ServerShared::new());
        let registration = sessions
            .register_session(session_id, uplink.clone())
            .unwrap();
        self.registered_route(session_id, frame_tx, uplink, &sessions, registration.lease)
    }

    /// Build the route handle for a session about to mount.
    pub(crate) fn registered_route(
        &self,
        session_id: u16,
        frame_tx: mpsc::Sender<FrameCmd>,
        uplink: mpsc::Sender<SessionCmd>,
        sessions: &Arc<ServerShared>,
        lease: SessionLease,
    ) -> XudpRoute {
        XudpRoute {
            session_id,
            generation: self.next_generation(),
            frame_tx,
            sessions: Arc::downgrade(sessions),
            lease,
            uplink: uplink.downgrade(),
            last_active: std::sync::Arc::new(AtomicU64::new(now_millis())),
            active: std::sync::Arc::new(AtomicBool::new(true)),
        }
    }

    /// Inspect the current link without transferring pump ownership.
    pub(crate) fn snapshot(
        &self,
        global_id: [u8; 8],
    ) -> Option<(Arc<UdpOutbound>, Option<XudpRoute>)> {
        let entries = self.entries.lock();
        match entries.get(&global_id)? {
            // A placeholder exposes only a carried-over upstream (a re-mount
            // in flight), never a route: the evicted one was handed out.
            XudpEntry::Initializing(initializing) => initializing
                .carried
                .as_ref()
                .map(|carried| (Arc::clone(&carried.upstream), None)),
            XudpEntry::Active(active) => {
                Some((Arc::clone(&active.upstream), Some(active.route.clone())))
            }
            XudpEntry::Expiring(expiring) => Some((Arc::clone(&expiring.upstream), None)),
        }
    }

    /// Bind and start the pump under the same entry lock as route validation.
    /// A displaced mount never spawns a task or borrows its successor's link.
    pub(crate) fn replace_downlink(
        &self,
        global_id: [u8; 8],
        generation: u64,
        spawn: impl FnOnce(Arc<UdpOutbound>, XudpRoute) -> tokio::task::JoinHandle<()>,
    ) {
        let entries = self.entries.lock();
        let Some(XudpEntry::Active(active)) = entries.get(&global_id) else {
            return;
        };
        if active.route.generation() != generation {
            return;
        }
        let mut downlinks = self.downlinks.lock();
        if let Some(previous) = downlinks.get(&global_id) {
            previous.task.abort();
        }
        let task = spawn(Arc::clone(&active.upstream), active.route.clone());
        downlinks.insert(global_id, XudpDownlink { generation, task });
    }

    /// Abort and forget the downlink pump for `global_id` only if it still
    /// belongs to `generation`, called when that entry lifecycle is removed.
    pub(crate) fn stop_downlink(&self, global_id: [u8; 8], generation: u64) {
        drop(self.abort_downlink(global_id, generation));
    }

    fn abort_downlink(
        &self,
        global_id: [u8; 8],
        generation: u64,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let task = self.take_downlink(global_id, generation)?;
        task.abort();
        Some(task)
    }

    /// The reader has already stopped. Relinquish its abort handle before
    /// publishing Expiring so a revive cannot cancel the terminal reply.
    pub(crate) fn finish_downlink(
        &self,
        global_id: [u8; 8],
        generation: u64,
        now: tokio::time::Instant,
    ) -> bool {
        drop(self.take_downlink(global_id, generation));
        self.detach_if_owner(global_id, generation, now)
    }

    fn take_downlink(
        &self,
        global_id: [u8; 8],
        generation: u64,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let mut downlinks = self.downlinks.lock();
        if downlinks.get(&global_id)?.generation != generation {
            return None;
        }
        Some(downlinks.remove(&global_id)?.task)
    }

    /// Drop `Expiring` entries past their deadline, aborting their downlink
    /// pumps and thereby closing their upstream socket. Returns the number
    /// of live entries.
    pub(crate) fn sweep(&self, now: tokio::time::Instant) -> usize {
        let mut expired = Vec::new();
        let live = {
            let mut entries = self.entries.lock();
            entries.retain(|global_id, entry| {
                let generation = match entry {
                    XudpEntry::Expiring(expiring) if now >= expiring.expire_at => {
                        Some(expiring.generation)
                    }
                    _ => None,
                };
                if let Some(generation) = generation {
                    expired.push((*global_id, generation));
                }
                generation.is_none()
            });
            entries.len()
        };
        // A new mount may race this cleanup, so only stop the pump belonging
        // to the expired entry's route generation.
        for (global_id, generation) in expired {
            self.stop_downlink(global_id, generation);
        }
        live
    }

    /// Test hook: whether the registry holds no entries.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.lock().is_empty()
    }

    /// Test hook: how many downlink pumps the registry holds.
    #[cfg(test)]
    pub(crate) fn downlink_count(&self) -> usize {
        self.downlinks.lock().len()
    }

    /// Expire-sweeper cadence.
    pub(crate) const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

    /// Spawn the minute-cadence sweeper for this registry, once, on the
    /// first UDP mount. Construction must stay runtime-free (sync config
    /// tests build handlers without a runtime), while mounts only ever run
    /// inside the tunnel's frame-loop task.
    pub(crate) fn spawn_sweeper(self: &std::sync::Arc<Self>) {
        self.sweeper.get_or_init(|| {
            let weak = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Self::SWEEP_INTERVAL).await;
                    let Some(registry) = weak.upgrade() else {
                        return;
                    };
                    let live = registry.sweep(tokio::time::Instant::now());
                    if live > 0 {
                        debug!(live, "XUDP registry swept");
                    }
                }
            })
        });
    }
}

impl Drop for XudpRegistry {
    fn drop(&mut self) {
        if let Some(task) = self.sweeper.get() {
            task.abort();
        }
        for pump in self.downlinks.get_mut().values() {
            pump.task.abort();
        }
    }
}

impl Default for XudpRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Owns a mount's claim on its `Initializing` placeholder between
/// `begin_mount` and completion. Consuming `activate`/`remove` disarm the
/// guard; dropping an unfinished guard removes the placeholder, so a panic
/// or a cancelled mount can never strand an entry that refuses every later
/// New for its Global ID (the sweep only expires `Expiring` entries).
pub(crate) struct XudpMountGuard {
    registry: Arc<XudpRegistry>,
    global_id: [u8; 8],
    mount: XudpMountToken,
    armed: bool,
}

impl XudpMountGuard {
    /// Take over the claim minted by [`XudpRegistry::begin_mount`] for
    /// `global_id`: from here on, finishing the mount (or abandoning it) is
    /// the guard's job, not the caller's bookkeeping.
    pub(crate) fn claim(
        registry: Arc<XudpRegistry>,
        global_id: [u8; 8],
        mount: XudpMountToken,
    ) -> Self {
        Self {
            registry,
            global_id,
            mount,
            armed: true,
        }
    }

    /// Complete a successful mount (consuming): disarms the guard and
    /// forwards to [`XudpRegistry::activate`]. Consuming the guard keeps the
    /// two guards aligned: an activated mount has no placeholder left to
    /// destroy, so an armed drop after activation must not be possible for
    /// the same reason that a second activation is rejected by the state
    /// type.
    pub(crate) fn activate(mut self, upstream: Arc<UdpOutbound>, route: XudpRoute) -> XudpActivate {
        self.armed = false;
        self.registry
            .activate(self.global_id, self.mount, upstream, route)
    }

    /// Abandon the mount after a failed dispatch (consuming): disarms the
    /// guard and forwards to [`XudpRegistry::remove`], dropping the
    /// placeholder so later New frames start over.
    pub(crate) fn remove(mut self) {
        self.armed = false;
        self.registry.remove(self.global_id, self.mount);
    }
}

impl Drop for XudpMountGuard {
    fn drop(&mut self) {
        if self.armed {
            debug!(
                global_id = ?self.global_id,
                "XUDP mount abandoned before completing; recycling its Initializing placeholder"
            );
            self.registry.remove(self.global_id, self.mount);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use tokio::net::UdpSocket;

    /// Registry lifecycle (docs/design/udp-over-mux-xudp.md): miss →
    /// Initializing placeholder refuses
    /// concurrent mounts → Active → detach puts the upstream Expiring →
    /// revive reuses the socket → sweep drops entries at their deadline.
    #[tokio::test]
    async fn registry_entry_lifecycle_matches_core_semantics() {
        let registry = Arc::new(XudpRegistry::new());
        let gid = [3u8; 8];
        let upstream = Arc::new(UdpOutbound::FreedomUnconnected(Arc::new(
            UdpSocket::bind("127.0.0.1:0").await.unwrap().into(),
        )));

        // First mount is a miss; a concurrent one hits the placeholder.
        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        assert!(matches!(registry.begin_mount(gid), XudpMount::Initializing));

        // Activation records the upstream and the route.
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(5, frame_tx, uplink);
        let generation = route.generation();
        let outcome = registry.activate(gid, mount, Arc::clone(&upstream), route);
        assert!(matches!(outcome, XudpActivate::Activated));
        let Some((snap, snap_route)) = registry.snapshot(gid) else {
            panic!("entry missing after activate");
        };
        assert!(
            Arc::ptr_eq(&snap, &upstream),
            "the recorded upstream is kept"
        );
        assert_eq!(
            snap_route.expect("active entry has a route").generation(),
            generation
        );

        // Re-mount while Active evicts the mounted session (Hit path):
        // the previous route is handed out for the End + Detach handshake.
        let hit_mount = match registry.begin_mount(gid) {
            XudpMount::Hit {
                mount,
                route: old,
                upstream: revived,
                ..
            } => {
                assert!(Arc::ptr_eq(&revived, &upstream));
                assert_eq!(
                    old.expect("hit hands out the old route").generation(),
                    generation
                );
                mount
            }
            _other => panic!("expected Hit"),
        };

        // Back to Active with a fresh route, then client close: the owning
        // relay detaches → Expiring; a stale generation may not detach again.
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(6, frame_tx, uplink);
        let generation = route.generation();
        let outcome = registry.activate(gid, hit_mount, Arc::clone(&upstream), route);
        assert!(matches!(outcome, XudpActivate::Activated));
        let now = tokio::time::Instant::now();
        assert!(registry.detach_if_owner(gid, generation, now));
        assert!(!registry.detach_if_owner(gid, generation, now));

        // Revive during the Expiring window reuses the upstream; the old
        // relay already unwound, so no route is handed out (no End to send).
        let revive_mount = match registry.begin_mount(gid) {
            XudpMount::Revive {
                mount,
                route: old,
                upstream: revived,
                ..
            } => {
                assert!(Arc::ptr_eq(&revived, &upstream));
                assert!(old.is_none(), "a detached entry has no route to evict");
                mount
            }
            _other => panic!("expected Revive"),
        };

        // Sweep drops Expiring entries only at (and after) their deadline.
        let now = tokio::time::Instant::now();
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(7, frame_tx, uplink);
        let generation = route.generation();
        let outcome = registry.activate(gid, revive_mount, Arc::clone(&upstream), route);
        assert!(matches!(outcome, XudpActivate::Activated));
        assert!(registry.detach_if_owner(gid, generation, now));
        assert_eq!(
            registry.sweep(now + XUDP_EXPIRE - std::time::Duration::from_millis(1)),
            1,
            "entries survive one millisecond before the deadline"
        );
        assert_eq!(registry.sweep(now + XUDP_EXPIRE), 0);
        assert!(registry.snapshot(gid).is_none());
    }

    /// Bind a throwaway upstream for registry-level tests.
    async fn test_upstream() -> Arc<UdpOutbound> {
        Arc::new(UdpOutbound::FreedomUnconnected(Arc::new(
            UdpSocket::bind("127.0.0.1:0").await.unwrap().into(),
        )))
    }

    /// INTENT CONTRACT: activating against a removed entry is rejected,
    /// never silently ignored — the caller must tear its session down
    /// instead of spawning relays against a registry entry that is gone
    /// (which used to leave an uplink-only black hole).
    #[tokio::test]
    async fn activate_rejects_removed_entry() {
        let registry = XudpRegistry::new();
        let gid = [20u8; 8];
        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        registry.remove(gid, mount);

        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        let outcome = registry.activate(gid, mount, test_upstream().await, route);
        assert!(
            matches!(outcome, XudpActivate::Rejected),
            "activating a removed entry must be rejected, not silently ignored"
        );
        assert!(registry.snapshot(gid).is_none());
    }

    /// INTENT CONTRACT: snapshotting an `Initializing` placeholder
    /// (no upstream dispatched yet) returns `None` instead of panicking.
    /// A downlink pump hits exactly this when it races a re-mount.
    #[tokio::test]
    async fn snapshot_of_initializing_placeholder_is_none() {
        let registry = XudpRegistry::new();
        let gid = [21u8; 8];
        assert!(matches!(registry.begin_mount(gid), XudpMount::New { .. }));
        assert!(
            registry.snapshot(gid).is_none(),
            "an Initializing placeholder has no upstream yet"
        );
    }

    /// INTENT CONTRACT: a mount whose entry was removed and re-claimed by
    /// another mount is rejected instead of hijacking the placeholder, and
    /// the owning mount still completes normally afterwards.
    #[tokio::test]
    async fn activate_cannot_hijack_another_mounts_placeholder() {
        let registry = XudpRegistry::new();
        let gid = [22u8; 8];
        // Mount A claims the placeholder; its dispatch fails and the entry
        // is removed. While A is still dialing, mount B (another tunnel's
        // New) re-places it.
        let XudpMount::New { mount: stale } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        registry.remove(gid, stale);
        let XudpMount::New { mount: current } = registry.begin_mount(gid) else {
            panic!("re-placed mount is a miss");
        };

        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route_a = registry.route(1, frame_tx, uplink);
        let outcome = registry.activate(gid, stale, test_upstream().await, route_a);
        assert!(
            matches!(outcome, XudpActivate::Rejected),
            "a stale mount must not claim another mount's placeholder"
        );
        // The placeholder is untouched: no upstream yet, still B's mount.
        assert!(registry.snapshot(gid).is_none());
        assert!(matches!(registry.begin_mount(gid), XudpMount::Initializing));

        // The owning mount completes normally.
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route_b = registry.route(2, frame_tx, uplink);
        let outcome = registry.activate(gid, current, test_upstream().await, route_b);
        assert!(matches!(outcome, XudpActivate::Activated));
        assert!(registry.snapshot(gid).is_some());
    }

    /// INTENT CONTRACT: detach is generation-checked too. A relay that
    /// winds down from before a Hit must not clear the replacement's route
    /// or move the entry to Expiring — otherwise the new session keeps
    /// forwarding with no route in the register, and an entry can turn
    /// Expiring with no upstream behind it.
    #[tokio::test]
    async fn detach_rejects_a_taken_over_route() {
        let registry = XudpRegistry::new();
        let gid = [24u8; 8];

        // Session A mounts and owns the route.
        let XudpMount::New { mount: mount_a } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route_a = registry.route(1, frame_tx, uplink);
        let generation_a = route_a.generation();
        let outcome = registry.activate(gid, mount_a, test_upstream().await, route_a);
        assert!(matches!(outcome, XudpActivate::Activated));

        // A Hit takes the route away from A; B activates with its own.
        let XudpMount::Hit {
            mount: mount_b,
            route: evicted,
            ..
        } = registry.begin_mount(gid)
        else {
            panic!("a second mount must hit");
        };
        assert_eq!(
            evicted
                .expect("hit hands out the evicted route")
                .generation(),
            generation_a
        );
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route_b = registry.route(2, frame_tx, uplink);
        let generation_b = route_b.generation();
        let outcome = registry.activate(gid, mount_b, test_upstream().await, route_b);
        assert!(matches!(outcome, XudpActivate::Activated));

        assert!(!registry.discard_if_owner(gid, generation_a));
        let now = tokio::time::Instant::now();
        assert!(
            !registry.detach_if_owner(gid, generation_a, now),
            "a stale generation must not detach the replacement's route"
        );
        let (_, route) = registry.snapshot(gid).expect("B's entry is live");
        assert_eq!(
            route.expect("B still owns a route").generation(),
            generation_b,
            "B's route must stay registered after A detaches"
        );

        // B's own generation detaches normally into Expiring.
        assert!(registry.detach_if_owner(gid, generation_b, now));
        let (_, route) = registry.snapshot(gid).expect("Expiring keeps the upstream");
        assert!(route.is_none(), "a detached entry has no route");
    }

    /// INTENT CONTRACT: only the mount holding the placeholder may drop it.
    /// A stale mount that comes back to clean up after its own dial failed
    /// must not delete the placeholder a newer mount has re-placed.
    #[tokio::test]
    async fn remove_rejects_a_stale_mount() {
        let registry = XudpRegistry::new();
        let gid = [25u8; 8];

        let XudpMount::New { mount: stale } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        registry.remove(gid, stale);
        assert!(registry.snapshot(gid).is_none());

        let XudpMount::New { mount: current } = registry.begin_mount(gid) else {
            panic!("re-placed mount is a miss");
        };
        // The stale mount cleans up after its own failure; the placement
        // now belongs to `current` and must survive.
        registry.remove(gid, stale);
        assert!(
            matches!(registry.begin_mount(gid), XudpMount::Initializing),
            "a stale mount must not delete the replacement's placeholder"
        );

        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        let outcome = registry.activate(gid, current, test_upstream().await, route);
        assert!(matches!(outcome, XudpActivate::Activated));
        assert!(registry.snapshot(gid).is_some());
    }

    /// INTENT CONTRACT: a Hit mount whose reused upstream failed keeps its
    /// `Initializing` placeholder across the re-dial — a concurrent New is
    /// still refused while it dials, and the successful re-dial completes
    /// under the same token. The entry never
    /// vanishes mid-mount: the placeholder spans the whole mount.
    #[tokio::test]
    async fn hit_mount_survives_redispatch_with_same_token() {
        let registry = XudpRegistry::new();
        let gid = [23u8; 8];

        // First mount makes the entry Active with the (now unusable) reused
        // upstream.
        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        let reused = test_upstream().await;
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        let generation = route.generation();
        assert!(matches!(
            registry.activate(gid, mount, Arc::clone(&reused), route),
            XudpActivate::Activated
        ));

        // The re-mount Hits: the recorded upstream is handed out for the
        // delivery attempt, the old route for the eviction handshake.
        let hit_mount = match registry.begin_mount(gid) {
            XudpMount::Hit {
                mount,
                route: old,
                upstream,
                ..
            } => {
                assert!(
                    Arc::ptr_eq(&upstream, &reused),
                    "hit hands back the recorded upstream"
                );
                assert_eq!(
                    old.expect("hit hands out the old route").generation(),
                    generation
                );
                mount
            }
            _other => panic!("expected Hit"),
        };

        // While the re-dial is in flight (placeholder intact), a concurrent
        // New is still refused.
        assert!(matches!(registry.begin_mount(gid), XudpMount::Initializing));

        // The re-dial succeeds: the same token completes the mount.
        let fresh = test_upstream().await;
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let fresh_route = registry.route(2, frame_tx, uplink);
        let fresh_generation = fresh_route.generation();
        let outcome = registry.activate(gid, hit_mount, Arc::clone(&fresh), fresh_route);
        assert!(
            matches!(outcome, XudpActivate::Activated),
            "the mount that owned the placeholder must complete after its re-dial"
        );
        let Some((snap, snap_route)) = registry.snapshot(gid) else {
            panic!("entry missing after re-dial activate");
        };
        assert!(
            Arc::ptr_eq(&snap, &fresh),
            "the re-dispatched upstream is recorded"
        );
        assert_eq!(
            snap_route.expect("active entry has a route").generation(),
            fresh_generation
        );
    }

    /// CONTRACT: refusing a mount on an `Initializing` entry is a no-op on
    /// the placeholder, so the mount that owns it still completes.
    #[tokio::test]
    async fn mount_refusal_leaves_the_placeholder_owned() {
        let registry = XudpRegistry::new();
        let gid = [30u8; 8];
        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        assert!(matches!(registry.begin_mount(gid), XudpMount::Initializing));

        let upstream = test_upstream().await;
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        assert!(
            matches!(
                registry.activate(gid, mount, Arc::clone(&upstream), route),
                XudpActivate::Activated
            ),
            "a refused competitor must not steal the placeholder"
        );
        let (snap, _) = registry.snapshot(gid).expect("the owner still completes");
        assert!(Arc::ptr_eq(&snap, &upstream));
    }

    /// CHARACTERIZATION (not intent): `sweep` is scoped to `Expiring`
    /// entries. An `Active` entry whose relay died and an `Initializing`
    /// entry whose mount was abandoned carry no deadline, so any number of
    /// sweeps later they still hold their upstream. Giving either a timeout
    /// is a product decision.
    #[tokio::test]
    async fn sweep_only_expires_entries_past_their_deadline() {
        let registry = XudpRegistry::new();
        let active_gid = [31u8; 8];
        let stuck_gid = [32u8; 8];

        // `Active` with no detach: the owning relay is assumed to release it.
        let XudpMount::New { mount } = registry.begin_mount(active_gid) else {
            panic!("first mount is a miss");
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        assert!(matches!(
            registry.activate(active_gid, mount, test_upstream().await, route),
            XudpActivate::Activated
        ));

        // `Initializing` whose mount never finishes (its guard is what
        // recycles it, not the sweeper).
        assert!(matches!(
            registry.begin_mount(stuck_gid),
            XudpMount::New { .. }
        ));

        let far = tokio::time::Instant::now() + XUDP_EXPIRE * 100;
        assert_eq!(
            registry.sweep(far),
            2,
            "only Expiring entries have a deadline to sweep"
        );
        assert!(registry.snapshot(active_gid).is_some());
    }

    /// CONTRACT: a revive takes the entry out of `Expiring`, so the deadline
    /// stamped by the previous detach no longer expires it while the new
    /// session dispatches; only a later detach starts a fresh window.
    #[tokio::test]
    async fn revive_clears_the_expiry_deadline() {
        let registry = XudpRegistry::new();
        let gid = [33u8; 8];
        let upstream = test_upstream().await;

        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        let generation = route.generation();
        assert!(matches!(
            registry.activate(gid, mount, Arc::clone(&upstream), route),
            XudpActivate::Activated
        ));

        let detached_at = tokio::time::Instant::now();
        assert!(registry.detach_if_owner(gid, generation, detached_at));

        assert!(matches!(
            registry.begin_mount(gid),
            XudpMount::Revive { .. }
        ));
        assert_eq!(
            registry.sweep(detached_at + XUDP_EXPIRE),
            1,
            "a revived entry is dispatching again, not expiring"
        );
    }

    /// CONTRACT: detach is ownership-checked against the registered route, so
    /// it reports `false` and changes nothing wherever there is no route to
    /// take: a missing entry, a fresh `Initializing` placeholder, or an
    /// already-detached `Expiring` entry. Basis: the route's generation is the
    /// only ownership witness, and the sweep's deadline must not move for a
    /// non-owner.
    #[tokio::test]
    async fn detach_requires_a_live_route() {
        let registry = XudpRegistry::new();
        let gid = [34u8; 8];
        let now = tokio::time::Instant::now();

        assert!(
            !registry.detach_if_owner(gid, 0, now),
            "a missing entry has no route to detach"
        );

        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        assert!(
            !registry.detach_if_owner(gid, 0, now),
            "a fresh placeholder has no route to detach"
        );
        assert!(
            matches!(registry.begin_mount(gid), XudpMount::Initializing),
            "the placeholder is untouched by the refusals above"
        );

        registry.remove(gid, mount);
        assert!(
            !registry.detach_if_owner(gid, 0, now),
            "a removed entry has no route to detach"
        );
        assert!(registry.is_empty());
    }

    /// CONTRACT: a `Hit` placeholder still exposes the upstream it replaced, so
    /// a downlink pump that snapshots mid-mount keeps draining the old link
    /// (with no route, its datagrams are dropped) instead of exiting; the
    /// evicted route is *not* exposed any more, because `begin_mount` took it
    /// out for the End handshake and it can no longer detach the entry.
    #[tokio::test]
    async fn remount_placeholder_exposes_the_carried_upstream_without_a_route() {
        let registry = XudpRegistry::new();
        let gid = [35u8; 8];
        let upstream = test_upstream().await;

        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        let generation = route.generation();
        assert!(matches!(
            registry.activate(gid, mount, Arc::clone(&upstream), route),
            XudpActivate::Activated
        ));

        let XudpMount::Hit {
            mount,
            route: evicted,
            upstream: reused,
            ..
        } = registry.begin_mount(gid)
        else {
            panic!("an active entry must hit");
        };
        assert_eq!(
            evicted
                .expect("hit hands out the evicted route")
                .generation(),
            generation
        );
        assert!(Arc::ptr_eq(&reused, &upstream));

        let (snap, snap_route) = registry
            .snapshot(gid)
            .expect("the placeholder keeps the carried upstream");
        assert!(Arc::ptr_eq(&snap, &upstream));
        assert!(snap_route.is_none(), "the evicted route is not registered");
        assert!(
            !registry.detach_if_owner(gid, generation, tokio::time::Instant::now()),
            "the evicted route must not detach the re-placed placeholder"
        );
        assert!(matches!(registry.begin_mount(gid), XudpMount::Initializing));

        // The re-mount still completes under its own token.
        let fresh = test_upstream().await;
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(2, frame_tx, uplink);
        assert!(matches!(
            registry.activate(gid, mount, Arc::clone(&fresh), route),
            XudpActivate::Activated
        ));
        let (snap, _) = registry.snapshot(gid).expect("active after the re-mount");
        assert!(Arc::ptr_eq(&snap, &fresh));
    }

    /// The registry-side route must not keep a session's uplink channel
    /// alive: when a tunnel dies without a `ClientClosed` frame, the weak
    /// sender is the registry's only handle, so the relay sees the channel
    /// close and releases the entry instead of holding capacity until the
    /// idle deadline.
    #[tokio::test]
    async fn route_uplink_does_not_outlive_the_session() {
        let registry = XudpRegistry::new();
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, mut uplink_rx) = mpsc::channel(1);
        let route = registry.route(9, frame_tx, uplink.clone());
        assert!(route.uplink().is_some());
        drop(uplink);
        assert!(route.uplink().is_none());
        assert!(uplink_rx.recv().await.is_none());
    }

    /// CONTRACT: an `Expiring` entry keeps its upstream but hands out no
    /// route, and misses its deadline exactly once — the sweep at (and after)
    /// the deadline drops it, so a surviving deadline cannot be confused with
    /// a second expiry window.
    #[tokio::test]
    async fn expiring_entry_detaches_once_and_sweeps_once() {
        let registry = XudpRegistry::new();
        let gid = [36u8; 8];
        let upstream = test_upstream().await;

        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        let generation = route.generation();
        assert!(matches!(
            registry.activate(gid, mount, Arc::clone(&upstream), route),
            XudpActivate::Activated
        ));

        let now = tokio::time::Instant::now();
        assert!(registry.detach_if_owner(gid, generation, now));
        assert!(
            !registry.detach_if_owner(gid, generation, now + std::time::Duration::from_secs(30)),
            "an already-detached entry has no route to hand out twice"
        );
        let (snap, snap_route) = registry.snapshot(gid).expect("Expiring keeps the upstream");
        assert!(Arc::ptr_eq(&snap, &upstream));
        assert!(snap_route.is_none());
        assert_eq!(
            registry.sweep(now + XUDP_EXPIRE),
            0,
            "the deadline stamped by the owning detach still applies"
        );
        assert!(registry.is_empty());
    }

    /// A mount abandoned mid-dispatch (guard dropped unfinished) must remove
    /// the placeholder: a later New for the same Global ID starts over instead
    /// of being refused forever (the Initializing dead end).
    #[tokio::test]
    async fn dropped_mount_guard_recycles_the_initializing_placeholder() {
        let registry = Arc::new(XudpRegistry::new());
        let gid = [26u8; 8];
        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };

        // The mount never completes: the dispatch is abandoned (a panic, or
        // a future dropped before it reaches activate/remove) and the guard
        // unwinds while still armed.
        drop(XudpMountGuard::claim(Arc::clone(&registry), gid, mount));

        assert!(
            registry.is_empty(),
            "an abandoned mount must not leave its placeholder behind"
        );
        assert!(
            matches!(registry.begin_mount(gid), XudpMount::New { .. }),
            "a later New must start over, not hit the Initializing dead end"
        );
    }

    /// GUARD: the mount token belongs to the *placeholder*, and a placeholder
    /// only exists while `Initializing`. Replaying `activate` with the token of
    /// a mount that already completed (or already detached) is `Rejected`
    /// instead of rewriting a live or expiring entry's route and upstream
    /// behind the mounted session's back. Basis: `XudpMountGuard::activate`
    /// consumes the guard, so no caller can reach a second activation — the
    /// old code accepted it only because `Active`/`Expiring` kept the token.
    #[tokio::test]
    async fn activate_after_completion_is_rejected() {
        let registry = XudpRegistry::new();
        let gid = [37u8; 8];
        let first = test_upstream().await;

        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        let generation = route.generation();
        assert!(matches!(
            registry.activate(gid, mount, Arc::clone(&first), route),
            XudpActivate::Activated
        ));

        // Replaying the token on the Active entry must not replace the
        // mounted session's registration.
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let intruder_route = registry.route(2, frame_tx, uplink);
        assert!(
            matches!(
                registry.activate(gid, mount, test_upstream().await, intruder_route),
                XudpActivate::Rejected
            ),
            "a token that already activated owns no placeholder"
        );
        let (snap, snap_route) = registry.snapshot(gid).expect("the entry stays Active");
        assert!(
            Arc::ptr_eq(&snap, &first),
            "the mounted upstream is unchanged"
        );
        assert_eq!(
            snap_route.expect("the mounted route stays").generation(),
            generation
        );

        // Same after detach: an Expiring entry has no placeholder to complete.
        assert!(registry.detach_if_owner(gid, generation, tokio::time::Instant::now()));
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let intruder_route = registry.route(3, frame_tx, uplink);
        assert!(
            matches!(
                registry.activate(gid, mount, test_upstream().await, intruder_route),
                XudpActivate::Rejected
            ),
            "a detached entry stays detached"
        );
        let (_, snap_route) = registry.snapshot(gid).expect("Expiring keeps the upstream");
        assert!(
            snap_route.is_none(),
            "no route may be re-attached behind the caller"
        );
    }

    /// GUARD: `remove` is placeholder cleanup, not a deletion handle. A token
    /// that already activated must leave the live entry alone: deleting it
    /// would close the upstream (and drop the route) under the mounted
    /// session. Basis: `XudpMountGuard` disarms on `activate`, so no caller
    /// removes after completing; the old code deleted on a token match alone.
    #[tokio::test]
    async fn remove_after_activation_keeps_the_live_entry() {
        let registry = XudpRegistry::new();
        let gid = [38u8; 8];
        let upstream = test_upstream().await;

        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        let generation = route.generation();
        assert!(matches!(
            registry.activate(gid, mount, Arc::clone(&upstream), route),
            XudpActivate::Activated
        ));

        registry.remove(gid, mount);
        let (snap, snap_route) = registry
            .snapshot(gid)
            .expect("a completed mount is not a placeholder to remove");
        assert!(Arc::ptr_eq(&snap, &upstream));
        assert_eq!(
            snap_route.expect("the mounted route stays").generation(),
            generation
        );
        assert!(registry.detach_if_owner(gid, generation, tokio::time::Instant::now()));
        assert_eq!(registry.sweep(tokio::time::Instant::now() + XUDP_EXPIRE), 0);
    }

    /// Signals when the guarded task goes away, whether it completed or was
    /// aborted: an aborted task's future is dropped, which drops this guard.
    struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            if let Some(signal) = self.0.take() {
                let _ = signal.send(());
            }
        }
    }

    /// The guard signals even if the pump is aborted before its first poll.
    fn park_with_drop_signal() -> (
        tokio::sync::oneshot::Receiver<()>,
        impl FnOnce(Arc<UdpOutbound>, XudpRoute) -> tokio::task::JoinHandle<()>,
    ) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let guard = DropSignal(Some(tx));
        (rx, move |_, _| {
            tokio::spawn(async move {
                let _guard = guard;
                std::future::pending::<()>().await;
            })
        })
    }

    fn activate_test_route(registry: &XudpRegistry, gid: [u8; 8], session_id: u16) -> u64 {
        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(session_id, frame_tx, uplink);
        let generation = route.generation();
        assert!(matches!(
            registry.activate(gid, mount, Arc::new(UdpOutbound::Blackhole), route),
            XudpActivate::Activated
        ));
        generation
    }

    fn remount_test_route(registry: &XudpRegistry, gid: [u8; 8], session_id: u16) -> u64 {
        let XudpMount::Hit {
            mount, upstream, ..
        } = registry.begin_mount(gid)
        else {
            panic!("an Active entry is a hit");
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(session_id, frame_tx, uplink);
        let generation = route.generation();
        assert!(matches!(
            registry.activate(gid, mount, upstream, route),
            XudpActivate::Activated
        ));
        generation
    }

    /// Wait for an abort to take effect: `JoinHandle::abort` only requests
    /// cancellation, so the dropped future signals asynchronously.
    async fn assert_signalled(signal: tokio::sync::oneshot::Receiver<()>, what: &str) {
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), signal)
                .await
                .is_ok(),
            "{what}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn last_owner_stops_sweeper_and_parked_pump_without_waiting_for_expiry() {
        let registry = Arc::new(XudpRegistry::new());
        registry.spawn_sweeper();
        let sweeper = registry.sweeper.get().unwrap().abort_handle();
        let gid = [1; 8];
        let generation = activate_test_route(&registry, gid, 1);
        let (signal, pump) = park_with_drop_signal();
        registry.replace_downlink(gid, generation, pump);
        let now = tokio::time::Instant::now();
        assert!(registry.detach_if_owner(gid, generation, now));
        let weak = Arc::downgrade(&registry);
        drop(registry);
        assert!(weak.upgrade().is_none());
        assert_signalled(signal, "registry drop must abort the pump").await;
        tokio::task::yield_now().await;
        assert!(sweeper.is_finished());
        assert_eq!(tokio::time::Instant::now(), now);
    }

    /// CONTRACT: stopping a downlink pump aborts it. A pump parked in
    /// `recv_from` — forever for a blackhole upstream — never notices that its
    /// entry is gone, so the registry cancels it; otherwise the upstream
    /// handle (and with it the socket) outlives the entry.
    #[tokio::test]
    async fn stop_downlink_aborts_the_pump() {
        let registry = XudpRegistry::new();
        let gid = [41u8; 8];
        let generation = activate_test_route(&registry, gid, 1);
        let (stopped, pump) = park_with_drop_signal();
        registry.replace_downlink(gid, generation, pump);
        assert_eq!(registry.downlink_count(), 1);

        registry.stop_downlink(gid, generation);
        assert_eq!(registry.downlink_count(), 0);
        assert_signalled(stopped, "the parked pump was not cancelled").await;

        // Idempotent: the handle is forgotten, a second stop has nothing left.
        registry.stop_downlink(gid, generation);
        assert_eq!(registry.downlink_count(), 0);
    }

    /// Remounting retires the previous reader before installing its successor.
    #[tokio::test]
    async fn replace_downlink_aborts_the_previous_pump() {
        let registry = XudpRegistry::new();
        let gid = [42u8; 8];
        let old_generation = activate_test_route(&registry, gid, 1);
        let (evicted, pump) = park_with_drop_signal();
        registry.replace_downlink(gid, old_generation, pump);

        let new_generation = remount_test_route(&registry, gid, 2);
        let (mut kept, pump) = park_with_drop_signal();
        registry.replace_downlink(gid, new_generation, pump);
        assert_eq!(registry.downlink_count(), 1, "one pump per Global ID");
        assert_signalled(evicted, "the evicted session's pump must be aborted").await;
        assert!(
            kept.try_recv().is_err(),
            "the replacing pump must keep running"
        );

        registry.stop_downlink(gid, new_generation);
        assert_signalled(kept, "the current pump must be stoppable").await;
        assert_eq!(registry.downlink_count(), 0);
    }

    #[tokio::test]
    async fn stale_cleanup_cannot_abort_a_replacement_pump() {
        let registry = XudpRegistry::new();
        let gid = [45u8; 8];
        let old_generation = activate_test_route(&registry, gid, 1);
        let (old_stopped, old_pump) = park_with_drop_signal();
        registry.replace_downlink(gid, old_generation, old_pump);

        let new_generation = remount_test_route(&registry, gid, 2);
        let (mut new_stopped, new_pump) = park_with_drop_signal();
        registry.replace_downlink(gid, new_generation, new_pump);

        // Models an expiry/removal cleanup delayed until after a same-ID
        // remount installed its own pump.
        registry.stop_downlink(gid, old_generation);
        assert_eq!(registry.downlink_count(), 1);
        assert_signalled(old_stopped, "the replaced pump must be aborted").await;
        assert!(
            new_stopped.try_recv().is_err(),
            "the new pump must keep running"
        );

        registry.stop_downlink(gid, new_generation);
        assert_signalled(new_stopped, "the current pump must remain stoppable").await;
        assert_eq!(registry.downlink_count(), 0);
    }

    #[tokio::test]
    async fn cancelled_third_mount_cannot_strand_the_first_reader() {
        let registry = Arc::new(XudpRegistry::new());
        let gid = [48; 8];
        let first = activate_test_route(&registry, gid, 1);
        let (mut stopped, spawn) = park_with_drop_signal();
        registry.replace_downlink(gid, first, spawn);
        let XudpMount::Hit {
            mount,
            upstream,
            retiring: Some(reader),
            ..
        } = registry.begin_mount(gid)
        else {
            panic!("the second mount must take the first reader")
        };
        let second = XudpMountGuard::claim(registry.clone(), gid, mount);
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), reader)
            .await
            .expect("the parked reader must not wait for upstream traffic");
        assert!(result.unwrap_err().is_cancelled());
        stopped.try_recv().unwrap();
        let (frames, _) = mpsc::channel(1);
        let (uplink, _) = mpsc::channel(1);
        let route = registry.route(2, frames, uplink);
        let generation = route.generation();
        assert_eq!(second.activate(upstream, route), XudpActivate::Activated);
        let XudpMount::Hit {
            mount,
            retiring: None,
            ..
        } = registry.begin_mount(gid)
        else {
            panic!("the second mount has not installed a reader")
        };
        drop(XudpMountGuard::claim(registry.clone(), gid, mount));
        registry.replace_downlink(gid, generation, |_, _| panic!("late second reader"));
        assert!(registry.is_empty());
        assert_eq!(registry.downlink_count(), 0);
    }

    #[tokio::test]
    async fn detached_generation_cannot_start_a_new_pump() {
        let registry = XudpRegistry::new();
        let gid = [47; 8];
        let generation = activate_test_route(&registry, gid, 1);
        let (mut stopped, spawn) = park_with_drop_signal();
        registry.replace_downlink(gid, generation, spawn);
        let now = tokio::time::Instant::now();
        assert!(registry.detach_if_owner(gid, generation, now));
        registry.replace_downlink(gid, generation, |_, _| panic!("detached pump started"));
        assert_eq!(registry.downlink_count(), 1);
        assert!(stopped.try_recv().is_err());
        assert_eq!(registry.sweep(now + XUDP_EXPIRE), 0);
        assert_signalled(stopped, "the original drain must stop at expiry").await;
    }

    #[tokio::test]
    async fn displaced_route_cannot_register_its_pump_late() {
        let registry = XudpRegistry::new();
        let gid = [46u8; 8];
        let old_generation = activate_test_route(&registry, gid, 1);
        let new_generation = remount_test_route(&registry, gid, 2);

        registry.replace_downlink(gid, old_generation, |_, _| panic!("stale pump started"));
        assert_eq!(registry.downlink_count(), 0);

        let (upstream, _) = registry.snapshot(gid).unwrap();
        let (mut current_stopped, current_pump) = park_with_drop_signal();
        registry.replace_downlink(gid, new_generation, |udp, route| {
            assert!(Arc::ptr_eq(&upstream, &udp));
            assert_eq!(route.generation(), new_generation);
            assert_eq!(route.session_id, 2);
            current_pump(udp, route)
        });
        registry.replace_downlink(gid, old_generation, |_, _| {
            panic!("stale pump replaced the owner")
        });
        assert_eq!(registry.downlink_count(), 1);
        assert!(current_stopped.try_recv().is_err());
        registry.stop_downlink(gid, new_generation);
        assert_signalled(current_stopped, "the current pump must be stoppable").await;
    }

    /// CONTRACT: sweeping an expired entry stops its downlink pump. Dropping
    /// the entry alone releases nothing: the pump holds its own handle to the
    /// upstream until it is aborted.
    #[tokio::test]
    async fn sweep_stops_the_expired_entrys_downlink() {
        let registry = XudpRegistry::new();
        let gid = [43u8; 8];
        let upstream = test_upstream().await;
        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        let generation = route.generation();
        assert!(matches!(
            registry.activate(gid, mount, Arc::clone(&upstream), route),
            XudpActivate::Activated
        ));
        let (stopped, pump) = park_with_drop_signal();
        registry.replace_downlink(gid, generation, pump);

        let now = tokio::time::Instant::now();
        assert!(registry.detach_if_owner(gid, generation, now));
        assert_eq!(
            registry.sweep(now + XUDP_EXPIRE - std::time::Duration::from_millis(1)),
            1,
            "a live Expiring entry keeps its pump"
        );
        assert_eq!(registry.downlink_count(), 1);

        assert_eq!(registry.sweep(now + XUDP_EXPIRE), 0);
        assert_eq!(registry.downlink_count(), 0);
        assert_signalled(stopped, "the swept entry's pump must be aborted").await;
    }

    /// CONTRACT: a re-dial that fails removes the mount's placeholder and
    /// stops the evicted session's pump with it — the entry is gone, so the
    /// carried upstream has no reader left to serve.
    #[tokio::test]
    async fn failed_remount_stops_the_evicted_downlink() {
        let registry = XudpRegistry::new();
        let gid = [44u8; 8];
        let upstream = test_upstream().await;
        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("first mount is a miss");
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        let generation = route.generation();
        assert!(matches!(
            registry.activate(gid, mount, Arc::clone(&upstream), route),
            XudpActivate::Activated
        ));
        let (stopped, pump) = park_with_drop_signal();
        registry.replace_downlink(gid, generation, pump);

        let XudpMount::Hit { mount, .. } = registry.begin_mount(gid) else {
            panic!("an Active entry is a hit");
        };
        // The Hit mount's re-dial fails: its placeholder is dropped, and the
        // entry it replaced no longer exists to be drained.
        registry.remove(gid, mount);
        assert!(registry.snapshot(gid).is_none());
        assert_eq!(registry.downlink_count(), 0);
        assert_signalled(stopped, "the evicted pump must be aborted").await;
    }

    /// Add one `Active` entry with a fresh route; drops the route's receivers
    /// on purpose because an active entry never sends until it is evicted.
    fn add_active(registry: &XudpRegistry, gid: [u8; 8], upstream: &Arc<UdpOutbound>) {
        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("entry {:?} must be a fresh mount", gid);
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        assert!(matches!(
            registry.activate(gid, mount, Arc::clone(upstream), route),
            XudpActivate::Activated
        ));
    }

    /// At the entry limit only `Expiring` entries may be recycled; a registry
    /// full of live entries refuses the new association instead of evicting
    /// an active session.
    #[tokio::test]
    async fn new_mounts_are_refused_at_the_entry_limit() {
        let registry = Arc::new(XudpRegistry::new());
        let upstream = Arc::new(UdpOutbound::FreedomUnconnected(Arc::new(
            UdpSocket::bind("127.0.0.1:0").await.unwrap().into(),
        )));
        for i in 0..XUDP_ENTRY_LIMIT {
            add_active(&registry, (i as u64).to_be_bytes(), &upstream);
        }
        assert!(matches!(
            registry.begin_mount([0xFE; 8]),
            XudpMount::Rejected
        ));
    }

    /// One `Expiring` entry at the limit is recycled for a new Global ID and
    /// its pump is aborted, so the socket does not outlive the entry.
    #[tokio::test]
    async fn eviction_at_the_entry_limit_recycles_only_an_expiring_entry() {
        let registry = Arc::new(XudpRegistry::new());
        let upstream = Arc::new(UdpOutbound::FreedomUnconnected(Arc::new(
            UdpSocket::bind("127.0.0.1:0").await.unwrap().into(),
        )));
        for i in 0..(XUDP_ENTRY_LIMIT - 1) {
            add_active(&registry, (i as u64).to_be_bytes(), &upstream);
        }

        let gid = (XUDP_ENTRY_LIMIT as u64).to_be_bytes();
        let XudpMount::New { mount } = registry.begin_mount(gid) else {
            panic!("the last slot must be a fresh mount");
        };
        let (frame_tx, _frame_rx) = mpsc::channel(1);
        let (uplink, _uplink_rx) = mpsc::channel(1);
        let route = registry.route(1, frame_tx, uplink);
        let generation = route.generation();
        assert!(matches!(
            registry.activate(gid, mount, Arc::clone(&upstream), route),
            XudpActivate::Activated
        ));
        let (stopped, pump) = park_with_drop_signal();
        registry.replace_downlink(gid, generation, pump);
        assert!(registry.detach_if_owner(gid, generation, tokio::time::Instant::now()));

        let fresh = [0xFE; 8];
        assert!(matches!(registry.begin_mount(fresh), XudpMount::New { .. }));
        assert!(registry.snapshot(gid).is_none());
        assert_eq!(registry.downlink_count(), 0);
        assert_signalled(stopped, "the recycled entry's pump must be aborted").await;
        assert!(
            registry.snapshot(0u64.to_be_bytes()).is_some(),
            "a live entry must not be evicted"
        );
    }

    fn assert_registry_invariants(
        registry: &XudpRegistry,
        outstanding: &[([u8; 8], XudpMountToken)],
        generations: &[([u8; 8], u64)],
    ) {
        let entries = registry.entries.lock();
        assert!(entries.len() <= XUDP_ENTRY_LIMIT);
        for (gid, entry) in entries.iter() {
            match entry {
                XudpEntry::Initializing(initializing) => {
                    assert!(
                        outstanding
                            .iter()
                            .any(|(g, token)| g == gid && *token == initializing.mount),
                        "an Initializing placeholder must belong to an in-flight mount"
                    );
                    if let Some(carried) = &initializing.carried {
                        assert!(
                            generations
                                .iter()
                                .any(|(g, seen)| g == gid && *seen == carried.generation),
                            "a carried generation must name a route minted for this ID"
                        );
                    }
                }
                XudpEntry::Active(active) => {
                    assert!(
                        generations
                            .iter()
                            .any(|(g, seen)| g == gid && *seen == active.route.generation()),
                        "an Active route must be the one minted for this ID"
                    );
                }
                XudpEntry::Expiring(expiring) => {
                    assert!(
                        generations
                            .iter()
                            .any(|(g, seen)| g == gid && *seen == expiring.generation),
                        "an Expiring entry must name a route minted for this ID"
                    );
                }
            }
        }

        let mut live: Vec<u64> = entries
            .values()
            .filter_map(|entry| match entry {
                XudpEntry::Initializing(initializing) => initializing
                    .carried
                    .as_ref()
                    .map(|carried| carried.generation),
                XudpEntry::Active(active) => Some(active.route.generation()),
                XudpEntry::Expiring(expiring) => Some(expiring.generation),
            })
            .collect();
        let registered = live.len();
        live.sort_unstable();
        live.dedup();
        assert_eq!(
            live.len(),
            registered,
            "one route generation can be registered at most once"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn registry_invariants_hold_across_arbitrary_mount_orders(
            ops in prop::collection::vec((0u8..6, 0u8..3, 0u8..8), 0..64),
        ) {
            let registry = XudpRegistry::new();
            let gids: [[u8; 8]; 3] = [[1; 8], [2; 8], [3; 8]];
            let mut outstanding: Vec<([u8; 8], XudpMountToken)> = Vec::new();
            let mut generations: Vec<([u8; 8], u64)> = Vec::new();
            let mut now = tokio::time::Instant::now();

            for (kind, gid_index, pick) in ops {
                let gid = gids[gid_index as usize];
                match kind {
                    0 => {
                        let token = match registry.begin_mount(gid) {
                            XudpMount::New { mount }
                            | XudpMount::Hit { mount, .. }
                            | XudpMount::Revive { mount, .. } => Some(mount),
                            XudpMount::Initializing | XudpMount::Rejected => None,
                        };
                        if let Some(token) = token {
                            prop_assert!(
                                !outstanding.iter().any(|(_, seen)| *seen == token),
                                "every mount token is minted once"
                            );
                            outstanding.push((gid, token));
                        }
                    }
                    1 => {
                        if let Some(index) = outstanding.iter().position(|(g, _)| *g == gid) {
                            let (_, mount) = outstanding.swap_remove(index);
                            let (frame_tx, _frame_rx) = mpsc::channel(1);
                            let (uplink, _uplink_rx) = mpsc::channel(1);
                            let route = registry.route(1, frame_tx, uplink);
                            let generation = route.generation();
                            prop_assert!(
                                !generations.iter().any(|(_, seen)| *seen == generation),
                                "every route generation is minted once"
                            );
                            generations.push((gid, generation));
                            let _ = registry.activate(
                                gid,
                                mount,
                                Arc::new(UdpOutbound::Blackhole),
                                route,
                            );
                        }
                    }
                    2 => {
                        if let Some(index) = outstanding.iter().position(|(g, _)| *g == gid) {
                            let (_, mount) = outstanding.swap_remove(index);
                            registry.remove(gid, mount);
                        }
                    }
                    3 => {
                        let owned: Vec<u64> = generations
                            .iter()
                            .filter(|(g, _)| *g == gid)
                            .map(|(_, generation)| *generation)
                            .collect();
                        if !owned.is_empty() {
                            registry.detach_if_owner(gid, owned[pick as usize % owned.len()], now);
                        }
                    }
                    4 => {
                        now += XUDP_EXPIRE;
                        registry.sweep(now);
                    }
                    _ => {
                        let other = gids[(gid_index as usize + 1) % gids.len()];
                        let stolen = generations
                            .iter()
                            .filter(|(g, _)| *g == other)
                            .map(|(_, generation)| *generation)
                            .next();
                        if let Some(generation) = stolen {
                            registry.detach_if_owner(gid, generation, now);
                        }
                    }
                }
                assert_registry_invariants(&registry, &outstanding, &generations);
            }
        }
    }
}
