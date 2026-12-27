//! Types and mechanisms shared between the mux tunnel sides: the demux path
//! (`mux_inbound`) and its UDP session relays (`mux_udp`) share the command
//! channels the XUDP registry's routes also address, the per-tunnel session
//! table and the bundled tunnel context; the client tunnel (`mux_outbound`)
//! shares the frame-encoding helpers, the batched writer mechanics and the
//! idle-tunnel teardown monitor.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::sync::mpsc;
use tracing::{info, warn};
use xray_vless::mux::{Frame, FrameMetadata, MAX_STREAM_CHUNK_LEN, TargetNetwork};

use crate::dispatcher::Dispatcher;
use crate::handler::xudp_registry::XudpRegistry;

/// Per-session queue depth; at 32 KiB chunks this buffers ≈1 MiB before
/// backpressure reaches the frame loop (server: client→upstream; client:
/// tunnel→application).
pub(crate) const SESSION_QUEUE_CHUNKS: usize = 32;

/// How many queued commands the tunnel writer drains into a single socket
/// write; one syscall per batch keeps the shared tunnel viable under many
/// concurrent sessions. Both mux sides use this value.
pub(crate) const WRITER_BATCH: usize = 16;

/// Command from the frame loop to a session relay. `pub(crate)`: the XUDP
/// registry's route handles address these channels.
pub(crate) enum SessionCmd {
    /// Payload for the session's upstream (from Keep/New frames). `target`
    /// is the per-packet destination of a Keep frame (UDP-over-mux only);
    /// fixed-destination relays ignore it (docs/design/udp-over-mux-xudp.md).
    Data {
        chunk: Bytes,
        target: Option<crate::outbound::Destination>,
    },
    /// The client sent End for this session: full close of both directions
    /// (input interrupted, output closed).
    ClientClosed,
    /// The session lost its ID to a replacement and must exit without
    /// replying End and without touching its upstream. Sent by the XUDP
    /// registry's remount path (a newer session mounted the same Global ID,
    /// docs/design/udp-over-mux-xudp.md) and by duplicate-New replacement:
    /// the ID's uniqueness is the client's obligation (docs/01a §8.3), so
    /// the server hands the ID over silently — an End would be ambiguous
    /// with the replacement that now owns it.
    Detached,
}

/// Command from a session relay to the tunnel writer task. `pub(crate)`:
/// the XUDP registry's route handles address these channels.
pub(crate) enum FrameCmd {
    /// Upstream data for a session; always emitted as Keep frames. `target`
    /// attaches the per-packet source for full-cone return routing
    /// (UDP-over-mux only).
    Keep {
        id: u16,
        chunk: Bytes,
        target: Option<crate::outbound::Destination>,
    },
    /// End frame; `error` sets the ERROR option (upstream read failure).
    End { id: u16, error: bool },
    /// Stop writing and release the tunnel.
    Shutdown,
}

/// The fate of one mux tunnel, shared by both mux sides.
///
/// The variants are ordered — `Alive < Dead < Severed` — and
/// [`FateLatch::advance`] only ever raises the latch, so every transition
/// is idempotent and no path can bring a torn-down tunnel back to life.
/// That ordering is the whole invariant: a [`ServerShared::kill`] racing a
/// [`ServerShared::sever`] cannot mask the dispatch-failure verdict.
///
/// The client (`mux_outbound`) uses only [`Self::Alive`] and [`Self::Dead`];
/// [`Self::Severed`] belongs to the server's dispatch-failure verdict
/// (a session dispatch failure breaks the whole tunnel).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum TunnelFate {
    /// The tunnel is running.
    Alive = 0,
    /// The tunnel entered teardown; every session on it is closed.
    Dead = 1,
    /// A session relay failed to dispatch its upstream, so the frame loop
    /// must end the tunnel with an error. Implies [`Self::Dead`].
    Severed = 2,
}

impl TunnelFate {
    /// Decode a stored value.
    ///
    /// Only [`FateLatch::advance`] writes the latch, so an out-of-range value
    /// cannot occur; it still decodes to the most terminal fate
    /// ([`Self::Severed`]), the only reading that cannot skip the frame loop's
    /// `Err` verdict.
    fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Alive,
            1 => Self::Dead,
            _ => Self::Severed,
        }
    }
}

/// Atomic holder for [`TunnelFate`]; the only write path is
/// [`Self::advance`], so the latch is monotonic by construction.
#[derive(Debug)]
pub(crate) struct FateLatch(AtomicU8);

impl FateLatch {
    /// A latch starting at [`TunnelFate::Alive`].
    pub(crate) fn new() -> Self {
        Self(AtomicU8::new(TunnelFate::Alive as u8))
    }

    /// The latch's current fate.
    pub(crate) fn get(&self) -> TunnelFate {
        TunnelFate::from_raw(self.0.load(Ordering::SeqCst))
    }

    /// Advance the latch to `to` unless it is already further along.
    /// Idempotent, and unable to regress: the only way the fate is written.
    pub(crate) fn advance(&self, to: TunnelFate) {
        self.0.fetch_max(to as u8, Ordering::SeqCst);
    }

    /// Whether the tunnel has entered teardown (dead or severed).
    pub(crate) fn is_dead(&self) -> bool {
        self.get() != TunnelFate::Alive
    }
}

/// State shared between the frame loop, the writer task and every session
/// relay on the tunnel. `pub(crate)`: the UDP relays in [`super::mux_udp`]
/// own their lifecycle through these methods as well.
///
/// # Tunnel fate
///
/// The fate is a one-way [`FateLatch`]: `Alive -> Dead` on [`Self::kill`],
/// `Alive -> Severed` or `Dead -> Severed` on [`Self::sever`], never back.
/// [`Self::kill`] is entered when the client disconnects, the frame loop
/// fails or the writer task exits; [`Self::sever`] when a session relay
/// fails to dispatch its upstream. The frame loop's verdict reads only
/// [`Self::is_severed`] (severed → `Err`, otherwise `Ok`); the idle monitor
/// exits on [`Self::is_dead`]. Normal teardown order: sever → frame loop
/// `Err` → cleanup [`Self::kill`]; without a sever, the client disconnect
/// ends the frame loop with `Ok` before the cleanup [`Self::kill`].
///
/// [`Self::sever_notify`] wakes the frame loop whenever the fate advances.
///
/// # Session registration (server side)
///
/// A relay holds a [`SessionOwner`] token that the table compares against
/// the current entry:
///
/// ```text
/// Unregistered --register_session(id) (alive)--> Owned
/// Owned        --register_session(id) (alive)--> Replaced (old relay)
/// Owned        --take_session(id) (client End)-> Unregistered
/// Owned        --remove_if_owner(id)-----------> Unregistered
/// Replaced     --(no transition; the relay exits without frames)
/// any          --kill()------------------------> Unregistered
/// any          --register_session(id) (dead)---> Unregistered (refused)
/// ```
///
/// Only [`SessionOwnership::Replaced`] forbids addressing the ID. A relay
/// that finds [`SessionOwnership::Unregistered`] still owns its one-shot
/// terminal reply (the frame loop removes the row before delivering
/// `ClientClosed`, and a relay removes its own row after replying), while
/// ongoing downlink data requires [`SessionOwnership::Owned`].
///
/// # Session lifetime (server side)
///
/// Session fate is the registration state above: `Owned` while the relay
/// feeds its upstream, `Unregistered` once the session is over (the relay
/// may still owe one End), `Replaced` when the client reused the ID. The
/// table row is the only holder of the relay's command sender, so clearing
/// it (tunnel death) is what closes every relay's channel.
pub(crate) struct ServerShared {
    /// Session relays by client-allocated ID (increasing from 1; duplicates
    /// replace the entry and detach the replaced relay).
    sessions: Mutex<HashMap<u16, SessionSlot>>,
    /// Total sessions ever allocated (idle-check baseline).
    allocated: AtomicUsize,
    /// Source of the per-registration owner tokens that identify relays
    /// across table replacement (see [`SessionOwner`]).
    next_owner: AtomicU64,
    /// The tunnel's fate (see [`TunnelFate`]); advanced by [`Self::kill`] and
    /// [`Self::sever`], never lowered.
    fate: FateLatch,
    /// Wakes the frame loop when it is parked on the client socket
    /// (notified by both [`Self::kill`] and [`Self::sever`]).
    sever_notify: Notify,
}

/// Identifies one session registration across table replacement: minted by
/// [`ServerShared::register_session`] and held by the relay instead of a
/// command sender, so the table is the sole holder of live senders — a
/// relay that kept its own sender could never observe the channel closing
/// when the tunnel dies (`kill()`), and could not be told to exit when a
/// replacement claims its ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionOwner(u64);

impl SessionOwner {
    /// Witness value meaning "no registration owns this ID".
    const NONE: u64 = u64::MAX;
}

struct SessionSlot {
    tx: mpsc::Sender<SessionCmd>,
    owner: SessionOwner,
    /// Atomic mirror of `owner`, kept in sync under the table lock.
    ///
    /// Ownership gates arrive once per downlink frame or datagram, which is
    /// far more often than sessions change hands: reading the table mutex on
    /// that path serialized every relay against the frame loop. The mirror
    /// answers the common `Owned` case without the lock; a replacement or
    /// detach — both of which hold the table lock — flip it first, so a relay
    /// that observed `Owned` was still the owner when it read.
    witness: Arc<AtomicU64>,
}

impl SessionSlot {
    /// Mint a slot together with its ownership witness.
    fn new(tx: mpsc::Sender<SessionCmd>, owner: SessionOwner) -> (Self, Arc<AtomicU64>) {
        let witness = Arc::new(AtomicU64::new(owner.0));
        (
            Self {
                tx,
                owner,
                witness: Arc::clone(&witness),
            },
            witness,
        )
    }
}

/// The result of registering a session: this registration's owner token and
/// the sender of a relay the registration replaced (duplicate New), which
/// the caller must detach.
pub(crate) struct SessionRegistration {
    pub(crate) lease: SessionLease,
    pub(crate) replaced: Option<mpsc::Sender<SessionCmd>>,
}

/// One relay's claim on a session ID: the owner token plus the atomic
/// witness of whether that token still owns the ID.
///
/// The relay holds this instead of a command sender, so the table remains
/// the sole holder of live senders: clearing the entry is what closes every
/// relay's channel on teardown, and a replacement can be told to exit by
/// retiring the witness.
#[derive(Clone)]
pub(crate) struct SessionLease {
    owner: SessionOwner,
    witness: Arc<AtomicU64>,
}

impl SessionLease {
    pub(crate) fn registered(&self) -> bool {
        self.witness.load(Ordering::Acquire) == self.owner.0
    }
}

/// How a relay's registration token relates to the ID's current table entry
/// (see the registration notes on [`ServerShared`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionOwnership {
    /// No entry: the session is over. The relay still owns its one-shot
    /// terminal reply, but must not feed downlink data.
    Unregistered,
    /// The entry belongs to this registration: the relay is live.
    Owned,
    /// A newer registration claimed the ID (duplicate New or End+New ID
    /// reuse). The relay must exit without addressing the ID.
    Replaced,
}

impl ServerShared {
    /// Build the empty shared state for a new tunnel.
    pub(crate) fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            allocated: AtomicUsize::new(0),
            next_owner: AtomicU64::new(0),
            fate: FateLatch::new(),
            sever_notify: Notify::new(),
        }
    }

    /// Where this registration stands relative to the ID's current entry
    /// (see the registration notes on [`ServerShared`]).
    pub(crate) fn ownership(&self, id: u16, lease: &SessionLease) -> SessionOwnership {
        if lease.registered() {
            return SessionOwnership::Owned;
        }
        if self.sessions.lock().contains_key(&id) {
            SessionOwnership::Replaced
        } else {
            SessionOwnership::Unregistered
        }
    }

    /// Whether the relay may still send this session's one-shot terminal
    /// reply: [`SessionOwnership::Replaced`] says no, everything else says
    /// yes. An unregistered ID is still the relay's to end: the frame loop
    /// removes the entry before delivering `ClientClosed`.
    pub(crate) fn is_session_owner(&self, id: u16, lease: &SessionLease) -> bool {
        self.ownership(id, lease) != SessionOwnership::Replaced
    }

    /// Whether `owner` is the *currently registered* relay for `id`: the
    /// entry must be present and belong to this registration. Strict —
    /// unlike [`Self::is_session_owner`] an absent entry is not ours —
    /// because it gates ongoing data flow (downlink Keep frames), not a
    /// one-shot teardown reply: a relay that lost its ID to a replacement
    /// must not keep feeding the ID, and a closed session has nothing left
    /// to feed.
    ///
    /// Reads the slot's witness first, so the per-frame downlink gate costs
    /// one atomic load rather than the table lock.
    pub(crate) fn is_registered_owner(&self, id: u16, lease: &SessionLease) -> bool {
        self.ownership(id, lease) == SessionOwnership::Owned
    }

    /// Remove the session entry unless the ID was re-registered in the
    /// meantime (see [`Self::ownership`]).
    pub(crate) fn remove_if_owner(&self, id: u16, lease: &SessionLease) {
        let mut sessions = self.sessions.lock();
        if sessions
            .get(&id)
            .is_none_or(|slot| slot.owner == lease.owner)
        {
            let _ = sessions.remove(&id);
            lease.witness.store(SessionOwner::NONE, Ordering::Release);
        }
    }

    /// Enter teardown (`Alive -> Dead`, or `Dead -> Dead`): unwind every
    /// session relay — clearing the table drops the only live command
    /// senders, so each relay's `rx.recv()` yields `None` and it shuts its
    /// upstream down and exits — and wake the frame loop. Idempotent; a
    /// severed fate stays severed.
    pub(crate) fn kill(&self) {
        self.fate.advance(TunnelFate::Dead);
        for (_, slot) in self.sessions.lock().drain() {
            slot.witness.store(SessionOwner::NONE, Ordering::Release);
        }
        // Wake the frame loop if it is parked on the client socket.
        self.sever_notify.notify_one();
    }

    /// Register a new session relay, mint its owner token, bump the
    /// allocation baseline and return the sender of a relay this
    /// registration replaced (duplicate New): the caller must send it
    /// [`SessionCmd::Detached`] so the replaced relay stops using the ID.
    ///
    /// Returns `None` once the tunnel is dead. The fate check and the table
    /// insert share the sessions lock with [`Self::kill`]'s clear, so a
    /// writer-failure kill racing a New frame cannot leave a live entry
    /// behind after teardown (the counterexample is
    /// `tla/m5/MuxSessionTableBroken.cfg`).
    pub(crate) fn register_session(
        &self,
        id: u16,
        tx: mpsc::Sender<SessionCmd>,
    ) -> Option<SessionRegistration> {
        let mut sessions = self.sessions.lock();
        if self.fate.is_dead() {
            return None;
        }
        let owner = SessionOwner(self.next_owner.fetch_add(1, Ordering::Relaxed));
        let (slot, witness) = SessionSlot::new(tx, owner);
        let replaced = sessions.insert(id, slot);
        // Retire the replaced slot's witness before its relay can observe
        // the replacement, so the old relay stops feeding downlink first.
        let replaced = replaced.map(|slot| {
            slot.witness.store(SessionOwner::NONE, Ordering::Release);
            slot.tx
        });
        drop(sessions);
        self.allocated.fetch_add(1, Ordering::SeqCst);
        Some(SessionRegistration {
            lease: SessionLease { owner, witness },
            replaced,
        })
    }

    /// Drop the session entry unconditionally: used when a mount is refused
    /// before any relay task exists, or when a relay's command channel just
    /// failed and the relay is gone.
    pub(crate) fn unregister_session(&self, id: u16) {
        let _ = self.take_session(id);
    }

    /// Resolve the current relay's command sender for `id` (Keep dispatch).
    pub(crate) fn session_tx(&self, id: u16) -> Option<mpsc::Sender<SessionCmd>> {
        self.sessions.lock().get(&id).map(|slot| slot.tx.clone())
    }

    /// Remove and return the relay sender for `id` (End handling: reply on
    /// the channel after it is no longer registered).
    pub(crate) fn take_session(&self, id: u16) -> Option<mpsc::Sender<SessionCmd>> {
        match self.sessions.lock().remove(&id) {
            Some(slot) => {
                slot.witness.store(SessionOwner::NONE, Ordering::Release);
                Some(slot.tx)
            }
            None => None,
        }
    }

    /// Notification future for the frame loop's park: resolves when
    /// [`Self::sever`] or [`Self::kill`] fires.
    pub(crate) fn sever_notified(&self) -> impl std::future::Future<Output = ()> + '_ {
        self.sever_notify.notified()
    }

    /// Whether a dispatch failure severed the whole tunnel. Sole verdict
    /// input of the frame loop: severed → `Err`, regardless of a plain
    /// `Dead` fate.
    pub(crate) fn is_severed(&self) -> bool {
        self.fate.get() == TunnelFate::Severed
    }

    /// Record a dispatch failure (`Alive|Dead -> Severed`) and wake the
    /// frame loop, which then ends the tunnel with `Err`. Idempotent; the
    /// doomed tunnel's idle monitor exits at its next tick because
    /// `severed` implies dead in the fate ordering.
    pub(crate) fn sever(&self) {
        self.fate.advance(TunnelFate::Severed);
        self.sever_notify.notify_one();
    }

    /// Whether the tunnel has entered teardown (idle-monitor exit check).
    /// True for severed tunnels: `Severed > Dead > Alive`.
    pub(crate) fn is_dead(&self) -> bool {
        self.fate.is_dead()
    }

    /// Sessions ever allocated (idle-monitor change detection).
    pub(crate) fn allocated_total(&self) -> usize {
        self.allocated.load(Ordering::SeqCst)
    }

    /// Currently registered sessions (idle-monitor emptiness check).
    pub(crate) fn active_sessions(&self) -> usize {
        self.sessions.lock().len()
    }
}

/// Per-tunnel services and parameters shared by the mux demux path: the
/// frame loop, frame handling and every spawned session relay read them
/// through one handle (`SessionContext`-style bundling).
#[derive(Clone)]
pub(crate) struct TunnelContext {
    /// Router plus outbound table.
    pub(crate) dispatcher: Arc<Dispatcher>,
    /// Inbound tag (routing context and counter names). Shared so each
    /// session's context clone bumps a refcount.
    pub(crate) inbound_tag: Arc<str>,
    /// Peer address (routing context, logs).
    pub(crate) peer_addr: std::net::SocketAddr,
    /// Commands towards the tunnel's writer task.
    pub(crate) frame_tx: mpsc::Sender<FrameCmd>,
    /// Session table shared by the frame loop and the relays.
    pub(crate) shared: Arc<ServerShared>,
    /// Per-session silence budget (policy connIdle).
    pub(crate) session_idle: Duration,
    /// Network restriction for Vision-account tunnels
    /// (Vision tunnels allow UDP only).
    pub(crate) allowed_network: Option<TargetNetwork>,
    /// Handler-level XUDP registry (shared across tunnels; docs/design/udp-over-mux-xudp.md).
    pub(crate) xudp: Arc<XudpRegistry>,
    /// Compiled traffic-sniffing gate (`sniffing`); session New
    /// frames are probed on their seed payload only.
    pub(crate) sniffing: crate::sniff::Sniffing,
}

/// Send an `End` frame for `id` only while `owner` still owns the ID.
///
/// Every relay exit path replies through this gate: after a duplicate `New`
/// or an `End`+`New` ID reuse the ID belongs to the replacement, and an
/// ungated End would tear that live replacement session down client-side.
pub(crate) async fn end_if_owner(ctx: &TunnelContext, id: u16, lease: &SessionLease, error: bool) {
    if ctx.shared.is_session_owner(id, lease)
        && let Ok(permit) = ctx.frame_tx.reserve().await
        && ctx.shared.is_session_owner(id, lease)
    {
        permit.send(FrameCmd::End { id, error });
    }
}

/// The session accounting the idle-tunnel teardown monitor reads.
///
/// Both shared-state types ([`ServerShared`] server-side,
/// `TunnelShared` client-side) implement it so one monitor implementation
/// serves both sides: the recycle criterion (no live sessions and no new
/// allocations within one interval) is the same, only the idle interval
/// differs (16 s client, 60 s server).
pub(crate) trait TunnelIdleWatch {
    /// Whether the tunnel has entered teardown.
    fn is_dead(&self) -> bool;
    /// Live session count (the monitor's emptiness check).
    fn active_sessions(&self) -> usize;
    /// Total sessions ever allocated (the monitor's baseline).
    fn allocated_total(&self) -> usize;
}

impl TunnelIdleWatch for ServerShared {
    fn is_dead(&self) -> bool {
        ServerShared::is_dead(self)
    }

    fn active_sessions(&self) -> usize {
        ServerShared::active_sessions(self)
    }

    fn allocated_total(&self) -> usize {
        ServerShared::allocated_total(self)
    }
}

/// Close the tunnel after a quiet interval with no sessions (docs/01a
/// §8.3; the client ticker fires every 16 s, the server ticker
/// every 60 s — the callers pass their own interval).
///
/// `shutdown_cmd` produces the side's stop command (`TunnelCmd::Shutdown`
/// client-side, `FrameCmd::Shutdown` server-side).
pub(crate) async fn idle_monitor<W: TunnelIdleWatch, C: Send>(
    shared: Arc<W>,
    shutdown_tx: mpsc::Sender<C>,
    interval: Duration,
    shutdown_cmd: fn() -> C,
) {
    let mut last_allocated = shared.allocated_total();
    loop {
        tokio::time::sleep(interval).await;
        if shared.is_dead() {
            return;
        }
        let allocated_before = shared.allocated_total();
        let active = shared.active_sessions();
        let allocated = shared.allocated_total();
        if active == 0 && allocated_before == allocated && allocated == last_allocated {
            info!("mux tunnel idle with no sessions, closing");
            let _ = shutdown_tx.send(shutdown_cmd()).await;
            return;
        }
        last_allocated = allocated;
    }
}

/// Encode one frame into the pending write batch.
pub(crate) fn encode_frame(buf: &mut BytesMut, frame: &Frame) -> std::io::Result<()> {
    frame
        .encode(buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

/// Encode `chunk` as data frames under session `id`: the first frame carries
/// `base` metadata (the New frame when announcing), the remainder are Keep
/// frames; payloads are split at the stream-chunk boundary. `None` encodes
/// plain Keep frames (the server's downlink shape). Encodes straight from
/// the channel's owned chunk: building a `Frame` per part would duplicate
/// every payload (`Frame::data` takes its own `Bytes`).
pub(crate) fn encode_data(
    buf: &mut BytesMut,
    id: u16,
    mut base: Option<FrameMetadata>,
    chunk: &[u8],
) -> std::io::Result<()> {
    for frame_chunk in chunk.chunks(MAX_STREAM_CHUNK_LEN) {
        let meta = base.take().unwrap_or_else(|| FrameMetadata::keep(id));
        Frame::encode_parts(&meta, Some(frame_chunk), buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    }
    Ok(())
}

/// Write and flush one encoded batch. Returns `false` when the tunnel write
/// failed and the writer task must exit (the caller owns its teardown).
pub(crate) async fn write_batch<W: AsyncWrite + Unpin>(writer: &mut W, buf: &mut BytesMut) -> bool {
    if buf.is_empty() {
        return true;
    }
    if let Err(e) = writer.write_all(buf).await {
        warn!("mux tunnel write failed: {e}");
        return false;
    }
    if let Err(e) = writer.flush().await {
        warn!("mux tunnel write failed: {e}");
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_a_domain_open_into_reserved_space_does_not_allocate() {
        let target =
            xray_vless::mux::MuxTarget::tcp(crate::outbound::Destination::domain("a.test", 80));
        let base = FrameMetadata::new_session(1, target);
        let mut buf = BytesMut::with_capacity(128);
        let (encoded, allocations) =
            crate::test_alloc::allocations_during(|| encode_data(&mut buf, 1, Some(base), b"x"));
        encoded.unwrap();
        assert_eq!(allocations, 0);
    }

    /// Registration returns a live lease; a replacement or a detach retires
    /// the old lease's witness so the per-frame downlink gate observes it
    /// without taking the table lock.
    #[test]
    fn replacement_retires_the_previous_lease_witness() {
        let shared = ServerShared::new();
        let (first_tx, _first_rx) = mpsc::channel(1);
        let first = shared.register_session(7, first_tx).expect("alive tunnel");
        assert_eq!(shared.ownership(7, &first.lease), SessionOwnership::Owned);
        assert!(shared.is_registered_owner(7, &first.lease));

        let (second_tx, _second_rx) = mpsc::channel(1);
        let second = shared.register_session(7, second_tx).expect("alive tunnel");
        assert!(second.replaced.is_some());

        assert_eq!(
            shared.ownership(7, &first.lease),
            SessionOwnership::Replaced
        );
        assert!(!shared.is_registered_owner(7, &first.lease));
        assert!(shared.is_registered_owner(7, &second.lease));

        shared.remove_if_owner(7, &second.lease);
        assert_eq!(
            shared.ownership(7, &second.lease),
            SessionOwnership::Unregistered
        );
    }
}
