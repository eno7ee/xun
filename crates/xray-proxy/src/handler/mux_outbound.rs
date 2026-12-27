//! Client-side mux.cool multiplexing over a REALITY tunnel.
//!
//! One REALITY connection carries many concurrent TCP sessions: the
//! [`MuxManager`] pools tunnels, allocates session IDs and hands out
//! [`MuxStream`]s implementing `AsyncRead + AsyncWrite`. Frame semantics
//! follow `docs/01a-protocol-details.md` §8 (the client opens sessions with
//! New, the server always answers with Keep, End closes a session).
//! Architecture: `docs/design/mux-cool.md`.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;
use tracing::{debug, warn};
use xray_vless::mux::{
    Frame, FrameMetadata, MAX_STREAM_CHUNK_LEN, MuxTarget, SessionStatus, parse_frame,
};
use xray_vless::protocol::Command;

use crate::config::MuxConfig;
use crate::error::{ProxyError, ProxyResult};

use crate::handler::reality::outbound::RealityOutbound;
use crate::outbound::Destination;

use super::mux_common::{
    FateLatch, SESSION_QUEUE_CHUNKS, TunnelFate, TunnelIdleWatch, WRITER_BATCH, encode_data,
    encode_frame, idle_monitor, write_batch,
};

/// Fixed cap on total sessions ever allocated per tunnel; reaching it
/// steers new sessions to a fresh tunnel.
pub(crate) const MAX_SESSIONS_PER_TUNNEL: usize = 128;

/// Idle client tunnel teardown interval: with zero active sessions and no
/// new allocations for this long, the tunnel is closed. The server's
/// ticker is longer (60 s, mux_inbound) — the values are deliberately
/// different.
const CLIENT_IDLE_CLOSE_INTERVAL: Duration = Duration::from_secs(16);

/// How long a session may stay open without its first payload before a
/// metadata-only New is emitted (docs/01a §8.3).
const FIRST_PAYLOAD_TIMEOUT: Duration = Duration::from_millis(100);

/// Outbound frame command queue shared by every session on a tunnel; at
/// 32 KiB chunks ≈32 MiB in flight before writes block.
const CMD_CHANNEL_CAPACITY: usize = 1024;

/// Period between writer sweeps for sessions abandoned without a
/// deliverable Close (docs/design/mux-cool.md). Bounds the
/// capacity-accounting leak at one interval, far below
/// CLIENT_IDLE_CLOSE_INTERVAL.
const SESSION_GC_INTERVAL: Duration = Duration::from_secs(1);

/// Tunnel→writer commands. Every frame emission funnels through one writer
/// task so per-session frame order is guaranteed by channel FIFO order.
#[derive(Debug)]
enum TunnelCmd {
    /// Session created; the writer starts the 100 ms New deadline. Carries
    /// the same `handle` every later command for the session carries, so the
    /// writer's pending-New index and the payload gate need no table lookup.
    Open {
        handle: Arc<SessionHandle>,
        target: MuxTarget,
    },
    /// Application payload for a session; the writer decides New vs Keep
    /// depending on whether the session already announced itself.
    Data {
        handle: Arc<SessionHandle>,
        chunk: Bytes,
    },
    /// Local close: emit End once the session is open, otherwise cancel the
    /// pending New (the server never learned about the session).
    Close {
        handle: Arc<SessionHandle>,
        error: bool,
    },
    /// Inbound data for a session this client never opened: reply End only
    /// when no row for the id exists at execution time either
    /// (docs/01a §8.3, unknown-session rule).
    ReplyEnd { id: u16 },
    /// The reader saw a peer End for `handle`; drop writer bookkeeping for
    /// that exact session identity only.
    PeerClosed { handle: Arc<SessionHandle> },
    /// Reader or idle monitor: stop writing and release the tunnel.
    Shutdown,
}

/// Lifecycle of one client-side mux session.
///
/// The phase lives in [`SessionHandle`], shared by the tunnel writer and the
/// application-facing stream; the table row is the only holder of the
/// inbound sender, so dropping the row still delivers EOF.
///
/// ```text
/// Opening --first payload or 100 ms deadline (writer)--> Open
/// Opening --Close, no prior Drop (writer)-------------> Closed (no frame)
/// Open    --Close (writer)------------------------------> Closed (one End)
/// Opening --Drop (stream)------------------------------> ClosingUnannounced
/// Open    --Drop (stream)------------------------------> ClosingAnnounced
/// Opening/Open --peer End or tunnel death (reader)-----> Closed (no frame)
/// ClosingUnannounced --writer reconcile---------------> Closed (no frame)
/// ClosingAnnounced   --writer reconcile---------------> Closed (one End)
/// ```
///
/// `Closing*` is the debt state: the application is gone but the writer
/// still owes the terminal transition, so the debt survives a `Close`
/// command lost to a full command queue. `Closed` is terminal; the row is
/// removed when the writer or the reader finalizes the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum SessionPhase {
    /// Registered; the New frame has not left yet.
    Opening = 0,
    /// The New frame is on the wire; payload travels as Keep frames.
    Open = 1,
    /// The application closed before the New left: the writer cancels it
    /// without emitting End (the server never learned about the session).
    ClosingUnannounced = 2,
    /// The application closed after the New left: the writer owes one End.
    ClosingAnnounced = 3,
    /// Terminal: the writer or reader finished the session.
    Closed = 4,
}

impl SessionPhase {
    /// Decode a stored phase. Only [`SessionHandle`] writes the value, from
    /// enum variants; an out-of-range value cannot occur and decodes to
    /// [`Self::Closed`] — the safest reading, since it forbids further
    /// frames on the session.
    fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Opening,
            1 => Self::Open,
            2 => Self::ClosingUnannounced,
            3 => Self::ClosingAnnounced,
            _ => Self::Closed,
        }
    }

    /// Whether the application may still write on the session.
    fn is_live(self) -> bool {
        matches!(self, Self::Opening | Self::Open)
    }

    /// Whether the phase still owes exactly one End frame.
    fn owes_end(self) -> bool {
        matches!(self, Self::Open | Self::ClosingAnnounced)
    }

    /// Whether the terminal transition has been decided but not yet paid.
    fn is_closing(self) -> bool {
        matches!(self, Self::ClosingUnannounced | Self::ClosingAnnounced)
    }

    /// The closing phase a live session enters when the application
    /// abandons it.
    fn closing(self) -> Self {
        debug_assert!(self.is_live());
        if self.owes_end() {
            Self::ClosingAnnounced
        } else {
            Self::ClosingUnannounced
        }
    }
}

/// Announcement data of a session whose New frame has not left yet.
struct Opening {
    /// The session the announcement belongs to.
    handle: Arc<SessionHandle>,
    /// Target carried in the New frame.
    target: MuxTarget,
    /// When the metadata-only New becomes due (docs/01a §8.3).
    deadline: Instant,
}

impl Opening {
    fn announce(self) -> Option<MuxTarget> {
        self.handle
            .advance(SessionPhase::Opening, SessionPhase::Open)
            .then_some(self.target)
    }
}

/// Shared phase of one session, held by both the tunnel table row and the
/// application's [`MuxStream`]. Reading it needs no table lock.
#[derive(Debug)]
struct SessionHandle {
    /// Client-minted session identifier; ids are never reused on a tunnel.
    id: u16,
    phase: AtomicU8,
    /// A reserved Close owns the FIFO drain even if the receiver is dropped.
    shut_down: AtomicBool,
}

impl SessionHandle {
    fn new(id: u16) -> Self {
        Self {
            id,
            phase: AtomicU8::new(SessionPhase::Opening as u8),
            shut_down: AtomicBool::new(false),
        }
    }

    fn id(&self) -> u16 {
        self.id
    }

    fn phase(&self) -> SessionPhase {
        SessionPhase::from_raw(self.phase.load(Ordering::SeqCst))
    }

    /// Compare-and-set transition: `true` only for the caller that moved the
    /// phase, so exactly one writer owns each transition's side effect.
    fn advance(&self, from: SessionPhase, to: SessionPhase) -> bool {
        self.phase
            .compare_exchange(from as u8, to as u8, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Unconditional terminal transition (the row is being dropped).
    fn set(&self, to: SessionPhase) {
        self.phase.store(to as u8, Ordering::SeqCst);
    }
}

/// One row of the tunnel's session table.
struct SessionRow {
    /// Inbound data queue towards the application. The row is the only
    /// holder of the sender, so dropping it closes the receiver and the
    /// application reads EOF.
    tx: mpsc::Sender<Bytes>,
    handle: Arc<SessionHandle>,
}

/// Writer-side decision for a payload addressed to a session.
///
/// Only an opening session needs a pending index. A successful CAS
/// replaces that index with the owned target for the New frame.
#[derive(Debug, PartialEq, Eq)]
enum OpeningGate<T> {
    /// The pending index or its target, depending on the stage.
    Announce(T),
    /// The New frame is already on the wire: payload travels as Keep.
    AlreadyOpen,
    /// Nothing may be emitted: closing, closed, unregistered or abandoned.
    Silent,
}

/// State shared between the tunnel tasks and every stream on it.
struct TunnelShared {
    /// Session rows by ID: present from registration until the writer or
    /// reader finalizes the session. The map is the live-session index; the
    /// writer's payload path addresses it only through the handles it
    /// already holds.
    sessions: Mutex<HashMap<u16, SessionRow>>,
    /// Total sessions ever allocated (idle check + lifetime capacity).
    allocated: AtomicUsize,
    /// One-way tunnel fate: `Alive -> Dead` on [`Self::kill`].
    fate: FateLatch,
    /// Outstanding `Closing*` transitions, each of which owes the writer one
    /// terminal decision. Raised by [`TunnelShared::abandon`] and read by
    /// the writer as the cue to rescan for debt; it only ever rises, so a
    /// seen value never matches again.
    debt: AtomicUsize,
}

impl TunnelIdleWatch for TunnelShared {
    fn is_dead(&self) -> bool {
        TunnelShared::is_dead(self)
    }

    fn active_sessions(&self) -> usize {
        self.sessions.lock().len()
    }

    fn allocated_total(&self) -> usize {
        self.allocated.load(Ordering::SeqCst)
    }
}

impl TunnelShared {
    fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            allocated: AtomicUsize::new(0),
            fate: FateLatch::new(),
            debt: AtomicUsize::new(0),
        }
    }

    /// Whether the tunnel entered teardown.
    fn is_dead(&self) -> bool {
        self.fate.is_dead()
    }

    /// Move a live `handle` to the closing phase matching its current phase:
    /// the one transition that owes the writer a terminal decision. Bumps
    /// [`Self::debt`] and returns `true` only for the caller that made it.
    fn abandon(&self, handle: &SessionHandle) -> bool {
        if handle.shut_down.load(Ordering::Acquire) {
            return false;
        }
        self.abandon_from(handle, handle.phase())
    }

    fn abandon_from(&self, handle: &SessionHandle, mut phase: SessionPhase) -> bool {
        while phase.is_live() {
            if handle.advance(phase, phase.closing()) {
                self.debt.fetch_add(1, Ordering::Release);
                return true;
            }
            phase = handle.phase();
        }
        false
    }

    /// Mark the tunnel dead and EOF every session still on it: dropping the
    /// rows drops the only senders, so every application queue closes.
    fn kill(&self) {
        self.fate.advance(TunnelFate::Dead);
        for (_, row) in self.sessions.lock().drain() {
            row.handle.set(SessionPhase::Closed);
        }
    }

    #[cfg(test)]
    fn register(&self, id: u16, tx: mpsc::Sender<Bytes>) -> Arc<SessionHandle> {
        Self::insert(&mut self.sessions.lock(), id, tx)
    }

    fn insert(
        sessions: &mut HashMap<u16, SessionRow>,
        id: u16,
        tx: mpsc::Sender<Bytes>,
    ) -> Arc<SessionHandle> {
        let handle = Arc::new(SessionHandle::new(id));
        let previous = sessions.insert(
            id,
            SessionRow {
                tx,
                handle: handle.clone(),
            },
        );
        if let Some(previous) = previous {
            // Impossible by construction (IDs are minted monotonically and
            // the tunnel retires at the lifetime cap); if it ever happened,
            // the replaced stream must not write into the new session.
            previous.handle.set(SessionPhase::Closed);
            debug_assert!(false, "mux session id {id} allocated twice");
        }
        handle
    }

    /// Terminal transition driven by the application's Close: close the
    /// shared phase, remove the row and report whether one End is owed.
    /// Idempotent — an absent or already-finalized row owes nothing.
    ///
    /// The phase is closed *before* the row leaves the table: the handle is
    /// read without the table lock, so a stream polling in between must see
    /// `Closed` and refuse the write rather than accept bytes the writer has
    /// already given up on.
    fn close_session(&self, handle: &Arc<SessionHandle>) -> bool {
        let Some(row) = self.sessions.lock().remove(&handle.id()) else {
            return false;
        };
        let owed = row.handle.phase().owes_end();
        row.handle.set(SessionPhase::Closed);
        owed
    }

    /// Terminal transition without a frame (peer End, unknown-session
    /// reply): close the shared phase and remove the row.
    #[cfg(test)]
    fn forget_session(&self, id: u16) {
        let mut sessions = self.sessions.lock();
        if let Some(row) = sessions.get(&id) {
            row.handle.set(SessionPhase::Closed);
            sessions.remove(&id);
        }
    }

    /// Whether `id` still has no row. The writer re-checks at execution
    /// time, so a row registered after the reader judged the session
    /// unknown is never killed by the stale reply.
    fn still_absent(&self, id: u16) -> bool {
        !self.sessions.lock().contains_key(&id)
    }

    /// Forget only the exact identity the reader
    /// judged: a row replaced by a different handle stays live. The phase is
    /// closed before the row leaves the table.
    fn forget_session_if_handle(&self, handle: &Arc<SessionHandle>) -> bool {
        let mut sessions = self.sessions.lock();
        let Some(row) = sessions.get(&handle.id()) else {
            return false;
        };
        if !Arc::ptr_eq(&row.handle, handle) {
            return false;
        }
        row.handle.set(SessionPhase::Closed);
        sessions.remove(&handle.id());
        true
    }

    /// The application abandoned its stream: move a live phase to the
    /// matching closing phase, so the writer still owes the terminal
    /// transition even when its Close command is lost. Returns whether this
    /// call made the transition.
    fn mark_closing(&self, handle: &SessionHandle) -> bool {
        self.abandon(handle)
    }

    /// Defensive sweep: move every session whose application queue lost its
    /// receiver while the phase still looks live (a leaked stream) to its
    /// closing phase. The stream's `Drop` already does this synchronously;
    /// the sweep only covers a receiver dropped without it.
    fn sweep_abandoned(&self) {
        let sessions = self.sessions.lock();
        for (id, row) in sessions.iter() {
            if !row.tx.is_closed() {
                continue;
            }
            if self.abandon(&row.handle) {
                debug!(session = id, "reclaiming an abandoned mux session");
            }
        }
    }
}

/// One multiplexed REALITY connection: a writer task owning the write half,
/// a reader task running the frame loop, and an idle monitor.
#[derive(Clone)]
pub(crate) struct MuxTunnel {
    shared: Arc<TunnelShared>,
    cmd_tx: mpsc::Sender<TunnelCmd>,
    concurrency: usize,
}

impl MuxTunnel {
    /// Spawn the tunnel tasks over an established, response-header-drained
    /// pair of halves.
    pub(crate) fn spawn<R, W>(reader: R, writer: W, concurrency: usize) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn_with_idle(reader, writer, concurrency, CLIENT_IDLE_CLOSE_INTERVAL)
    }

    /// [`Self::spawn`] with a configurable idle interval (tests).
    pub(crate) fn spawn_with_idle<R, W>(
        reader: R,
        writer: W,
        concurrency: usize,
        idle_interval: Duration,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let shared = Arc::new(TunnelShared::new());
        let (cmd_tx, cmd_rx) = mpsc::channel(CMD_CHANNEL_CAPACITY);

        tokio::spawn(writer_task(writer, cmd_rx, shared.clone()));
        tokio::spawn(read_task(reader, cmd_tx.clone(), shared.clone()));

        tokio::spawn(idle_monitor(
            shared.clone(),
            cmd_tx.clone(),
            idle_interval,
            || TunnelCmd::Shutdown,
        ));

        Self {
            shared,
            cmd_tx,
            concurrency,
        }
    }

    fn dead(&self) -> bool {
        self.shared.is_dead()
    }

    /// True when the tunnel can take another session (alive, under the
    /// concurrency cap and under the 128-session lifetime cap).
    fn has_capacity(&self) -> bool {
        self.next_allocation(&self.shared.sessions.lock()).is_some()
    }

    fn next_allocation(&self, sessions: &HashMap<u16, SessionRow>) -> Option<usize> {
        let allocated = self.shared.allocated_total();
        (!self.dead() && sessions.len() < self.concurrency && allocated < MAX_SESSIONS_PER_TUNNEL)
            .then_some(allocated + 1)
    }

    /// Reserve writer space before admission so cancellation cannot strand a row.
    /// The allocation count also supplies the session ID, starting at one.
    pub(crate) async fn open(&self, target: MuxTarget) -> ProxyResult<MuxStream> {
        let permit = self
            .cmd_tx
            .reserve()
            .await
            .map_err(|_| ProxyError::Connection("mux tunnel closed".into()))?;
        let mut sessions = self.shared.sessions.lock();
        let next = self
            .next_allocation(&sessions)
            .ok_or_else(|| ProxyError::Connection("mux tunnel closed or full".into()))?;
        let (tx, rx) = mpsc::channel(SESSION_QUEUE_CHUNKS);
        let handle = TunnelShared::insert(&mut sessions, next as u16, tx);
        self.shared.allocated.store(next, Ordering::SeqCst);
        drop(sessions);
        permit.send(TunnelCmd::Open {
            handle: handle.clone(),
            target,
        });

        Ok(MuxStream {
            shared: self.shared.clone(),
            cmd_tx: PollSender::new(self.cmd_tx.clone()),
            handle,
            rx,
            current: Bytes::new(),
        })
    }
}

/// The writer's index of New frames armed but not yet written, plus the
/// terminal debt it still owes abandoned sessions.
///
/// The writer is the only owner of both indexes: an arm is inserted by the
/// `Open` command and consumed by whichever path announces or cancels it;
/// unseen debt is discovered by rescanning the session table only when the
/// shared [`TunnelShared::debt`] counter moved, then paid against the
/// handle it carries.
#[derive(Default)]
struct WriterBook {
    /// FIFO by arm time: every opening has the same first-payload timeout.
    pending: VecDeque<Opening>,
    /// Sessions whose phase moved to `Closing*` (stream `Drop`, or the
    /// periodic sweep) and their frozen terminal decisions.
    debt: VecDeque<(Arc<SessionHandle>, bool)>,
}

/// Pure outcome of [`decide_close`]: only whether the pending New must be
/// cancelled. The owed End is confirmed by the outer layer under the table
/// lock via [`TunnelShared::close_session`], which reads the phase after
/// removing the row, so a concurrent announce cannot be lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CloseDecision {
    cancel_pending: bool,
}

fn decide_announce(
    phase: SessionPhase,
    find_pending: impl FnOnce() -> Option<usize>,
) -> OpeningGate<usize> {
    match phase {
        SessionPhase::Open => OpeningGate::AlreadyOpen,
        SessionPhase::Opening => match find_pending() {
            Some(index) => OpeningGate::Announce(index),
            None => OpeningGate::Silent,
        },
        _ => OpeningGate::Silent,
    }
}

fn decide_open(phase: SessionPhase, now: Instant) -> Option<Instant> {
    (phase == SessionPhase::Opening).then(|| now + FIRST_PAYLOAD_TIMEOUT)
}

fn decide_close(phase: SessionPhase, in_pending: bool) -> CloseDecision {
    CloseDecision {
        cancel_pending: in_pending || phase.is_closing(),
    }
}

fn decide_fire_due(pending: &VecDeque<Opening>, now: Instant) -> usize {
    pending
        .iter()
        .take_while(|opening| opening.deadline <= now)
        .count()
}

/// Drain queued tunnel commands into the writer in batches.
async fn writer_task<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut rx: mpsc::Receiver<TunnelCmd>,
    shared: Arc<TunnelShared>,
) {
    // Reused across batches: at WRITER_BATCH × 32 KiB this steadies near
    // 512 KiB instead of one fresh allocation per batch.
    let mut buf = BytesMut::new();
    let mut batch_scratch = Vec::with_capacity(WRITER_BATCH);
    let mut book = WriterBook::default();
    let mut settled_debt = 0usize;
    // Absolute sweep schedule: a busy tunnel must not starve the GC by
    // keeping the select arm from ever being reached.
    let mut gc_at = tokio::time::Instant::now() + SESSION_GC_INTERVAL;
    let mut gc_due = false;

    'outer: loop {
        let deadline = armed_deadline(&book.pending);
        tokio::select! {
            count = rx.recv_many(&mut batch_scratch, WRITER_BATCH) => {
                if count == 0 {
                    break;
                }
            }
            _ = tokio::time::sleep_until(deadline.unwrap_or(gc_at)), if deadline.is_some() => {}
            _ = tokio::time::sleep_until(gc_at) => {
                gc_due = true;
            }
        }
        if batch_scratch.is_empty() {
            for _ in 0..WRITER_BATCH {
                let Ok(cmd) = rx.try_recv() else { break };
                batch_scratch.push(cmd);
            }
        }

        let mut shutdown = false;
        buf.clear();
        if gc_due {
            gc_due = false;
            gc_at = tokio::time::Instant::now() + SESSION_GC_INTERVAL;
            // Defensive only: the stream's `Drop` transitions the phase
            // synchronously; this catches a receiver dropped without it.
            shared.sweep_abandoned();
        }
        for cmd in batch_scratch.drain(..) {
            let result = match cmd {
                TunnelCmd::Shutdown => {
                    // Flush what the batch already encoded, then stop.
                    shutdown = true;
                    Ok(())
                }
                TunnelCmd::Open { handle, target } => {
                    book.arm(handle, target, Instant::now());
                    Ok(())
                }
                TunnelCmd::Data { handle, chunk } => match book.announce(&handle) {
                    OpeningGate::Announce(target) => {
                        let base = FrameMetadata::new_session(handle.id(), target);
                        encode_data(&mut buf, handle.id(), Some(base), &chunk)
                    }
                    OpeningGate::AlreadyOpen => encode_data(&mut buf, handle.id(), None, &chunk),
                    OpeningGate::Silent => {
                        debug!(
                            session = handle.id(),
                            "data for a closed mux session dropped"
                        );
                        Ok(())
                    }
                },
                TunnelCmd::Close { handle, error } => {
                    let in_pending = book.pending.iter().any(|o| Arc::ptr_eq(&o.handle, &handle));
                    let decision = decide_close(handle.phase(), in_pending);
                    if decision.cancel_pending {
                        book.cancel(&handle);
                    }
                    let owed = shared.close_session(&handle);
                    if owed {
                        encode_frame(&mut buf, &Frame::end(handle.id(), error))
                    } else {
                        Ok(())
                    }
                }
                TunnelCmd::ReplyEnd { id } => {
                    if shared.still_absent(id) {
                        encode_frame(&mut buf, &Frame::end(id, false))
                    } else {
                        Ok(())
                    }
                }
                TunnelCmd::PeerClosed { handle } => {
                    if shared.forget_session_if_handle(&handle) {
                        book.cancel(&handle);
                    }
                    Ok(())
                }
            };
            if let Err(e) = result {
                warn!("mux tunnel encode failed: {e}");
                break 'outer;
            }
        }

        // Pay the terminal debt of abandoned sessions before firing new
        // deadlines: a `Closing*` session must never be announced, and its
        // End follows any payload already encoded earlier in this batch.
        book.collect_debt(&shared, &mut settled_debt);
        let terminal = book
            .reconcile_debt(&shared, &mut buf)
            .and_then(|()| book.fire_due(&mut buf));
        if let Err(e) = terminal {
            warn!("mux tunnel encode failed: {e}");
            break 'outer;
        }

        if !write_batch(&mut writer, &mut buf).await {
            break;
        }
        if shutdown {
            break;
        }
    }

    // Closing the write direction is what actually releases the tunnel:
    // the read half lives on in the reader task, so dropping this half alone
    // would never propagate an EOF to the peer (tokio split-halves
    // semantics).
    shared.kill();
    let _ = writer.shutdown().await;
}

impl WriterBook {
    fn arm(&mut self, handle: Arc<SessionHandle>, target: MuxTarget, now: Instant) {
        if let Some(deadline) = decide_open(handle.phase(), now) {
            self.pending.push_back(Opening {
                handle,
                target,
                deadline,
            });
        } else {
            debug!(
                session = handle.id(),
                "dropping Open for a mux session that is not opening"
            );
        }
    }

    fn pending_index(&self, handle: &Arc<SessionHandle>) -> Option<usize> {
        self.pending
            .iter()
            .position(|o| Arc::ptr_eq(&o.handle, handle))
    }

    fn announce(&mut self, handle: &Arc<SessionHandle>) -> OpeningGate<MuxTarget> {
        match decide_announce(handle.phase(), || self.pending_index(handle)) {
            OpeningGate::Announce(index) => self
                .pending
                .remove(index)
                .and_then(Opening::announce)
                .map_or(OpeningGate::Silent, OpeningGate::Announce),
            OpeningGate::AlreadyOpen => OpeningGate::AlreadyOpen,
            OpeningGate::Silent => OpeningGate::Silent,
        }
    }

    fn cancel(&mut self, handle: &Arc<SessionHandle>) {
        if let Some(index) = self.pending_index(handle) {
            self.pending.remove(index);
        }
    }

    /// Append the debt entries the writer has not seen yet. The debt counter
    /// only ever rises, so an unchanged snapshot means nothing moved since
    /// the last scan and a zero counter means the steady state; either way
    /// the batch pays one atomic load. A changed snapshot rescans the table:
    /// the acquire load synchronizes with the release increment in
    /// [`TunnelShared::abandon`], so every phase written before it is
    /// visible to the scan.
    fn collect_debt(&mut self, shared: &TunnelShared, settled: &mut usize) {
        let counter = shared.debt.load(Ordering::Acquire);
        if counter == *settled {
            return;
        }
        *settled = counter;
        let sessions = shared.sessions.lock();
        for row in sessions.values() {
            if row.handle.phase().is_closing() {
                self.debt.push_back((row.handle.clone(), false));
            }
        }
    }

    fn freeze_debt(&mut self) {
        for (handle, owes_end) in self.debt.iter_mut() {
            *owes_end = handle.phase().owes_end();
        }
    }

    fn pay_next_debt(&mut self, shared: &TunnelShared, buf: &mut BytesMut) -> io::Result<bool> {
        let Some((handle, owes_end)) = self.debt.pop_front() else {
            return Ok(false);
        };
        self.cancel(&handle);
        shared.forget_session_if_handle(&handle);
        if owes_end {
            encode_frame(buf, &Frame::end(handle.id(), false))?;
        }
        Ok(true)
    }

    /// Pay the terminal transition for sessions the application abandoned:
    /// cancel a New that never left the wire, or emit the one End the
    /// session is owed. The phase was moved to `Closing*` synchronously by
    /// the stream's `Drop`, so this debt survives a `Close` lost to a
    /// saturated queue.
    fn reconcile_debt(&mut self, shared: &TunnelShared, buf: &mut BytesMut) -> io::Result<()> {
        self.freeze_debt();
        while self.pay_next_debt(shared, buf)? {}
        Ok(())
    }

    /// Consume the due prefix through the same [`Opening::announce`] CAS as payloads.
    fn fire_due(&mut self, buf: &mut BytesMut) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let due = decide_fire_due(&self.pending, Instant::now());
        for opening in self.pending.drain(..due) {
            let id = opening.handle.id();
            if let Some(target) = opening.announce() {
                debug!(session = id, "mux session announcing without first payload");
                encode_frame(
                    buf,
                    &Frame::metadata_only(FrameMetadata::new_session(id, target)),
                )?;
            }
        }
        Ok(())
    }
}

/// Earliest armed New deadline the writer must wake for.
fn armed_deadline(pending: &VecDeque<Opening>) -> Option<tokio::time::Instant> {
    pending
        .front()
        .map(|opening| tokio::time::Instant::from_std(opening.deadline))
}

async fn read_task<R: AsyncRead + Unpin>(
    mut reader: R,
    cmd_tx: mpsc::Sender<TunnelCmd>,
    shared: Arc<TunnelShared>,
) {
    // Read straight into the parse buffer: saves the full scratch→buffer
    // copy per read. Consumed frames are split off the front; `reserve`
    // before each read keeps spare capacity positive (tokio's read_buf
    // returns Ok(0) for a full buffer, indistinguishable from EOF) and its
    // compact only memcpys the small partial-frame tail. The tunnel read
    // loop is the single demux point, so its drain rate bounds the tunnel.
    let mut buf = BytesMut::with_capacity(64 * 1024);

    'outer: loop {
        buf.reserve(16 * 1024);
        match reader.read_buf(&mut buf).await {
            Ok(0) => {
                debug!("mux tunnel closed by peer");
                break;
            }
            Ok(_) => {}
            Err(e) => {
                debug!("mux tunnel read failed: {e}");
                break;
            }
        }

        loop {
            match parse_frame(&mut buf) {
                Ok(Some(frame)) => {
                    if handle_inbound_frame(frame, &cmd_tx, &shared).await.is_err() {
                        break 'outer;
                    }
                }
                Ok(None) => break,
                // Any parse failure tears down the whole tunnel
                // (docs/01a §8.2: there is no per-frame recovery).
                Err(e) => {
                    warn!("mux frame parse failed, closing tunnel: {e}");
                    break 'outer;
                }
            }
        }
    }

    shared.kill();
    // Wake the writer so it releases the socket promptly.
    let _ = cmd_tx.send(TunnelCmd::Shutdown).await;
}

/// Dispatch one inbound frame. Returns `Err` when the tunnel must die.
async fn handle_inbound_frame(
    frame: Frame,
    cmd_tx: &mpsc::Sender<TunnelCmd>,
    shared: &Arc<TunnelShared>,
) -> Result<(), ()> {
    let id = frame.metadata.session_id;
    match frame.metadata.status {
        // The server never opens sessions (docs/01a §8.3); ignore whatever
        // arrives in that shape, payload included.
        SessionStatus::New => {}

        SessionStatus::Keep => {
            let Some(chunk) = frame.payload else {
                return Ok(());
            };
            let slot = shared
                .sessions
                .lock()
                .get(&id)
                .map(|row| (row.tx.clone(), row.handle.clone()));
            match slot {
                Some((tx, handle)) => {
                    if tx.send(chunk).await.is_err() && shared.mark_closing(&handle) {
                        // Application went away without closing: stop its
                        // payload and let the writer pay the terminal End
                        // the session is owed.
                        let _ = cmd_tx
                            .send(TunnelCmd::Close {
                                handle,
                                error: false,
                            })
                            .await;
                    }
                }
                None => {
                    // Unknown session: notify the peer with End and discard
                    // the payload (docs/01a §8.3, mirrored both directions).
                    debug!(session = id, "data for unknown mux session");
                    let _ = cmd_tx.send(TunnelCmd::ReplyEnd { id }).await;
                }
            }
        }

        SessionStatus::End => {
            let handle = shared
                .sessions
                .lock()
                .get(&id)
                .map(|row| row.handle.clone());
            if let Some(handle) = handle {
                shared.forget_session_if_handle(&handle);
                let _ = cmd_tx.send(TunnelCmd::PeerClosed { handle }).await;
            }
        }

        // Reserved status value; nothing to deliver. Tolerate.
        SessionStatus::KeepAlive => {}
    }
    Ok(())
}

/// Application-facing stream of one mux session.
pub(crate) struct MuxStream {
    shared: Arc<TunnelShared>,
    cmd_tx: PollSender<TunnelCmd>,
    /// Shared session phase and ID: the single source of truth for whether
    /// this stream may still write (peer End, tunnel death and local close
    /// all land here).
    handle: Arc<SessionHandle>,
    rx: mpsc::Receiver<Bytes>,
    /// Unread suffix of an inbound chunk.
    current: Bytes,
}

impl MuxStream {
    /// Session identifier (client-allocated, increasing from 1). Test seam
    /// for the session-lifecycle assertions.
    #[cfg(test)]
    pub fn session_id(&self) -> u16 {
        self.handle.id()
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        // The phase transition is synchronous, so it survives a Close lost to
        // a full command queue: the writer stops emitting payload for this
        // session either way.
        if self.shared.mark_closing(&self.handle) {
            // Best effort: if the command queue is full this Close is lost,
            // but the closing phase already made the writer owe the
            // terminal transition (docs/design/mux-cool.md).
            if let Some(tx) = self.cmd_tx.get_ref() {
                let _ = tx.try_send(TunnelCmd::Close {
                    handle: self.handle.clone(),
                    error: false,
                });
            }
        }
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        const READ_BATCH: usize = 4;
        let this = self.get_mut();
        let mut room = buf.remaining().min(MAX_STREAM_CHUNK_LEN);
        if room == 0 {
            return Poll::Ready(Ok(()));
        }
        while this.current.is_empty() {
            let Some(next) = ready!(this.rx.poll_recv(cx)) else {
                return Poll::Ready(Ok(()));
            };
            this.current = next;
        }
        for _ in 1..READ_BATCH {
            if this.current.len() >= room || this.rx.is_empty() {
                break;
            }
            let Poll::Ready(Some(next)) = this.rx.poll_recv(cx) else {
                break;
            };
            buf.put_slice(&this.current);
            room -= this.current.len();
            this.current = next;
        }
        let n = this.current.len().min(room);
        buf.put_slice(&this.current[..n]);
        if n == this.current.len() {
            this.current = Bytes::new();
        } else {
            this.current.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shared.is_dead() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "mux tunnel closed",
            )));
        }
        // Shutdown latches the stream without closing its phase (the writer
        // closes it when it services the queued Close), so a write racing in
        // would be accepted and then dropped by the writer.
        if this.handle.shut_down.load(Ordering::Acquire) || !this.handle.phase().is_live() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux session closed",
            )));
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(MAX_STREAM_CHUNK_LEN);
        match this.cmd_tx.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(_)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "mux tunnel closed",
                )));
            }
            Poll::Pending => {
                // Bounded command queue: capacity is the outbound
                // backpressure surface, both per-stream and tunnel-wide.
                return Poll::Pending;
            }
        }
        match this.cmd_tx.send_item(TunnelCmd::Data {
            handle: this.handle.clone(),
            chunk: Bytes::copy_from_slice(&buf[..n]),
        }) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "mux tunnel closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The writer task flushes after every frame batch.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.handle.shut_down.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        // Guaranteed enqueue with backpressure (docs/design/mux-cool.md):
        // a saturated command queue parks the shutdown for a retry
        // instead of silently losing the End.
        match this.cmd_tx.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {}
            // The writer is gone: kill() already EOF'd every session on the
            // tunnel, so the close is complete from this side — nothing left
            // to retry or wait on.
            Poll::Ready(Err(_)) => {
                this.handle.shut_down.store(true, Ordering::Release);
                return Poll::Ready(Ok(()));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.handle.shut_down.store(true, Ordering::Release);
        if this
            .cmd_tx
            .send_item(TunnelCmd::Close {
                handle: this.handle.clone(),
                error: false,
            })
            .is_err()
        {
            // Channel closed between reserve and send: same dead-tunnel
            // mapping as above, the close dies with the tunnel.
        }
        Poll::Ready(Ok(()))
    }
}

/// Pools mux tunnels over one REALITY outbound and hands out session
/// streams. Cheap to clone; tunnels are shared through the pool.
#[derive(Clone)]
pub(crate) struct MuxManager {
    reality: RealityOutbound,
    concurrency: usize,
    tunnels: Arc<Mutex<Vec<MuxTunnel>>>,
}

impl std::fmt::Debug for MuxManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxManager")
            .field("concurrency", &self.concurrency)
            .field("tunnels", &self.tunnels.lock().len())
            .finish_non_exhaustive()
    }
}

impl MuxManager {
    /// Build a manager over `reality` with the given per-tunnel cap.
    pub fn new(reality: RealityOutbound, concurrency: usize) -> Self {
        Self {
            reality,
            concurrency: concurrency.max(1),
            tunnels: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Build from outbound configuration. Returns `Ok(None)` when mux is
    /// disabled, and a config error for unsupported combinations (Vision
    /// flow) so misconfiguration fails loudly instead of silently downgrading.
    pub fn from_config(reality: &RealityOutbound, mux: &MuxConfig) -> ProxyResult<Option<Self>> {
        let Some(concurrency) = mux.effective_concurrency() else {
            return Ok(None);
        };
        if reality.flow() == xray_vless::addons::FLOW_VISION {
            return Err(xray_vless::VlessError::UnsupportedFlow(format!(
                "mux is not supported with flow {}; disable mux or drop the flow",
                xray_vless::addons::FLOW_VISION
            ))
            .into());
        }
        Ok(Some(Self::new(reality.clone(), concurrency)))
    }

    async fn dial_tunnel(&self) -> ProxyResult<MuxTunnel> {
        // The destination is a formality: command 3 headers carry no
        // address/port (docs/01a §8.1), but the request builder still wants
        // a well-formed value for logging.
        let mut conn = self
            .reality
            .connect_with_command(
                &Destination::domain(
                    xray_vless::mux::MUX_COOL_ADDRESS,
                    xray_vless::mux::MUX_COOL_PORT,
                ),
                Command::Mux,
            )
            .await?;
        conn.send_vless_request().await?;

        let transport = conn.into_transport()?;
        let (reader, writer) = tokio::io::split(transport);
        let reader = crate::handler::vless_outbound::VlessResponseLayer::new(reader);
        Ok(MuxTunnel::spawn(reader, writer, self.concurrency))
    }

    /// Open a session stream to `dest`, reusing a tunnel with capacity or
    /// dialing a new one. One retry on a fresh tunnel when the picked
    /// tunnel died in the race window.
    pub async fn connect(&self, dest: &Destination) -> ProxyResult<MuxStream> {
        let picked = {
            let mut tunnels = self.tunnels.lock();
            tunnels.retain(|t| !t.dead());
            tunnels.iter().find(|t| t.has_capacity()).cloned()
        };

        if let Some(tunnel) = picked {
            match tunnel.open(MuxTarget::tcp(dest.clone())).await {
                Ok(stream) => return Ok(stream),
                Err(e) => warn!("mux tunnel rejected a session, dialing fresh: {e}"),
            }
        }

        let fresh = self.dial_tunnel().await?;
        let stream = fresh.open(MuxTarget::tcp(dest.clone())).await?;
        self.tunnels.lock().push(fresh);
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Waker;
    use tokio::io::duplex;

    fn domain_target() -> MuxTarget {
        MuxTarget::tcp(Destination::domain("a.test", 80))
    }

    /// Drive the server side of a tunnel over an in-memory duplex.
    struct MockServer {
        io: tokio::io::DuplexStream,
        buf: BytesMut,
    }

    impl MockServer {
        fn new(io: tokio::io::DuplexStream) -> Self {
            Self {
                io,
                buf: BytesMut::new(),
            }
        }

        async fn read_frame(&mut self) -> Option<Frame> {
            loop {
                match parse_frame(&mut self.buf) {
                    Ok(Some(frame)) => return Some(frame),
                    Ok(None) => {}
                    Err(e) => panic!("mock server parse error: {e}"),
                }
                let mut scratch = [0u8; 4096];
                let n = self.io.read(&mut scratch).await.expect("mock read");
                if n == 0 {
                    return None;
                }
                self.buf.extend_from_slice(&scratch[..n]);
            }
        }

        async fn write_frame(&mut self, frame: &Frame) {
            let bytes = frame.to_bytes().unwrap();
            self.io.write_all(&bytes).await.unwrap();
            self.io.flush().await.unwrap();
        }
    }

    /// Spawn a tunnel over an in-memory duplex; returns the tunnel handle
    /// and the server end.
    fn spawn_tunnel(concurrency: usize) -> (MuxTunnel, MockServer) {
        spawn_tunnel_with_idle(concurrency, Duration::from_secs(16))
    }

    fn spawn_tunnel_with_idle(concurrency: usize, idle: Duration) -> (MuxTunnel, MockServer) {
        let (client, server) = duplex(64 * 1024);
        let (client_read, client_write) = tokio::io::split(client);
        let tunnel = MuxTunnel::spawn_with_idle(client_read, client_write, concurrency, idle);
        (tunnel, MockServer::new(server))
    }

    fn spawn_tunnel_with_capacity(concurrency: usize, capacity: usize) -> (MuxTunnel, MockServer) {
        let (client, server) = duplex(capacity);
        let (client_read, client_write) = tokio::io::split(client);
        let tunnel = MuxTunnel::spawn_with_idle(
            client_read,
            client_write,
            concurrency,
            Duration::from_secs(16),
        );
        (tunnel, MockServer::new(server))
    }

    /// Drive `poll_write` with a noop waker until the command queue is full
    /// and reports backpressure; the writer stays blocked on the socket.
    fn saturate(stream: &mut MuxStream) {
        let mut cx = Context::from_waker(Waker::noop());
        while let Poll::Ready(Ok(_)) = Pin::new(&mut *stream).poll_write(&mut cx, &[0x42; 1024]) {}
    }

    #[tokio::test]
    async fn writer_releases_one_bounded_batch_before_waking_a_blocked_sender() {
        struct CapacityOnWake {
            tx: mpsc::Sender<TunnelCmd>,
            available: AtomicUsize,
        }

        impl std::task::Wake for CapacityOnWake {
            fn wake(self: Arc<Self>) {
                self.available.store(self.tx.capacity(), Ordering::Relaxed);
            }
        }

        let (tx, rx) = mpsc::channel(WRITER_BATCH + 1);
        for id in 1..=WRITER_BATCH as u16 {
            tx.try_send(TunnelCmd::ReplyEnd { id }).unwrap();
        }
        tx.try_send(TunnelCmd::Shutdown).unwrap();

        let probe = Arc::new(CapacityOnWake {
            tx: tx.clone(),
            available: AtomicUsize::new(usize::MAX),
        });
        let waker = Waker::from(probe.clone());
        let mut reserve = std::pin::pin!(tx.reserve());
        assert!(
            reserve
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );

        let (writer, peer) = duplex(1024);
        writer_task(writer, rx, Arc::new(TunnelShared::new())).await;
        assert_eq!(probe.available.load(Ordering::Relaxed), WRITER_BATCH - 1);

        let mut server = MockServer::new(peer);
        for id in 1..=WRITER_BATCH as u16 {
            let frame = server.read_frame().await.unwrap();
            assert_eq!(frame.metadata.session_id, id);
            assert_eq!(frame.metadata.status, SessionStatus::End);
        }
        assert!(server.read_frame().await.is_none());
    }

    #[tokio::test]
    async fn first_payload_piggybacks_on_new_after_empty_write() {
        let (tunnel, mut server) = spawn_tunnel(8);

        let mut stream = tunnel.open(domain_target()).await.unwrap();
        assert_eq!(stream.write(&[]).await.unwrap(), 0);
        stream.write_all(b"hello").await.unwrap();

        let frame = server.read_frame().await.expect("frame");
        assert_eq!(frame.metadata.session_id, 1);
        assert_eq!(frame.metadata.status, SessionStatus::New);
        assert_eq!(frame.metadata.target.as_ref().unwrap().port(), 80);
        assert_eq!(frame.payload.as_deref(), Some(b"hello".as_slice()));
    }

    #[tokio::test]
    async fn test_session_announced_without_first_payload() {
        let (tunnel, mut server) = spawn_tunnel(8);

        let _stream = tunnel.open(domain_target()).await.unwrap();

        let frame = server.read_frame().await.expect("frame");
        assert_eq!(frame.metadata.status, SessionStatus::New);
        assert!(frame.payload.is_none(), "meta-only New after 100 ms");
        assert!(frame.metadata.options.is_empty());
    }

    #[test]
    fn writer_announcement_batch_reuses_pending_storage_and_domain_targets() {
        let costs = [(); 3].map(|()| {
            let mut book = WriterBook::default();
            let active = Arc::new(SessionHandle::new(1));
            active.set(SessionPhase::Open);
            let future = Instant::now() + Duration::from_secs(3600);
            for id in 2..50 {
                book.arm(Arc::new(SessionHandle::new(id)), domain_target(), future);
            }
            let first = Arc::new(SessionHandle::new(50));
            book.arm(first.clone(), domain_target(), future);
            let mut buf = BytesMut::with_capacity(4096);
            let (_, keeps) = crate::test_alloc::allocations_during(|| {
                for _ in 0..WRITER_BATCH {
                    assert!(matches!(book.announce(&active), OpeningGate::AlreadyOpen));
                }
            });
            let (_, idle) =
                crate::test_alloc::allocations_during(|| book.fire_due(&mut buf).unwrap());
            assert!(buf.is_empty());
            assert_eq!(book.pending.len(), 49);
            let (gate, new) = crate::test_alloc::allocations_during(|| book.announce(&first));
            assert!(matches!(gate, OpeningGate::Announce(target) if target == domain_target()));
            assert_eq!(first.phase(), SessionPhase::Open);
            let now = Instant::now();
            for opening in &mut book.pending {
                opening.deadline = now;
            }
            let (_, due) =
                crate::test_alloc::allocations_during(|| book.fire_due(&mut buf).unwrap());
            assert!(book.pending.is_empty());
            for id in 2..50 {
                let frame = parse_frame(&mut buf).unwrap().unwrap();
                assert_eq!(frame.metadata.session_id, id);
                assert_eq!(frame.metadata.status, SessionStatus::New);
                assert_eq!(frame.metadata.target, Some(domain_target()));
                assert!(frame.payload.is_none());
            }
            assert!(buf.is_empty());
            [keeps, idle, new, due]
        });
        assert_eq!(costs, [[0; 4]; 3]);
    }

    #[test]
    fn abandoned_session_batch_reclaim_reuses_storage_without_allocating() {
        const BATCH: u16 = 32;
        let shared = TunnelShared::new();
        let mut book = WriterBook::default();
        let settle = |book: &mut WriterBook, first: u16| {
            let mut receivers = Vec::with_capacity(BATCH as usize);
            for id in first..first + BATCH {
                let (tx, rx) = mpsc::channel::<Bytes>(1);
                let handle = shared.register(id, tx);
                arm(book, &handle, domain_target());
                assert!(handle.advance(SessionPhase::Opening, SessionPhase::Open));
                assert!(shared.mark_closing(&handle));
                receivers.push(rx);
            }
            receivers
        };

        let _warm = settle(&mut book, 1);
        let mut settled = 0usize;
        let mut buf = BytesMut::with_capacity(4096);
        book.collect_debt(&shared, &mut settled);
        book.reconcile_debt(&shared, &mut buf).unwrap();
        buf.clear();

        let _batch = settle(&mut book, 1 + BATCH);
        let ((), allocations) = crate::test_alloc::allocations_during(|| {
            book.collect_debt(&shared, &mut settled);
            book.reconcile_debt(&shared, &mut buf).unwrap();
        });
        let mut ends = Vec::new();
        while let Ok(Some(frame)) = parse_frame(&mut buf) {
            assert_eq!(frame.metadata.status, SessionStatus::End);
            ends.push(frame.metadata.session_id);
        }
        ends.sort_unstable();
        assert_eq!(ends, (1 + BATCH..=2 * BATCH).collect::<Vec<_>>());
        assert!(shared.sessions.lock().is_empty());
        assert_eq!(settled, 2 * BATCH as usize);
        assert_eq!(allocations, 0);
    }

    #[test]
    fn payload_consumes_only_the_matching_generation_of_a_pending_id() {
        let mut book = WriterBook::default();
        let stale = Arc::new(SessionHandle::new(7));
        let current = Arc::new(SessionHandle::new(7));
        arm(&mut book, &stale, domain_target());
        stale.set(SessionPhase::Closed);
        let target = MuxTarget::tcp(Destination::domain("current.test", 443));
        arm(&mut book, &current, target.clone());

        assert!(matches!(book.announce(&stale), OpeningGate::Silent));
        assert!(matches!(book.announce(&current), OpeningGate::Announce(t) if t == target));
        assert!(matches!(book.announce(&current), OpeningGate::AlreadyOpen));
        assert_eq!(book.pending.len(), 1);
        assert!(Arc::ptr_eq(&book.pending[0].handle, &stale));
    }

    #[test]
    fn due_openings_keep_fifo_order_after_payload_and_cancellation() {
        let mut book = WriterBook::default();
        let handles = [1, 2, 3, 4, 5, 6].map(|id| Arc::new(SessionHandle::new(id)));
        let start = Instant::now() - Duration::from_millis(100);
        for handle in &handles[..5] {
            book.arm(handle.clone(), domain_target(), start);
        }
        let later = start + Duration::from_secs(3600);
        book.arm(handles[5].clone(), domain_target(), later);
        assert!(matches!(
            book.announce(&handles[0]),
            OpeningGate::Announce(_)
        ));
        book.cancel(&handles[2]);
        let mut buf = BytesMut::new();
        book.fire_due(&mut buf).unwrap();
        for id in [2, 4, 5] {
            let frame = parse_frame(&mut buf).unwrap().unwrap();
            assert_eq!(frame.metadata.session_id, id);
            assert_eq!(frame.metadata.status, SessionStatus::New);
            assert!(frame.payload.is_none());
        }
        assert!(buf.is_empty());
        assert_eq!(book.pending.len(), 1);
        assert!(Arc::ptr_eq(&book.pending[0].handle, &handles[5]));
    }

    /// Arm one pending New for `handle`, as the writer's `Open` arm does.
    fn arm(book: &mut WriterBook, handle: &Arc<SessionHandle>, target: MuxTarget) {
        book.arm(handle.clone(), target, Instant::now());
    }

    /// The writer's arm index and its park deadline track the pending New
    /// frames: the earliest deadline drives the sleep, the fired entry
    /// leaves the index.
    #[test]
    fn test_deadline_mirror_tracks_armed_openings() {
        let shared = TunnelShared::new();
        let mut book = WriterBook::default();
        let (tx, _rx) = mpsc::channel(1);
        let handle = shared.register(1, tx);
        assert!(armed_deadline(&book.pending).is_none());

        let start = Instant::now() - Duration::from_millis(100);
        book.arm(handle.clone(), domain_target(), start);
        assert_eq!(book.pending.len(), 1);
        let deadline = start + Duration::from_millis(100);
        assert_eq!(armed_deadline(&book.pending), Some(deadline.into()));
        assert_eq!(
            decide_fire_due(&book.pending, deadline - Duration::from_nanos(1)),
            0
        );
        assert_eq!(decide_fire_due(&book.pending, deadline), 1);

        let mut buf = BytesMut::new();
        book.fire_due(&mut buf).expect("encode");
        assert!(book.pending.is_empty());
        assert_eq!(handle.phase(), SessionPhase::Open);
        assert!(armed_deadline(&book.pending).is_none());
        assert!(!buf.is_empty());
    }

    /// The pending-New index is keyed by the handle it carries, not by
    /// position: announcing or closing one session must leave every other
    /// arm intact so its deadline still emits exactly one metadata New.
    #[test]
    fn test_pending_index_survives_announce_and_close_of_other_sessions() {
        let shared = TunnelShared::new();
        let mut book = WriterBook::default();
        let handles = (1..=3).map(|id| {
            let (tx, _rx) = mpsc::channel::<Bytes>(1);
            shared.register(id, tx)
        });
        for handle in handles {
            arm(&mut book, &handle, domain_target());
        }
        let ids = |book: &WriterBook| {
            book.pending
                .iter()
                .map(|o| o.handle.id())
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&book), vec![1, 2, 3]);

        // The middle session announces itself; closing the first cancels
        // from the middle of the index. Both leave the third armed.
        assert!(matches!(
            book.announce(&shared.sessions.lock()[&2].handle.clone()),
            OpeningGate::Announce(_)
        ));
        assert_eq!(ids(&book), vec![1, 3]);

        // Closing the first session cancels its arm.
        book.cancel(&shared.sessions.lock()[&1].handle.clone());
        assert_eq!(ids(&book), vec![3]);
    }

    #[tokio::test]
    async fn test_subsequent_writes_are_keep_frames() {
        let (tunnel, mut server) = spawn_tunnel(8);

        let mut stream = tunnel.open(domain_target()).await.unwrap();
        stream.write_all(b"one").await.unwrap();
        let first = server.read_frame().await.unwrap();
        assert_eq!(first.metadata.status, SessionStatus::New);

        stream.write_all(b"two").await.unwrap();
        let second = server.read_frame().await.unwrap();
        assert_eq!(second.metadata.status, SessionStatus::Keep);
        assert_eq!(second.payload.as_deref(), Some(b"two".as_slice()));
    }

    #[tokio::test]
    async fn test_large_write_splits_at_stream_chunk_boundary() {
        let (tunnel, mut server) = spawn_tunnel(8);

        let mut stream = tunnel.open(domain_target()).await.unwrap();
        // One chunk plus an 808-byte remainder: exactly two frames.
        let payload = vec![0xABu8; MAX_STREAM_CHUNK_LEN + 808];
        stream.write_all(&payload).await.unwrap();

        let first = server.read_frame().await.unwrap();
        assert_eq!(first.metadata.status, SessionStatus::New);
        assert_eq!(first.payload.as_ref().unwrap().len(), MAX_STREAM_CHUNK_LEN);

        let second = server.read_frame().await.unwrap();
        assert_eq!(second.metadata.status, SessionStatus::Keep);
        assert_eq!(second.payload.as_ref().unwrap().len(), 808);
    }

    #[tokio::test]
    async fn ready_core_chunks_need_one_reader_wake_per_full_relay_buffer() {
        use xray_transport::relay::DEFAULT_RELAY_BUFFER_SIZE;

        #[derive(Default)]
        struct Wakes(AtomicUsize);

        impl std::task::Wake for Wakes {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let (tunnel, _server) = spawn_tunnel(1);
        let mut stream = tunnel.open(domain_target()).await.unwrap();
        let mut expected = Vec::new();
        for i in 0..16 {
            let chunk = Bytes::from(vec![i; 8192]);
            expected.extend_from_slice(&chunk);
            let frame = Frame::data(FrameMetadata::keep(stream.session_id()), chunk);
            handle_inbound_frame(frame, &tunnel.cmd_tx, &tunnel.shared)
                .await
                .unwrap();
        }
        tunnel.shared.forget_session(stream.session_id());

        let (mut writer, mut reader) = duplex(DEFAULT_RELAY_BUFFER_SIZE);
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut buf = vec![0; DEFAULT_RELAY_BUFFER_SIZE];
        let mut received = Vec::new();
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            assert!(
                Pin::new(&mut reader)
                    .poll_read(&mut cx, &mut ReadBuf::new(&mut buf))
                    .is_pending()
            );
            writer.write_all(&buf[..n]).await.unwrap();
            reader.read_exact(&mut buf[..n]).await.unwrap();
            received.extend_from_slice(&buf[..n]);
        }
        assert_eq!(received, expected);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 4);
    }

    #[tokio::test]
    async fn read_batch_preserves_partial_chunks_and_stops_at_the_buffer_boundary() {
        let (tunnel, _server) = spawn_tunnel(1);
        let mut stream = tunnel.open(domain_target()).await.unwrap();
        let tx = tunnel.shared.sessions.lock()[&stream.session_id()]
            .tx
            .clone();
        for chunk in [b"ab".as_slice(), b"", b"cdef", b"gh", b"ij"] {
            tx.try_send(Bytes::from_static(chunk)).unwrap();
        }

        let mut storage = [0; 5];
        let mut buf = ReadBuf::new(&mut storage);
        buf.put_slice(b"_");
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), b"_abcd");
        assert_eq!(stream.rx.len(), 2);
        assert_eq!(stream.read(&mut []).await.unwrap(), 0);
        assert_eq!(stream.read(&mut storage[..4]).await.unwrap(), 4);
        assert_eq!(&storage[..4], b"efgh");
        assert_eq!(stream.rx.len(), 1);
        assert_eq!(stream.read(&mut storage).await.unwrap(), 2);
        assert_eq!(&storage[..2], b"ij");
        assert!(
            Pin::new(&mut stream)
                .poll_read(&mut cx, &mut ReadBuf::new(&mut storage))
                .is_pending()
        );
    }

    #[tokio::test]
    async fn read_batch_limits_tiny_chunks_and_drains_the_tail_before_eof() {
        let (tunnel, _server) = spawn_tunnel(1);
        let mut stream = tunnel.open(domain_target()).await.unwrap();
        let tx = tunnel.shared.sessions.lock()[&stream.session_id()]
            .tx
            .clone();
        for byte in b"abcdef" {
            tx.try_send(Bytes::from_static(std::slice::from_ref(byte)))
                .unwrap();
        }
        drop(tx);
        tunnel.shared.forget_session(stream.session_id());

        let mut buf = [0; 8];
        assert_eq!(stream.read(&mut buf).await.unwrap(), 4);
        assert_eq!(&buf[..4], b"abcd");
        assert_eq!(stream.rx.len(), 2);
        assert_eq!(stream.read(&mut buf).await.unwrap(), 2);
        assert_eq!(&buf[..2], b"ef");
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn empty_keep_does_not_hide_following_payload() {
        let (tunnel, mut server) = spawn_tunnel(8);

        let mut stream = tunnel.open(domain_target()).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let _ = server.read_frame().await.unwrap(); // New+ping

        server
            .write_frame(&Frame::data(FrameMetadata::keep(1), Bytes::new()))
            .await;
        server
            .write_frame(&Frame::data(
                FrameMetadata::keep(1),
                Bytes::from_static(b"pong"),
            ))
            .await;

        let mut half = [0; 2];
        for expected in [b"po", b"ng"] {
            stream.read_exact(&mut half).await.unwrap();
            assert_eq!(&half, expected);
        }
    }

    #[tokio::test]
    async fn test_peer_end_delivers_eof_and_rejects_writes() {
        let (tunnel, mut server) = spawn_tunnel(8);

        let mut stream = tunnel.open(domain_target()).await.unwrap();
        stream.write_all(b"x").await.unwrap();
        let _ = server.read_frame().await.unwrap(); // New+x

        server.write_frame(&Frame::end(1, false)).await;

        let mut storage = [0; 16];
        let mut buf = ReadBuf::new(&mut storage);
        buf.put_slice(b"prefix");
        std::future::poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), b"prefix");

        let err = stream.write(b"y").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn test_tunnel_death_fails_writes_and_eof_reads() {
        let (tunnel, server) = spawn_tunnel(8);

        let mut stream = tunnel.open(domain_target()).await.unwrap();
        drop(server); // sever the connection

        // Reader task observes EOF and kills the tunnel; allow it to run.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let err = stream.write(b"data").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);

        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "reads EOF after tunnel death");
    }

    #[tokio::test]
    async fn test_unknown_session_data_triggers_end_reply() {
        let (tunnel, mut server) = spawn_tunnel(8);

        let _stream = tunnel.open(domain_target()).await.unwrap();
        let _ = server.read_frame().await.unwrap(); // meta-only New for id 1

        // Server sends data for a session the client never opened.
        server
            .write_frame(&Frame::data(
                FrameMetadata::keep(999),
                Bytes::from_static(b"ghost"),
            ))
            .await;

        // The client must reply End for the unknown session (docs/01a §8.3).
        let frame = server.read_frame().await.expect("End reply");
        assert_eq!(frame.metadata.session_id, 999);
        assert_eq!(frame.metadata.status, SessionStatus::End);
    }

    #[tokio::test]
    async fn test_stream_drop_closes_session_without_open() {
        let (tunnel, mut server) = spawn_tunnel(8);

        {
            let stream = tunnel.open(domain_target()).await.unwrap();
            drop(stream); // never wrote: Close must cancel the pending New
        }

        // No New frame for the cancelled session, and eventually the
        // connection stays quiet: read with a short timeout expecting none.
        let frame = tokio::time::timeout(Duration::from_millis(200), server.read_frame()).await;
        assert!(frame.is_err(), "no frame expected for cancelled session");
        assert_eq!(tunnel.shared.sessions.lock().len(), 0);
    }

    #[tokio::test]
    async fn test_stream_shutdown_sends_end() {
        let (tunnel, mut server) = spawn_tunnel(8);

        let mut stream = tunnel.open(domain_target()).await.unwrap();
        stream.write_all(b"bye").await.unwrap();
        let _ = server.read_frame().await.unwrap(); // New+bye

        stream.shutdown().await.unwrap();

        let frame = server.read_frame().await.expect("End after shutdown");
        assert_eq!(frame.metadata.status, SessionStatus::End);
        assert_eq!(frame.metadata.session_id, 1);
    }

    /// A write after `shutdown` reports the closed session instead of being
    /// queued and dropped by the writer.
    #[tokio::test]
    async fn test_write_after_shutdown_is_refused() {
        let (tunnel, mut server) = spawn_tunnel(8);

        let mut stream = tunnel.open(domain_target()).await.unwrap();
        stream.write_all(b"bye").await.unwrap();
        let _ = server.read_frame().await.unwrap(); // New+bye

        stream.shutdown().await.unwrap();

        let err = stream.write(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    /// A Close lost to a saturated command queue must still reach the wire:
    /// the synchronous closing phase makes the writer owe the End.
    #[tokio::test]
    async fn test_lost_close_still_ends_announced_session() {
        let (tunnel, mut server) = spawn_tunnel(8);

        let mut stream = tunnel.open(domain_target()).await.unwrap();
        stream.write_all(b"open").await.unwrap();
        let _ = server.read_frame().await.unwrap(); // New+open

        // Block the writer, then drop against the full queue: the Close
        // is silently lost, leaving only the phase transition.
        saturate(&mut stream);
        drop(stream);

        // Release the writer; the closing debt must produce the End.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let frame = tokio::time::timeout_at(deadline, server.read_frame())
                .await
                .expect("lost Close never reached the wire")
                .expect("tunnel closed before the End was emitted");
            if frame.metadata.session_id == 1 && frame.metadata.status == SessionStatus::End {
                break;
            }
        }
        assert!(tunnel.shared.sessions.lock().is_empty());
    }

    /// When `Drop`'s Close is lost to a saturated command queue, the session
    /// must not keep emitting payload: the writer pays one End and nothing
    /// else, rather than streaming Keep frames for up to one GC interval.
    #[tokio::test]
    async fn test_dropped_stream_emits_no_payload_after_close() {
        // Small socket buffer: the writer stalls after the first frame, so
        // the command queue fills while the test thread saturates it (the
        // current-thread runtime never schedules the writer in between).
        let (tunnel, mut server) = spawn_tunnel_with_capacity(8, 4096);

        let mut stream = tunnel.open(domain_target()).await.unwrap();
        stream.write_all(b"seed").await.unwrap();
        let first = server.read_frame().await.expect("New+seed");
        assert_eq!(first.metadata.status, SessionStatus::New);

        saturate(&mut stream);
        drop(stream);

        let mut keeps = 0;
        let mut ends = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while let Ok(Some(frame)) = tokio::time::timeout_at(deadline, server.read_frame()).await {
            assert_eq!(frame.metadata.session_id, 1);
            match frame.metadata.status {
                SessionStatus::Keep => keeps += 1,
                SessionStatus::End => {
                    ends += 1;
                    break;
                }
                other => panic!("unexpected frame {other:?}"),
            }
        }
        assert_eq!(ends, 1, "a dropped session ends exactly once");
        assert_eq!(keeps, 0, "queued payload must not follow the app's close");
        assert!(tunnel.shared.sessions.lock().is_empty());
    }

    #[tokio::test]
    async fn test_abandoned_pending_session_never_announces() {
        let (tunnel, mut server) = spawn_tunnel(16);

        let mut flood = tunnel.open(domain_target()).await.unwrap();
        flood.write_all(b"x").await.unwrap();
        let _ = server.read_frame().await.unwrap(); // session 1 announced

        // Session 2 stays pending: announced neither by payload nor, after
        // the drop below, by the 100 ms deadline.
        let probe = tunnel
            .open(MuxTarget::tcp(Destination::domain("p.test", 443)))
            .await
            .unwrap();

        // Block the writer on a full socket, then lose the probe's Close
        // in the saturated queue.
        saturate(&mut flood);
        drop(probe);

        // Release the writer: under any Open/deadline/sweep ordering, the
        // abandoned probe session must never be announced.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while let Ok(Some(frame)) = tokio::time::timeout_at(deadline, server.read_frame()).await {
            assert!(
                !(frame.metadata.session_id == 2 && frame.metadata.status == SessionStatus::New),
                "meta-only New for an abandoned pending session",
            );
        }

        // The announced session still closes normally once its own Close
        // fits; both table entries must be gone afterwards.
        drop(flood);
        let cleanup = tokio::time::Instant::now() + Duration::from_secs(3);
        while !tunnel.shared.sessions.lock().is_empty() {
            assert!(
                tokio::time::Instant::now() < cleanup,
                "session table not reclaimed after drop",
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// A Data command hitting a session the reader reclaimed (peer End, or
    /// the kill()/sweep fingerprint) must not upgrade it to Opened: no New
    /// frame may reach the wire, and the stream refuses the write once its
    /// phase is terminal. Guards the writer's `Opening -> Open` transition,
    /// which the deadline arm alone does not cover when payload wins the
    /// race against the deadline.
    #[tokio::test]
    async fn test_data_for_reclaimed_session_never_announces() {
        let (tunnel, mut server) = spawn_tunnel(8);

        let mut target = tunnel.open(domain_target()).await.unwrap();
        // Sentinel session: its New+payload on the wire proves the writer
        // consumed the batch holding the target's Open, so the target is
        // writer-side Pending when its table row disappears.
        let mut sentinel = tunnel
            .open(MuxTarget::tcp(Destination::domain("s.test", 443)))
            .await
            .unwrap();
        sentinel.write_all(b"seed").await.unwrap();

        let frame = server.read_frame().await.unwrap();
        assert_eq!(frame.metadata.session_id, sentinel.session_id());
        assert_eq!(frame.metadata.status, SessionStatus::New);

        // The reader reclaims the target between the queued Open and the
        // queued Data for it.
        tunnel.shared.forget_session(target.session_id());

        // The stream refuses the write once its phase is terminal; the
        // writer would otherwise hold a queued Data for a row it lost.
        let err = target.write_all(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        // Neither the piggybacked New nor the deadline's metadata-only New
        // may reach the wire for the reclaimed session. The sentinel's row
        // must survive untouched: the tunnel itself is not dead.
        let frame = tokio::time::timeout(Duration::from_millis(300), server.read_frame()).await;
        assert!(
            frame.is_err(),
            "announced a session whose table row was already reclaimed",
        );
        assert!(
            tunnel
                .shared
                .sessions
                .lock()
                .contains_key(&sentinel.session_id())
        );
    }

    #[tokio::test]
    async fn queued_data_after_peer_end_leaves_next_session_intact() {
        let (tunnel, mut server) = spawn_tunnel_with_capacity(1, 1);
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut old = tunnel.open(domain_target()).await.unwrap();
            old.write_all(b"seed").await.unwrap();
            let prefix = server.io.read_u8().await.unwrap();
            server.buf.extend_from_slice(&[prefix]);

            old.write_all(b"late").await.unwrap();
            server
                .write_frame(&Frame::end(old.session_id(), false))
                .await;
            assert_eq!(old.read(&mut [0]).await.unwrap(), 0);
            let mut next = tunnel.open(domain_target()).await.unwrap();
            assert_ne!(next.session_id(), old.session_id());
            next.write_all(b"fresh").await.unwrap();

            for (id, payload) in [
                (old.session_id(), &b"seed"[..]),
                (next.session_id(), &b"fresh"[..]),
            ] {
                let frame = server.read_frame().await.unwrap();
                assert_eq!(frame.metadata.session_id, id);
                assert_eq!(frame.metadata.status, SessionStatus::New);
                assert_eq!(frame.payload.as_deref(), Some(payload));
            }
            next.write_all(b"live").await.unwrap();
            let frame = server.read_frame().await.unwrap();
            assert_eq!(frame.metadata.session_id, next.session_id());
            assert_eq!(frame.metadata.status, SessionStatus::Keep);
            assert_eq!(frame.payload.as_deref(), Some(&b"live"[..]));
        })
        .await
        .expect("backpressured tunnel failed to resume");
    }

    #[test]
    fn announcement_racing_drop_still_owes_exactly_one_end() {
        let shared = TunnelShared::new();
        let mut book = WriterBook::default();
        let (tx, _rx) = mpsc::channel(1);
        let handle = shared.register(7, tx);
        arm(&mut book, &handle, domain_target());
        let observed = handle.phase();
        assert!(matches!(book.announce(&handle), OpeningGate::Announce(_)));
        assert!(shared.abandon_from(&handle, observed));
        assert!(!shared.abandon_from(&handle, observed));
        assert_eq!(handle.phase(), SessionPhase::ClosingAnnounced);
        assert_eq!(shared.debt.load(Ordering::Acquire), 1);
        let mut buf = BytesMut::new();
        let mut settled = 0;
        book.collect_debt(&shared, &mut settled);
        book.reconcile_debt(&shared, &mut buf).unwrap();
        let end = parse_frame(&mut buf).unwrap().unwrap();
        assert_eq!(end.metadata.session_id, 7);
        assert_eq!(end.metadata.status, SessionStatus::End);
        assert!(buf.is_empty());
        assert!(!shared.close_session(&handle));
        assert!(!shared.abandon_from(&handle, observed));
    }

    /// `Opening` announces exactly once, `Drop` moves a live phase to the
    /// matching closing phase, and the writer's terminal transition owes an
    /// End only after the New left the wire.
    #[test]
    fn test_session_phase_transitions() {
        let shared = TunnelShared::new();
        let mut book = WriterBook::default();
        let (tx, _rx) = mpsc::channel::<Bytes>(1);
        let target = domain_target();
        let handle = shared.register(7, tx);
        assert_eq!(handle.phase(), SessionPhase::Opening);

        // The Open command arms the New deadline; the first payload then
        // wins the Opening -> Open transition.
        arm(&mut book, &handle, target);
        assert!(matches!(
            book.announce(&handle),
            OpeningGate::Announce(ref target) if target.port() == 80
        ));
        assert!(book.pending.is_empty(), "the announce consumed the arm");
        assert_eq!(handle.phase(), SessionPhase::Open);
        assert!(matches!(book.announce(&handle), OpeningGate::AlreadyOpen));

        // Dropping an announced stream moves it to ClosingAnnounced...
        assert!(shared.mark_closing(&handle));
        assert_eq!(handle.phase(), SessionPhase::ClosingAnnounced);
        assert!(!shared.mark_closing(&handle), "closing is not re-entered");
        assert!(matches!(book.announce(&handle), OpeningGate::Silent));

        // ...and the writer's Close pays exactly one End.
        assert!(shared.close_session(&handle));
        assert_eq!(handle.phase(), SessionPhase::Closed);
        assert!(
            !shared.close_session(&handle),
            "a closed session owes no End"
        );
        assert!(!shared.sessions.lock().contains_key(&7));

        // An unannounced session is cancelled without an End.
        let (tx, _rx) = mpsc::channel::<Bytes>(1);
        let handle = shared.register(8, tx);
        arm(&mut book, &handle, domain_target());
        assert!(shared.mark_closing(&handle));
        assert_eq!(handle.phase(), SessionPhase::ClosingUnannounced);
        assert!(
            !shared.close_session(&handle),
            "cancelled New must not emit End"
        );
        assert_eq!(handle.phase(), SessionPhase::Closed);
    }

    /// A receiver dropped without the stream's `Drop` (a leaked stream) is
    /// still detected and turned into the terminal transition.
    #[test]
    fn test_leaked_receiver_is_swept_into_closing() {
        let shared = TunnelShared::new();
        let mut book = WriterBook::default();
        let (tx, rx) = mpsc::channel::<Bytes>(1);
        let handle = shared.register(9, tx);
        arm(&mut book, &handle, domain_target());
        assert!(matches!(book.announce(&handle), OpeningGate::Announce(_)));
        drop(rx);

        shared.sweep_abandoned();
        assert_eq!(handle.phase(), SessionPhase::ClosingAnnounced);
        assert!(
            shared.close_session(&handle),
            "the sweep still owes the End"
        );
    }

    #[tokio::test]
    async fn graceful_drop_drains_queued_data_before_end_even_after_sweep() {
        let (tunnel, mut server) = spawn_tunnel(8);
        let mut stream = tunnel.open(domain_target()).await.unwrap();
        for i in 0..=WRITER_BATCH {
            stream.write_all(&[i as u8]).await.unwrap();
        }
        stream.shutdown().await.unwrap();
        drop(stream);
        tunnel.shared.sweep_abandoned();

        tokio::time::timeout(Duration::from_secs(2), async {
            for i in 0..=WRITER_BATCH {
                let frame = server.read_frame().await.unwrap();
                let status = if i == 0 {
                    SessionStatus::New
                } else {
                    SessionStatus::Keep
                };
                assert_eq!(frame.metadata.status, status);
                assert_eq!(frame.payload.as_deref(), Some([i as u8].as_slice()));
            }
            assert_eq!(
                server.read_frame().await.unwrap().metadata.status,
                SessionStatus::End
            );
        })
        .await
        .expect("queued payload and end must reach the peer");
    }

    #[tokio::test]
    async fn test_shutdown_backpressure_retries_then_single_end() {
        let (tunnel, mut server) = spawn_tunnel_with_idle(8, Duration::from_millis(200));

        let mut stream = tunnel.open(domain_target()).await.unwrap();
        stream.write_all(b"x").await.unwrap();
        let _ = server.read_frame().await.unwrap(); // New+x
        saturate(&mut stream);

        // Saturated queue: shutdown must park instead of dropping the End.
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            matches!(Pin::new(&mut stream).poll_shutdown(&mut cx), Poll::Pending),
            "shutdown must park on a saturated command queue",
        );

        // Release the socket in the background so the parked shutdown can
        // complete; collect everything the server receives until EOF.
        let drain = tokio::spawn(async move {
            let mut ends = 0;
            while let Some(frame) = server.read_frame().await {
                if frame.metadata.session_id == 1 && frame.metadata.status == SessionStatus::End {
                    ends += 1;
                }
            }
            ends
        });
        stream
            .shutdown()
            .await
            .expect("shutdown completes after drain");
        drop(stream);

        let ends = tokio::time::timeout(Duration::from_secs(5), drain)
            .await
            .expect("drain hung")
            .expect("drain panicked");
        assert_eq!(ends, 1, "exactly one End after the retried shutdown");
        assert!(tunnel.shared.sessions.lock().is_empty());
    }

    #[tokio::test]
    async fn test_shutdown_on_dead_tunnel_maps_to_ready_ok() {
        let (tunnel, server) = spawn_tunnel(8);

        let mut stream = tunnel.open(domain_target()).await.unwrap();
        drop(server); // reader observes EOF, kills the tunnel, writer exits

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(tunnel.dead());

        // The writer is gone: shutdown must map the closed channel to
        // Ready(Ok) instead of retrying against a dead tunnel forever.
        stream
            .shutdown()
            .await
            .expect("dead-tunnel shutdown completes");
    }

    #[tokio::test]
    async fn test_idle_tunnel_closes_after_quiet_interval() {
        let (tunnel, mut server) = spawn_tunnel_with_idle(8, Duration::from_millis(60));

        {
            let stream = tunnel.open(domain_target()).await.unwrap();
            drop(stream); // session cancelled; tunnel goes fully idle
        }

        // First monitor check sees allocated=1 != 0 (baseline); the second
        // sees no change and shuts the tunnel down.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(tunnel.dead());

        // Server end hits EOF once the writer task exits.
        let mut scratch = [0u8; 16];
        let n = server.io.read(&mut scratch).await.unwrap();
        assert_eq!(n, 0, "idle tunnel must close the connection");
    }

    #[tokio::test]
    async fn test_concurrent_sessions_share_one_tunnel() {
        let (tunnel, mut server) = spawn_tunnel(8);

        let mut s1 = tunnel.open(domain_target()).await.unwrap();
        let mut s2 = tunnel
            .open(MuxTarget::tcp(Destination::domain("b.test", 443)))
            .await
            .unwrap();

        s1.write_all(b"one").await.unwrap();
        s2.write_all(b"two").await.unwrap();

        let f1 = server.read_frame().await.unwrap();
        let f2 = server.read_frame().await.unwrap();
        assert_eq!(f1.metadata.session_id, 1);
        assert_eq!(f1.payload.as_deref(), Some(b"one".as_slice()));
        assert_eq!(f2.metadata.session_id, 2);
        assert_eq!(f2.payload.as_deref(), Some(b"two".as_slice()));
        assert_eq!(f2.metadata.target.as_ref().unwrap().port(), 443);

        // Server echoes to both sessions; each stream sees only its own.
        server
            .write_frame(&Frame::data(
                FrameMetadata::keep(2),
                Bytes::from_static(b"E2"),
            ))
            .await;
        server
            .write_frame(&Frame::data(
                FrameMetadata::keep(1),
                Bytes::from_static(b"E1"),
            ))
            .await;

        let mut buf = [0u8; 8];
        let n2 = s2.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"E2");
        let n1 = s1.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], b"E1");
    }

    #[tokio::test]
    async fn stale_capacity_checks_cannot_overbook_the_last_slot() {
        let (tunnel, _server) = spawn_tunnel(1);
        let other = tunnel.clone();
        assert!(tunnel.has_capacity() && other.has_capacity());
        let (a, b) = tokio::join!(tunnel.open(domain_target()), other.open(domain_target()));
        assert_ne!(a.is_ok(), b.is_ok());
        assert_eq!(tunnel.shared.active_sessions(), 1);
        assert_eq!(tunnel.shared.allocated_total(), 1);
    }

    #[tokio::test]
    async fn cancelled_and_rejected_writer_reservations_consume_no_capacity() {
        let (cmd_tx, rx) = mpsc::channel(1);
        let tunnel = MuxTunnel {
            shared: Arc::new(TunnelShared::new()),
            cmd_tx,
            concurrency: 1,
        };
        let permit = tunnel.cmd_tx.reserve().await.unwrap();
        {
            let mut open = std::pin::pin!(tunnel.open(domain_target()));
            assert!(
                open.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        drop(permit);
        drop(rx);
        assert!(tunnel.open(domain_target()).await.is_err());
        assert_eq!(tunnel.shared.active_sessions(), 0);
        assert_eq!(tunnel.shared.allocated_total(), 0);
    }

    /// The per-tunnel concurrency cap (`concurrency`) is a session-table
    /// limit: a dropped session frees its slot once the writer pays its
    /// terminal transition.
    #[tokio::test]
    async fn test_concurrency_cap_stops_new_sessions_until_finalized() {
        let (tunnel, _server) = spawn_tunnel(2);
        assert!(tunnel.has_capacity());

        let _first = tunnel.open(domain_target()).await.unwrap();
        let second = tunnel.open(domain_target()).await.unwrap();
        assert!(
            !tunnel.has_capacity(),
            "concurrency cap must stop new sessions"
        );

        drop(second);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !tunnel.has_capacity() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "a closed session must release its concurrency slot"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The lifetime cap (`MAX_SESSIONS_PER_TUNNEL`) counts allocations, not
    /// live sessions: a tunnel that allocated its quota is never reused.
    #[tokio::test]
    async fn test_lifetime_cap_stops_new_sessions() {
        let (tunnel, _server) = spawn_tunnel(MAX_SESSIONS_PER_TUNNEL * 2);
        let mut streams = Vec::new();
        for _ in 0..MAX_SESSIONS_PER_TUNNEL {
            streams.push(tunnel.open(domain_target()).await.unwrap());
        }
        tunnel.shared.forget_session(streams[0].session_id());
        assert!(tunnel.open(domain_target()).await.is_err());
        assert_eq!(
            tunnel.shared.allocated.load(Ordering::SeqCst),
            MAX_SESSIONS_PER_TUNNEL
        );
        assert!(
            !tunnel.has_capacity(),
            "lifetime session cap must stop new sessions"
        );
    }

    #[test]
    fn test_mux_config_concurrency_semantics() {
        // Config semantics: <0 disables, 0 selects the default of 8.
        let off = MuxConfig {
            enabled: true,
            concurrency: -1,
        };
        assert_eq!(off.effective_concurrency(), None);

        let unset = MuxConfig {
            enabled: true,
            concurrency: 0,
        };
        assert_eq!(
            unset.effective_concurrency(),
            Some(crate::config::outbound::DEFAULT_MUX_CONCURRENCY)
        );

        let disabled = MuxConfig {
            enabled: false,
            concurrency: 16,
        };
        assert_eq!(disabled.effective_concurrency(), None);

        let custom = MuxConfig {
            enabled: true,
            concurrency: 32,
        };
        assert_eq!(custom.effective_concurrency(), Some(32));
    }

    #[test]
    fn reply_end_stale_command_never_kills_a_row_registered_after_judgment() {
        let shared = TunnelShared::new();
        let mut book = WriterBook::default();
        assert!(shared.still_absent(999));
        let (tx, _rx) = mpsc::channel::<Bytes>(1);
        let handle = shared.register(999, tx);
        arm(&mut book, &handle, domain_target());
        assert!(!shared.still_absent(999));
        let mut buf = BytesMut::new();
        if shared.still_absent(999) {
            encode_frame(&mut buf, &Frame::end(999, false)).unwrap();
        }
        assert!(buf.is_empty());
        assert!(shared.sessions.lock().contains_key(&999));
        assert_eq!(handle.phase(), SessionPhase::Opening);
        assert_eq!(book.pending.len(), 1);
        assert_eq!(book.pending[0].handle.id(), 999);
    }

    #[test]
    fn peer_closed_for_a_replaced_handle_never_forgets_the_new_row() {
        let shared = TunnelShared::new();
        let (tx, _rx) = mpsc::channel::<Bytes>(1);
        let old_handle = shared.register(5, tx);
        shared.sessions.lock().remove(&5);
        old_handle.set(SessionPhase::Closed);
        let (tx, _rx) = mpsc::channel::<Bytes>(1);
        let new_handle = shared.register(5, tx);
        assert!(!shared.forget_session_if_handle(&old_handle));
        assert!(shared.sessions.lock().contains_key(&5));
        assert_eq!(new_handle.phase(), SessionPhase::Opening);
        assert!(shared.forget_session_if_handle(&new_handle));
        assert!(!shared.sessions.lock().contains_key(&5));
        assert_eq!(new_handle.phase(), SessionPhase::Closed);
    }

    #[test]
    fn close_in_same_batch_silences_a_due_pending_new() {
        let shared = TunnelShared::new();
        let mut book = WriterBook::default();
        let (tx, _rx) = mpsc::channel::<Bytes>(1);
        let handle = shared.register(1, tx);
        arm(&mut book, &handle, domain_target());
        book.pending[0].deadline = Instant::now() - FIRST_PAYLOAD_TIMEOUT;
        assert!(shared.mark_closing(&handle));
        assert_eq!(handle.phase(), SessionPhase::ClosingUnannounced);
        let decision = decide_close(handle.phase(), true);
        assert!(decision.cancel_pending);
        if decision.cancel_pending {
            book.cancel(&handle);
        }
        assert!(book.pending.is_empty());
        assert_eq!(decide_fire_due(&book.pending, Instant::now()), 0);
        let mut buf = BytesMut::new();
        book.fire_due(&mut buf).unwrap();
        assert!(buf.is_empty());
        assert_eq!(handle.phase(), SessionPhase::ClosingUnannounced);
    }

    #[test]
    fn collect_predicate_unchanged_counter_collects_nothing_and_changed_counter_collects_only_closing_rows_once()
     {
        let shared = TunnelShared::new();
        let mut book = WriterBook::default();
        let mut receivers = Vec::new();
        for id in 1..=4u16 {
            let (tx, rx) = mpsc::channel::<Bytes>(1);
            let handle = shared.register(id, tx);
            match id {
                1 => assert!(handle.advance(SessionPhase::Opening, SessionPhase::Open)),
                3 => assert!(shared.mark_closing(&handle)),
                4 => {
                    assert!(handle.advance(SessionPhase::Opening, SessionPhase::Open));
                    assert!(shared.mark_closing(&handle));
                }
                _ => {}
            }
            receivers.push(rx);
        }
        let mut settled = 0usize;
        book.collect_debt(&shared, &mut settled);
        let mut ids: Vec<u16> = book.debt.iter().map(|(h, _)| h.id()).collect();
        ids.sort_unstable();
        assert_eq!(ids, vec![3, 4]);
        assert_eq!(settled, 2);
        book.collect_debt(&shared, &mut settled);
        assert_eq!(book.debt.len(), 2);
    }

    #[test]
    fn reconcile_batch_frozen_before_peer_end_still_ends_both_sessions() {
        let shared = TunnelShared::new();
        let mut book = WriterBook::default();
        let mut receivers = Vec::new();
        for id in 1..=2u16 {
            let (tx, rx) = mpsc::channel::<Bytes>(1);
            let handle = shared.register(id, tx);
            assert!(handle.advance(SessionPhase::Opening, SessionPhase::Open));
            assert!(shared.mark_closing(&handle));
            receivers.push(rx);
        }
        let mut settled = 0usize;
        book.collect_debt(&shared, &mut settled);
        assert_eq!(book.debt.len(), 2);
        let first = book.debt.front().unwrap().0.clone();
        let second = book.debt.back().unwrap().0.clone();
        assert_eq!(first.phase(), SessionPhase::ClosingAnnounced);
        assert_eq!(second.phase(), SessionPhase::ClosingAnnounced);
        book.freeze_debt();
        let mut buf = BytesMut::new();
        assert!(book.pay_next_debt(&shared, &mut buf).unwrap());
        assert!(shared.forget_session_if_handle(&second));
        assert_eq!(second.phase(), SessionPhase::Closed);
        assert!(book.pay_next_debt(&shared, &mut buf).unwrap());
        assert!(book.debt.is_empty());
        for handle in [first, second] {
            let frame = parse_frame(&mut buf).unwrap().unwrap();
            assert_eq!(frame.metadata.status, SessionStatus::End);
            assert_eq!(frame.metadata.session_id, handle.id());
        }
        assert!(buf.is_empty());
        assert!(shared.sessions.lock().is_empty());
    }

    #[test]
    fn announce_gate_is_silent_in_closing_unannounced_and_closed() {
        for phase in [
            SessionPhase::ClosingUnannounced,
            SessionPhase::ClosingAnnounced,
            SessionPhase::Closed,
        ] {
            assert_eq!(
                decide_announce(phase, || panic!("unexpected pending scan")),
                OpeningGate::Silent
            );
        }
        assert_eq!(
            decide_announce(SessionPhase::Open, || panic!("unexpected pending scan")),
            OpeningGate::AlreadyOpen
        );
        assert_eq!(
            decide_announce(SessionPhase::Opening, || None),
            OpeningGate::Silent
        );
        assert_eq!(
            decide_announce(SessionPhase::Opening, || Some(3)),
            OpeningGate::Announce(3)
        );
    }

    #[test]
    fn fire_due_cas_loss_consumes_arm_without_emitting_new() {
        let shared = TunnelShared::new();
        let mut book = WriterBook::default();
        let (tx, _rx) = mpsc::channel::<Bytes>(1);
        let handle = shared.register(1, tx);
        arm(&mut book, &handle, domain_target());
        book.pending[0].deadline = Instant::now() - FIRST_PAYLOAD_TIMEOUT;
        assert!(handle.advance(SessionPhase::Opening, SessionPhase::Open));
        assert_eq!(decide_fire_due(&book.pending, Instant::now()), 1);
        assert_eq!(book.pending[0].handle.id(), 1);
        assert_eq!(book.pending[0].target, domain_target());
        let mut buf = BytesMut::new();
        book.fire_due(&mut buf).unwrap();
        assert!(buf.is_empty());
        assert!(book.pending.is_empty());
        assert_eq!(handle.phase(), SessionPhase::Open);
    }

    #[test]
    fn reply_end_for_a_truly_absent_id_still_emits_end() {
        let shared = TunnelShared::new();
        let mut buf = BytesMut::new();
        assert!(shared.still_absent(999));
        if shared.still_absent(999) {
            encode_frame(&mut buf, &Frame::end(999, false)).unwrap();
        }
        let frame = parse_frame(&mut buf).unwrap().unwrap();
        assert_eq!(frame.metadata.session_id, 999);
        assert_eq!(frame.metadata.status, SessionStatus::End);
    }
}
