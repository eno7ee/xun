//! XHTTP server hub (01a §10.6): serve one underlying stream (h2c prior
//! knowledge or h1, sniffed from the first bytes), validate
//! host/path/padding, run the session table, and hand each completed proxy
//! session to the acceptor as a plain duplex stream.
//!
//! Response-header order: host/path failures 404 bare; every response after
//! that carries CORS and `X-Padding`; OPTIONS short-circuits to 200 before
//! padding validation.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::{CancellationToken, PollSender};
use tokio_util::task::TaskTracker;
use tracing::{debug, info, warn};

use super::h1::{H1RequestBody, H1RequestBodyFraming, HEAD_BUDGET, request_body_framing};
use super::h2help::{
    H2_CONNECTION_WINDOW, H2_STREAM_WINDOW, H2BodyReader, h2_io_error, pump_to_send_stream,
};
use super::padding::{extract_padding, generate_padding, random_padding_length, validate_padding};
use super::queue::{UploadQueue, UploadQueueTx};
use super::{XHttpConfig, XHttpMode, rand_between};
use crate::prefixed::Prefixed;

/// Server-side settings (the subset the hub consumes).
#[derive(Debug, Clone)]
pub struct XHttpServerConfig {
    /// Transport settings (path, padding ranges, SSE header switch...).
    pub cfg: XHttpConfig,
    /// Configured host allowlist (`xhttpSettings.host`); `None` disables the
    /// host check.
    pub host: Option<String>,
}

/// One completed proxy session handed to the acceptor: reads are the
/// reassembled uploads (or the stream-one request body), writes go to the
/// download response.
pub struct XHttpServerStream {
    reader: SessionReader,
    /// Poll-friendly downlink queue (`PollSender` registers a real waker
    /// while the pump is busy, so a stalled downlink parks the writer).
    writer: Option<PollSender<Bytes>>,
    /// Keeps the downlink pump task alive until the stream drops.
    _pump: tokio::task::JoinHandle<()>,
}

enum SessionReader {
    Queue(UploadQueue),
    H2Body(H2BodyReader),
    H1Body(Box<dyn AsyncRead + Unpin + Send>),
}

impl AsyncRead for XHttpServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.reader {
            SessionReader::Queue(queue) => Pin::new(queue).poll_read(cx, buf),
            SessionReader::H2Body(reader) => Pin::new(reader).poll_read(cx, buf),
            SessionReader::H1Body(reader) => Pin::new(reader).poll_read(cx, buf),
        }
    }
}

/// Channel depth for the downlink pump of each accepted session (chunks
/// queued ahead of the pump; the pump flushes each individually).
const DOWNLINK_CHANNEL_CHUNKS: usize = 8;

impl AsyncWrite for XHttpServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(sender) = self.writer.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "xhttp downlink closed",
            )));
        };
        if buf.is_empty() {
            // Ok(0) is the convention for an empty write.
            return Poll::Ready(Ok(0));
        }
        // Reserving a channel slot registers a real waker, so a stalled
        // downlink parks the writer instead of spinning.
        match sender.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "xhttp downlink closed",
            ))),
            Poll::Ready(Ok(())) => {
                let _ = sender.send_item(Bytes::copy_from_slice(buf));
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Closing the sender ends the downlink pump, which ends the h2
        // stream (END_STREAM) or the h1 connection.
        if let Some(sender) = self.writer.as_mut() {
            sender.close();
        }
        self.writer.take();
        Poll::Ready(Ok(()))
    }
}

/// Shared session table across the underlying connections of one listener
/// (h1 pools and the separate download connection all land on the same table).
pub struct SessionTable {
    inner: Mutex<HashMap<String, SessionSlot>>,
    max_buffered: usize,
    /// How long an entry may sit unconnected before its reaper removes it,
    /// and how long a GET-end tombstone survives. A field only so the
    /// in-file checks can shrink it — production always passes
    /// [`SessionTable::new`]'s 30s.
    ttl: Duration,
    /// Monotonic slot generation, assigned under the table lock. Every phase
    /// carries the generation it was written under, and every event that can
    /// arrive late names the generation it belongs to, so a stale event never
    /// touches a slot written after it.
    ///
    /// Atomic rather than table-locked: uniqueness is all a generation needs,
    /// and the counter must be readable while the table lock is held.
    next_generation: AtomicU64,
}

/// Upload admission verdict for a GET-ended (tombstoned) session id: the
/// proxy session is over and its queue would feed nobody. The handlers
/// answer 409, consistent with the existing stream-up conflict.
#[derive(Debug)]
struct SessionGone;

/// One lifecycle event. Every write to the table is exactly one of these, and
/// the events that can arrive late carry the generation they belong to, so a
/// stale event can never move the slot that superseded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotEvent {
    /// An upload request arrived ([`SessionTable::upsert`]).
    Upload,
    /// A download GET arrived ([`SessionTable::mark_connected`]).
    DownloadStarted,
    /// The download GET holding `generation` ended.
    DownloadEnded { generation: u64 },
    /// The pre-GET reaper armed for `generation` fired.
    PreGetReaper { generation: u64 },
    /// The tombstone reaper armed for `generation` fired.
    TombstoneReaper { generation: u64 },
}

/// One session-table slot: the phase plus the state that phase owns. Every
/// phase carries the generation it was written under.
#[derive(Clone)]
enum SessionSlot {
    /// Uploads registered, download GET not yet seen.
    Unconnected {
        queue: UploadQueue,
        tx: UploadQueueTx,
        generation: u64,
    },
    /// Download GET arrived; `generation` names the download that owns it.
    Connected {
        queue: UploadQueue,
        tx: UploadQueueTx,
        generation: u64,
    },
    /// GET ended: uploads are refused until this generation's reaper clears
    /// the slot, or a fresh download GET replaces it.
    Expired { generation: u64 },
}

impl SessionSlot {
    /// The generation this slot was written under.
    fn generation(&self) -> u64 {
        match self {
            Self::Unconnected { generation, .. }
            | Self::Connected { generation, .. }
            | Self::Expired { generation } => *generation,
        }
    }

    /// The queue and push handle this slot holds; a tombstone holds none.
    fn handles(&self) -> Option<(&UploadQueue, &UploadQueueTx)> {
        match self {
            Self::Unconnected { queue, tx, .. } | Self::Connected { queue, tx, .. } => {
                Some((queue, tx))
            }
            Self::Expired { .. } => None,
        }
    }

    /// Slot admission grants push access, not ownership of the reader tail.
    fn upload_target(&self) -> Result<UploadQueueTx, SessionGone> {
        self.handles().map(|(_, tx)| tx.clone()).ok_or(SessionGone)
    }
}

/// A download GET's hold on its slot: the queue it streams and the generation
/// it registered under. Ending the download names that generation, so a late
/// end can only ever tombstone its own slot.
struct DownloadClaim {
    queue: UploadQueue,
    end: DownloadEnd,
}

/// Either the handler (including response-header cancellation) or its pump
/// can end this generation. Only the first end of the current generation wins.
#[derive(Clone)]
struct DownloadEnd {
    table: Arc<SessionTable>,
    session: Arc<str>,
    generation: u64,
    runtime: tokio::runtime::Handle,
}

impl DownloadEnd {
    async fn drive(self, pump: impl Future<Output = ()>) {
        pump.await;
    }
}

impl Drop for DownloadEnd {
    fn drop(&mut self) {
        self.table.end_download(self);
    }
}

/// What one [`step`] call did to the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepLease {
    Created,
    Moved,
    Unchanged,
    Deleted,
}

/// Transition function: the successor state for `event` and what the event
/// did. `slot == None` is the absent state.
///
/// | from             | event                    | successor        |
/// |------------------|--------------------------|------------------|
/// | absent           | upload                   | `Unconnected`    |
/// | any slot         | upload                   | unchanged        |
/// | absent           | download                 | `Connected`      |
/// | `Unconnected`    | download                 | `Connected`, same queue |
/// | `Connected(g)`   | download                 | `Connected`, same queue, new generation |
/// | `Expired`        | download                 | `Connected`, fresh queue |
/// | `Connected(g)`   | download end of `g`      | `Expired`        |
/// | any other slot   | download end             | unchanged        |
/// | `Unconnected(g)` | pre-GET TTL of `g`       | absent           |
/// | `Expired(g)`     | tombstone TTL of `g`     | absent           |
/// | any other slot   | either reaper            | unchanged        |
///
/// `next_generation` is the number the caller reserved for the successor;
/// `fresh` builds the queue a creating transition needs and is called at most
/// once. Pure otherwise.
fn step(
    slot: Option<SessionSlot>,
    event: SlotEvent,
    next_generation: u64,
    fresh: impl FnOnce() -> (UploadQueueTx, UploadQueue),
) -> (Option<SessionSlot>, StepLease) {
    use StepLease::{Created, Deleted, Moved, Unchanged};
    match (slot, event) {
        (None, SlotEvent::Upload) => {
            let (tx, queue) = fresh();
            (
                Some(SessionSlot::Unconnected {
                    queue,
                    tx,
                    generation: next_generation,
                }),
                Created,
            )
        }
        (Some(slot), SlotEvent::Upload) => (Some(slot), Unchanged),
        // Download start: raise the phase, reusing the slot's queue, and hand
        // the GET its own generation. The newest GET owns the slot, so an
        // older GET's late end cannot tombstone it. An absent key or a
        // tombstone starts from a fresh queue — the client's download-first
        // ordering, and the reconnect that clears a tombstone.
        (
            Some(
                SessionSlot::Unconnected { queue, tx, .. }
                | SessionSlot::Connected { queue, tx, .. },
            ),
            SlotEvent::DownloadStarted,
        ) => (
            Some(SessionSlot::Connected {
                queue,
                tx,
                generation: next_generation,
            }),
            Moved,
        ),
        (Some(SessionSlot::Expired { .. }), SlotEvent::DownloadStarted) => {
            let (tx, queue) = fresh();
            (
                Some(SessionSlot::Connected {
                    queue,
                    tx,
                    generation: next_generation,
                }),
                Moved,
            )
        }
        (None, SlotEvent::DownloadStarted) => {
            let (tx, queue) = fresh();
            (
                Some(SessionSlot::Connected {
                    queue,
                    tx,
                    generation: next_generation,
                }),
                Created,
            )
        }
        // Download end: only the download that owns the slot ends it. A
        // superseded GET's end, a duplicate end, and an end that arrives after
        // the tombstone expired all leave the state alone — none of them may
        // refuse a live download's uploads or extend a refusal window.
        (
            Some(SessionSlot::Connected {
                generation: owned, ..
            }),
            SlotEvent::DownloadEnded { generation },
        ) if owned == generation => (
            Some(SessionSlot::Expired {
                generation: next_generation,
            }),
            Moved,
        ),
        (Some(slot), SlotEvent::DownloadEnded { .. }) => (Some(slot), Unchanged),
        // A reaper only deletes the slot it was armed for.
        (
            Some(SessionSlot::Unconnected {
                generation: owned, ..
            }),
            SlotEvent::PreGetReaper { generation },
        ) if owned == generation => (None, Deleted),
        (
            Some(SessionSlot::Expired { generation: owned }),
            SlotEvent::TombstoneReaper { generation },
        ) if owned == generation => (None, Deleted),
        (slot, _) => (slot, Unchanged),
    }
}

impl SessionTable {
    /// Create a table; `max_buffered` bounds each session's upload heap
    /// (`scMaxBufferedPosts`).
    pub fn new(max_buffered: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(HashMap::new()),
            max_buffered,
            // A session has 30s to see its GET.
            ttl: Duration::from_secs(30),
            next_generation: AtomicU64::new(0),
        })
    }

    /// Get-or-create for one upload request: the tombstone-aware admission
    /// check. `Err(SessionGone)` when the id sits behind a GET-end
    /// tombstone — the proxy session ended, so answering 200 would ack
    /// seqs into a queue nobody reads. GETs register too, via
    /// [`SessionTable::mark_connected`], so the client's download-first
    /// ordering works against an empty table.
    fn upsert(self: &Arc<Self>, session_id: &str) -> Result<UploadQueueTx, SessionGone> {
        let mut inner = self.inner.lock();
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let (successor, lease) = step(
            inner.get(session_id).cloned(),
            SlotEvent::Upload,
            generation,
            || UploadQueue::new(self.max_buffered),
        );
        let slot = successor.expect("upload admission never deletes a slot");
        let verdict = slot.upload_target();
        let created = lease == StepLease::Created;
        if created {
            inner.insert(session_id.to_string(), slot);
        }
        drop(inner);

        if created {
            self.arm_pre_get_reaper(session_id, generation);
        }
        verdict
    }

    /// Pre-GET reaper: bound to `generation`, so it only ever reaps the slot
    /// it was armed for.
    fn arm_pre_get_reaper(self: &Arc<Self>, session_id: &str, generation: u64) {
        let table = Arc::clone(self);
        let sid = session_id.to_string();
        tokio::spawn(async move {
            tokio::time::sleep(table.ttl).await;
            if table.reap(&sid, SlotEvent::PreGetReaper { generation }) {
                warn!("[XHTTP] reaping unconnected session {sid}");
            }
        });
    }

    /// Arm the tombstone reaper for `generation`: it only clears the tombstone
    /// it was armed for, so a newer tombstone (or a download that replaced the
    /// slot) survives the stale wakeup.
    fn arm_tombstone_reaper(self: &Arc<Self>, end: &DownloadEnd, generation: u64) {
        let table = Arc::clone(self);
        let sid = Arc::clone(&end.session);
        end.runtime.spawn(async move {
            tokio::time::sleep(table.ttl).await;
            if table.reap(&sid, SlotEvent::TombstoneReaper { generation }) {
                debug!("[XHTTP] tombstone expired for session {sid}");
            }
        });
    }

    /// Apply a reaper event under the table lock. Returns whether the slot was
    /// the one the reaper was armed for (and is therefore gone).
    fn reap(&self, session_id: &str, event: SlotEvent) -> bool {
        let mut inner = self.inner.lock();
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let (_successor, lease) = step(inner.get(session_id).cloned(), event, generation, || {
            UploadQueue::new(self.max_buffered)
        });
        // A reaper event either deletes the slot it was armed for or leaves it
        // exactly as it is; it never rewrites a slot.
        if lease == StepLease::Deleted {
            inner.remove(session_id).is_some()
        } else {
            false
        }
    }

    /// The download GET: register-or-mark in the same critical section and
    /// hand out the claim — the entry stays in the table so later uploads
    /// upsert into the *same* queue.
    ///
    /// A GET for a tombstoned id clears the tombstone: the client is
    /// re-establishing the session. Registering and marking share the lock so
    /// the reaper cannot fire in between; were they separate, a reaper in that
    /// gap would delete the entry and the mark would hand out handles to a
    /// session no longer in the table.
    fn mark_connected(self: &Arc<Self>, session_id: &str) -> DownloadClaim {
        let mut inner = self.inner.lock();
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let (successor, _lease) = step(
            inner.get(session_id).cloned(),
            SlotEvent::DownloadStarted,
            generation,
            || UploadQueue::new(self.max_buffered),
        );
        let successor = successor.expect("download start never deletes a slot");
        let (queue, _tx) = successor.handles().expect("a connected slot holds handles");
        let claim = DownloadClaim {
            queue: queue.clone(),
            end: DownloadEnd {
                table: Arc::clone(self),
                session: Arc::from(session_id),
                generation: successor.generation(),
                runtime: tokio::runtime::Handle::current(),
            },
        };
        inner.insert(session_id.to_string(), successor);
        claim
    }

    /// End the download GET that holds `generation`: the slot becomes a
    /// tombstone that refuses later uploads until it expires (registered
    /// deviation, see docs/design/xhttp-transport.md 行为差异).
    ///
    /// Only the download that owns the slot ends it: a superseded GET's end, a
    /// duplicate end and an end arriving after the tombstone expired are no-ops,
    /// so a still-streaming download never loses its uploads to 409.
    fn end_download(self: &Arc<Self>, end: &DownloadEnd) {
        let session_id = &*end.session;
        let generation = end.generation;
        let next_generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let mut inner = self.inner.lock();
        let (successor, lease) = step(
            inner.get(session_id).cloned(),
            SlotEvent::DownloadEnded { generation },
            next_generation,
            || UploadQueue::new(self.max_buffered),
        );
        // A download end never deletes: it tombstones its own slot or leaves
        // another generation's slot alone. Only the transitioning case writes.
        if lease != StepLease::Moved {
            return;
        }
        let slot = successor.expect("a moved slot is never absent");
        inner.insert(session_id.to_string(), slot);
        drop(inner);
        self.arm_tombstone_reaper(end, next_generation);
    }
}

/// Serve one underlying stream until it dies. `accept` is invoked per
/// completed session with the session's stream; it is shared across the
/// hub's spawned request handlers, so concurrent sessions are expected.
pub async fn serve<S, A, Fut>(
    io: S,
    cfg: Arc<XHttpServerConfig>,
    sessions: Arc<SessionTable>,
    peer_addr: SocketAddr,
    accept: Arc<A>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    A: Fn(XHttpServerStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    serve_with_drain(
        io,
        cfg,
        sessions,
        peer_addr,
        accept,
        CancellationToken::new(),
    )
    .await
}

/// Serve one underlying stream until it dies or `drain` is cancelled.
///
/// When `drain` fires on an h2 connection, the hub sends GOAWAY, refuses
/// newly accepted in-flight streams, keeps admitted streams running to
/// completion, and closes an idle connection immediately.
pub async fn serve_with_drain<S, A, Fut>(
    io: S,
    cfg: Arc<XHttpServerConfig>,
    sessions: Arc<SessionTable>,
    peer_addr: SocketAddr,
    accept: Arc<A>,
    drain: CancellationToken,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    A: Fn(XHttpServerStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut io = io;
    let mut probe = [0u8; 3];
    let n = tokio::select! {
        biased;
        _ = drain.cancelled() => return Ok(()),
        read = io.read(&mut probe) => read?,
    };
    let is_h2 = n == 3 && &probe == b"PRI";
    let io = Prefixed::new(probe[..n].to_vec(), io);

    info!(
        "[XHTTP] serving {peer_addr} ({})",
        if is_h2 { "h2c" } else { "h1" }
    );
    if is_h2 {
        serve_h2(io, cfg, sessions, peer_addr, accept, drain).await
    } else {
        serve_h1(io, cfg, sessions, peer_addr, accept).await
    }
}

struct H2TaskScope {
    tracker: TaskTracker,
    cancel: CancellationToken,
}

impl H2TaskScope {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tracker: TaskTracker::new(),
            cancel: CancellationToken::new(),
        })
    }

    fn spawn<F>(self: &Arc<Self>, future: F) -> tokio::task::JoinHandle<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let cancel = self.cancel.clone();
        self.tracker.spawn(async move {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {}
                _ = future => {}
            }
        })
    }

    fn shutdown(&self) {
        self.cancel.cancel();
        self.tracker.close();
    }
}

struct H2TaskGuard(Arc<H2TaskScope>);

impl Drop for H2TaskGuard {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

fn start_h2_drain<T, B>(connection: &mut h2::server::Connection<T, B>)
where
    T: AsyncRead + AsyncWrite + Unpin,
    B: Buf,
{
    if connection.has_streams() {
        connection.graceful_shutdown();
    } else {
        connection.abrupt_shutdown(h2::Reason::NO_ERROR);
    }
}

/// Shared request admission: host allowlist and path prefix. Returns the
/// session and seq path segments; padding is validated later, after the
/// OPTIONS short-circuit.
fn admit(
    cfg: &XHttpServerConfig,
    authority: Option<&str>,
    target: &str,
) -> Result<(String, String), u16> {
    // Host check: configured host must match the request authority
    // (case-insensitive, port stripped from the request side).
    if let Some(expected) = &cfg.host {
        match authority {
            Some(authority) if http_host_matches(authority, expected) => {}
            _ => {
                debug!("[XHTTP] host mismatch: {:?}", authority);
                return Err(404);
            }
        }
    }

    let expected_prefix = cfg.cfg.normalized_path();
    let (path, _) = split_target(target);
    if !path.starts_with(&expected_prefix) {
        debug!("[XHTTP] path mismatch: {path}");
        return Err(404);
    }

    let rest = &path[expected_prefix.len()..];
    let mut parts = rest.split('/');
    let session = parts.next().unwrap_or("").to_string();
    let seq = parts.next().unwrap_or("").to_string();
    Ok((session, seq))
}

/// Host comparison against the allowlist: lowercase; an authority containing
/// `:` is split into host and port (exactly one port separator, optional
/// bracketed IPv6 literal) and only the host part compares — malformed shapes
/// never match.
fn http_host_matches(authority: &str, expected: &str) -> bool {
    if !authority.contains(':') {
        return authority.eq_ignore_ascii_case(expected);
    }
    let host = match authority.rsplit_once(':') {
        Some((host, port))
            if !port.is_empty() && (host.starts_with('[') || !host.contains(':')) =>
        {
            host
        }
        _ => return false,
    };
    host.eq_ignore_ascii_case(expected)
}

fn split_target(target: &str) -> (&str, &str) {
    match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target, ""),
    }
}

/// Response headers every post-admission response carries: CORS for the
/// browser dialer and the padding echo. OPTIONS preflight adds the requested
/// method/headers echo.
fn response_headers(
    cfg: &XHttpServerConfig,
    method: &str,
    origin: Option<&str>,
    cors_request_method: Option<&str>,
    cors_request_headers: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut headers = Vec::with_capacity(4);
    headers.push((
        "Access-Control-Allow-Origin",
        origin.filter(|o| !o.is_empty()).unwrap_or("*").to_string(),
    ));
    if method == "OPTIONS" {
        let methods = cors_request_method.filter(|m| !m.is_empty()).unwrap_or("*");
        let allow = cors_request_headers
            .filter(|h| !h.is_empty())
            .unwrap_or("*");
        headers.push(("Access-Control-Allow-Methods", methods.to_string()));
        headers.push(("Access-Control-Allow-Headers", allow.to_string()));
    }
    headers.push((
        "X-Padding",
        generate_padding(random_padding_length(cfg.cfg.x_padding_bytes)),
    ));
    headers
}

/// Padding validation after the OPTIONS short-circuit: Referer query first,
/// else the request URL's own query. Empty or out-of-range padding is
/// answered with 400.
fn check_padding(
    cfg: &XHttpServerConfig,
    referer: Option<&str>,
    query: Option<&str>,
) -> Result<(), u16> {
    let padding = extract_padding(referer, query);
    let (from, to) = cfg.cfg.normalized_x_padding_bytes();
    if !validate_padding(&padding, from, to) {
        debug!("[XHTTP] invalid padding (len {})", padding.len());
        return Err(400);
    }
    Ok(())
}

/// Extract session/seq metadata, independent of where the metadata sits
/// (this version supports path placement only).
struct RequestMeta {
    session: String,
    seq: Option<u64>,
    is_uplink: bool,
}

fn classify(mode: XHttpMode, method: &str, session: &str, seq: &str) -> Result<RequestMeta, u16> {
    // Mode/shape admission: each uplink shape requires the configured mode
    // to admit it (`auto` admits all); the download GET shape carries no
    // mode check. The sessionless check runs for every method, before the
    // shape switch.
    let mode_admits = |allowed: &[XHttpMode]| mode == XHttpMode::Auto || allowed.contains(&mode);
    if session.is_empty() && !mode_admits(&[XHttpMode::StreamOne, XHttpMode::StreamUp]) {
        debug!("[XHTTP] stream-one shape not allowed in mode {mode:?}");
        return Err(400);
    }
    match method {
        "GET" => {
            if seq.is_empty() {
                // stream-down when a session is present, stream-one
                // downlink otherwise.
                Ok(RequestMeta {
                    session: session.to_string(),
                    seq: None,
                    is_uplink: false,
                })
            } else {
                // GET with seq: GET-method packet-up — deferred in this
                // implementation; see docs/design/xhttp-transport.md.
                Err(400)
            }
        }
        "POST" => {
            if session.is_empty() {
                Ok(RequestMeta {
                    session: String::new(),
                    seq: None,
                    is_uplink: true, // stream-one: full-duplex POST
                })
            } else if seq.is_empty() {
                if !mode_admits(&[XHttpMode::StreamUp]) {
                    debug!("[XHTTP] stream-up shape not allowed in mode {mode:?}");
                    return Err(400);
                }
                Ok(RequestMeta {
                    session: session.to_string(),
                    seq: None,
                    is_uplink: true, // stream-up
                })
            } else {
                if !mode_admits(&[XHttpMode::PacketUp]) {
                    debug!("[XHTTP] packet-up shape not allowed in mode {mode:?}");
                    return Err(400);
                }
                let seq = seq.parse::<u64>().map_err(|_| {
                    // A malformed seq is a client path bug, not a server
                    // error: answer 400 so the failure reads as the client's.
                    debug!("[XHTTP] unparsable seq {seq:?}");
                    400u16
                })?;
                Ok(RequestMeta {
                    session: session.to_string(),
                    seq: Some(seq),
                    is_uplink: true, // packet-up
                })
            }
        }
        _ => Err(405),
    }
}

async fn serve_h2<S, A, Fut>(
    io: Prefixed<S>,
    cfg: Arc<XHttpServerConfig>,
    sessions: Arc<SessionTable>,
    peer_addr: SocketAddr,
    accept: Arc<A>,
    drain: CancellationToken,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    A: Fn(XHttpServerStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let handshake = h2::server::Builder::new()
        .initial_window_size(H2_STREAM_WINDOW)
        .initial_connection_window_size(H2_CONNECTION_WINDOW)
        .handshake(io);
    let mut connection = tokio::select! {
        biased;
        _ = drain.cancelled() => return Ok(()),
        result = handshake => result.map_err(|e| h2_io_error(&e))?,
    };

    let tasks = H2TaskScope::new();
    let _guard = H2TaskGuard(Arc::clone(&tasks));
    let mut draining = false;
    loop {
        let mut drained = false;
        let next = if draining {
            connection.accept().await
        } else {
            let accept_future = connection.accept();
            tokio::pin!(accept_future);
            let mut accepted = None;
            tokio::select! {
                biased;
                _ = drain.cancelled() => drained = true,
                next = &mut accept_future => accepted = next,
            }
            accepted
        };
        if drained {
            start_h2_drain(&mut connection);
            draining = true;
            continue;
        }
        let Some(next) = next else { break };
        let (request, mut respond) = match next {
            Ok(pair) => pair,
            Err(e) => {
                debug!("[XHTTP] h2 accept error: {e}");
                break;
            }
        };
        if !draining && drain.is_cancelled() {
            start_h2_drain(&mut connection);
            draining = true;
        }
        if draining {
            respond.send_reset(h2::Reason::REFUSED_STREAM);
            drop(request);
            continue;
        }
        let cfg = Arc::clone(&cfg);
        let sessions = Arc::clone(&sessions);
        let accept = Arc::clone(&accept);
        let task_scope = Arc::clone(&tasks);
        let task_drain = drain.clone();
        tasks.spawn(async move {
            let mut respond = respond;
            if task_drain.is_cancelled() {
                respond.send_reset(h2::Reason::REFUSED_STREAM);
                drop(request);
                return;
            }
            let _ = handle_h2_request(
                request,
                respond,
                cfg,
                sessions,
                peer_addr,
                &accept,
                &task_scope,
            )
            .await;
        });
    }
    tasks.shutdown();
    tasks.tracker.wait().await;
    Ok(())
}

/// Admit an upload into `session_id`, answering 409 when the slot is gone;
/// `None` means the response was already written.
async fn admit_upload_h2(
    sessions: &Arc<SessionTable>,
    session_id: &str,
    respond: &mut h2::server::SendResponse<Bytes>,
    headers: &[(&'static str, String)],
) -> Option<UploadQueueTx> {
    match sessions.upsert(session_id) {
        Ok(tx) => Some(tx),
        Err(SessionGone) => {
            respond_status_h2(respond, 409, headers).await;
            None
        }
    }
}

async fn handle_h2_request<A, Fut>(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    cfg: Arc<XHttpServerConfig>,
    sessions: Arc<SessionTable>,
    peer_addr: SocketAddr,
    accept: &Arc<A>,
    tasks: &Arc<H2TaskScope>,
) where
    A: Fn(XHttpServerStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let method = request.method().to_string();
    let target = request.uri().path().to_string();
    let query = request.uri().query().unwrap_or("").to_string();
    let authority = request.uri().host().map(str::to_string);
    let header = |name: &str| {
        request
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let referer = header("Referer");
    let origin = header("Origin");

    let (session, seq) = match admit(&cfg, authority.as_deref(), &target) {
        Ok(parts) => parts,
        Err(status) => {
            // Host/path 404s carry no CORS/padding headers.
            respond_status_h2(&mut respond, status, &[]).await;
            return;
        }
    };

    let headers = response_headers(
        &cfg,
        &method,
        origin.as_deref(),
        header("Access-Control-Request-Method").as_deref(),
        header("Access-Control-Request-Headers").as_deref(),
    );

    if method == "OPTIONS" {
        respond_status_h2(&mut respond, 200, &headers).await;
        return;
    }

    if let Err(status) = check_padding(&cfg, referer.as_deref(), Some(&query)) {
        respond_status_h2(&mut respond, status, &headers).await;
        return;
    }

    let meta = match classify(cfg.cfg.mode, &method, &session, &seq) {
        Ok(meta) => meta,
        Err(status) => {
            respond_status_h2(&mut respond, status, &headers).await;
            return;
        }
    };

    if meta.session.is_empty() {
        // stream-one: single full-duplex request; request body is the
        // uplink, response the downlink.
        let (tx, rx) = mpsc::channel::<Bytes>(DOWNLINK_CHANNEL_CHUNKS);
        let response = streaming_response_h2(&headers, cfg.cfg.no_sse_header);
        let send_stream = match respond.send_response(response, false) {
            Ok(stream) => stream,
            Err(_) => return,
        };
        let pump = tasks.spawn(pump_to_send_stream(send_stream, rx));
        let reader = SessionReader::H2Body(H2BodyReader::new(request.into_body()));
        accept(
            XHttpServerStream {
                reader,
                writer: Some(PollSender::new(tx)),
                _pump: pump,
            },
            peer_addr,
        )
        .await;
        return;
    }

    if !meta.is_uplink {
        // Download GET (01a §10.6): mark the session connected, respond with
        // the SSE shape, then pump the upload queue into the response. The
        // download's own generation ends the slot when it ends.
        let DownloadClaim { queue, end } = sessions.mark_connected(&meta.session);
        let response = streaming_response_h2(&headers, cfg.cfg.no_sse_header);
        let send_stream = match respond.send_response(response, false) {
            Ok(stream) => stream,
            Err(_) => return,
        };
        let (tx, rx) = mpsc::channel::<Bytes>(DOWNLINK_CHANNEL_CHUNKS);
        let pump = tasks.spawn(end.clone().drive(pump_to_send_stream(send_stream, rx)));
        let stream = XHttpServerStream {
            reader: SessionReader::Queue(queue),
            writer: Some(PollSender::new(tx)),
            _pump: pump,
        };
        accept(stream, peer_addr).await;
        return;
    }

    if meta.seq.is_none() {
        // stream-up: streaming POST body pushed as the queue's reader packet;
        // 200 first, then the response stays open for the 'X' heartbeat
        // frames when the request carried a Referer.
        // Tombstone-aware admission: an upload behind a GET-end tombstone
        // answers 409 (consistent with the stream-up conflict; registered
        // deviation, docs/design/xhttp-transport.md 行为差异).
        let Some(tx) = admit_upload_h2(&sessions, &meta.session, &mut respond, &headers).await
        else {
            return;
        };
        let body = request.into_body();
        let reader: super::queue::BoxBodyReader = Box::new(H2BodyReader::new(body));
        if tx.push_reader(reader).await.is_err() {
            // A conflict with an existing reader or a closed queue is
            // answered with 409.
            respond_status_h2(&mut respond, 409, &headers).await;
            return;
        }
        let response = streaming_response_h2(&headers, true);
        let mut send_stream = match respond.send_response(response, false) {
            Ok(stream) => stream,
            Err(_) => return,
        };
        if let Some((secs, pad)) = stream_up_heartbeat_config(&cfg, referer.as_deref()) {
            tasks.spawn(stream_up_heartbeat(send_stream, secs, pad));
        } else {
            // No heartbeat: end the stream right after the headers (h2
            // allows both shapes; the client only drains this body).
            let _ = send_stream.send_data(Bytes::new(), true);
        }
        return;
    }

    // packet-up: read the exact body, push with seq. Tombstone-aware
    // admission: an upload behind a GET-end tombstone answers 409 instead
    // of recreating an unread queue (registered deviation). A push rejection
    // after admission stays 500 — e.g. a stream-up reader that raced in first.
    let Some(seq) = meta.seq else { return };
    let body_len = header("Content-Length").and_then(|v| v.parse::<u64>().ok());
    let max_each = cfg.cfg.normalized_sc_max_each_post_bytes().1.max(0) as usize;
    if let Some(len) = body_len
        && len > max_each as u64
    {
        respond_status_h2(&mut respond, 413, &headers).await;
        return;
    }

    let mut reader = H2BodyReader::new(request.into_body());
    let mut payload = BytesMut::new();
    loop {
        match reader.next_frame().await {
            Ok(None) => break,
            Ok(Some(chunk)) => {
                if !append_h2_packet(&mut payload, &chunk, body_len, max_each) {
                    respond_status_h2(&mut respond, 413, &headers).await;
                    return;
                }
            }
            Err(_) => {
                respond_status_h2(&mut respond, 400, &headers).await;
                return;
            }
        }
    }

    let Some(tx) = admit_upload_h2(&sessions, &meta.session, &mut respond, &headers).await else {
        return;
    };
    if tx.push_payload(seq, payload.freeze()).await.is_err() {
        respond_status_h2(&mut respond, 500, &headers).await;
        return;
    }

    respond_status_h2(&mut respond, 200, &headers).await;
}

const PACKET_START_BYTES: usize = 16 * 1024;

fn append_h2_packet(
    payload: &mut BytesMut,
    chunk: &[u8],
    body_len: Option<u64>,
    max_each: usize,
) -> bool {
    if chunk.len() > max_each - payload.len() {
        return false;
    }
    if chunk.is_empty() {
        return true;
    }
    if payload.is_empty()
        && let Some(len) = body_len
    {
        payload.reserve((len as usize).min(PACKET_START_BYTES).max(chunk.len()));
    }
    payload.extend_from_slice(chunk);
    true
}

async fn respond_status_h2(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: u16,
    headers: &[(&'static str, String)],
) {
    let mut builder = http::Response::builder().status(status);
    for (name, value) in headers {
        builder = builder.header(*name, value);
    }
    let response = builder.body(()).expect("static response");
    let _ = respond.send_response(response, true);
}

/// Build the streaming-200 response (download GET / stream-one): CORS +
/// padding echo + anti-buffering headers; `no_sse` drops the SSE content
/// type (stream-up uploads pass `true` — no SSE type is added).
fn streaming_response_h2(headers: &[(&'static str, String)], no_sse: bool) -> http::Response<()> {
    let mut builder = http::Response::builder().status(200);
    for (name, value) in headers {
        builder = builder.header(*name, value);
    }
    builder = builder
        .header("X-Accel-Buffering", "no")
        .header("Cache-Control", "no-store");
    if !no_sse {
        builder = builder.header("Content-Type", "text/event-stream");
    }
    builder.body(()).expect("static response")
}

/// Whether the stream-up heartbeat runs for a request, with its configured
/// intervals: only when the request carried a Referer and
/// `scStreamUpServerSecs.To > 0`.
fn stream_up_heartbeat_config(
    cfg: &XHttpServerConfig,
    referer: Option<&str>,
) -> Option<((i64, i64), (i64, i64))> {
    let has_referer = referer.is_some();
    let secs = cfg.cfg.normalized_sc_stream_up_server_secs();
    (has_referer && secs.1 > 0).then(|| (secs, cfg.cfg.normalized_x_padding_bytes()))
}

/// Stream-up heartbeat over h2: write an `'X'` padding DATA frame every
/// `scStreamUpServerSecs.rand()` seconds, keeping middleboxes from timing
/// the response out. Exits when the stream or connection dies (send_data
/// fails); END_STREAM then never happens.
async fn stream_up_heartbeat(mut stream: h2::SendStream<Bytes>, secs: (i64, i64), pad: (i64, i64)) {
    loop {
        tokio::time::sleep(Duration::from_secs(rand_between(secs).max(1) as u64)).await;
        let padding = generate_padding(random_padding_length(pad));
        if stream.send_data(Bytes::from(padding), false).is_err() {
            return;
        }
    }
}

/// Admit an upload into `session_id`, answering 409 when the slot is gone;
/// `Ok(None)` means the response was already written.
async fn admit_upload_h1<W: AsyncWrite + Unpin>(
    io: &mut W,
    sessions: &Arc<SessionTable>,
    session_id: &str,
    headers: &[(&'static str, String)],
) -> io::Result<Option<UploadQueueTx>> {
    match sessions.upsert(session_id) {
        Ok(tx) => Ok(Some(tx)),
        Err(SessionGone) => {
            respond_status_h1(io, 409, headers).await?;
            Ok(None)
        }
    }
}

async fn read_h1_packet(
    io: &mut (impl AsyncRead + Unpin),
    payload: &mut BytesMut,
    len: usize,
) -> io::Result<BytesMut> {
    payload.reserve(len.min(PACKET_START_BYTES).saturating_sub(payload.len()));
    while payload.len() < len {
        if io.read_buf(payload).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "h1 body shorter than Content-Length",
            ));
        }
    }
    Ok(payload.split_off(len))
}

async fn serve_h1<S, A, Fut>(
    io: Prefixed<S>,
    cfg: Arc<XHttpServerConfig>,
    sessions: Arc<SessionTable>,
    peer_addr: SocketAddr,
    accept: Arc<A>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    A: Fn(XHttpServerStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    // One connection, sequential requests until EOF or a streaming response
    // takes the connection over (download GET / stream-one / stream-up).
    // `buf` is the persistent receive buffer: bytes past a parsed head stay
    // here so pipelined requests keep their byte boundaries (a pipelined
    // batch is written as one TCP segment; splitting it per-request head
    // would corrupt the bodies that follow). Consumed bytes leave via
    // `split`/`split_to` — the allocation stays put, so no per-request
    // memmove of the unparsed tail. Reads go straight into spare capacity
    // (`read_buf`), and the buffer grows with traffic instead of a fixed
    // 4 KiB step.
    let mut io = io;
    let mut buf = BytesMut::with_capacity(2 * 1024);
    loop {
        let mut scanned = 0usize;
        let head = loop {
            match crate::http_head::parse_http_head_from(
                &buf,
                HEAD_BUDGET,
                scanned.saturating_sub(3),
            ) {
                Ok(Some(head)) => break head,
                Ok(None) => {}
                Err(e) => {
                    respond_status_h1(&mut io, 400, &[]).await.ok();
                    return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
                }
            }
            scanned = buf.len();
            let n = io.read_buf(&mut buf).await?;
            if n == 0 {
                // Clean EOF between requests (or a truncated head — the
                // connection is dead either way).
                return Ok(());
            }
        };
        buf.advance(head.head_len());

        let method = head.method().to_string();
        let target = head.target().to_string();
        let header = |name: &str| head.get(name).map(str::to_string);
        let referer = header("Referer");
        let origin = header("Origin");
        let authority = header("Host");

        let (session, seq) = match admit(&cfg, authority.as_deref(), &target) {
            Ok(parts) => parts,
            Err(status) => {
                respond_status_h1(&mut io, status, &[]).await?;
                return Ok(());
            }
        };

        let headers = response_headers(
            &cfg,
            &method,
            origin.as_deref(),
            header("Access-Control-Request-Method").as_deref(),
            header("Access-Control-Request-Headers").as_deref(),
        );

        if method == "OPTIONS" {
            respond_status_h1(&mut io, 200, &headers).await?;
            continue; // preflight never owns the connection
        }

        if let Err(status) = check_padding(&cfg, referer.as_deref(), Some(split_target(&target).1))
        {
            respond_status_h1(&mut io, status, &headers).await?;
            return Ok(());
        }

        let meta = match classify(cfg.cfg.mode, &method, &session, &seq) {
            Ok(meta) => meta,
            Err(status) => {
                respond_status_h1(&mut io, status, &headers).await?;
                return Ok(());
            }
        };

        let framing = match request_body_framing(&head) {
            Ok(framing) => framing,
            Err(_) => {
                respond_status_h1(&mut io, 400, &headers).await?;
                return Ok(());
            }
        };
        let content_length = match framing {
            H1RequestBodyFraming::ContentLength(len) => Some(len),
            H1RequestBodyFraming::Chunked | H1RequestBodyFraming::UntilEof => None,
        };

        if meta.session.is_empty() {
            // stream-one over h1: request body (framed by the request head;
            // EOF on the rs half-close shape) is the uplink; the same
            // connection's write side is the downlink.
            // Split the connection: the body reader (prefixed by whatever is
            // already buffered) owns the read half, the downlink pump the
            // write half. This branch ends the connection loop.
            let (read_half, mut write_half) = tokio::io::split(io);
            let prefix = buf.split().freeze();
            let body: Box<dyn AsyncRead + Unpin + Send> =
                Box::new(H1RequestBody::new(read_half, framing, prefix));
            let mut head = streaming_response_head(&headers, cfg.cfg.no_sse_header);
            head.push_str("\r\n");
            write_half.write_all(head.as_bytes()).await?;
            write_half.flush().await?;

            let (tx, rx) = mpsc::channel::<Bytes>(8);
            let pump = tokio::spawn(h1_downlink_pump(write_half, rx));
            accept(
                XHttpServerStream {
                    reader: SessionReader::H1Body(body),
                    writer: Some(PollSender::new(tx)),
                    _pump: pump,
                },
                peer_addr,
            )
            .await;
            return Ok(());
        }

        if !meta.is_uplink {
            // Download GET: 200 + SSE shape, then the connection is the
            // session's downlink until it ends. No Content-Length: the body
            // ends when the connection closes. The download's own generation
            // ends the slot when it ends.
            let DownloadClaim { queue, end } = sessions.mark_connected(&meta.session);
            let mut head = streaming_response_head(&headers, cfg.cfg.no_sse_header);
            head.push_str("\r\n");
            io.write_all(head.as_bytes()).await?;
            io.flush().await?;

            let (tx, rx) = mpsc::channel::<Bytes>(8);
            let pump = tokio::spawn(end.clone().drive(h1_downlink_pump(io, rx)));
            let stream = XHttpServerStream {
                reader: SessionReader::Queue(queue),
                writer: Some(PollSender::new(tx)),
                _pump: pump,
            };
            accept(stream, peer_addr).await;
            return Ok(()); // the GET owned the connection's remainder
        }

        if meta.seq.is_none() {
            // stream-up over h1: read the body by its framing (real clients
            // frame the upload chunked; the rs loopback shape half-closes an
            // EOF body), push as the reader packet, then 200 with chunked
            // transfer coding. Split the connection so the pushed body reader
            // (prefixed by the buffered bytes) owns the read half while the
            // 200 goes out on the write half. This branch ends the
            // connection loop.
            let Some(tx) = admit_upload_h1(&mut io, &sessions, &meta.session, &headers).await?
            else {
                return Ok(());
            };
            let (read_half, mut write_half) = tokio::io::split(io);
            let prefix = buf.split().freeze();
            let body: Box<dyn AsyncRead + Unpin + Send> =
                Box::new(H1RequestBody::new(read_half, framing, prefix));
            if tx.push_reader(body).await.is_err() {
                respond_status_h1(&mut write_half, 409, &headers).await?;
                return Ok(());
            }
            // The 200 opens the streaming response with chunked transfer
            // coding (the heartbeat frames below are chunk-encoded). Without
            // a heartbeat the connection closes without the terminating
            // chunk — the client reads a clean end there.
            let mut response_head = streaming_response_head(&headers, true);
            response_head.push_str("Transfer-Encoding: chunked\r\n\r\n");
            write_half.write_all(response_head.as_bytes()).await?;
            write_half.flush().await?;
            // The response stays open for the 'X' heartbeat when enabled: the
            // write half moves to the heartbeat task, whose writes fail once
            // the client goes away. Without a heartbeat the write half drops
            // here, ending the response.
            if let Some((secs, pad)) = stream_up_heartbeat_config(&cfg, referer.as_deref()) {
                tokio::spawn(h1_stream_up_heartbeat(write_half, secs, pad));
            }
            // The body reader moved into the queue; the connection lives on
            // in the queue's reader — end this connection's loop.
            return Ok(());
        }

        // packet-up POST: exactly Content-Length bytes, taken first from the
        // receive buffer, then the wire; bytes past the length belong to the
        // next pipelined request and stay buffered.
        let max_each = cfg.cfg.normalized_sc_max_each_post_bytes().1.max(0) as usize;
        if let Some(len) = content_length
            && len > max_each as u64
        {
            respond_status_h1(&mut io, 413, &headers).await?;
            return Ok(());
        }
        // Chunked packet-up bodies are not a shape any real client speaks
        // (clients send Content-Length); a read-to-EOF fallback would ingest
        // chunk framing as payload and withhold the 200 until the client
        // closed. Fail loudly instead — this also closes the CL+TE ambiguity
        // for the packet-up branch.
        if header("Transfer-Encoding").is_some() {
            respond_status_h1(&mut io, 400, &headers).await?;
            return Ok(());
        }
        // Take the buffered bytes (pipelined batch, if any) as the payload
        // start; the empty `buf` keeps its allocation for the next request.
        let mut payload = buf.split();
        match content_length {
            Some(len) => {
                buf = read_h1_packet(&mut io, &mut payload, len as usize).await?;
            }
            None => {
                // No Content-Length (and no Transfer-Encoding): the body
                // ends at EOF (h1 clients always send Content-Length for
                // packet-up; this is the tolerant fallback — and EOF is
                // the delimiter, so every payload byte is body and the
                // incremental cap below is exact). A bounded reserve per
                // read keeps the read size (and the cap overshoot) at
                // 16 KiB even though nothing frames the body.
                loop {
                    payload.reserve(16 * 1024);
                    let n = io.read_buf(&mut payload).await?;
                    if n == 0 {
                        break;
                    }
                    if payload.len() > max_each {
                        respond_status_h1(&mut io, 413, &headers).await?;
                        return Ok(());
                    }
                }
            }
        }

        let Some(seq) = meta.seq else { return Ok(()) };
        let Some(tx) = admit_upload_h1(&mut io, &sessions, &meta.session, &headers).await? else {
            return Ok(());
        };
        if tx.push_payload(seq, payload.freeze()).await.is_err() {
            respond_status_h1(&mut io, 500, &headers).await?;
            return Ok(());
        }
        respond_status_h1(&mut io, 200, &headers).await?;
    }
}

/// Serialize the head of a streaming 200 response (download GET /
/// stream-one): CORS + padding echo + anti-buffering headers, no
/// Content-Length — the body ends with the connection.
fn streaming_response_head(headers: &[(&'static str, String)], no_sse: bool) -> String {
    let mut head = "HTTP/1.1 200 OK\r\n".to_string();
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("X-Accel-Buffering: no\r\n");
    head.push_str("Cache-Control: no-store\r\n");
    if !no_sse {
        head.push_str("Content-Type: text/event-stream\r\n");
    }
    head
}

/// Status-only h1 response with optional extra headers (CORS/padding echo).
/// HTTP/1.1 defaults to persistent connections; no explicit Connection
/// header is emitted.
async fn respond_status_h1<W: AsyncWrite + Unpin>(
    io: &mut W,
    status: u16,
    headers: &[(&'static str, String)],
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("Content-Length: 0\r\n\r\n");
    io.write_all(head.as_bytes()).await?;
    io.flush().await
}

/// Drain the downlink channel into the raw h1 connection (per-write flush
/// semantics). Ending the pump drops the connection, which is the h1
/// streaming body's natural end.
async fn h1_downlink_pump<W: AsyncWrite + Unpin + Send + 'static>(
    mut io: W,
    mut rx: mpsc::Receiver<Bytes>,
) {
    while let Some(chunk) = rx.recv().await {
        if io.write_all(&chunk).await.is_err() {
            return;
        }
        let _ = io.flush().await;
    }
}

/// Stream-up heartbeat over h1: write an `'X'` padding chunk every
/// `scStreamUpServerSecs.rand()` seconds on the response (each frame goes
/// out as one chunk). Owns the connection's write half; exits when a write
/// fails (the client went away), which also ends the response body.
async fn h1_stream_up_heartbeat<W: AsyncWrite + Unpin + Send + 'static>(
    mut io: W,
    secs: (i64, i64),
    pad: (i64, i64),
) {
    loop {
        tokio::time::sleep(Duration::from_secs(rand_between(secs).max(1) as u64)).await;
        let padding = generate_padding(random_padding_length(pad));
        let frame = format!("{:x}\r\n{padding}\r\n", padding.len());
        if io.write_all(frame.as_bytes()).await.is_err() {
            return;
        }
        if io.flush().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::queue::UploadQueueError;
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_cfg(mode: XHttpMode) -> Arc<XHttpServerConfig> {
        Arc::new(XHttpServerConfig {
            cfg: XHttpConfig {
                mode,
                ..Default::default()
            },
            host: None,
        })
    }

    fn test_peer() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 1))
    }

    async fn assert_reader_committed(sessions: &Arc<SessionTable>) {
        let tx = sessions.upsert("session").unwrap();
        assert!(tx.push_reader(Box::new(tokio::io::empty())).await.is_err());
        assert!(
            tx.push_payload(0, Bytes::from_static(b"duplicate"))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cancelled_h1_download_during_headers_releases_its_generation() {
        let sessions = SessionTable::new(1);
        let (mut client, io) = tokio::io::duplex(16);
        let task = tokio::spawn(serve(
            io,
            test_cfg(XHttpMode::StreamUp),
            sessions.clone(),
            test_peer(),
            Arc::new(|_, _| async { panic!("incomplete headers") }),
        ));
        let request = format!(
            "GET /session HTTP/1.1\r\nHost: localhost\r\nReferer: https://localhost/?x_padding={}\r\n\r\n",
            "X".repeat(100)
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut prefix = [0; 12];
        client.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"HTTP/1.1 200");
        assert!(sessions.upsert("session").is_ok());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(sessions.upsert("session").is_err());
    }

    #[tokio::test]
    async fn last_download_drop_rejects_parked_payload_after_tombstone() {
        let sessions = SessionTable::new(1);
        let claim = sessions.mark_connected("session");
        let tx = sessions.upsert("session").unwrap();
        tx.push_payload(0, Bytes::from_static(b"a")).await.unwrap();
        let mut pending = Box::pin(tx.push_payload(1, Bytes::from_static(b"b")));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(pending.as_mut().poll(&mut cx).is_pending());
        drop(claim.end.clone());
        assert!(pending.as_mut().poll(&mut cx).is_pending());
        drop(claim);
        assert!(matches!(
            pending.as_mut().poll(&mut cx),
            Poll::Ready(Err(UploadQueueError::PushRejected))
        ));
        assert!(tx.push_payload(2, Bytes::new()).await.is_err());
    }

    #[tokio::test]
    async fn pre_get_reaper_rejects_parked_reader() {
        let sessions = SessionTable::new(1);
        let tx = sessions.upsert("session").unwrap();
        tx.push_payload(0, Bytes::from_static(b"a")).await.unwrap();
        let mut pending = Box::pin(tx.push_reader(Box::new(tokio::io::empty())));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(pending.as_mut().poll(&mut cx).is_pending());
        let generation = sessions.inner.lock()["session"].generation();
        assert!(sessions.reap("session", SlotEvent::PreGetReaper { generation }));
        assert!(matches!(
            pending.as_mut().poll(&mut cx),
            Poll::Ready(Err(UploadQueueError::PushRejected))
        ));
    }

    #[tokio::test]
    async fn replacement_download_drains_parked_reader_even_after_slot_ends() {
        let sessions = SessionTable::new(1);
        let old = sessions.mark_connected("session");
        let tx = sessions.upsert("session").unwrap();
        tx.push_payload(0, Bytes::from_static(b"a")).await.unwrap();
        let mut pending = Box::pin(tx.push_reader(Box::new(&b"tail"[..])));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(pending.as_mut().poll(&mut cx).is_pending());
        let mut current = sessions.mark_connected("session");
        drop(old);
        assert!(sessions.upsert("session").is_ok());
        drop(current.end);
        assert!(pending.as_mut().poll(&mut cx).is_pending());
        assert_eq!(current.queue.read_u8().await.unwrap(), b'a');
        pending.await.unwrap();
        let mut tail = Vec::new();
        current.queue.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"tail");
        assert!(tx.push_reader(Box::new(tokio::io::empty())).await.is_err());
    }

    #[tokio::test]
    async fn failed_h1_response_keeps_stream_up_reader_for_later_get() {
        let sessions = SessionTable::new(2);
        let (mut client, io) = tokio::io::duplex(1024);
        let request = format!(
            "POST /session HTTP/1.1\r\nHost: localhost\r\nReferer: https://localhost/?x_padding={}\r\nContent-Length: 4\r\n\r\ntail",
            "X".repeat(100)
        );
        client.write_all(request.as_bytes()).await.unwrap();
        drop(client);
        let err = serve(
            io,
            test_cfg(XHttpMode::StreamUp),
            sessions.clone(),
            test_peer(),
            Arc::new(|_, _| async {}),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_reader_committed(&sessions).await;
        let mut claim = sessions.mark_connected("session");
        let mut body = Vec::new();
        claim.queue.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"tail");
    }

    #[tokio::test]
    async fn reset_h2_response_does_not_reopen_stream_up_admission() {
        let sessions = SessionTable::new(2);
        let (client, io) = tokio::io::duplex(8192);
        let (mut send, driver) = h2::client::handshake(client).await.unwrap();
        tokio::spawn(driver);
        let mut conn = h2::server::handshake(io).await.unwrap();
        let mut request = stream_one_request();
        *request.uri_mut() = "https://localhost/session".parse().unwrap();
        let (_response, mut body) = open_request(&mut send, request, false).await;
        let (request, mut respond) = conn.accept().await.unwrap().unwrap();
        let driver = tokio::spawn(async move { conn.accept().await });
        body.send_reset(h2::Reason::CANCEL);
        let reset = std::future::poll_fn(|cx| respond.poll_reset(cx))
            .await
            .unwrap();
        assert_eq!(reset, h2::Reason::CANCEL);
        handle_h2_request(
            request,
            respond,
            test_cfg(XHttpMode::StreamUp),
            sessions.clone(),
            test_peer(),
            &Arc::new(|_, _| async {}),
            &H2TaskScope::new(),
        )
        .await;
        assert_reader_committed(&sessions).await;
        driver.abort();
    }

    #[test]
    fn h2_packet_grows_from_first_data_and_rejects_excess_before_copy() {
        let limit = XHttpConfig::default().normalized_sc_max_each_post_bytes().1 as usize;
        let declared = Some(limit as u64);
        let mut payload = BytesMut::new();
        assert!(append_h2_packet(&mut payload, &[], declared, limit));
        assert_eq!(payload.capacity(), 0);
        let mut growths = 0;
        let data = vec![7; limit];
        for chunk in data.chunks(1024) {
            let before = payload.capacity();
            assert!(append_h2_packet(&mut payload, chunk, declared, limit));
            if before == 0 {
                assert_eq!(payload.capacity(), 16 * 1024);
            }
            growths += usize::from(payload.capacity() != before);
        }
        assert!(growths <= 7, "{growths} capacity changes for {limit} bytes");
        assert!(payload.capacity() <= 1024 * 1024);
        assert!(!append_h2_packet(&mut payload, b"x", declared, limit));
        assert_eq!(&payload[..], data);

        let mut whole = BytesMut::new();
        assert!(append_h2_packet(&mut whole, &data, declared, limit));
        assert_eq!(whole.capacity(), limit);
        assert_eq!(whole, payload);
    }

    #[tokio::test]
    async fn h1_packet_bounds_initial_capacity_and_preserves_pipeline_tail() {
        let mut buf = BytesMut::with_capacity(2 * 1024);
        let mut payload = buf.split();
        let err = read_h1_packet(&mut tokio::io::empty(), &mut payload, 1_000_000)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(payload.capacity(), 16 * 1024);

        let data = vec![7; 1_000_000];
        let mut payload = buf.split();
        let tail = read_h1_packet(&mut &data[..], &mut payload, data.len())
            .await
            .unwrap();
        assert_eq!(&payload[..], data);
        assert!(tail.is_empty());
        assert!(payload.capacity() + tail.capacity() <= 1024 * 1024);

        let mut payload = BytesMut::from(&b"ab"[..]);
        let mut wire = &b"cdGET "[..];
        let tail = read_h1_packet(&mut wire, &mut payload, 4).await.unwrap();
        assert_eq!(&payload[..], b"abcd");
        assert_eq!([&tail[..], wire].concat(), b"GET ");

        let mut payload = BytesMut::from(&b"abcdGET "[..]);
        let tail = read_h1_packet(&mut tokio::io::empty(), &mut payload, 4)
            .await
            .unwrap();
        assert_eq!(&payload[..], b"abcd");
        assert_eq!(&tail[..], b"GET ");
    }

    fn options_request() -> http::Request<()> {
        http::Request::builder()
            .method("OPTIONS")
            .uri("https://localhost/")
            .body(())
            .unwrap()
    }

    fn stream_one_request() -> http::Request<()> {
        let padding = "X".repeat(100);
        http::Request::builder()
            .method("POST")
            .uri("https://localhost/")
            .header("referer", format!("https://localhost/?x_padding={padding}"))
            .body(())
            .unwrap()
    }

    async fn open_request(
        send_request: &mut h2::client::SendRequest<Bytes>,
        request: http::Request<()>,
        end_of_stream: bool,
    ) -> (h2::client::ResponseFuture, h2::SendStream<Bytes>) {
        std::future::poll_fn(|cx| send_request.poll_ready(cx))
            .await
            .unwrap();
        send_request.send_request(request, end_of_stream).unwrap()
    }

    #[tokio::test]
    async fn drain_closes_idle_h2_connection_promptly() {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let drain = CancellationToken::new();
        let accept = Arc::new(|_stream: XHttpServerStream, _peer: SocketAddr| async {});
        let sessions = SessionTable::new(30);
        let server_drain = drain.clone();
        let server = tokio::spawn(async move {
            serve_with_drain(
                server_io,
                test_cfg(XHttpMode::StreamOne),
                sessions,
                test_peer(),
                accept,
                server_drain,
            )
            .await
        });

        let (mut send_request, connection) = h2::client::handshake(client_io).await.unwrap();
        let client_driver = tokio::spawn(async move {
            let _ = connection.await;
        });

        let (response_fut, send_stream) =
            open_request(&mut send_request, options_request(), true).await;
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 200);
        drop(response);
        drop(send_stream);
        tokio::time::sleep(Duration::from_millis(50)).await;

        drain.cancel();
        let result = tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("idle drain must finish promptly")
            .unwrap();
        assert!(result.is_ok(), "{result:?}");
        tokio::time::timeout(Duration::from_secs(1), client_driver)
            .await
            .expect("client must observe connection shutdown")
            .expect("client driver must not panic");
    }

    #[tokio::test]
    async fn drain_keeps_admitted_h2_stream_and_refuses_new_streams() {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let drain = CancellationToken::new();
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
        let release = Arc::new(tokio::sync::Notify::new());
        let release_accept = Arc::clone(&release);
        let accept = Arc::new(move |mut stream: XHttpServerStream, _peer: SocketAddr| {
            let started_tx = started_tx.clone();
            let release = Arc::clone(&release_accept);
            async move {
                let _ = started_tx.send(());
                let mut buf = [0u8; 4];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                release.notified().await;
                let _ = stream.write_all(&buf[..n]).await;
                let _ = stream.shutdown().await;
            }
        });
        let sessions = SessionTable::new(30);
        let server_drain = drain.clone();
        let server = tokio::spawn(async move {
            serve_with_drain(
                server_io,
                test_cfg(XHttpMode::StreamOne),
                sessions,
                test_peer(),
                accept,
                server_drain,
            )
            .await
        });

        let (mut send_request, connection) = h2::client::handshake(client_io).await.unwrap();
        let client_driver = tokio::spawn(async move {
            let _ = connection.await;
        });

        let (response_fut, mut send_stream) =
            open_request(&mut send_request, stream_one_request(), false).await;
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        send_stream.reserve_capacity(4);
        let _ = std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await;
        send_stream
            .send_data(Bytes::from_static(b"ping"), false)
            .unwrap();
        send_stream.send_data(Bytes::new(), true).unwrap();

        tokio::time::timeout(Duration::from_secs(2), started_rx.recv())
            .await
            .expect("accept callback must start")
            .expect("accept callback channel closed");

        drain.cancel();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!server.is_finished());

        let second = tokio::time::timeout(Duration::from_secs(1), async {
            std::future::poll_fn(|cx| send_request.poll_ready(cx))
                .await
                .map_err(|e| e.to_string())?;
            let request = stream_one_request();
            let (response_fut, _send_stream) = send_request
                .send_request(request, false)
                .map_err(|e| e.to_string())?;
            let response = response_fut.await.map_err(|e| e.to_string())?;
            Ok::<u16, String>(response.status().as_u16())
        })
        .await
        .expect("second stream attempt must not hang");
        assert!(
            second.is_err(),
            "new stream during drain must be refused, got {second:?}"
        );
        assert!(!server.is_finished());

        release.notify_one();
        let mut echoed = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let len = chunk.len();
            echoed.extend_from_slice(&chunk);
            body.flow_control().release_capacity(len).unwrap();
        }
        assert_eq!(echoed, b"ping");

        let result = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server must finish after admitted stream ends")
            .unwrap();
        assert!(result.is_ok(), "{result:?}");
        tokio::time::timeout(Duration::from_secs(1), client_driver)
            .await
            .expect("client must observe connection shutdown")
            .expect("client driver must not panic");
    }

    #[tokio::test]
    async fn cancel_drops_admitted_h2_handler_task() {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let drain = CancellationToken::new();
        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_accept = Arc::clone(&dropped);
        let accept = Arc::new(move |_stream: XHttpServerStream, _peer: SocketAddr| {
            let dropped = Arc::clone(&dropped_accept);
            async move {
                struct DropFlag(Arc<AtomicBool>);
                impl Drop for DropFlag {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _flag = DropFlag(dropped);
                std::future::pending::<()>().await;
            }
        });
        let sessions = SessionTable::new(30);
        let server = tokio::spawn(async move {
            serve_with_drain(
                server_io,
                test_cfg(XHttpMode::StreamOne),
                sessions,
                test_peer(),
                accept,
                drain,
            )
            .await
        });

        let (mut send_request, connection) = h2::client::handshake(client_io).await.unwrap();
        let client_driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let (response_fut, _send_stream) =
            open_request(&mut send_request, stream_one_request(), false).await;
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 200);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!dropped.load(Ordering::SeqCst));

        server.abort();
        let _ = server.await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while !dropped.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("serve cancellation must drop the admitted handler");

        drop(response);
        client_driver.abort();
        let _ = client_driver.await;
    }
}
