//! Bidirectional relay module with statistics.
//!
//! This module provides enhanced data forwarding functionality:
//! - Bidirectional copy with idle-deadline handling
//! - Timeout handling
//! - Half-close propagation: when one direction reaches EOF, the opposite
//!   write side is shut down so the remote peer can finish, and the other
//!   direction keeps draining until it reaches EOF on its own.
//!
//! Rate limiting is not part of this generic relay: REALITY fallback limits
//! (`limitFallbackUpload` / `limitFallbackDownload`) live in
//! `xray-reality::fallback`.

use crate::error::{TransportError, TransportResult};

use bytes::{BufMut, BytesMut};
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::io::poll_read_buf;
use tracing::{debug, trace};

/// Default buffer size for relay operations (32 KiB).
pub const DEFAULT_RELAY_BUFFER_SIZE: usize = 32 * 1024;
const INITIAL_BUFFER_SIZE: usize = 4096;

/// Configuration for relay operations.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Maximum buffer size per direction. Short flows start at up to 4 KiB.
    pub buffer_size: usize,
    /// Idle timeout (None = no timeout).
    pub idle_timeout: Option<Duration>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            buffer_size: DEFAULT_RELAY_BUFFER_SIZE,
            idle_timeout: None,
        }
    }
}

impl RelayConfig {
    /// Set idle timeout.
    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = Some(timeout);
        self
    }
}

/// Result of a relay operation.
#[derive(Debug, Clone)]
pub struct RelayResult {
    /// Bytes transferred from source to destination.
    pub bytes_up: u64,
    /// Bytes transferred from destination to source.
    pub bytes_down: u64,
    /// Duration of the relay.
    pub duration: Duration,
    /// Whether the relay completed normally.
    pub completed: bool,
    /// Error message if any.
    pub error: Option<String>,
}

/// Idle cap for the proxy's inbound relays: 300s, one shared timer reset by
/// activity in either direction. Deployments with their own policy set
/// [`RelayConfig::idle_timeout`] explicitly.
pub const CONN_IDLE: Duration = Duration::from_secs(300);

/// Shared idle deadline for one relay pair: a successful read in either
/// direction pushes the single deadline forward, so a half-duplex long-poll
/// connection survives as long as any direction carries traffic; total
/// silence for the budget ends the relay.
#[derive(Debug)]
pub struct SharedIdleTimer {
    idle_ms: u64,
    /// Deadline as process-epoch milliseconds (see [`relay_epoch`]).
    /// Atomic instead of the historical `Mutex<Instant>`: `touch` sits on
    /// the per-chunk hot path of both copy directions, and the stamp shape
    /// mirrors `xudp_registry`'s `last_active`. `Relaxed` suffices — each
    /// direction only ever advances the same deadline, and last-writer-wins
    /// off-by-milliseconds matches the old lock's own race.
    deadline_ms: AtomicU64,
}

impl SharedIdleTimer {
    /// Arm the shared deadline with an idle budget of `idle`.
    pub fn new(idle: Duration) -> Self {
        Self {
            idle_ms: idle.as_millis() as u64,
            deadline_ms: AtomicU64::new(now_millis().saturating_add(idle.as_millis() as u64)),
        }
    }

    /// Time left before the shared deadline expires (zero once past due).
    /// Millisecond resolution: budgets are policy-scale (connIdle is 300s),
    /// and sub-millisecond budgeting was never meaningful here.
    pub fn remaining(&self) -> Duration {
        let now = now_millis();
        let deadline = self.deadline_ms.load(Ordering::Relaxed);
        Duration::from_millis(deadline.saturating_sub(now))
    }

    /// The shared deadline as a tokio instant, for arming sleep timers.
    pub fn deadline_instant(&self) -> tokio::time::Instant {
        instant_from_millis(self.deadline_ms.load(Ordering::Relaxed))
    }

    /// Push the shared deadline forward after progress in either direction.
    pub fn touch(&self) {
        self.deadline_ms
            .store(now_millis().saturating_add(self.idle_ms), Ordering::Relaxed);
    }

    /// Turn an armed-but-fired arm into either a timeout or a fresh arm at
    /// the current (possibly advanced) deadline.
    fn rearm(&self, arm: Pin<&mut tokio::time::Sleep>) -> std::io::Result<()> {
        if self.remaining().is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "relay idle timeout",
            ));
        }
        arm.reset(self.deadline_instant());
        Ok(())
    }
}

/// One armed idle-deadline timer reused across a copy loop.
///
/// A [`SharedIdleTimer`] deadline only ever moves forward, so a sleep armed
/// at the deadline can fire early (the other direction made progress) but
/// never late. One registration per direction therefore serves the whole
/// loop: when the arm fires, the loop re-reads the deadline and re-arms
/// instead of rebuilding the timer entry for every chunk.
pub struct Deadline<'a> {
    timer: &'a SharedIdleTimer,
    arm: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl<'a> Deadline<'a> {
    /// Arm a deadline for one copy direction.
    pub fn new(timer: &'a SharedIdleTimer) -> Self {
        Self {
            timer,
            arm: Box::pin(tokio::time::sleep_until(timer.deadline_instant())),
        }
    }

    /// One read bounded by the shared deadline, counting bytes as activity.
    ///
    /// The I/O arm is polled first, so available data wins over expiry.
    pub async fn read<R, B>(&mut self, reader: &mut R, buf: &mut B) -> std::io::Result<usize>
    where
        R: AsyncRead + Unpin,
        B: BufMut + Unpin,
    {
        loop {
            tokio::select! {
                biased;
                result = reader.read_buf(buf) => {
                    if result.as_ref().is_ok_and(|&n| n > 0) {
                        self.timer.touch();
                    }
                    return result;
                }
                _ = &mut self.arm => self.timer.rearm(self.arm.as_mut())?,
            }
        }
    }

    /// Write `data` fully, bounded by the shared deadline.
    ///
    /// Chunked writes keep the loop cancellation-safe under the `select!`
    /// re-arm: a cancelled `write` reports nothing written, while resuming a
    /// dropped `write_all` would duplicate the bytes already accepted.
    pub async fn write<W>(&mut self, writer: &mut W, mut data: &[u8]) -> std::io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        while !data.is_empty() {
            tokio::select! {
                biased;
                result = writer.write(data) => {
                    let n = result?;
                    if n == 0 {
                        return Err(relay_write_zero());
                    }
                    self.timer.touch();
                    data = &data[n..];
                }
                _ = &mut self.arm => self.timer.rearm(self.arm.as_mut())?,
            }
        }
        Ok(())
    }
}

/// Monotonic base for every millisecond deadline stamp in the workspace: one
/// fixed [`tokio::time::Instant`] so stamps and [`instant_from_millis`] share
/// one reference point and follow tokio's clock, which paused-time tests
/// control.
fn relay_epoch() -> tokio::time::Instant {
    static EPOCH: std::sync::OnceLock<tokio::time::Instant> = std::sync::OnceLock::new();
    *EPOCH.get_or_init(tokio::time::Instant::now)
}

/// Milliseconds since the workspace's coarse clock origin.
pub fn now_millis() -> u64 {
    relay_epoch().elapsed().as_millis() as u64
}

/// Rebuild an instant behind a [`now_millis`] stamp.
pub fn instant_from_millis(millis: u64) -> tokio::time::Instant {
    relay_epoch() + Duration::from_millis(millis)
}

/// Relay data bidirectionally between two streams with custom configuration.
pub async fn relay_with_config<A, B>(
    mut source: A,
    mut dest: B,
    config: RelayConfig,
) -> TransportResult<RelayResult>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let start_time = Instant::now();
    let idle = config.idle_timeout.map(SharedIdleTimer::new);
    let mut sleep = std::pin::pin!(
        idle.as_ref()
            .map(|timer| tokio::time::sleep_until(timer.deadline_instant()))
    );
    let mut upload = Direction::new(config.buffer_size, idle.as_ref());
    let mut download = Direction::new(config.buffer_size, idle.as_ref());
    let mut download_first = false;

    poll_fn(|cx| {
        let mut arm = sleep.as_mut().as_pin_mut();
        if download_first {
            download.poll(cx, &mut dest, &mut source, &mut arm);
            upload.poll(cx, &mut source, &mut dest, &mut arm);
        } else {
            upload.poll(cx, &mut source, &mut dest, &mut arm);
            download.poll(cx, &mut dest, &mut source, &mut arm);
        }
        download_first = !download_first;
        if matches!((upload.phase, download.phase), (Phase::Done, Phase::Done)) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;

    let error = upload
        .error
        .or(download.error)
        .or(upload.shutdown_error)
        .or(download.shutdown_error);
    Ok(RelayResult {
        bytes_up: upload.bytes,
        bytes_down: download.bytes,
        duration: start_time.elapsed(),
        completed: error.is_none(),
        error: error.map(|e| e.to_string()),
    })
}

#[derive(Clone, Copy)]
enum Phase {
    Read { needs_flush: bool },
    Write(usize),
    Flush,
    Shutdown,
    Done,
}

struct Direction<'a> {
    phase: Phase,
    buf: BytesMut,
    buffer_size: usize,
    idle: Option<&'a SharedIdleTimer>,
    bytes: u64,
    error: Option<TransportError>,
    shutdown_error: Option<TransportError>,
}

impl<'a> Direction<'a> {
    fn new(buffer_size: usize, idle: Option<&'a SharedIdleTimer>) -> Self {
        Self {
            phase: Phase::Read { needs_flush: false },
            buf: BytesMut::with_capacity(buffer_size.min(INITIAL_BUFFER_SIZE)),
            buffer_size,
            idle,
            bytes: 0,
            error: None,
            shutdown_error: None,
        }
    }

    fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
        arm: &mut Option<Pin<&mut tokio::time::Sleep>>,
    ) {
        if matches!(self.phase, Phase::Done) {
            return;
        }
        const MAX_OPS_PER_TURN: usize = 128;
        let mut progressed = false;
        for _ in 0..MAX_OPS_PER_TURN {
            let step = self.poll_step(cx, reader, writer);
            if let Poll::Ready(Ok(next @ (Phase::Read { .. } | Phase::Write(_)))) = step {
                self.phase = next;
                progressed = true;
                continue;
            }
            if progressed {
                self.record_activity();
                progressed = false;
            }
            let result = match step {
                Poll::Ready(result) => result,
                Poll::Pending => {
                    let (Some(timer), Some(sleep)) = (self.idle, arm.as_mut()) else {
                        return;
                    };
                    if sleep.as_mut().poll(cx).is_pending() {
                        *arm = None;
                        return;
                    }
                    match timer.rearm(sleep.as_mut()) {
                        Ok(()) => continue,
                        Err(error) => Err(relay_io_error(error)),
                    }
                }
            };
            self.phase = match result {
                Ok(next) => next,
                Err(error) if matches!(self.phase, Phase::Shutdown) => {
                    self.shutdown_error = Some(error);
                    Phase::Done
                }
                Err(error) => {
                    self.error = Some(error);
                    Phase::Shutdown
                }
            };
            if matches!(self.phase, Phase::Done) {
                debug!("Relay ended, total bytes: {}", self.bytes);
                self.buf = BytesMut::new();
                return;
            }
        }
        if progressed {
            self.record_activity();
        }
        cx.waker().wake_by_ref();
    }

    /// Publish a burst of ready I/O before checking the deadline, closing
    /// the stream or yielding to the other direction.
    fn record_activity(&self) {
        if let Some(timer) = self.idle {
            timer.touch();
        }
    }

    fn poll_step<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
    ) -> Poll<TransportResult<Phase>> {
        let next = match self.phase {
            Phase::Read { needs_flush } => {
                let Poll::Ready(result) = poll_read_buf(Pin::new(reader), cx, &mut self.buf) else {
                    if needs_flush {
                        ready!(Pin::new(writer).poll_flush(cx)).map_err(relay_io_error)?;
                        self.phase = Phase::Read { needs_flush: false };
                    }
                    return Poll::Pending;
                };
                let n = result.map_err(relay_io_error)?;
                if n == 0 {
                    return Poll::Ready(Ok(Phase::Flush));
                }
                Phase::Write(0)
            }
            Phase::Write(pos) => {
                let n = ready!(Pin::new(writer).poll_write(cx, &self.buf[pos..]))
                    .map_err(relay_io_error)?;
                if n == 0 {
                    let error = if self.idle.is_some() {
                        relay_write_zero()
                    } else {
                        std::io::ErrorKind::WriteZero.into()
                    };
                    return Poll::Ready(Err(TransportError::Io(error)));
                }
                if pos + n == self.buf.len() {
                    self.bytes += self.buf.len() as u64;
                    trace!("Relayed {} bytes", self.buf.len());
                    if self.buf.len() == INITIAL_BUFFER_SIZE
                        && self.buf.capacity() < self.buffer_size
                    {
                        self.buf = BytesMut::with_capacity(self.buffer_size);
                    } else {
                        self.buf.clear();
                    }
                    Phase::Read { needs_flush: true }
                } else {
                    Phase::Write(pos + n)
                }
            }
            Phase::Flush => {
                ready!(Pin::new(writer).poll_flush(cx))?;
                return Poll::Ready(Ok(Phase::Shutdown));
            }
            Phase::Shutdown => {
                ready!(Pin::new(writer).poll_shutdown(cx))?;
                return Poll::Ready(Ok(Phase::Done));
            }
            Phase::Done => return Poll::Pending,
        };
        Poll::Ready(Ok(next))
    }
}

fn relay_write_zero() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::WriteZero,
        "relay write made no progress",
    )
}

/// Map a shared-deadline I/O error into a transport error, keeping the
/// dedicated Timeout spelling for idle expiry: relay results report it as
/// "timeout", not a wrapped I/O error.
fn relay_io_error(e: std::io::Error) -> TransportError {
    if e.kind() == std::io::ErrorKind::TimedOut {
        TransportError::Timeout
    } else {
        TransportError::Io(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io;
    use tokio::io::duplex;

    #[tokio::test(start_paused = true)]
    async fn pending_sleep_is_registered_once_per_relay_poll_but_expiry_reaches_both_halves() {
        let timer = SharedIdleTimer::new(Duration::from_secs(1));
        let mut sleep = std::pin::pin!(tokio::time::sleep_until(timer.deadline_instant()));
        let mut directions = [
            Direction::new(32, Some(&timer)),
            Direction::new(32, Some(&timer)),
        ];
        let (mut source, _peer) = duplex(32);
        let mut sink = tokio::io::sink();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut registrations = 0;
        for _ in 0..100 {
            let mut arm = Some(sleep.as_mut());
            for direction in &mut directions {
                registrations += usize::from(arm.is_some());
                direction.poll(&mut cx, &mut source, &mut sink, &mut arm);
            }
        }
        assert_eq!(registrations, 100);
        tokio::time::advance(Duration::from_secs(2)).await;
        let mut arm = Some(sleep.as_mut());
        for direction in &mut directions {
            direction.poll(&mut cx, &mut source, &mut sink, &mut arm);
            assert!(matches!(direction.error, Some(TransportError::Timeout)));
            assert!(matches!(direction.phase, Phase::Done));
        }
    }

    #[tokio::test]
    async fn stalled_reader_flushes_buffered_writes_without_fin() {
        let (mut peer, mut source) = duplex(4096);
        let (dest, mut sink) = duplex(1024);
        let mut writer = tokio::io::BufWriter::with_capacity(4096, dest);
        let mut direction = Direction::new(8192, None);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for byte in [1, 2] {
            let data = [byte; 2048];
            peer.write_all(&data).await.unwrap();
            for chunk in data.as_chunks::<1024>().0 {
                direction.poll(&mut cx, &mut source, &mut writer, &mut None);
                let mut received = [0; 1024];
                let mut buf = tokio::io::ReadBuf::new(&mut received);
                assert!(matches!(
                    Pin::new(&mut sink).poll_read(&mut cx, &mut buf),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(buf.filled(), chunk);
            }
        }
        assert_eq!(direction.bytes, 4096);
    }

    #[tokio::test]
    async fn only_a_drained_full_buffer_grows_to_the_configured_size() {
        let (mut source, mut peer) = duplex(8192);
        let mut direction = Direction::new(8192, None);
        let mut sink = tokio::io::sink();
        for (len, capacity) in [(1024, 4096), (2048, 4096), (4096, 8192), (8192, 8192)] {
            peer.write_all(&vec![1; len]).await.unwrap();
            poll_fn(|cx| {
                direction.poll(cx, &mut source, &mut sink, &mut None);
                Poll::Ready(())
            })
            .await;
            assert_eq!(direction.buf.capacity(), capacity);
            assert!(direction.buf.is_empty());
        }
        assert_eq!(direction.bytes, 15360);
    }

    enum ClosingWriter {
        ShutdownError,
        FlushPending,
        ShutdownPending,
    }

    impl AsyncWrite for ClosingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            match *self {
                Self::FlushPending => Poll::Pending,
                _ => Poll::Ready(Ok(())),
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            match *self {
                Self::ShutdownError => Poll::Ready(Err(io::Error::other("shutdown failed"))),
                Self::ShutdownPending => Poll::Pending,
                Self::FlushPending => Poll::Ready(Ok(())),
            }
        }
    }

    #[tokio::test]
    async fn shutdown_failure_keeps_reverse_data_and_reports_error() {
        let (mut peer, source) = duplex(32);
        peer.write_all(b"up").await.unwrap();
        peer.shutdown().await.unwrap();
        let dest = tokio::io::join(&b"reply"[..], ClosingWriter::ShutdownError);
        let result = relay_with_config(source, dest, RelayConfig::default())
            .await
            .unwrap();
        let mut response = Vec::new();
        peer.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"reply");
        assert_eq!((result.bytes_up, result.bytes_down), (2, 5));
        assert!(!result.completed);
        assert_eq!(result.error.as_deref(), Some("I/O error: shutdown failed"));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_budget_bounds_flush_and_shutdown() {
        for writer in [ClosingWriter::FlushPending, ClosingWriter::ShutdownPending] {
            let source = tokio::io::join(tokio::io::empty(), tokio::io::sink());
            let dest = tokio::io::join(tokio::io::empty(), writer);
            let config = RelayConfig::default().with_idle_timeout(Duration::from_secs(1));
            let result = tokio::time::timeout(
                Duration::from_secs(3),
                relay_with_config(source, dest, config),
            )
            .await
            .expect("close outlived idle budget")
            .unwrap();
            assert!(!result.completed);
            assert_eq!(result.error.as_deref(), Some("connection timeout"));
        }
    }

    #[tokio::test]
    async fn reverse_write_error_precedes_shutdown_failure() {
        let (peer, source) = duplex(32);
        drop(peer);
        let dest = tokio::io::join(&b"reply"[..], ClosingWriter::ShutdownError);
        let result = relay_with_config(source, dest, RelayConfig::default())
            .await
            .unwrap();
        assert!(!result.completed);
        let expected = TransportError::Io(io::ErrorKind::BrokenPipe.into()).to_string();
        assert_eq!(result.error, Some(expected));
    }

    /// The contract's bulk-connection budget is 144 KiB; both directions
    /// together must stay inside it.
    #[test]
    fn default_relay_buffer_is_within_half_the_bulk_connection_budget() {
        const C_BULK_BUDGET: usize = 144 * 1024;
        const {
            assert!(DEFAULT_RELAY_BUFFER_SIZE <= C_BULK_BUDGET / 2);
        }
    }

    #[tokio::test]
    async fn write_zero_counts_only_full_chunks_and_drains_the_reply() {
        for idle_timeout in [None, Some(CONN_IDLE)] {
            let mut sent = [0; 3];
            let mut reply = Vec::new();
            let source = tokio::io::join(&b"abcd"[..], &mut reply);
            let dest = tokio::io::join(&b"reply"[..], io::Cursor::new(sent.as_mut_slice()));
            let config = RelayConfig {
                buffer_size: 2,
                idle_timeout,
            };
            let result = relay_with_config(source, dest, config).await.unwrap();
            assert_eq!(&sent, b"abc");
            assert_eq!(reply, b"reply");
            assert_eq!((result.bytes_up, result.bytes_down), (2, 5));
            assert!(!result.completed);
            let expected = if idle_timeout.is_some() {
                "I/O error: relay write made no progress".to_owned()
            } else {
                TransportError::Io(io::ErrorKind::WriteZero.into()).to_string()
            };
            assert_eq!(result.error, Some(expected));
        }
    }

    #[tokio::test]
    async fn always_ready_streams_share_the_first_poll() {
        let data = [1u8; 4096];
        let mut up = Vec::new();
        let mut down = Vec::new();
        {
            let source = tokio::io::join(data.as_slice(), &mut down);
            let dest = tokio::io::join(data.as_slice(), &mut up);
            let config = RelayConfig {
                buffer_size: 1,
                idle_timeout: Some(CONN_IDLE),
            };
            let relay = std::pin::pin!(relay_with_config(source, dest, config));
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(relay.poll(&mut cx).is_pending());
        }
        assert!((1..data.len()).contains(&up.len()));
        assert!((1..data.len()).contains(&down.len()));
    }

    #[tokio::test]
    async fn test_relay_basic() {
        let (mut client, server) = duplex(1024);
        let (mut remote_client, remote_server) = duplex(1024);

        let relay_handle = tokio::spawn(async move {
            relay_with_config(server, remote_server, RelayConfig::default()).await
        });

        let data = b"Hello, World!";
        client.write_all(data).await.unwrap();

        let mut buf = [0u8; 1024];
        let n = remote_client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], data);

        let response = b"Response!";
        remote_client.write_all(response).await.unwrap();

        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], response);

        drop(client);
        drop(remote_client);

        let result = relay_handle.await.unwrap().unwrap();
        assert!(result.bytes_up > 0 || result.bytes_down > 0);
    }

    #[tokio::test]
    async fn test_idle_relay_folds_timeout_into_result() {
        let (client, server) = duplex(1024);
        let (remote_client, remote_server) = duplex(1024);

        let config = RelayConfig::default().with_idle_timeout(Duration::from_millis(100));
        let relay_handle =
            tokio::spawn(async move { relay_with_config(server, remote_server, config).await });

        // Both ends stay silent past the budget: the relay folds the idle
        // expiry into the result instead of surfacing an error.
        let result = tokio::time::timeout(Duration::from_secs(2), relay_handle)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!result.completed);
        assert!(result.error.is_some(), "idle expiry must be reported");

        drop(client);
        drop(remote_client);
    }

    #[tokio::test(start_paused = true)]
    async fn test_shared_idle_timer_survives_one_silent_direction() {
        let (client, server) = duplex(1024);
        let (mut remote_client, remote_server) = duplex(1024);

        let config = RelayConfig::default().with_idle_timeout(Duration::from_millis(300));
        let relay_handle =
            tokio::spawn(async move { relay_with_config(server, remote_server, config).await });

        // The client side stays silent; only the remote speaks, on a
        // cadence shorter than the idle budget. A per-direction read
        // timeout would kill the relay here; the shared timer must keep it
        // alive. Paused time makes each tick exact despite scheduler load.
        for _ in 0..4 {
            remote_client.write_all(b"ping").await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        drop(client);
        drop(remote_client);
        let result = tokio::time::timeout(Duration::from_secs(2), relay_handle)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            result.completed,
            "one active direction must keep the relay alive: {:?}",
            result.error
        );
    }

    /// A write side that stalls (peer stopped reading, transport buffer
    /// full) must end the relay at the shared idle deadline instead of
    /// hanging the relay forever: the read half has already hit EOF, so
    /// nothing else touches the deadline.
    #[tokio::test]
    async fn stalled_write_ends_at_idle_deadline() {
        let (mut client, server) = duplex(1024);
        // 16-byte buffer, held but never read: after the first 16 bytes the
        // relay's write stalls (a dropped peer would fail writes fast with
        // BrokenPipe instead of stalling).
        let (_remote_client, remote_server) = duplex(16);

        let config = RelayConfig::default().with_idle_timeout(Duration::from_millis(100));
        let relay_handle =
            tokio::spawn(async move { relay_with_config(server, remote_server, config).await });

        // Feed data and half-close: the upload reads everything, then stalls
        // writing into the undrained 16-byte remote buffer; nothing else
        // makes progress, so nothing touches the deadline.
        client.write_all(&[0u8; 64]).await.unwrap();
        client.shutdown().await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), relay_handle)
            .await
            .expect("stalled write outlived the idle deadline (relay hung)")
            .unwrap()
            .unwrap();
        assert!(!result.completed, "expected the timeout result");
        assert!(result.error.is_some(), "the timeout must be reported");
    }

    /// One `Deadline` serves a whole copy direction: a touch that moves the
    /// shared deadline must not fail the arm early, and only a genuinely
    /// expired budget reports the timeout.
    #[tokio::test]
    async fn deadline_rearms_after_a_touch_instead_of_timing_out() {
        let timer = SharedIdleTimer::new(Duration::from_millis(100));
        let mut deadline = Deadline::new(&timer);
        let (mut client, mut server) = duplex(64);

        tokio::time::sleep(Duration::from_millis(60)).await;
        timer.touch();
        tokio::time::sleep(Duration::from_millis(60)).await;

        // The original arm has fired, but the touch moved the deadline: the
        // read must re-arm rather than report a timeout.
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 16];
        let n = deadline
            .read(&mut server, &mut &mut buf[..])
            .await
            .expect("no timeout");
        assert_eq!(&buf[..n], b"ping");

        // With no traffic the budget expires for real.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let error = deadline
            .read(&mut server, &mut &mut buf[..])
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    type SoakHandle = tokio::task::JoinHandle<TransportResult<RelayResult>>;

    struct Soak {
        client: tokio::io::DuplexStream,
        remote: tokio::io::DuplexStream,
        handle: SoakHandle,
    }

    async fn soak_exchange(
        from: &mut tokio::io::DuplexStream,
        to: &mut tokio::io::DuplexStream,
        data: &[u8],
    ) {
        from.write_all(data).await.unwrap();
        let mut buf = vec![0; data.len()];
        tokio::time::timeout(Duration::from_millis(1), to.read_exact(&mut buf))
            .await
            .expect("relay did not forward data")
            .unwrap();
        assert_eq!(buf, data);
    }

    async fn soak_start() -> Soak {
        let (mut client, server) = duplex(1024);
        let (mut remote, remote_server) = duplex(1024);
        let config = RelayConfig::default().with_idle_timeout(CONN_IDLE);
        let handle =
            tokio::spawn(async move { relay_with_config(server, remote_server, config).await });
        soak_exchange(&mut client, &mut remote, b".").await;
        Soak {
            client,
            remote,
            handle,
        }
    }

    async fn soak_join(handle: SoakHandle) -> RelayResult {
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("relay task did not finish")
            .unwrap()
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn soak_idle_keeps_connection_before_conn_idle() {
        let mut s = soak_start().await;
        tokio::time::advance(CONN_IDLE - Duration::from_millis(1)).await;
        assert!(
            !s.handle.is_finished(),
            "relay must stay alive before CONN_IDLE"
        );
        soak_exchange(&mut s.client, &mut s.remote, b"early").await;
        drop((s.client, s.remote));
        let result = soak_join(s.handle).await;
        assert!(result.completed, "unexpected error: {:?}", result.error);
        assert_eq!(result.bytes_up, 6);
    }

    #[tokio::test(start_paused = true)]
    async fn soak_idle_expires_at_conn_idle() {
        let s = soak_start().await;
        tokio::time::advance(CONN_IDLE - Duration::from_millis(1)).await;
        assert!(!s.handle.is_finished());
        tokio::time::advance(Duration::from_millis(1)).await;
        let result = soak_join(s.handle).await;
        assert!(!result.completed);
        assert_eq!(result.error.as_deref(), Some("connection timeout"));
        drop((s.client, s.remote));
    }

    #[tokio::test(start_paused = true)]
    async fn soak_idle_reverse_activity_resets_deadline() {
        let mut s = soak_start().await;
        tokio::time::advance(CONN_IDLE - Duration::from_secs(1)).await;
        assert!(!s.handle.is_finished());
        soak_exchange(&mut s.remote, &mut s.client, b"down").await;
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(
            !s.handle.is_finished(),
            "reverse activity must push the shared deadline forward"
        );
        soak_exchange(&mut s.remote, &mut s.client, b"more").await;
        drop((s.client, s.remote));
        let result = soak_join(s.handle).await;
        assert!(result.completed, "unexpected error: {:?}", result.error);
        assert_eq!(result.bytes_down, 8);
    }

    #[tokio::test(start_paused = true)]
    async fn soak_idle_single_direction_beyond_original_deadline() {
        let mut s = soak_start().await;
        for round in 0..5 {
            tokio::time::advance(Duration::from_secs(100)).await;
            assert!(!s.handle.is_finished(), "relay died before round {round}");
            soak_exchange(&mut s.client, &mut s.remote, b"tick").await;
        }
        drop((s.client, s.remote));
        let result = soak_join(s.handle).await;
        assert!(result.completed, "unexpected error: {:?}", result.error);
        assert_eq!((result.bytes_up, result.bytes_down), (21, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn soak_idle_critical_point_activity_resets_deadline() {
        let mut s = soak_start().await;
        tokio::time::advance(CONN_IDLE - Duration::from_millis(1)).await;
        assert!(!s.handle.is_finished());
        soak_exchange(&mut s.client, &mut s.remote, b"edge").await;
        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(
            !s.handle.is_finished(),
            "traffic just before the deadline must reset it"
        );
        tokio::time::advance(CONN_IDLE - Duration::from_millis(2)).await;
        let result = soak_join(s.handle).await;
        assert!(!result.completed);
        assert_eq!(result.error.as_deref(), Some("connection timeout"));
        assert_eq!(result.bytes_up, 5);
        drop((s.client, s.remote));
    }

    #[tokio::test(start_paused = true)]
    async fn soak_idle_completes_cleanly_without_residual_task() {
        let mut s = soak_start().await;
        soak_exchange(&mut s.client, &mut s.remote, b"request").await;
        soak_exchange(&mut s.remote, &mut s.client, b"reply").await;
        let completed_at = tokio::time::Instant::now();
        s.client.shutdown().await.unwrap();
        s.remote.shutdown().await.unwrap();
        let result = soak_join(s.handle).await;
        assert!(result.completed, "unexpected error: {:?}", result.error);
        assert_eq!(result.error, None);
        assert_eq!((result.bytes_up, result.bytes_down), (8, 5));
        assert_eq!(
            tokio::time::Instant::now(),
            completed_at,
            "completion must not wait on the idle timer"
        );
    }
}
