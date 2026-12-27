//! Fallback handling for REALITY protocol.
//!
//! When a client fails authentication, the server falls back to the target
//! website, forwarding the original ClientHello and proxying all subsequent
//! traffic transparently.

use crate::error::{RealityError, RealityResult};
use serde::{Deserialize, Serialize};
use std::io;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use xray_transport::relay::{CONN_IDLE, Deadline, SharedIdleTimer};

/// Default connection timeout for fallback.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default buffer size for data transfer.
pub const DEFAULT_BUFFER_SIZE: usize = 32 * 1024;

/// Byte-rate limit for one fallback direction.
///
/// The `limitFallbackUpload` / `limitFallbackDownload` shape. A zero
/// `bytes_per_sec` disables throttling for the direction, regardless of the
/// other fields.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct FallbackLimit {
    /// Bytes forwarded before throttling starts (xray `afterBytes`).
    #[serde(default, rename = "afterBytes", alias = "AfterBytes")]
    pub after_bytes: u64,
    /// Sustained rate in bytes per second (xray `bytesPerSec`; a value of
    /// 0 means unlimited).
    #[serde(default, rename = "bytesPerSec", alias = "BytesPerSec")]
    pub bytes_per_sec: u64,
    /// Token-bucket capacity in bytes (`burstBytesPerSec`). Values below
    /// `bytes_per_sec` are raised to it.
    #[serde(default, rename = "burstBytesPerSec", alias = "BurstBytesPerSec")]
    pub burst_bytes_per_sec: u64,
}

/// Limits for both directions of unauthenticated fallback traffic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FallbackLimits {
    /// Traffic from the client to the fallback target.
    pub upload: FallbackLimit,
    /// Traffic from the fallback target to the client.
    pub download: FallbackLimit,
}

/// Token bucket for one fallback direction.
///
/// The bucket is initially full with capacity `max(burstBytesPerSec,
/// bytesPerSec)`, and `afterBytes` exempts the first reads before any token is
/// consumed.
struct Throttle {
    after: u64,
    tokens: f64,
    capacity: f64,
    rate: f64,
    last_refill: Instant,
}

impl Throttle {
    fn new(limit: &FallbackLimit) -> Option<Self> {
        if limit.bytes_per_sec == 0 {
            return None;
        }
        let rate = limit.bytes_per_sec as f64;
        let capacity = limit.burst_bytes_per_sec.max(limit.bytes_per_sec) as f64;
        Some(Self {
            after: limit.after_bytes,
            tokens: capacity,
            capacity,
            rate,
            last_refill: Instant::now(),
        })
    }

    /// Account for `n` bytes and return how long forwarding must wait.
    fn delay_for(&mut self, n: u64, now: Instant) -> Duration {
        if self.after > 0 {
            // The whole read that crosses the threshold passes.
            self.after = self.after.saturating_sub(n);
            return Duration::ZERO;
        }

        let elapsed = now.saturating_duration_since(self.last_refill);
        self.tokens = (self.tokens + elapsed.as_secs_f64() * self.rate).min(self.capacity);
        self.last_refill = now;

        let requested = n as f64;
        if self.tokens >= requested {
            self.tokens -= requested;
            return Duration::ZERO;
        }

        let wait = Duration::from_secs_f64((requested - self.tokens) / self.rate);
        // The sleep covers the deficit; move the refill baseline forward so
        // the same interval is not counted twice.
        self.tokens = 0.0;
        self.last_refill += wait;
        wait
    }

    async fn account(&mut self, n: u64) {
        let wait = self.delay_for(n, Instant::now());
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

/// Fallback handler for forwarding traffic to target server.
pub struct FallbackHandler {
    /// Target server address.
    target: String,
    /// Connection timeout.
    connect_timeout: Duration,
    /// Per-direction rate limits for fallback traffic.
    limits: FallbackLimits,
}

impl FallbackHandler {
    /// Create a new fallback handler.
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            limits: FallbackLimits::default(),
        }
    }

    /// Set connection timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Set per-direction rate limits for fallback traffic.
    pub fn with_limits(mut self, limits: FallbackLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Get the target address.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Connect to the target server.
    pub async fn connect(&self) -> RealityResult<TcpStream> {
        dial_with_timeout(&self.target, self.connect_timeout).await
    }

    /// Handle fallback by forwarding ClientHello and proxying traffic.
    pub async fn handle<S>(
        &self,
        mut client: S,
        client_hello_raw: &[u8],
    ) -> RealityResult<FallbackStats>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut target = self.connect().await?;

        target.write_all(client_hello_raw).await.map_err(|e| {
            RealityError::FallbackFailed(format!("failed to forward ClientHello: {}", e))
        })?;

        let stats =
            copy_bidirectional_with_limits(&mut client, &mut target, &self.limits, Some(CONN_IDLE))
                .await?;

        Ok(stats)
    }
}

/// Statistics from fallback operation.
#[derive(Debug, Clone, Default)]
pub struct FallbackStats {
    /// Bytes sent to target (client to target).
    pub bytes_to_target: u64,
    /// Bytes received from target (target to client).
    pub bytes_from_target: u64,
}

impl FallbackStats {
    /// Total bytes transferred.
    pub fn total_bytes(&self) -> u64 {
        self.bytes_to_target + self.bytes_from_target
    }
}

/// Copy data bidirectionally between two streams without rate limiting.
/// The relay idles out after [`CONN_IDLE`] of total silence.
pub async fn copy_bidirectional<A, B>(a: &mut A, b: &mut B) -> RealityResult<FallbackStats>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    copy_bidirectional_with_limits(a, b, &FallbackLimits::default(), Some(CONN_IDLE)).await
}

/// Copy one direction of a fallback relay until EOF, optionally throttled.
async fn forward<R, W>(
    reader: &mut R,
    writer: &mut W,
    throttle: &mut Option<Throttle>,
    mut deadline: Option<&mut Deadline<'_>>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; DEFAULT_BUFFER_SIZE];
    let mut total = 0u64;
    loop {
        let n = match deadline.as_deref_mut() {
            Some(deadline) => deadline.read(reader, &mut &mut buf[..]).await?,
            None => reader.read(&mut buf).await?,
        };
        if n == 0 {
            return Ok(total);
        }
        if let Some(throttle) = throttle.as_mut() {
            throttle.account(n as u64).await;
        }
        match deadline.as_deref_mut() {
            Some(deadline) => deadline.write(writer, &buf[..n]).await?,
            None => writer.write_all(&buf[..n]).await?,
        }
        total += n as u64;
    }
}

/// Copy data bidirectionally with per-direction fallback rate limits and an
/// optional shared idle deadline.
///
/// The upload limit accounts for bytes read from `a` (client to target) and
/// the download limit for bytes read from `b` (target to client), matching the
/// `limitFallbackUpload` / `limitFallbackDownload` split. With `idle_timeout`
/// set, a non-empty read in either direction pushes the single deadline
/// forward; total silence for the budget ends the relay.
///
/// Semantics follow [`tokio::io::copy_bidirectional`]: EOF on one direction
/// half-closes the peer's write side and the other direction keeps relaying;
/// an error in either direction is propagated immediately and abandons the
/// other direction. Fallback traffic is unauthenticated and attacker-
/// controlled, so a reset peer must not keep the surviving direction — and
/// the connection — pinned (a plain `join!` would wait for both).
pub async fn copy_bidirectional_with_limits<A, B>(
    a: &mut A,
    b: &mut B,
    limits: &FallbackLimits,
    idle_timeout: Option<Duration>,
) -> RealityResult<FallbackStats>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    let mut upload = Throttle::new(&limits.upload);
    let mut download = Throttle::new(&limits.download);
    let idle = idle_timeout.map(SharedIdleTimer::new);

    // One deadline arm per direction, reused by every chunk that direction
    // carries: registering a timer per chunk was the only per-chunk cost the
    // unauthenticated fallback relay still paid beyond the copy itself.
    let mut upload_deadline = idle.as_ref().map(Deadline::new);
    let mut download_deadline = idle.as_ref().map(Deadline::new);

    let a_to_b = async {
        let total = forward(
            &mut a_read,
            &mut b_write,
            &mut upload,
            upload_deadline.as_mut(),
        )
        .await?;
        let _ = b_write.shutdown().await;
        Ok::<_, io::Error>(total)
    };

    let b_to_a = async {
        let total = forward(
            &mut b_read,
            &mut a_write,
            &mut download,
            download_deadline.as_mut(),
        )
        .await?;
        let _ = a_write.shutdown().await;
        Ok::<_, io::Error>(total)
    };

    tokio::pin!(a_to_b, b_to_a);

    let (to_target, from_target) = tokio::select! {
        biased;
        res = &mut a_to_b => match res {
            // Client EOF: the target write side is already half-closed by
            // the loop; keep relaying the response direction.
            Ok(bytes) => {
                let from_target = (&mut b_to_a).await.map_err(RealityError::Io)?;
                (bytes, from_target)
            }
            Err(e) => return Err(RealityError::Io(e)),
        },
        res = &mut b_to_a => match res {
            Ok(bytes) => {
                let to_target = (&mut a_to_b).await.map_err(RealityError::Io)?;
                (to_target, bytes)
            }
            Err(e) => return Err(RealityError::Io(e)),
        },
    };

    Ok(FallbackStats {
        bytes_to_target: to_target,
        bytes_from_target: from_target,
    })
}

/// Connect to a fallback destination, bounded by `timeout`.
pub async fn dial_with_timeout(dest: &str, timeout: Duration) -> RealityResult<TcpStream> {
    let stream = tokio::time::timeout(timeout, TcpStream::connect(dest))
        .await
        .map_err(|_| RealityError::FallbackFailed(format!("connection timeout to {dest}")))?
        .map_err(|e| RealityError::FallbackFailed(format!("failed to connect to {dest}: {e}")))?;
    // Target-side traffic is small-request/response shaped (mirrored
    // ClientHello, fallback-table relays); disable Nagle like the REALITY
    // handshake dial does.
    stream.set_nodelay(true).map_err(RealityError::Io)?;
    Ok(stream)
}

impl std::fmt::Debug for FallbackHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FallbackHandler")
            .field("target", &self.target)
            .field("connect_timeout", &self.connect_timeout)
            .field("limits", &self.limits)
            .finish()
    }
}
