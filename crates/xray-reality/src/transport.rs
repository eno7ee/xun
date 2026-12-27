//! REALITY transport layer.
//!
//! This module provides an encrypted transport layer that combines
//! REALITY handshake with TLS 1.3 record encryption.
//!
//! ## Overview
//!
//! `RealityTransport` wraps an underlying async stream and provides
//! transparent encryption/decryption using TLS 1.3 record layer.
//!
//! ## Usage
//!
//! ```ignore
//! use xray_reality::transport::{RealityTransport, TransportConfig};
//! use xray_tls::tls13_key_schedule::TrafficKeys;
//!
//! // After REALITY handshake completes...
//! let transport = RealityTransport::new(stream, write_keys, read_keys);
//!
//! // Use as regular AsyncRead + AsyncWrite
//! transport.write_all(b"Hello").await?;
//! let mut buf = [0u8; 1024];
//! let n = transport.read(&mut buf).await?;
//! ```

use std::io::{self, ErrorKind, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::poll_read_buf;
use tracing::trace;

use xray_crypto::aead::AeadAlgorithm;
use xray_tls::crypto_record::{MAX_PLAINTEXT_SIZE, RecordDecryptor, RecordEncryptor};
use xray_tls::record::{ContentType, RECORD_HEADER_SIZE};
use xray_tls::tls13_key_schedule::TrafficKeys;

use crate::auth::AuthKey;
use crate::error::{RealityError, RealityResult};

/// Exact upper bound of a post-handshake encrypted record this transport
/// produces or accepts (header + 2^14 plaintext + inner content type + AEAD
/// tag). Deliberately tighter than the generic wire reader's
/// [`xray_tls::record::MAX_RECORD_SIZE`], which must also admit plaintext
/// records on unencrypted connections.
const MAX_TRANSPORT_RECORD_SIZE: usize = RECORD_HEADER_SIZE + MAX_PLAINTEXT_SIZE + 1 + 16;

/// Initial capacity per direction; full-size reads grow to a pair of records.
const DEFAULT_READ_BUF_CAPACITY: usize = 1536;
const DEFAULT_WRITE_BUF_CAPACITY: usize = 1536;

/// Lifecycle of the read side of a [`RealityTransport`].
///
/// The read direction ends independently of the write direction: a peer
/// half-close (or `close_notify`) stops reads while writes keep flowing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadPhase {
    /// Reading and decrypting records from the peer.
    Active,
    /// The underlying stream reached EOF at a record boundary.
    StreamEof,
    /// The peer sent `close_notify`. Plaintext queued before it was already
    /// delivered; records after it are not part of the stream, and reads
    /// report end of stream from here on.
    PeerClosed,
}

/// Lifecycle of the write side of a [`RealityTransport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritePhase {
    /// Accepting writes.
    Active,
    /// Shutdown was requested; further writes fail with `BrokenPipe` while the
    /// read side stays usable.
    Shutdown,
}

/// Record-layer mode of one transport direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectMode {
    /// TLS 1.3 record layer: data is encrypted on write and decrypted on read.
    Encrypted,
    /// Raw copy: bytes go straight to or from the underlying stream.
    Direct,
}

/// REALITY transport configuration.
#[derive(Clone, Debug)]
pub struct TransportConfig {
    /// Buffer size for reading.
    pub read_buffer_size: usize,
    /// Buffer size for writing.
    pub write_buffer_size: usize,
    /// AEAD algorithm to use.
    pub aead_algorithm: AeadAlgorithm,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            read_buffer_size: DEFAULT_READ_BUF_CAPACITY,
            write_buffer_size: DEFAULT_WRITE_BUF_CAPACITY,
            aead_algorithm: AeadAlgorithm::Aes128Gcm,
        }
    }
}

/// Read state for buffered decryption.
#[derive(Debug)]
struct ReadState {
    /// Buffer for incoming encrypted data.
    encrypted_buf: BytesMut,
    /// Buffer for decrypted plaintext ready to be read.
    plaintext_buf: BytesMut,
}

impl ReadState {
    fn new(capacity: usize) -> Self {
        Self {
            encrypted_buf: BytesMut::with_capacity(capacity),
            plaintext_buf: BytesMut::new(),
        }
    }

    /// Check if there's plaintext data available.
    fn has_plaintext(&self) -> bool {
        !self.plaintext_buf.is_empty()
    }

    /// Consume plaintext into the provided buffer.
    fn consume_plaintext(&mut self, buf: &mut ReadBuf<'_>) -> usize {
        let to_copy = self.plaintext_buf.len().min(buf.remaining());
        if to_copy > 0 {
            buf.put_slice(&self.plaintext_buf[..to_copy]);
            self.plaintext_buf.advance(to_copy);
        }
        to_copy
    }
}

/// Write state for buffered encryption.
#[derive(Debug)]
struct WriteState {
    /// Buffer for encrypted data waiting to be written.
    encrypted_buf: BytesMut,
}

impl WriteState {
    fn new(capacity: usize) -> Self {
        Self {
            encrypted_buf: BytesMut::with_capacity(capacity),
        }
    }

    /// Check if there's encrypted data pending.
    fn has_pending(&self) -> bool {
        !self.encrypted_buf.is_empty()
    }
}

/// Lifecycle and record mode of the read direction in one word.
///
/// [`ReadPhase`] and [`DirectMode`] are derived views over this state instead
/// of independent flags: an active direction is either encrypted or in raw
/// copy, and the terminal states are entered only from the encrypted read
/// path (raw reads own their EOF and decode no alerts). Keeping both facts in
/// one value lets the switch itself reject the illegal transition — switching
/// a direction that has already ended — on every path that writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum ReadDirection {
    /// Active, TLS record layer.
    Encrypted = 0,
    /// Active, raw copy of the underlying stream.
    Direct = 1,
    /// The underlying stream reached EOF while still encrypted.
    StreamEof = 2,
    /// The peer sent `close_notify` while still encrypted.
    PeerClosed = 3,
}

impl ReadDirection {
    /// Decode the atomic word. Only this module writes it.
    fn from_raw(raw: u8) -> Self {
        match raw {
            1 => Self::Direct,
            2 => Self::StreamEof,
            3 => Self::PeerClosed,
            _ => Self::Encrypted,
        }
    }

    /// Encode the state for the atomic word.
    fn raw(self) -> u8 {
        self as u8
    }

    /// Derived lifecycle phase.
    fn phase(self) -> ReadPhase {
        match self {
            Self::Encrypted | Self::Direct => ReadPhase::Active,
            Self::StreamEof => ReadPhase::StreamEof,
            Self::PeerClosed => ReadPhase::PeerClosed,
        }
    }

    /// Derived record mode.
    fn is_direct(self) -> bool {
        matches!(self, Self::Direct)
    }

    /// One-way switch: only an active encrypted direction enters raw copy.
    fn switched(self) -> Option<Self> {
        match self {
            Self::Encrypted => Some(Self::Direct),
            _ => None,
        }
    }
}

/// Lifecycle and record mode of the write direction in one word.
///
/// As with [`ReadDirection`], the switch is the only way to reach raw copy,
/// and a shut-down direction cannot switch. The mode survives shutdown
/// (`ShutdownDirect`): "this direction copied raw" stays true after the
/// direction stops accepting writes, while both shutdown states report
/// [`WritePhase::Shutdown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum WriteDirection {
    /// Active, TLS record layer.
    Encrypted = 0,
    /// Active, raw copy of the underlying stream.
    Direct = 1,
    /// Shut down while still on the TLS record layer.
    ShutdownEncrypted = 2,
    /// Shut down after switching to raw copy.
    ShutdownDirect = 3,
}

impl WriteDirection {
    /// Decode the atomic word. Only this module writes it.
    fn from_raw(raw: u8) -> Self {
        match raw {
            1 => Self::Direct,
            2 => Self::ShutdownEncrypted,
            3 => Self::ShutdownDirect,
            _ => Self::Encrypted,
        }
    }

    /// Encode the state for the atomic word.
    fn raw(self) -> u8 {
        self as u8
    }

    /// Derived lifecycle phase.
    fn phase(self) -> WritePhase {
        match self {
            Self::Encrypted | Self::Direct => WritePhase::Active,
            Self::ShutdownEncrypted | Self::ShutdownDirect => WritePhase::Shutdown,
        }
    }

    /// Derived record mode.
    fn is_direct(self) -> bool {
        matches!(self, Self::Direct | Self::ShutdownDirect)
    }

    /// One-way switch: only an active encrypted direction enters raw copy.
    fn switched(self) -> Option<Self> {
        match self {
            Self::Encrypted => Some(Self::Direct),
            _ => None,
        }
    }

    /// Terminal transition that keeps the record mode.
    fn shutdown(self) -> Self {
        match self {
            Self::Encrypted => Self::ShutdownEncrypted,
            Self::Direct => Self::ShutdownDirect,
            Self::ShutdownEncrypted | Self::ShutdownDirect => self,
        }
    }
}

/// The transport's direction switches, one state word per direction.
///
/// This is the sole storage of both directions' lifecycle and mode: the
/// transport's mutators ([`RealityTransport::start_read_direct_copy`] /
/// [`RealityTransport::start_write_direct_copy`]) and a Vision Direct hook
/// holding the [`Arc`] handle (cloned via
/// [`RealityTransport::direct_switch`]) write the same words, so a direction
/// can flip while the transport is split into halves without a second
/// representation that could disagree — the one-way rule lives in the words'
/// transitions, so no caller can bypass it.
///
/// The words use relaxed ordering: a switch is written before the
/// corresponding next poll in the same task, and end transitions are written
/// by the poll that observes them.
#[derive(Debug, Default)]
pub struct DirectSwitch {
    read: AtomicU8,
    write: AtomicU8,
}

impl DirectSwitch {
    /// Switch the transport's read direction to raw copy.
    ///
    /// One-way and idempotent: a direction already in raw copy keeps its
    /// state, and a direction that has ended (`StreamEof` / `PeerClosed`) is
    /// left untouched.
    pub fn start_read(&self) {
        self.update_read(ReadDirection::switched);
    }

    /// Switch the transport's write direction to raw copy.
    ///
    /// One-way and idempotent: a direction already in raw copy keeps its
    /// state, and a shut-down direction is left untouched.
    pub fn start_write(&self) {
        self.update_write(WriteDirection::switched);
    }

    /// Record that the read direction reached stream EOF.
    fn end_read_stream(&self) {
        self.end_read(ReadDirection::StreamEof);
    }

    /// Record that the peer ended the read direction with `close_notify`.
    fn end_read_peer(&self) {
        self.end_read(ReadDirection::PeerClosed);
    }

    /// Terminal read transition. Only the encrypted read path reports these
    /// events: raw copy owns its EOF and decodes no alerts, so reaching here
    /// from another state means a poll path reported an end it does not own.
    fn end_read(&self, end: ReadDirection) {
        debug_assert!(matches!(
            end,
            ReadDirection::StreamEof | ReadDirection::PeerClosed
        ));
        self.update_read(|current| {
            debug_assert_eq!(
                current,
                ReadDirection::Encrypted,
                "raw-copy and already-ended reads do not report EOF or close_notify"
            );
            // The guard is part of the transition, not only of the debug
            // assertion: a release build must not let a raw-copy or ended
            // direction be rewritten into a terminal state, which would erase
            // the `is_read_direct()` fact the Vision hook and the debug view
            // report.
            (current == ReadDirection::Encrypted).then_some(end)
        });
    }

    /// Move the write direction to shutdown, keeping its record mode.
    fn shutdown_write(&self) {
        self.update_write(|current| {
            let next = current.shutdown();
            (next != current).then_some(next)
        });
    }

    fn update_read(&self, f: impl Fn(ReadDirection) -> Option<ReadDirection>) {
        let mut current = self.read.load(Ordering::Relaxed);
        loop {
            let Some(next) = f(ReadDirection::from_raw(current)) else {
                return;
            };
            match self.read.compare_exchange_weak(
                current,
                next.raw(),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }

    fn update_write(&self, f: impl Fn(WriteDirection) -> Option<WriteDirection>) {
        let mut current = self.write.load(Ordering::Relaxed);
        loop {
            let Some(next) = f(WriteDirection::from_raw(current)) else {
                return;
            };
            match self.write.compare_exchange_weak(
                current,
                next.raw(),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }

    fn read_direction(&self) -> ReadDirection {
        ReadDirection::from_raw(self.read.load(Ordering::Relaxed))
    }

    fn write_direction(&self) -> WriteDirection {
        WriteDirection::from_raw(self.write.load(Ordering::Relaxed))
    }

    fn read_direct(&self) -> bool {
        self.read_direction().is_direct()
    }

    fn write_direct(&self) -> bool {
        self.write_direction().is_direct()
    }
}

/// REALITY encrypted transport.
///
/// Wraps an underlying stream with TLS 1.3 record encryption.
/// Implements `AsyncRead` and `AsyncWrite` for transparent encryption.
pub struct RealityTransport<S> {
    /// Underlying stream.
    inner: S,
    /// Record encryptor for outgoing data.
    encryptor: RecordEncryptor,
    /// Record decryptor for incoming data.
    decryptor: RecordDecryptor,
    /// Read state.
    read_state: ReadState,
    /// Write state.
    write_state: WriteState,
    /// A read error that surfaced after plaintext had already been written
    /// into the caller's buffer in the same call; reported by the next read
    /// so the delivered bytes are not discarded.
    deferred_error: Option<io::Error>,
    /// Optional auth key (for reference).
    auth_key: Option<AuthKey>,
    /// Raw-copy switches of both directions (see [`DirectSwitch`]): the
    /// sole storage of each direction's lifecycle and mode, written by the
    /// mutators below and by any hook holding the [`Arc`] handle.
    direct: Arc<DirectSwitch>,
}

impl<S> RealityTransport<S> {
    /// Create a new REALITY transport with traffic keys.
    ///
    /// # Arguments
    /// * `inner` - The underlying async stream
    /// * `write_keys` - Traffic keys for encrypting outgoing data
    /// * `read_keys` - Traffic keys for decrypting incoming data
    pub fn new(inner: S, write_keys: &TrafficKeys, read_keys: &TrafficKeys) -> RealityResult<Self> {
        Self::with_config(inner, write_keys, read_keys, TransportConfig::default())
    }

    /// Create with custom configuration.
    pub fn with_config(
        inner: S,
        write_keys: &TrafficKeys,
        read_keys: &TrafficKeys,
        config: TransportConfig,
    ) -> RealityResult<Self> {
        let encryptor =
            RecordEncryptor::new(write_keys, config.aead_algorithm).map_err(RealityError::Tls)?;
        let decryptor =
            RecordDecryptor::new(read_keys, config.aead_algorithm).map_err(RealityError::Tls)?;

        Ok(Self {
            inner,
            encryptor,
            decryptor,
            read_state: ReadState::new(config.read_buffer_size),
            write_state: WriteState::new(config.write_buffer_size),
            deferred_error: None,
            auth_key: None,
            direct: Arc::new(DirectSwitch::default()),
        })
    }

    /// Handle for switching raw-copy from another component (e.g. a Vision
    /// Direct hook) while the transport is split into halves: the hook
    /// holds the returned [`Arc`] and flips the same bits the mutators
    /// below write, so there is no second representation of the mode.
    pub fn direct_switch(&self) -> Arc<DirectSwitch> {
        Arc::clone(&self.direct)
    }

    /// Current phase of the read side.
    pub fn read_phase(&self) -> ReadPhase {
        self.direct.read_direction().phase()
    }

    /// Current phase of the write side.
    pub fn write_phase(&self) -> WritePhase {
        self.direct.write_direction().phase()
    }

    /// Whether both directions are still active.
    pub fn is_ready(&self) -> bool {
        self.read_phase() == ReadPhase::Active && self.write_phase() == WritePhase::Active
    }

    /// Get reference to auth key if set.
    pub fn auth_key(&self) -> Option<&AuthKey> {
        self.auth_key.as_ref()
    }

    /// Get reference to inner stream.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Get encryption sequence number.
    pub fn write_sequence(&self) -> u64 {
        self.encryptor.sequence()
    }

    /// Get decryption sequence number.
    pub fn read_sequence(&self) -> u64 {
        self.decryptor.sequence()
    }

    /// The effective read mode (the shared switch's read bit).
    fn read_mode(&self) -> DirectMode {
        if self.direct.read_direct() {
            DirectMode::Direct
        } else {
            DirectMode::Encrypted
        }
    }

    /// The effective write mode (the shared switch's write bit).
    fn write_mode(&self) -> DirectMode {
        if self.direct.write_direct() {
            DirectMode::Direct
        } else {
            DirectMode::Encrypted
        }
    }

    /// Switch the read direction to raw copy (Vision direct mode).
    ///
    /// Plaintext decrypted before the switch is delivered first, then bytes
    /// read off the wire before the switch but not yet decrypted are handed
    /// through as raw data (they belong to the post-switch phase), and
    /// subsequent reads come straight from the underlying stream. The switch
    /// is one-way; a direction that has already ended refuses it inside
    /// [`DirectSwitch`], the same guard the Vision hook goes through.
    pub fn start_read_direct_copy(&mut self) {
        self.direct.start_read();
    }

    /// Switch the write direction to raw copy (Vision direct mode).
    ///
    /// Records encrypted before the switch are still flushed to the wire;
    /// subsequent writes go straight to the underlying stream. The switch
    /// is one-way; a shut-down direction refuses it inside [`DirectSwitch`],
    /// the same guard the Vision hook goes through.
    pub fn start_write_direct_copy(&mut self) {
        self.direct.start_write();
    }

    /// Whether the read direction is in raw copy mode.
    ///
    /// Reports the same bit the read path (`read_mode`) acts on, so this
    /// query cannot disagree with the transport's actual record handling.
    pub fn is_read_direct(&self) -> bool {
        self.read_mode() == DirectMode::Direct
    }

    /// Whether the write direction is in raw copy mode.
    ///
    /// Reports the same bit the write path (`write_mode`) acts on, so this
    /// query cannot disagree with the transport's actual record handling.
    pub fn is_write_direct(&self) -> bool {
        self.write_mode() == DirectMode::Direct
    }
}

impl<S> RealityTransport<S>
where
    S: AsyncRead + Unpin,
{
    /// Read until the first complete record is buffered, retaining any read-ahead.
    fn poll_record_len(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<usize>>> {
        let eof = self.read_phase() == ReadPhase::StreamEof;
        let buf = &mut self.read_state.encrypted_buf;
        loop {
            let need = if buf.len() >= RECORD_HEADER_SIZE {
                let length = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                let total = RECORD_HEADER_SIZE + length;
                if total > MAX_TRANSPORT_RECORD_SIZE {
                    return Poll::Ready(Err(io::Error::new(
                        ErrorKind::InvalidData,
                        format!("TLS record too large: {length} bytes"),
                    )));
                }
                if buf.len() >= total {
                    return Poll::Ready(Ok(Some(total)));
                }
                if total == MAX_TRANSPORT_RECORD_SIZE && buf.capacity() < total {
                    2 * total - buf.len()
                } else {
                    total - buf.len()
                }
            } else {
                DEFAULT_READ_BUF_CAPACITY - buf.len()
            };
            if eof {
                break;
            }
            buf.reserve(need);
            if ready!(poll_read_buf(Pin::new(&mut self.inner), cx, buf))? == 0 {
                break;
            }
        }
        if buf.is_empty() {
            if !eof {
                self.direct.end_read_stream();
            }
            Poll::Ready(Ok(None))
        } else {
            Poll::Ready(Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "incomplete TLS record at EOF",
            )))
        }
    }

    /// Authenticate one record, consuming its wire bytes only on success.
    fn poll_decrypt_record(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<bool>> {
        let Some(total_len) = ready!(self.poll_record_len(cx))? else {
            return Poll::Ready(Ok(false));
        };
        let buf = &mut self.read_state.encrypted_buf;
        let content_type = buf[0];
        if content_type != ContentType::ApplicationData.to_byte() {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("unexpected outer record type: {content_type}"),
            )));
        }
        let header: [u8; 5] = buf[..5].try_into().unwrap();
        let ciphertext = &buf[RECORD_HEADER_SIZE..total_len];

        let plaintext = &mut self.read_state.plaintext_buf;
        let start = plaintext.len();
        let decrypt_error =
            |e| io::Error::new(ErrorKind::InvalidData, format!("decryption failed: {e}"));
        let (inner_type, payload) = if plaintext.is_empty() && dst.remaining() >= ciphertext.len() {
            self.decryptor
                .decrypt_into_read_buf(ciphertext, &header, dst)
                .map_err(decrypt_error)?
        } else {
            let (kind, _) = self
                .decryptor
                .decrypt_into(ciphertext, &header, plaintext)
                .map_err(decrypt_error)?;
            (kind, &plaintext[start..])
        };
        buf.advance(total_len);
        if buf.is_empty() {
            let _ = buf.try_reclaim(2 * MAX_TRANSPORT_RECORD_SIZE);
        }
        trace!(
            "decrypted {} bytes, inner_type={inner_type:?}",
            payload.len()
        );
        if inner_type == ContentType::ApplicationData {
            return Poll::Ready(Ok(true));
        }

        let alert = <[u8; 2]>::try_from(payload).ok();
        plaintext.truncate(start);
        if inner_type != ContentType::Alert {
            return Poll::Ready(Ok(true));
        }
        match alert {
            Some([1, 0]) => {
                self.direct.end_read_peer();
                Poll::Ready(Ok(false))
            }
            Some([2, desc]) => Poll::Ready(Err(io::Error::new(
                ErrorKind::ConnectionReset,
                format!("TLS fatal alert: {desc}"),
            ))),
            _ => Poll::Ready(Err(io::Error::new(
                ErrorKind::InvalidData,
                "unexpected or malformed TLS alert",
            ))),
        }
    }
}

impl<S> RealityTransport<S>
where
    S: AsyncWrite + Unpin,
{
    /// Encrypt `bufs` into the pending ciphertext buffer and flush once.
    fn poll_write_slices(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.write_phase() == WritePhase::Shutdown {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "transport closed",
            )));
        }

        if self.write_state.has_pending() {
            ready!(self.poll_flush_encrypted(cx))?;
        }
        if self.write_mode() == DirectMode::Direct {
            return match bufs {
                [single] => Pin::new(&mut self.inner).poll_write(cx, single),
                _ => Pin::new(&mut self.inner).poll_write_vectored(cx, bufs),
            };
        }

        // Encrypt the whole input into the ciphertext buffer and flush once:
        // a per-record flush would serialize one socket write per 16 KiB
        // record in the caller's task, which caps a shared mux tunnel (whose
        // writer feeds ~512 KiB batches) far below the independent-tunnel
        // baseline. Callers bound their inputs, so buffering is bounded too.
        let encrypted: usize = bufs.iter().map(|slice| slice.len()).sum();
        for slice in bufs {
            self.encrypt_data(slice)?;
        }
        match self.poll_flush_encrypted(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(encrypted)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                // Data is buffered, report success
                Poll::Ready(Ok(encrypted))
            }
        }
    }

    /// Encrypt and buffer data for writing.
    fn encrypt_data(&mut self, data: &[u8]) -> io::Result<()> {
        for chunk in data.chunks(MAX_PLAINTEXT_SIZE) {
            self.encryptor
                .encrypt_into(
                    ContentType::ApplicationData,
                    chunk,
                    &mut self.write_state.encrypted_buf,
                )
                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e.to_string()))?;
        }
        Ok(())
    }

    /// Try to flush encrypted data to the underlying stream.
    fn poll_flush_encrypted(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_state.encrypted_buf.is_empty() {
            let buf = &self.write_state.encrypted_buf[..];
            match Pin::new(&mut self.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        ErrorKind::WriteZero,
                        "write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    trace!("wrote {} encrypted bytes", n);
                    if n == self.write_state.encrypted_buf.len() {
                        self.write_state.encrypted_buf.clear();
                    } else {
                        self.write_state.encrypted_buf.advance(n);
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncRead for RealityTransport<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Raw copy: buffered plaintext first, then read-ahead raw bytes,
        // then raw reads. Precedes the deferred-error report: that error was
        // post-switch raw bytes misread as a record; delivery supersedes it.
        if self.read_mode() == DirectMode::Direct {
            self.deferred_error = None;
            if self.read_state.has_plaintext() {
                let copied = self.read_state.consume_plaintext(buf);
                trace!("direct copy: consumed {} buffered plaintext bytes", copied);
                return Poll::Ready(Ok(()));
            }
            if !self.read_state.encrypted_buf.is_empty() {
                let to_copy = self.read_state.encrypted_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_state.encrypted_buf[..to_copy]);
                self.read_state.encrypted_buf.advance(to_copy);
                trace!("direct copy: handed through {} read-ahead bytes", to_copy);
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }

        if let Some(error) = self.deferred_error.take() {
            return Poll::Ready(Err(error));
        }

        // The peer closed its write side with `close_notify`: queued plaintext
        // was delivered before the alert record was decoded, so report end of
        // stream.
        if self.read_phase() == ReadPhase::PeerClosed {
            return Poll::Ready(Ok(()));
        }

        // First, try to satisfy from existing plaintext buffer, then keep
        // decrypting records until the caller's buffer is full: one record
        // per call caps a single demux loop (mux tunnels read through one
        // task) far below the independent-tunnel rate.
        let start_remaining = buf.remaining();
        loop {
            if self.read_state.has_plaintext() {
                let copied = self.read_state.consume_plaintext(buf);
                trace!("consumed {} bytes from plaintext buffer", copied);
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }

            match self.poll_decrypt_record(cx, buf) {
                Poll::Ready(Ok(true)) if buf.remaining() == 0 => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(true)) => {}
                Poll::Ready(Ok(false)) => {
                    // The read side ended (peer half-close or stream EOF).
                    // `poll_write` must keep working so the opposite
                    // direction can drain — a client's FIN after finishing
                    // its upload must not kill the response still being
                    // relayed.
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => {
                    if buf.remaining() < start_remaining {
                        self.deferred_error = Some(e);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    // Hand over whatever this call already produced; park
                    // the caller only when nothing new was decrypted.
                    if buf.remaining() < start_remaining {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl<S> AsyncWrite for RealityTransport<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_slices(cx, std::slice::from_ref(&IoSlice::new(buf)))
    }

    /// Scatter write: the slices are encrypted in order into one batch.
    ///
    /// Reported as vectored so a framing layer above the transport (the
    /// websocket server's header + payload pair) sends both slices without
    /// concatenating them first.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_slices(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_encrypted(cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }

        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.direct.shutdown_write();

        match self.poll_flush_encrypted(cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }

        // Shutdown underlying stream. This is a TCP half-close: the write
        // phase stays `Shutdown` so the read side keeps draining the peer's
        // remaining data — ending the upload direction must not truncate
        // the download direction still in flight.
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: std::fmt::Debug> std::fmt::Debug for RealityTransport<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityTransport")
            .field("read_phase", &self.read_phase())
            .field("write_phase", &self.write_phase())
            .field("write_sequence", &self.encryptor.sequence())
            .field("read_sequence", &self.decryptor.sequence())
            .field("plaintext_buffered", &self.read_state.plaintext_buf.len())
            .field("encrypted_pending", &self.write_state.encrypted_buf.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xray_tls::tls13_key_schedule::Tls13KeySchedule;

    fn create_test_keys() -> (TrafficKeys, TrafficKeys) {
        let schedule = Tls13KeySchedule::new();
        let secret = [0x42u8; 32];
        let keys = schedule.derive_traffic_keys(&secret, 16);
        (keys.clone(), keys)
    }

    #[test]
    fn test_read_state() {
        let mut state = ReadState::new(1024);
        assert!(!state.has_plaintext());

        state.plaintext_buf.extend_from_slice(b"hello");
        assert!(state.has_plaintext());

        let mut buf = [0u8; 10];
        let mut read_buf = ReadBuf::new(&mut buf);
        let consumed = state.consume_plaintext(&mut read_buf);
        assert_eq!(consumed, 5);
        assert_eq!(read_buf.filled(), b"hello");
        assert!(!state.has_plaintext());
    }

    #[tokio::test]
    async fn test_transport_write_read_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_stream, server_stream) = tokio::io::duplex(65536);

        let schedule = Tls13KeySchedule::new();
        let client_secret = [0x11u8; 32];
        let server_secret = [0x22u8; 32];

        let client_write_keys = schedule.derive_traffic_keys(&client_secret, 16);
        let client_read_keys = schedule.derive_traffic_keys(&server_secret, 16);
        let server_write_keys = schedule.derive_traffic_keys(&server_secret, 16);
        let server_read_keys = schedule.derive_traffic_keys(&client_secret, 16);

        let mut client_transport =
            RealityTransport::new(client_stream, &client_write_keys, &client_read_keys).unwrap();
        let mut server_transport =
            RealityTransport::new(server_stream, &server_write_keys, &server_read_keys).unwrap();

        let test_data = b"Hello, REALITY Transport!";

        let server_handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 1024];
            let n = server_transport.read(&mut buf).await.unwrap();
            buf.truncate(n);
            buf
        });

        client_transport.write_all(test_data).await.unwrap();
        client_transport.flush().await.unwrap();

        let received = server_handle.await.unwrap();
        assert_eq!(received, test_data);
    }

    #[tokio::test]
    async fn test_transport_bidirectional() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_stream, server_stream) = tokio::io::duplex(65536);

        let schedule = Tls13KeySchedule::new();
        let c2s_secret = [0xAAu8; 32];
        let s2c_secret = [0xBBu8; 32];

        let client_write_keys = schedule.derive_traffic_keys(&c2s_secret, 16);
        let client_read_keys = schedule.derive_traffic_keys(&s2c_secret, 16);
        let server_write_keys = schedule.derive_traffic_keys(&s2c_secret, 16);
        let server_read_keys = schedule.derive_traffic_keys(&c2s_secret, 16);

        let mut client =
            RealityTransport::new(client_stream, &client_write_keys, &client_read_keys).unwrap();
        let mut server =
            RealityTransport::new(server_stream, &server_write_keys, &server_read_keys).unwrap();

        let request = b"GET / HTTP/1.1\r\n\r\n";
        client.write_all(request).await.unwrap();
        client.flush().await.unwrap();

        let mut buf = vec![0u8; 1024];
        let n = server.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], request);

        let response = b"HTTP/1.1 200 OK\r\n\r\nHello!";
        server.write_all(response).await.unwrap();
        server.flush().await.unwrap();

        let mut buf = vec![0u8; 1024];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], response);
    }

    #[tokio::test]
    async fn test_transport_large_data() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_stream, server_stream) = tokio::io::duplex(65536);

        let schedule = Tls13KeySchedule::new();
        let secret = [0xCCu8; 32];
        let keys = schedule.derive_traffic_keys(&secret, 16);

        let mut client = RealityTransport::new(client_stream, &keys, &keys).unwrap();
        let mut server = RealityTransport::new(server_stream, &keys, &keys).unwrap();

        // Create large test data (larger than MAX_PLAINTEXT_SIZE)
        let large_data: Vec<u8> = (0..32768).map(|i| (i % 256) as u8).collect();

        let expected_len = large_data.len();
        let server_handle = tokio::spawn(async move {
            let mut received = Vec::new();
            while received.len() < expected_len {
                let mut buf = vec![0u8; 4096];
                let n = server.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            received
        });

        client.write_all(&large_data).await.unwrap();
        client.flush().await.unwrap();

        let received = server_handle.await.unwrap();
        assert_eq!(received.len(), large_data.len());
        assert_eq!(received, large_data);
    }

    #[tokio::test]
    async fn test_transport_sequence_numbers() {
        use tokio::io::AsyncWriteExt;

        let (client_stream, _server_stream) = tokio::io::duplex(65536);

        let schedule = Tls13KeySchedule::new();
        let secret = [0xDDu8; 32];
        let keys = schedule.derive_traffic_keys(&secret, 16);

        let mut transport = RealityTransport::new(client_stream, &keys, &keys).unwrap();

        assert_eq!(transport.write_sequence(), 0);

        // Write some data (creates one record)
        transport.write_all(b"test1").await.unwrap();
        transport.flush().await.unwrap();
        assert_eq!(transport.write_sequence(), 1);

        transport.write_all(b"test2").await.unwrap();
        transport.flush().await.unwrap();
        assert_eq!(transport.write_sequence(), 2);
    }

    #[tokio::test]
    async fn test_direct_write_bypasses_encryption() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (write_keys, read_keys) = create_test_keys();
        let (inner, mut raw_peer) = tokio::io::duplex(65536);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();

        // Pre-switch traffic is framed and encrypted on the wire (TLS 1.3
        // record: 5-byte header + plaintext + inner content type + 16 tag).
        transport.write_all(b"secret").await.unwrap();
        transport.flush().await.unwrap();
        let mut framed = [0u8; 5 + 6 + 1 + 16];
        raw_peer.read_exact(&mut framed).await.unwrap();
        assert_ne!(&framed[5..11], b"secret");

        // After the switch, writes hit the wire as-is.
        transport.start_write_direct_copy();
        assert!(transport.is_write_direct());
        assert!(!transport.is_read_direct());
        transport.write_all(b"raw-tail").await.unwrap();
        transport.flush().await.unwrap();
        let mut raw = [0u8; 8];
        raw_peer.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw-tail");
    }

    #[tokio::test]
    async fn test_direct_read_delivers_raw_stream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (write_keys, read_keys) = create_test_keys();
        let (inner, mut raw_peer) = tokio::io::duplex(65536);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();

        transport.start_read_direct_copy();
        raw_peer.write_all(b"plain-from-peer").await.unwrap();
        let mut out = [0u8; 15];
        transport.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"plain-from-peer");
    }

    #[tokio::test]
    async fn test_mixed_encrypted_then_direct_copy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Both ends of one wire: pre-switch traffic stays encrypted, the
        // post-switch phase is raw on both sides (write switch on the
        // sender, read switch on the receiver), as the Vision framing
        // arranges in the protocol.
        let (write_keys, read_keys) = create_test_keys();
        let (client_stream, server_stream) = tokio::io::duplex(65536);
        let mut client = RealityTransport::new(client_stream, &write_keys, &read_keys).unwrap();
        let mut server = RealityTransport::new(server_stream, &write_keys, &read_keys).unwrap();

        client.write_all(b"encrypted-phase").await.unwrap();
        let mut buf = [0u8; 15];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"encrypted-phase");

        client.start_write_direct_copy();
        server.start_read_direct_copy();
        client.write_all(b"direct-phase").await.unwrap();
        let mut buf = [0u8; 12];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"direct-phase");
    }

    #[tokio::test]
    async fn test_direct_read_drains_plaintext_leftover_first() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (write_keys, read_keys) = create_test_keys();
        let (client_stream, server_stream) = tokio::io::duplex(65536);
        let mut client = RealityTransport::new(client_stream, &write_keys, &read_keys).unwrap();
        let mut server = RealityTransport::new(server_stream, &write_keys, &read_keys).unwrap();

        // One encrypted record carrying 100 bytes; the server consumes only
        // the first 10, leaving 90 buffered as plaintext.
        let payload: Vec<u8> = (0..100u8).collect();
        client.write_all(&payload).await.unwrap();
        let mut head = [0u8; 10];
        server.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, &payload[..10]);

        server.start_read_direct_copy();
        client.start_write_direct_copy();

        // The buffered 90 bytes are still delivered, then the raw stream.
        client.write_all(b"RAW-AFTER-SWITCH").await.unwrap();
        let mut rest = vec![0u8; 90 + 16];
        server.read_exact(&mut rest).await.unwrap();
        let mut expected = payload[10..].to_vec();
        expected.extend_from_slice(b"RAW-AFTER-SWITCH");
        assert_eq!(rest, expected);
    }

    #[tokio::test]
    async fn test_direct_read_hands_read_ahead_through_raw() {
        use tokio::io::AsyncReadExt;

        let (write_keys, read_keys) = create_test_keys();
        let (inner, _raw_peer) = tokio::io::duplex(65536);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();

        // Bytes pulled off the wire before the switch but not yet decrypted
        // belong to the raw phase afterwards.
        transport
            .read_state
            .encrypted_buf
            .extend_from_slice(b"raw-leftover");
        transport.start_read_direct_copy();

        let mut out = [0u8; 12];
        transport.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"raw-leftover");
    }

    /// Read-ahead raw bytes survive the deferred decrypt error they caused.
    #[tokio::test]
    async fn test_direct_read_after_encrypted_read_ahead_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (write_keys, read_keys) = create_test_keys();
        let (client_stream, server_stream) = tokio::io::duplex(65536);
        let mut client = RealityTransport::new(client_stream, &write_keys, &read_keys).unwrap();
        let mut server = RealityTransport::new(server_stream, &write_keys, &read_keys).unwrap();

        client.write_all(b"encrypted-phase").await.unwrap();
        client.start_write_direct_copy();
        client.write_all(b"direct-phase").await.unwrap();

        let mut buf = [0u8; 15];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"encrypted-phase");

        server.start_read_direct_copy();
        let mut buf = [0u8; 12];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"direct-phase");
    }

    /// Both directions are one-way and idempotent, and neither switch touches
    /// the other direction.
    #[test]
    fn test_direct_switch_is_one_way_and_per_direction() {
        let (write_keys, read_keys) = create_test_keys();
        let (inner, _raw_peer) = tokio::io::duplex(65536);
        let transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();
        let switch = transport.direct_switch();

        switch.start_read();
        switch.start_read();
        assert!(transport.is_read_direct());
        assert!(!transport.is_write_direct());

        switch.start_write();
        switch.start_write();
        assert!(transport.is_write_direct());
        assert_eq!(transport.read_phase(), ReadPhase::Active);
        assert_eq!(transport.write_phase(), WritePhase::Active);
    }

    /// A read direction that reached stream EOF refuses a later switch even
    /// through the production `DirectSwitch` handle: the guard lives in the
    /// shared state, not in a wrapper only some callers use.
    #[tokio::test]
    async fn test_read_switch_after_stream_eof_is_ignored() {
        use tokio::io::AsyncReadExt;

        let (write_keys, read_keys) = create_test_keys();
        let (inner, peer) = tokio::io::duplex(65536);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();
        drop(peer);

        let mut buf = [0u8; 8];
        assert_eq!(transport.read(&mut buf).await.unwrap(), 0);
        assert_eq!(transport.read_phase(), ReadPhase::StreamEof);

        let switch = transport.direct_switch();
        switch.start_read();
        transport.start_read_direct_copy();
        assert!(!transport.is_read_direct());
        assert_eq!(transport.read_phase(), ReadPhase::StreamEof);
    }

    /// The `close_notify` end state refuses the read switch the same way.
    #[tokio::test]
    async fn test_read_switch_after_peer_closed_is_ignored() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (write_keys, read_keys) = create_test_keys();
        let (inner, mut peer) = tokio::io::duplex(65536);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();

        let wire = encrypted_records(&read_keys, &[(ContentType::Alert, &[1, 0])]);
        peer.write_all(&wire).await.unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(transport.read(&mut buf).await.unwrap(), 0);
        assert_eq!(transport.read_phase(), ReadPhase::PeerClosed);

        let switch = transport.direct_switch();
        switch.start_read();
        transport.start_read_direct_copy();
        assert!(!transport.is_read_direct());
        assert_eq!(transport.read_phase(), ReadPhase::PeerClosed);
    }

    /// A shut-down write direction refuses a later switch through the
    /// production handle.
    #[tokio::test]
    async fn test_write_switch_after_shutdown_is_ignored() {
        use tokio::io::AsyncWriteExt;

        let (write_keys, read_keys) = create_test_keys();
        let (inner, _peer) = tokio::io::duplex(65536);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();

        transport.shutdown().await.unwrap();
        assert_eq!(transport.write_phase(), WritePhase::Shutdown);

        let switch = transport.direct_switch();
        switch.start_write();
        transport.start_write_direct_copy();
        assert!(!transport.is_write_direct());
        assert_eq!(transport.write_phase(), WritePhase::Shutdown);
    }

    /// The record mode is a durable fact: a direction that switched to raw
    /// copy still reports raw copy after shutdown, while the phase reports
    /// the half-close.
    #[tokio::test]
    async fn test_write_direct_mode_survives_shutdown() {
        use tokio::io::AsyncWriteExt;

        let (write_keys, read_keys) = create_test_keys();
        let (inner, _peer) = tokio::io::duplex(65536);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();

        transport.start_write_direct_copy();
        transport.shutdown().await.unwrap();
        assert_eq!(transport.write_phase(), WritePhase::Shutdown);
        assert!(transport.is_write_direct());
    }

    /// Write one or more records straight to the wire, bypassing the
    /// transport (the peer's half of the connection).
    fn encrypted_records(keys: &TrafficKeys, records: &[(ContentType, &[u8])]) -> BytesMut {
        let mut encryptor = RecordEncryptor::new(keys, AeadAlgorithm::Aes128Gcm).unwrap();
        let mut wire = BytesMut::new();
        for (content_type, payload) in records {
            encryptor
                .encrypt_into(*content_type, payload, &mut wire)
                .unwrap();
        }
        wire
    }

    #[tokio::test]
    async fn full_records_share_wire_reads_and_preserve_payload_order() {
        use tokio::io::AsyncReadExt;

        struct Wire<'a> {
            data: &'a [u8],
            reads: usize,
        }

        impl AsyncRead for Wire<'_> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.reads += 1;
                Pin::new(&mut self.data).poll_read(cx, buf)
            }
        }

        let (write_keys, read_keys) = create_test_keys();
        let payloads = (0..8)
            .map(|i| vec![i; MAX_PLAINTEXT_SIZE])
            .collect::<Vec<_>>();
        let records = payloads
            .iter()
            .map(|data| (ContentType::ApplicationData, data.as_slice()))
            .collect::<Vec<_>>();
        let wire = encrypted_records(&read_keys, &records);
        let inner = Wire {
            data: &wire,
            reads: 0,
        };
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();
        let mut buf = vec![0; 2 * MAX_PLAINTEXT_SIZE];
        for pair in payloads.as_chunks::<2>().0 {
            transport.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf[..MAX_PLAINTEXT_SIZE], pair[0]);
            assert_eq!(&buf[MAX_PLAINTEXT_SIZE..], pair[1]);
        }
        assert_eq!(transport.read_sequence(), 8);
        assert!(
            transport.inner().reads <= 5,
            "{} wire reads",
            transport.inner().reads
        );
    }

    #[tokio::test]
    async fn oversized_header_fails_before_body_or_buffer_growth() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (write_keys, read_keys) = create_test_keys();
        let (inner, mut peer) = tokio::io::duplex(32);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();
        let capacity = transport.read_state.encrypted_buf.capacity();
        peer.write_all(&[0x17, 3, 3, 0xff, 0xff]).await.unwrap();
        let mut dst = [0; 1];
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let result = Pin::new(&mut transport).poll_read(&mut cx, &mut ReadBuf::new(&mut dst));
        assert!(matches!(result, Poll::Ready(Err(e)) if e.kind() == ErrorKind::InvalidData));
        assert_eq!(transport.read_state.encrypted_buf.capacity(), capacity);
        assert_eq!(transport.read_sequence(), 0);
        transport.start_read_direct_copy();
        let mut header = [0; 5];
        transport.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [0x17, 3, 3, 0xff, 0xff]);
    }

    #[tokio::test]
    async fn empty_read_preserves_the_first_record_for_direct_copy() {
        use tokio::io::AsyncReadExt;

        let (write_keys, read_keys) = create_test_keys();
        let wire = encrypted_records(&read_keys, &[(ContentType::ApplicationData, b"payload")]);
        let mut transport = RealityTransport::new(&wire[..], &write_keys, &read_keys).unwrap();
        assert_eq!(transport.read(&mut []).await.unwrap(), 0);
        assert_eq!(transport.read_sequence(), 0);
        transport.start_read_direct_copy();
        let mut raw = Vec::new();
        transport.read_to_end(&mut raw).await.unwrap();
        assert_eq!(raw, wire);
    }

    #[tokio::test]
    async fn small_reads_reuse_plaintext_storage_across_records() {
        use tokio::io::AsyncReadExt;

        let (write_keys, read_keys) = create_test_keys();
        let payload = [0x5a; MAX_PLAINTEXT_SIZE];
        let next = [0xa5; MAX_PLAINTEXT_SIZE];
        let wire = encrypted_records(
            &read_keys,
            &[
                (ContentType::ApplicationData, &payload),
                (ContentType::ApplicationData, &next),
            ],
        );
        let mut transport = RealityTransport::new(&wire[..], &write_keys, &read_keys).unwrap();
        let mut buf = [0; 4096];
        transport.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, &payload[..buf.len()]);
        let residue = transport.read_state.plaintext_buf.as_ptr();
        for chunk in payload[buf.len()..].chunks(buf.len()) {
            transport.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, chunk);
        }
        transport.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, &next[..buf.len()]);
        assert_eq!(transport.read_state.plaintext_buf.as_ptr(), residue);
    }

    #[tokio::test]
    async fn failed_record_retains_wire_and_sequence_until_direct_copy() {
        use tokio::io::AsyncReadExt;

        let (write_keys, read_keys) = create_test_keys();
        let mut wire = encrypted_records(
            &read_keys,
            &[
                (ContentType::Handshake, b"ticket"),
                (ContentType::ApplicationData, b"ok"),
                (ContentType::ApplicationData, b"corrupt"),
            ],
        );
        let mut failed_at = 0;
        for _ in 0..2 {
            let len = u16::from_be_bytes([wire[failed_at + 3], wire[failed_at + 4]]);
            failed_at += RECORD_HEADER_SIZE + usize::from(len);
        }
        *wire.last_mut().unwrap() ^= 1;
        wire.extend_from_slice(b"tail");
        for size in [4, 128] {
            for report_error in [true, false] {
                let mut transport =
                    RealityTransport::new(&wire[..], &write_keys, &read_keys).unwrap();
                let mut buf = vec![0; size];
                let n = transport.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"ok");
                assert_eq!(transport.read_sequence(), 2);
                if report_error {
                    assert_eq!(
                        transport.read(&mut buf).await.unwrap_err().kind(),
                        ErrorKind::InvalidData
                    );
                    assert_eq!(transport.read_sequence(), 2);
                }
                transport.start_read_direct_copy();
                let mut raw = Vec::new();
                transport.read_to_end(&mut raw).await.unwrap();
                assert_eq!(raw, wire[failed_at..]);
            }
        }
    }

    #[tokio::test]
    async fn test_close_notify_ends_the_read_side_after_queued_plaintext() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (write_keys, read_keys) = create_test_keys();
        let (inner, mut peer) = tokio::io::duplex(65536);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();

        let wire = encrypted_records(
            &read_keys,
            &[
                (ContentType::ApplicationData, b"bye"),
                (ContentType::Alert, &[1, 0]),
            ],
        );
        peer.write_all(&wire).await.unwrap();

        let mut buf = [0u8; 16];
        let n = transport.read(&mut buf).await.unwrap();
        assert_eq!(
            &buf[..n],
            b"bye",
            "plaintext before close_notify is delivered"
        );

        let n = transport.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "close_notify ends the read side");
        assert_eq!(transport.read_phase(), ReadPhase::PeerClosed);
        assert_eq!(
            transport.write_phase(),
            WritePhase::Active,
            "close_notify is a half-close; the write side stays active"
        );

        // The opposite direction stays usable for a half-close.
        transport.write_all(b"still-open").await.unwrap();
        transport.flush().await.unwrap();
    }

    #[tokio::test]
    async fn test_shutdown_ends_only_the_write_side() {
        use tokio::io::AsyncWriteExt;

        let (write_keys, read_keys) = create_test_keys();
        let (inner, _peer) = tokio::io::duplex(65536);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();

        transport.shutdown().await.unwrap();
        assert_eq!(transport.write_phase(), WritePhase::Shutdown);
        assert_eq!(
            transport.read_phase(),
            ReadPhase::Active,
            "shutdown is a half-close; the read side stays active"
        );
        assert!(!transport.is_ready());

        let error = transport.write_all(b"after-shutdown").await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn only_an_exact_warning_close_notify_ends_the_stream() {
        use tokio::io::AsyncReadExt;
        let (write_keys, read_keys) = create_test_keys();
        for alert in [&[1, 40][..], &[3, 0], &[1], &[1, 0, 0]] {
            let wire = encrypted_records(
                &read_keys,
                &[
                    (ContentType::ApplicationData, b"ok"),
                    (ContentType::Alert, alert),
                ],
            );
            for size in [4, 128] {
                let mut transport =
                    RealityTransport::new(&wire[..], &write_keys, &read_keys).unwrap();
                let mut buf = vec![0; size];
                assert_eq!(transport.read(&mut buf).await.unwrap(), 2);
                assert_eq!(&buf[..2], b"ok");
                assert_eq!(
                    transport.read(&mut buf).await.unwrap_err().kind(),
                    ErrorKind::InvalidData
                );
            }
        }
    }

    #[tokio::test]
    async fn post_handshake_ccs_is_rejected_independent_of_read_capacity() {
        use tokio::io::AsyncReadExt;
        let (write_keys, read_keys) = create_test_keys();
        let mut wire = encrypted_records(&read_keys, &[(ContentType::ApplicationData, b"x")]);
        wire.extend_from_slice(b"\x14\x03\x03\x00\x02\x01\x01");
        for size in [1, 128] {
            let mut transport = RealityTransport::new(&wire[..], &write_keys, &read_keys).unwrap();
            let mut buf = vec![0; size];
            assert_eq!(transport.read(&mut buf).await.unwrap(), 1);
            assert_eq!(
                transport.read(&mut buf).await.unwrap_err().kind(),
                ErrorKind::InvalidData
            );
            assert_eq!(transport.read_sequence(), 1);
        }
    }

    #[tokio::test]
    async fn test_fatal_alert_is_an_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (write_keys, read_keys) = create_test_keys();
        let (inner, mut peer) = tokio::io::duplex(65536);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();

        // level 2 (fatal), description 40 (handshake_failure).
        let wire = encrypted_records(&read_keys, &[(ContentType::Alert, &[2, 40])]);
        peer.write_all(&wire).await.unwrap();

        let mut buf = [0u8; 16];
        let error = transport.read(&mut buf).await.unwrap_err();
        assert!(error.to_string().contains("fatal alert"), "{error}");
    }

    #[tokio::test]
    async fn test_clean_eof_without_records_ends_the_read_side() {
        use tokio::io::AsyncReadExt;

        let (write_keys, read_keys) = create_test_keys();
        let (inner, peer) = tokio::io::duplex(65536);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();
        drop(peer);

        let mut buf = [0u8; 16];
        assert_eq!(transport.read(&mut buf).await.unwrap(), 0);
        assert_eq!(transport.read_phase(), ReadPhase::StreamEof);
        assert_eq!(transport.read(&mut buf).await.unwrap(), 0);
    }

    /// A maximal 16 KiB record lands at a default-configured transport
    /// whose encrypted read buffer starts below the record size: growth
    /// must be transparent (the initial capacity deliberately covers small
    /// control-plane traffic, not a full record).
    #[tokio::test]
    async fn test_maximal_record_grows_the_read_buffer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (write_keys, read_keys) = create_test_keys();
        let (inner, mut peer) = tokio::io::duplex(65536);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();
        assert_eq!(
            transport.read_state.encrypted_buf.capacity(),
            DEFAULT_READ_BUF_CAPACITY
        );

        let payload: Vec<u8> = (0..MAX_PLAINTEXT_SIZE).map(|i| (i % 251) as u8).collect();
        let wire = encrypted_records(&read_keys, &[(ContentType::ApplicationData, &payload)]);
        assert!(wire.len() > DEFAULT_READ_BUF_CAPACITY);
        peer.write_all(&wire).await.unwrap();

        let mut received = Vec::new();
        let mut buf = [0u8; 8192];
        while received.len() < payload.len() {
            let n = transport.read(&mut buf).await.unwrap();
            assert!(n > 0, "eof before the full record was delivered");
            received.extend_from_slice(&buf[..n]);
        }
        assert_eq!(received, payload);
    }

    #[tokio::test]
    async fn test_truncated_record_header_at_eof_is_an_unexpected_eof() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (write_keys, read_keys) = create_test_keys();
        let (inner, mut peer) = tokio::io::duplex(65536);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();

        // Three bytes of a five-byte record header, then EOF.
        peer.write_all(&[0x17, 0x03, 0x03]).await.unwrap();
        drop(peer);

        let mut buf = [0u8; 16];
        let error = transport.read(&mut buf).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof, "{error}");
    }

    #[tokio::test]
    async fn direct_read_preserves_a_single_raw_byte_before_eof() {
        use tokio::io::AsyncReadExt;

        let (write_keys, read_keys) = create_test_keys();
        let direct = b"\x02\x00\x00\x00\x00";
        let mut wire = encrypted_records(&read_keys, &[(ContentType::ApplicationData, direct)]);
        wire.extend_from_slice(&[0x17]);
        let mut transport = RealityTransport::new(&wire[..], &write_keys, &read_keys).unwrap();

        let mut buf = [0; 64];
        let n = transport.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], direct);
        transport.direct_switch().start_read();
        assert!(transport.is_read_direct());
        assert_eq!(transport.read_u8().await.unwrap(), 0x17);
        assert_eq!(transport.read(&mut buf).await.unwrap(), 0);
    }

    /// Complete records followed by a truncated one in the same read: the
    /// plaintext decrypted before the truncation is delivered first, and the
    /// `UnexpectedEof` only surfaces on the next read. Returning the error
    /// immediately would discard bytes already written into the caller's
    /// buffer.
    #[tokio::test]
    async fn test_plaintext_before_a_truncated_record_is_not_discarded() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (write_keys, read_keys) = create_test_keys();
        let (inner, mut peer) = tokio::io::duplex(65536);
        let mut transport = RealityTransport::new(inner, &write_keys, &read_keys).unwrap();

        let mut wire = encrypted_records(
            &read_keys,
            &[
                (ContentType::ApplicationData, b"first"),
                (ContentType::ApplicationData, b"second"),
            ],
        );
        wire.extend_from_slice(&[0x17, 0x03, 0x03]);
        peer.write_all(&wire).await.unwrap();
        drop(peer);

        let mut buf = [0u8; 64];
        let read = transport.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..read], b"firstsecond");

        let error = transport.read(&mut buf).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof, "{error}");
    }
}
