//! HTTP/1.1 support for XHTTP (01a §10.5).
//!
//! Scope: rs only produces h1 for `security = none`. The client serializes
//! whole requests onto raw connections (packet-up) and reads the download
//! GET's body by the response framing (chunked transfer coding, or EOF on
//! the rs loopback); the server parses heads via the shared
//! [`crate::http_head`] authority and reads request bodies by the request
//! framing — chunked for streaming clients (their body length is unknown up
//! front), Content-Length (packet-up), or to EOF (the stream-up/stream-one
//! half-close shape).

use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::Buf;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::io::poll_read_buf;

use crate::http_head::{HttpHead, parse_complete_head, read_head_stream};

/// Budget for one serialized HTTP/1.1 head (request or response), matching
/// the handshake head bound used across the transport crate.
pub const HEAD_BUDGET: usize = crate::http_head::MAX_HANDSHAKE_HEAD;

/// Return the parsed head and any body bytes read past it.
async fn read_head<R: AsyncRead + Unpin>(
    r: &mut R,
    max_bytes: usize,
) -> std::io::Result<(HttpHead, bytes::BytesMut)> {
    let (mut raw, head_len) =
        read_head_stream(r, max_bytes, "h1 head truncated", "h1 head exceeded budget").await?;
    let head = parse_complete_head(&raw[..head_len])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    raw.advance(head_len);
    if raw.is_empty() {
        raw = bytes::BytesMut::new();
    }
    Ok((head, raw))
}

/// Serialize one request head (method, request-target, Host/authority,
/// extra headers) plus an exact `Content-Length` body when `body_len` is
/// given (`Some(len)`; `None` for bodyless GETs).
pub async fn write_request_head<W: AsyncWrite + Unpin>(
    w: &mut W,
    method: &str,
    target: &str,
    authority: &str,
    headers: &[(String, String)],
    body_len: Option<usize>,
) -> std::io::Result<()> {
    let mut head = String::with_capacity(512);
    head.push_str(method);
    head.push(' ');
    head.push_str(target);
    head.push_str(" HTTP/1.1\r\nHost: ");
    head.push_str(authority);
    head.push_str("\r\n");
    for (name, value) in headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    if let Some(len) = body_len {
        head.push_str(&format!("Content-Length: {len}\r\n"));
    }
    head.push_str("\r\n");
    w.write_all(head.as_bytes()).await
}

pub(super) enum PostError {
    Unsent(std::io::Error),
    Terminal(std::io::Error),
}

impl PostError {
    fn from_drain(error: std::io::Error) -> Self {
        if error.kind() == std::io::ErrorKind::InvalidData {
            Self::Terminal(error)
        } else {
            Self::Unsent(error)
        }
    }

    fn into_io(self) -> std::io::Error {
        match self {
            Self::Unsent(error) | Self::Terminal(error) => error,
        }
    }
}

/// A pooled h1 upload connection: whole requests are written back-to-back
/// (pipelined); response heads are drained lazily before the next write.
pub struct H1UploadConn<S> {
    conn: S,
    unread_responses: usize,
    head_budget: usize,
    phase: H1UploadPhase,
}

/// Lifecycle of one pooled upload connection: `Posting` is the optimistic
/// poison held while a request is in flight, so a post cancelled mid-write
/// leaves the connection unusable exactly like a failed one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum H1UploadPhase {
    /// Ready for the next post.
    Idle,
    /// A post is in flight; poisoned until it completes.
    Posting,
    /// A post failed or was cancelled; must be redialed. Every early
    /// return of `try_post_bytes` lands here; only full success restores
    /// `Idle`.
    Dead,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> H1UploadConn<S> {
    /// Wrap a raw connection; `head_budget` bounds each drained response head.
    pub fn new(conn: S, head_budget: usize) -> Self {
        Self {
            conn,
            unread_responses: 0,
            head_budget,
            phase: H1UploadPhase::Idle,
        }
    }

    /// Whether the connection hit a fatal error and must be redialed.
    pub fn is_dead(&self) -> bool {
        self.phase != H1UploadPhase::Idle
    }

    /// Write one full POST (head + exact body). Before writing, drain any
    /// pending earlier response (status only; upload responses carry no
    /// body). A failed drain or write marks the conn dead.
    pub async fn post(
        &mut self,
        target: &str,
        authority: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> std::io::Result<()> {
        let len = body.len();
        self.post_bytes(
            target,
            authority,
            headers,
            len,
            &[bytes::Bytes::copy_from_slice(body)],
        )
        .await
    }

    /// [`Self::post`] over already-buffered pieces: the body is their
    /// concatenation (`total_len` bytes, written as-is so no copy is made).
    pub async fn post_bytes(
        &mut self,
        target: &str,
        authority: &str,
        headers: &[(String, String)],
        total_len: usize,
        pieces: &[bytes::Bytes],
    ) -> std::io::Result<()> {
        self.try_post_bytes(target, authority, headers, total_len, pieces)
            .await
            .map_err(PostError::into_io)
    }

    pub(super) async fn try_post_bytes(
        &mut self,
        target: &str,
        authority: &str,
        headers: &[(String, String)],
        total_len: usize,
        pieces: &[bytes::Bytes],
    ) -> Result<(), PostError> {
        if self.phase != H1UploadPhase::Idle {
            return Err(PostError::Terminal(std::io::ErrorKind::BrokenPipe.into()));
        }
        self.phase = H1UploadPhase::Posting;
        let result = self
            .post_inner(target, authority, headers, total_len, pieces)
            .await;
        self.phase = match result {
            Ok(()) => H1UploadPhase::Idle,
            Err(_) => H1UploadPhase::Dead,
        };
        result
    }

    async fn post_inner(
        &mut self,
        target: &str,
        authority: &str,
        headers: &[(String, String)],
        total_len: usize,
        pieces: &[bytes::Bytes],
    ) -> Result<(), PostError> {
        if self.unread_responses > 0 {
            let (head, extra) = read_head(&mut self.conn, self.head_budget)
                .await
                .map_err(PostError::from_drain)?;
            self.unread_responses -= 1;
            if head.status_code() != 200 {
                return Err(PostError::Terminal(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("h1 upload got status {}", head.status_code()),
                )));
            }
            if !extra.is_empty() {
                return Err(PostError::Terminal(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "h1 upload response carried body bytes",
                )));
            }
        }
        write_request_head(
            &mut self.conn,
            "POST",
            target,
            authority,
            headers,
            Some(total_len),
        )
        .await
        .map_err(PostError::Terminal)?;
        for piece in pieces {
            self.conn
                .write_all(piece.as_ref())
                .await
                .map_err(PostError::Terminal)?;
        }
        self.conn.flush().await.map_err(PostError::Terminal)?;
        self.unread_responses += 1;
        Ok(())
    }
}

/// Reader for the h1 download GET: everything after the response head until
/// the body ends — framed by the response head (RFC 9112 §6.3): chunked
/// transfer coding (a streamed response body), a Content-Length (e.g. a
/// middlebox buffering the stream into a fixed-length body), or connection
/// EOF on the rs loopback.
pub struct H1BodyReader<R> {
    body: MessageBody<R>,
}

/// Chunked transfer decoder state (RFC 9112 §7.1).
#[derive(Clone, Copy)]
enum ChunkedState {
    /// Expect a chunk-size line.
    Size,
    /// Inside a data chunk with this many payload bytes left.
    Data(usize),
    /// Expect the single CRLF after the payload.
    DataEnd,
    /// After the zero-size chunk: skip trailer lines up to the empty one.
    Trailers,
    /// Terminating chunk consumed: the stream ends (further polls read EOF).
    Done,
}

/// Chunked transfer decoder over an inner reader (RFC 9112 §7.1), shared by
/// the download-response reader and the server-side request-body reader.
struct ChunkedDecoder {
    state: ChunkedState,
    /// Raw input staging for chunk framing (allocated on first use).
    /// Consumed framing bytes leave via `advance` — no memmove
    /// per chunk piece — and the allocation is recycled: when the next
    /// refill needs room past the consumed prefix, `reserve` compacts the
    /// unparsed tail once instead of per piece.
    raw: bytes::BytesMut,
    /// Bytes of the pending framing line already searched for CRLF. A line
    /// can arrive one byte per refill; rescanning the prefix each time is
    /// quadratic, so [`ChunkedDecoder::line_len`] resumes here and only
    /// rechecks the byte before the cursor for a split CRLF.
    line_scanned: usize,
    /// Whether a clean EOF at a chunk boundary ends the stream (server
    /// responses end cleanly on EOF) or is a truncation error (request
    /// bodies).
    eof_ends_cleanly: bool,
}

/// Maximum wire length of a chunk-size or trailer line, including CRLF.
const MAX_LINE_BYTES: usize = 16 * 1024;

impl ChunkedDecoder {
    /// Start decoding; `staged` carries bytes read past the message head
    /// (they may already contain chunk framing).
    fn new(eof_ends_cleanly: bool, staged: impl Into<bytes::BytesMut>) -> Self {
        Self {
            state: ChunkedState::Size,
            raw: staged.into(),
            line_scanned: 0,
            eof_ends_cleanly,
        }
    }

    /// Decode chunk framing and payload from `inner` into `buf`.
    fn poll_decode<R: AsyncRead + Unpin>(
        &mut self,
        inner: &mut R,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            match self.state {
                ChunkedState::Done => {
                    // Terminating chunk consumed; the stream ends cleanly.
                    return Poll::Ready(Ok(()));
                }
                ChunkedState::DataEnd => {
                    while self.raw.len() < 2 {
                        if ready!(self.fill_raw(inner, cx))? == 0 {
                            return Poll::Ready(Err(truncated_chunked_body()));
                        }
                    }
                    if !self.raw.starts_with(b"\r\n") {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "expected CRLF after chunk payload",
                        )));
                    }
                    self.raw.advance(2);
                    self.state = ChunkedState::Size;
                }
                ChunkedState::Size => {
                    match self.line_len("chunk-size line exceeds the 16 KiB line bound")? {
                        Some(len) => {
                            // Parse the size straight out of the staging
                            // buffer: the line used to be copied into a fresh
                            // `Vec` for every chunk.
                            let size = parse_chunk_size(&self.raw[..len])?;
                            self.consume_line(len);
                            self.state = if size == 0 {
                                ChunkedState::Trailers
                            } else {
                                ChunkedState::Data(size)
                            };
                        }
                        None => {
                            if ready!(self.fill_raw(inner, cx))? == 0 {
                                if self.eof_ends_cleanly {
                                    // Clean EOF before the terminator: the
                                    // server ended the response without one.
                                    self.state = ChunkedState::Done;
                                } else {
                                    return Poll::Ready(Err(truncated_chunked_body()));
                                }
                            }
                        }
                    }
                }
                ChunkedState::Data(remaining) => {
                    const MIN_DIRECT_READ: usize = 8 * 1024;
                    let n = if self.raw.is_empty()
                        && buf.remaining() >= MIN_DIRECT_READ
                        && buf.remaining() <= remaining
                    {
                        let before = buf.filled().len();
                        ready!(Pin::new(&mut *inner).poll_read(cx, buf))?;
                        buf.filled().len() - before
                    } else {
                        if self.raw.is_empty() {
                            ready!(self.fill_raw(inner, cx))?;
                        }
                        let n = remaining.min(self.raw.len()).min(buf.remaining());
                        buf.put_slice(&self.raw[..n]);
                        self.raw.advance(n);
                        n
                    };
                    if n == 0 {
                        return Poll::Ready(Err(truncated_chunked_body()));
                    }
                    self.state = if remaining == n {
                        ChunkedState::DataEnd
                    } else {
                        ChunkedState::Data(remaining - n)
                    };
                    return Poll::Ready(Ok(()));
                }
                ChunkedState::Trailers => {
                    if self.raw.starts_with(b"\r\n") {
                        // The empty line after the trailer block (or right
                        // after the zero chunk when there are no trailers).
                        self.raw.advance(2);
                        self.line_scanned = 0;
                        self.state = ChunkedState::Done;
                        continue;
                    }
                    match self.line_len("trailer section exceeds the 16 KiB line bound")? {
                        // Skip trailer lines; their content is not consumed
                        // by the proxy protocol.
                        Some(len) => {
                            self.consume_line(len);
                            continue;
                        }
                        None => {
                            if ready!(self.fill_raw(inner, cx))? == 0 {
                                if self.eof_ends_cleanly {
                                    self.state = ChunkedState::Done;
                                } else {
                                    return Poll::Ready(Err(truncated_chunked_body()));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Locate the next `CRLF`-terminated line without consuming it.
    ///
    /// Returns the line's byte length; the caller reads `&self.raw[..len]`
    /// and then calls [`ChunkedDecoder::consume_line`]. Scanning is resumable
    /// (`line_scanned`), so a chunk-size line split across reads is scanned
    /// once per refill rather than once per header byte.
    fn line_len(&mut self, too_long: &'static str) -> std::io::Result<Option<usize>> {
        let line = &self.raw[..self.raw.len().min(MAX_LINE_BYTES)];
        let start = self.line_scanned.saturating_sub(1);
        if let Some(offset) = line[start..].windows(2).position(|pair| pair == b"\r\n") {
            return Ok(Some(start + offset));
        }
        if line.len() == MAX_LINE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                too_long,
            ));
        }
        self.line_scanned = line.len();
        Ok(None)
    }

    /// Advance past a line located by [`ChunkedDecoder::line_len`].
    fn consume_line(&mut self, len: usize) {
        self.raw.advance(len + 2);
        self.line_scanned = 0;
    }

    /// Refill the raw staging buffer; returns the bytes added (0 = EOF).
    /// Reads land in spare capacity, so no staging region is zeroed per
    /// refill.
    fn fill_raw<R: AsyncRead + Unpin>(
        &mut self,
        inner: &mut R,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<usize>> {
        self.raw.reserve(crate::relay::DEFAULT_RELAY_BUFFER_SIZE);
        poll_read_buf(Pin::new(inner), cx, &mut self.raw)
    }
}

/// Parse a chunk-size line (`hex[;ext]`) without allocating.
fn parse_chunk_size(line: &[u8]) -> std::io::Result<usize> {
    let text = String::from_utf8_lossy(line);
    let size_part = text.split(';').next().unwrap_or("").trim();
    usize::from_str_radix(size_part, 16).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("bad chunk size {size_part:?}"),
        )
    })
}

fn truncated_chunked_body() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        "chunked body truncated mid-chunk",
    )
}

/// Framing of one h1 message body (RFC 9112 §6), shared by the
/// download-response reader and the server-side request-body reader.
enum MessageFraming {
    /// No framing headers: the body ends at connection EOF (stream-up /
    /// stream-one request bodies end at the client's half-close; the rs
    /// loopback download GET ends with the connection).
    UntilEof,
    /// `Content-Length`: exactly this many bytes, then a clean end (bytes
    /// past the length stay on the connection for keep-alive pipelining).
    ContentLength(u64),
    /// `Transfer-Encoding: chunked`.
    Chunked(ChunkedDecoder),
}

/// The body of one h1 message: whatever follows the head, decoded per the
/// message's framing.
struct MessageBody<R> {
    inner: R,
    /// Bytes read past the head; delivered before inner reads (and counted
    /// against the Content-Length when so framed).
    pending: bytes::Bytes,
    framing: MessageFraming,
}

impl<R: AsyncRead + Unpin> MessageBody<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Pending;
        }
        match &mut this.framing {
            MessageFraming::Chunked(decoder) => decoder.poll_decode(&mut this.inner, cx, buf),
            MessageFraming::UntilEof => {
                if !this.pending.is_empty() {
                    let n = buf.remaining().min(this.pending.len());
                    buf.put_slice(&this.pending[..n]);
                    this.pending.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Pin::new(&mut this.inner).poll_read(cx, buf)
            }
            MessageFraming::ContentLength(remaining) => {
                if *remaining == 0 {
                    return Poll::Ready(Ok(()));
                }
                if !this.pending.is_empty() {
                    let n = buf
                        .remaining()
                        .min(this.pending.len())
                        .min(usize::try_from(*remaining).unwrap_or(usize::MAX));
                    buf.put_slice(&this.pending[..n]);
                    this.pending.advance(n);
                    *remaining -= n as u64;
                    return Poll::Ready(Ok(()));
                }
                let before = buf.filled().len();
                if *remaining >= buf.remaining() as u64 {
                    ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
                } else {
                    let mut tail = (&mut this.inner).take(*remaining);
                    ready!(Pin::new(&mut tail).poll_read(cx, buf))?;
                }
                let n = buf.filled().len() - before;
                if n == 0 {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "h1 body shorter than its framing",
                    )));
                }
                *remaining -= n as u64;
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<R: AsyncRead + Unpin> H1BodyReader<R> {
    /// Read the response head; returns the reader plus the status code.
    pub async fn connect(mut inner: R, head_budget: usize) -> std::io::Result<(Self, u16)> {
        let (head, extra) = read_head(&mut inner, head_budget).await?;
        // Bytes read past the head go through chunk framing when the
        // response is chunked (RFC 9112 §6.1: chunked takes precedence and
        // any Content-Length is ignored); otherwise a Content-Length frames
        // a fixed-length body, and with neither header the body ends with
        // the connection.
        let (pending, framing) = if head.contains_token("transfer-encoding", "chunked") {
            (
                bytes::Bytes::new(),
                MessageFraming::Chunked(ChunkedDecoder::new(true, extra)),
            )
        } else if let Some(len) = message_content_length(&head)? {
            (extra.freeze(), MessageFraming::ContentLength(len))
        } else {
            (extra.freeze(), MessageFraming::UntilEof)
        };
        Ok((
            Self {
                body: MessageBody {
                    inner,
                    pending,
                    framing,
                },
            },
            head.status_code(),
        ))
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for H1BodyReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().body).poll_read(cx, buf)
    }
}

/// Content-Length per RFC 9112 §6.3: `Ok(Some(n))` when every
/// `Content-Length` line carries the same valid number, `Ok(None)` when the
/// head has none. Duplicate lines must agree and the value must be a single
/// number — a conflict or malformation leaves no trusted body end on a
/// persistent connection (the body would end at neither EOF nor a known
/// boundary), so the message is refused instead of guessed. Requests and
/// responses share this decision so both directions fail closed alike.
fn message_content_length(head: &HttpHead) -> std::io::Result<Option<u64>> {
    let mut agreed: Option<u64> = None;
    for (name, value) in head.headers() {
        if !name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        let value: u64 = value.trim().parse().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "h1 Content-Length is not a number",
            )
        })?;
        if agreed.is_some_and(|prev| prev != value) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "h1 message has conflicting Content-Length",
            ));
        }
        agreed = Some(value);
    }
    Ok(agreed)
}

/// Server-side h1 request-body framing (RFC 9112 §6.1: chunked transfer
/// coding takes precedence over Content-Length when both are present).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H1RequestBodyFraming {
    /// `Transfer-Encoding: chunked`: streaming clients frame unknown-length
    /// bodies chunked.
    Chunked,
    /// `Content-Length`: exactly this many bytes.
    ContentLength(u64),
    /// Neither header: the body ends at connection EOF (the stream-up /
    /// stream-one shape where the client half-closes).
    UntilEof,
}

/// Request-body framing from the request head (RFC 9112 §6.1).
///
/// A malformed or conflicting `Content-Length` is an error rather than an
/// implicit [`H1RequestBodyFraming::UntilEof`]: treating an unparsable
/// length as "no length" would read the body up to connection EOF and
/// withhold the response while the client waits for it.
pub fn request_body_framing(head: &HttpHead) -> std::io::Result<H1RequestBodyFraming> {
    if head.contains_token("transfer-encoding", "chunked") {
        return Ok(H1RequestBodyFraming::Chunked);
    }
    Ok(match message_content_length(head)? {
        Some(len) => H1RequestBodyFraming::ContentLength(len),
        None => H1RequestBodyFraming::UntilEof,
    })
}

/// Server-side h1 request body reader: decoded per [`request_body_framing`].
pub struct H1RequestBody<R> {
    body: MessageBody<R>,
}

impl<R: AsyncRead + Unpin> H1RequestBody<R> {
    /// Frame the body of a request whose head was already consumed from
    /// `inner`. `staged` carries the bytes read past the head: for a chunked
    /// body they feed the decoder's staging (they are chunk framing, not
    /// payload); for the other framings they are delivered as the body's
    /// first bytes.
    pub fn new(inner: R, framing: H1RequestBodyFraming, staged: bytes::Bytes) -> Self {
        // The chunked arm consumes `staged` into the decoder's staging (it
        // is chunk framing, not payload), so it pairs with an empty
        // `pending` — the chunked path never reads `pending`.
        let (pending, framing) = match framing {
            H1RequestBodyFraming::Chunked => {
                // `From<Bytes>` is zero-copy when `staged` uniquely owns its
                // allocation (the server hands over a freshly split buffer)
                // and copies otherwise.
                let staging = MessageFraming::Chunked(ChunkedDecoder::new(
                    false,
                    bytes::BytesMut::from(staged),
                ));
                (bytes::Bytes::new(), staging)
            }
            H1RequestBodyFraming::ContentLength(len) => {
                (staged, MessageFraming::ContentLength(len))
            }
            H1RequestBodyFraming::UntilEof => (staged, MessageFraming::UntilEof),
        };
        Self {
            body: MessageBody {
                inner,
                pending,
                framing,
            },
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for H1RequestBody<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().body).poll_read(cx, buf)
    }
}
