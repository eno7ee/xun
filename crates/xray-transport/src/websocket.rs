//! Minimal RFC 6455 WebSocket transport (self-built per the
//! xray-tls precedent).
//!
//! Wire behavior is recorded in `docs/01a-protocol-details.md` §9.1:
//!
//! - Data travels as **binary frames** (opcode 0x2); every `write` sends one
//!   unfragmented frame, reads concatenate fragments transparently.
//! - Client→server frames are **masked**, server→client frames are not
//!   (enforced both ways).
//! - `ping` control frames are answered with `pong`; `close` triggers a
//!   close reply and EOF.
//! - Early data (the `?ed=` path query) rides the handshake in
//!   `Sec-WebSocket-Protocol` as base64url (RFC 4648 §5, no padding); the
//!   server decodes it and delivers it ahead of any frame payload.
//! - Server validates host (case-insensitive, port stripped before compare)
//!   and exact path; mismatches get a bare `404`.

use std::collections::VecDeque;
use std::io::IoSlice;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker, ready};
use std::time::Duration;

use base64::Engine as _;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::error::{TransportError, TransportResult};
use crate::http_head::{HttpHead, MAX_HANDSHAKE_HEAD, parse_complete_head, read_head_stream};

/// GUID from RFC 6455 §1.3, suffixed to the handshake key before hashing.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Hard cap on one incoming frame payload. Bounded parsing is a repo-wide
/// discipline; 16 MiB is far above any legitimate relay chunk.
const MAX_FRAME_PAYLOAD: usize = 16 * 1024 * 1024;

/// Cap on early data accepted through `Sec-WebSocket-Protocol` (xray `ed`
/// configs are KiB-scale; a larger blob would be a smuggling attempt).
const MAX_EARLY_DATA: usize = 64 * 1024;

/// Which side of the connection this stream is; decides frame masking and
/// handshake header shapes (RFC 6455 §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// Client: masks frames, validates `Sec-WebSocket-Accept`.
    Client,
    /// Server: requires masked frames, computes `Sec-WebSocket-Accept`.
    Server,
}

/// WebSocket transport settings (`host`, `path`, `headers`, heartbeat;
/// `?ed=` early data).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebSocketConfig {
    /// Path as configured; normalized to start with `/` on use.
    pub path: String,
    /// Host header value; empty lets the dialer fall back
    /// (serverName → dial address, mirroring xray priority).
    pub host: String,
    /// Extra handshake headers (request for the client, ignored on the
    /// server; the server only validates, it never echoes custom headers).
    pub headers: Vec<(String, String)>,
    /// Max early-data bytes (`?ed=` path query). 0 disables early data.
    pub max_early_data: u32,
    /// Client heartbeat ping period (xray `heartbeatPeriod`, seconds).
    pub heartbeat_period: Option<Duration>,
}

impl WebSocketConfig {
    /// Normalized path for the HTTP request line (xray
    /// `GetNormalizedPath`: empty → `/`, missing leading slash added).
    pub fn normalized_path_owned(&self) -> String {
        crate::http_head::normalize_path_owned(&self.path)
    }
}

/// Extract the xray early-data query (`?ed=<n>`) from a configured path:
/// returns `(stripped_path, max_early_data)` (xray `WebSocketConfig.Build`).
pub fn parse_ed_query(path: &str) -> (String, u32) {
    match path.find('?') {
        Some(qpos) => {
            let query = &path[qpos + 1..];
            let mut ed = 0u32;
            let mut kept = Vec::new();
            for pair in query.split('&') {
                if let Some(value) = pair.strip_prefix("ed=") {
                    ed = value.parse().unwrap_or(0);
                } else if !pair.is_empty() {
                    kept.push(pair);
                }
            }
            if ed > 0 {
                let base = &path[..qpos];
                let stripped = if kept.is_empty() {
                    base.to_string()
                } else {
                    format!("{}?{}", base, kept.join("&"))
                };
                (stripped, ed)
            } else {
                (path.to_string(), 0)
            }
        }
        None => (path.to_string(), 0),
    }
}

/// Compute `Sec-WebSocket-Accept` from the handshake key (RFC 6455 §4.2.2).
fn accept_key(client_key: &str) -> String {
    use base64::engine::general_purpose::STANDARD as B64;
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(client_key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    B64.encode(hasher.finalize())
}

/// base64url without padding (RFC 4648 §5).
fn b64url_encode(data: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
    B64URL.encode(data)
}

/// base64url decode with a normalizing pass (`+→-`, `/→_`, padding
/// stripped) so real padded/standard encodings still decode.
fn b64url_decode(value: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
    let normalized: String = value
        .chars()
        .filter_map(|c| match c {
            '+' => Some('-'),
            '/' => Some('_'),
            '=' => None, // padding is stripped
            other => Some(other),
        })
        .collect();
    B64URL.decode(normalized).ok()
}

/// Build the client handshake request (RFC 6455 §4.1 with xray's header
/// conventions). `host` is already resolved (settings host → serverName →
/// dial address); `early_data` rides in `Sec-WebSocket-Protocol` when
/// non-empty and within `config.max_early_data`.
pub(crate) fn build_client_request(
    config: &WebSocketConfig,
    host: &str,
    key: &[u8; 16],
    early_data: Option<&[u8]>,
) -> TransportResult<String> {
    if let Some(ed) = early_data
        && ed.len() > MAX_EARLY_DATA
    {
        return Err(TransportError::InvalidInput(
            "early data exceeds 64 KiB".into(),
        ));
    }
    let mut request = String::with_capacity(256);
    request.push_str("GET ");
    request.push_str(&config.normalized_path_owned());
    request.push_str(" HTTP/1.1\r\n");
    request.push_str("Host: ");
    request.push_str(host);
    request.push_str("\r\n");
    request.push_str("Upgrade: websocket\r\n");
    request.push_str("Connection: Upgrade\r\n");
    request.push_str("Sec-WebSocket-Key: ");
    use base64::engine::general_purpose::STANDARD as B64;
    request.push_str(&B64.encode(key));
    request.push_str("\r\n");
    request.push_str("Sec-WebSocket-Version: 13\r\n");
    for (name, value) in &config.headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    if let Some(ed) = early_data {
        request.push_str("Sec-WebSocket-Protocol: ");
        request.push_str(&b64url_encode(ed));
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    Ok(request)
}

/// Validate the server's 101 response (client side, RFC 6455 §4.2.2 plus
/// gorilla's checks: Upgrade/Connection token match and Accept key verify).
fn validate_server_response(head: &HttpHead, expected_key: &[u8; 16]) -> TransportResult<()> {
    use base64::engine::general_purpose::STANDARD as B64;
    if head.status_code() != 101 {
        return Err(TransportError::InvalidInput(format!(
            "websocket handshake rejected with status {}",
            head.status_code()
        )));
    }
    if !head.contains_token("upgrade", "websocket") || !head.contains_token("connection", "upgrade")
    {
        return Err(TransportError::InvalidInput(
            "missing websocket upgrade headers in response".into(),
        ));
    }
    let expected = accept_key(&B64.encode(expected_key));
    let got = head.get("sec-websocket-accept").unwrap_or_default();
    if got != expected {
        return Err(TransportError::InvalidInput(
            "Sec-WebSocket-Accept mismatch".into(),
        ));
    }
    Ok(())
}

/// Validate a client upgrade request (server side, mirroring the xray hub):
/// GET method, matching host (when configured) and exact path, upgrade
/// headers present. Returns the early data from `Sec-WebSocket-Protocol`
/// when present and decodable.
fn validate_client_request(
    head: &HttpHead,
    expected_path: &str,
    expected_host: Option<&str>,
) -> TransportResult<Option<Bytes>> {
    if head.method() != "GET" {
        return Err(TransportError::InvalidInput(format!(
            "expected GET, got {}",
            head.method()
        )));
    }
    if head.target() != expected_path {
        return Err(TransportError::InvalidInput(format!(
            "path mismatch: {}",
            head.target()
        )));
    }
    if let Some(configured) = expected_host.filter(|h| !h.is_empty()) {
        // An absent Host header leaves the request host empty, which fails
        // the match against any configured host.
        let request_host = head.get("host").unwrap_or_default();
        if !host_matches(request_host, configured) {
            return Err(TransportError::InvalidInput(format!(
                "host mismatch: {request_host}"
            )));
        }
    }
    if !head.contains_token("upgrade", "websocket") || !head.contains_token("connection", "upgrade")
    {
        return Err(TransportError::InvalidInput(
            "missing websocket upgrade headers in request".into(),
        ));
    }
    let key = head.get("sec-websocket-key").unwrap_or_default();
    if key.is_empty() {
        return Err(TransportError::InvalidInput(
            "missing Sec-WebSocket-Key".into(),
        ));
    }

    let early = match head.get("sec-websocket-protocol") {
        Some(value) => match b64url_decode(value) {
            Some(data) if !data.is_empty() && data.len() <= MAX_EARLY_DATA => {
                Some(Bytes::from(data))
            }
            // Undecodable or oversized: xray's hub ignores the header and
            // proceeds without early data.
            _ => None,
        },
        None => None,
    };
    Ok(early)
}

/// xray `internet.IsValidHTTPHost`: lowercase compare, request port stripped.
pub(crate) fn host_matches(request_host: &str, configured: &str) -> bool {
    let request = request_host.to_ascii_lowercase();
    let configured = configured.to_ascii_lowercase();
    let request_bare = match request.rsplit_once(':') {
        // Bare IPv6 addresses contain ':' too; SplitHostPort only succeeds
        // when the suffix after the last ':' parses as a port.
        Some((host, port)) if port.parse::<u16>().is_ok() => host,
        _ => request.as_str(),
    };
    request_bare == configured
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opcode {
    Continuation,
    Binary,
    Close,
    Ping,
    Pong,
}

impl Opcode {
    fn from_u8(value: u8) -> TransportResult<Self> {
        match value {
            0x0 => Ok(Self::Continuation),
            0x2 => Ok(Self::Binary),
            0x8 => Ok(Self::Close),
            0x9 => Ok(Self::Ping),
            0xA => Ok(Self::Pong),
            other => Err(TransportError::InvalidInput(format!(
                "reserved websocket opcode 0x{other:02x}"
            ))),
        }
    }

    fn as_u8(self) -> u8 {
        match self {
            Self::Continuation => 0x0,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xA,
        }
    }

    fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

/// Encode one frame into `out`. Client frames are masked with a fresh
/// random key (RFC 6455 §5.3); control payloads are capped at 125 bytes.
fn encode_frame(out: &mut BytesMut, role: Role, opcode: Opcode, payload: &[u8]) {
    assert!(
        !opcode.is_control() || payload.len() <= 125,
        "control frames are limited to 125 bytes"
    );
    let masked = role == Role::Client;
    out.reserve(2 + 8 + payload.len() + 4);
    out.put_u8(0x80 | opcode.as_u8());
    let len_byte = if masked { 0x80 } else { 0x00 };
    if payload.len() < 126 {
        out.put_u8(len_byte | payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.put_u8(len_byte | 126);
        out.put_u16(payload.len() as u16);
    } else {
        out.put_u8(len_byte | 127);
        out.put_u64(payload.len() as u64);
    }
    if masked {
        let mut key = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut key);
        out.put_slice(&key);
        let start = out.len();
        out.put_slice(payload);
        mask_apply(&mut out[start..], &key);
    } else {
        out.put_slice(payload);
    }
}

/// Unmasked frame header for a payload of `out_len` bytes, written into a
/// stack buffer; returns the header length (2, 4, or 10). Server frames only.
fn unmasked_header(out_len: usize, header: &mut [u8; 10]) -> usize {
    header[0] = 0x80 | Opcode::Binary.as_u8();
    if out_len < 126 {
        header[1] = out_len as u8;
        2
    } else if out_len <= u16::MAX as usize {
        header[1] = 126;
        header[2..4].copy_from_slice(&(out_len as u16).to_be_bytes());
        4
    } else {
        header[1] = 127;
        header[2..10].copy_from_slice(&(out_len as u64).to_be_bytes());
        10
    }
}

/// RFC 6455 mask transform in place: XOR each byte with `key[i % 4]`.
/// Serves both directions — the client masks outbound frames, the read
/// side unmasks inbound ones (the transform is its own inverse).
/// Processes 8-byte blocks through a pre-expanded u64 key: 8 is a multiple
/// of 4, so the `k0 k1 k2 k3 k0 k1 k2 k3` pattern is identical for every
/// block and the tail re-aligns to `key[0]`. The per-byte form this
/// replaces carried an index modulo and bounds check per byte, which kept
/// the compiler from vectorizing the loop.
fn mask_apply(payload: &mut [u8], key: &[u8; 4]) {
    let mut mask8 = [0u8; 8];
    for (i, byte) in mask8.iter_mut().enumerate() {
        *byte = key[i % 4];
    }
    let mask = u64::from_ne_bytes(mask8);
    let blocks = payload.len() / 8;
    let (head, tail) = payload.split_at_mut(blocks * 8);
    for block in head.as_chunks_mut::<8>().0 {
        let value = u64::from_ne_bytes(*block) ^ mask;
        block.copy_from_slice(&value.to_ne_bytes());
    }
    for (i, byte) in tail.iter_mut().enumerate() {
        *byte ^= key[i % 4];
    }
}

/// Read-side phase of the WebSocket stream.
///
/// One value for "is a fragmented message open" and "has the read side
/// ended": a close frame or a fatal protocol error ends the stream, and while
/// an opening FIN=0 frame awaits its continuations the stream is
/// `Fragmented`. The open message is tracked even when the accumulator is
/// empty (an empty first fragment is legal), so a fresh binary frame
/// mid-message is rejected instead of silently appended — the unchecked
/// append was an unbounded-accumulation vector (repeated FIN=0 binary frames
/// bypass the continuation cap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadState {
    /// Reading frames; no fragmented message is open.
    Open,
    /// A fragmented message is open; only continuation frames may extend it.
    Fragmented,
    /// A peer close was received; flush the reply before reporting EOF.
    ReplyingClose,
    /// The read side ended (close frame, protocol error, or stream EOF).
    Closed,
}

/// Write-side phase of the WebSocket stream.
///
/// One value for "has a close frame been queued" and "has the write side
/// ended". A close frame is queued at most once, and data frames are
/// accepted only in `Open`: once a close frame is queued (peer-initiated
/// close or local shutdown) data writes fail with `BrokenPipe`, because a
/// data frame must never follow the close frame on the wire (RFC 6455
/// §5.5.1). The queued close frame itself still flushes via `poll_flush`,
/// `poll_shutdown`, and the read path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteState {
    /// Accepting data frames; no close frame is queued.
    Open,
    /// A close frame is queued or in flight; no second one is sent, and
    /// data writes fail with `BrokenPipe`.
    Closing,
    /// The write side ended; further writes fail with `BrokenPipe`.
    Closed,
}

/// A decoded frame awaiting dispatch.
#[derive(Debug)]
struct Frame {
    opcode: Opcode,
    fin: bool,
    payload: Bytes,
}

/// Read/write framing over any async byte stream.
///
/// Semantics mirror xray's `connection`: writes emit one binary frame per
/// call, reads surface message payloads as a continuous byte stream, pings
/// are answered with pongs, close frames end the stream.
pub struct WebSocketStream<S> {
    inner: S,
    role: Role,
    /// Decoded payloads ready for `poll_read`, in frame order. Frames land
    /// here as zero-copy `Bytes` views into `rx_raw`'s allocation, and
    /// `poll_read` copies from the queue head straight into the caller's
    /// buffer — one copy per chunk instead of the staging `BytesMut`'s
    /// extend-then-split-then-copy pair.
    rx_plain: VecDeque<Bytes>,
    /// Raw bytes not yet parsed into frames.
    rx_raw: BytesMut,
    /// Early data from the handshake, delivered before frame payloads.
    rx_early: Option<Bytes>,
    /// Accumulator for the in-progress fragmented message.
    rx_fragment: BytesMut,
    /// Read-side phase (open fragment / end of stream).
    read_state: ReadState,
    /// Control frames (pong/close) queued to go out before the next data
    /// frame; keeps the control path lock-free from the data path.
    tx_control: VecDeque<Bytes>,
    /// Reused scratch for data frames: the client's masked frame and the
    /// server's non-vectored fallback frame are encoded here. One
    /// allocation per stream instead of one per frame; `clear` after a
    /// completed write keeps the capacity.
    tx_scratch: BytesMut,
    /// Bytes of the scratch frame already written across polls.
    tx_flushed: usize,
    /// Write-side phase (queued close / end of stream).
    write_state: WriteState,
    needs_flush: bool,
    output_waiters: [Option<Waker>; 2],
    idle_reader: Option<Waker>,
}

struct BothWaiters(Waker, Waker);

impl Wake for BothWaiters {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.wake_by_ref();
        self.1.wake_by_ref();
    }
}

impl<S> WebSocketStream<S> {
    fn poll_output<T>(
        &mut self,
        reading: bool,
        cx: &mut Context<'_>,
        poll: impl FnOnce(&mut Self, &mut Context<'_>) -> Poll<std::io::Result<T>>,
    ) -> Poll<std::io::Result<T>> {
        let own = usize::from(reading);
        let other = 1 - own;
        let result = match &self.output_waiters[other] {
            Some(w) if !w.will_wake(cx.waker()) => {
                let both = Waker::from(Arc::new(BothWaiters(w.clone(), cx.waker().clone())));
                poll(self, &mut Context::from_waker(&both))
            }
            _ => poll(self, cx),
        };
        if result.is_pending() {
            self.output_waiters[own] = Some(cx.waker().clone());
        } else {
            self.output_waiters[own] = None;
            if let Some(w) = self.output_waiters[other].take() {
                w.wake();
            }
        }
        result
    }

    /// Wrap an established transport stream post-handshake.
    pub(crate) fn new(inner: S, role: Role, early_data: Option<Bytes>) -> Self {
        Self {
            inner,
            role,
            rx_plain: VecDeque::new(),
            rx_raw: BytesMut::with_capacity(16 * 1024),
            rx_early: early_data,
            rx_fragment: BytesMut::new(),
            read_state: ReadState::Open,
            tx_control: VecDeque::new(),
            tx_scratch: BytesMut::new(),
            tx_flushed: 0,
            write_state: WriteState::Open,
            needs_flush: false,
            output_waiters: [None, None],
            idle_reader: None,
        }
    }

    /// Queue a pong for the next flush point.
    fn queue_pong(&mut self, payload: &[u8]) {
        let mut out = BytesMut::new();
        encode_frame(&mut out, self.role, Opcode::Pong, payload);
        self.tx_control.push_back(out.freeze());
    }

    /// Queue a close frame (normal closure), ignoring repeats.
    fn queue_close(&mut self) {
        if self.write_state != WriteState::Open {
            return;
        }
        self.write_state = WriteState::Closing;
        let mut out = BytesMut::new();
        // FormatCloseMessage(1000, "") = two-byte status code, empty reason.
        encode_frame(&mut out, self.role, Opcode::Close, &[0x03, 0xE8]);
        self.tx_control.push_back(out.freeze());
    }

    /// Handle one fully-received frame, updating read state. Returns
    /// `Err` on protocol errors (fatal: xray mux discipline — no recovery).
    fn dispatch_frame(&mut self, frame: Frame) -> TransportResult<bool> {
        match frame.opcode {
            Opcode::Binary => {
                // RFC 6455 §5.4: a new data frame while a fragmented message
                // is open is a protocol error (gorilla fails the same way).
                // Rejecting it also bounds the accumulator: only continuations
                // may extend it after the opening FIN=0, and those are capped.
                if self.read_state == ReadState::Fragmented {
                    return Err(TransportError::InvalidInput(
                        "new binary frame during a fragmented message".into(),
                    ));
                }
                if frame.fin {
                    // Fast path: unfragmented message straight to plain.
                    // The payload is already a `Bytes` view into `rx_raw`'s
                    // allocation — queue it without a copy.
                    self.rx_plain.push_back(frame.payload);
                } else {
                    // Opening fragment; the payload is decode-capped per
                    // frame and continuations keep the total under the cap.
                    self.read_state = ReadState::Fragmented;
                    self.rx_fragment.extend_from_slice(&frame.payload);
                }
                Ok(true)
            }
            Opcode::Continuation => {
                if self.read_state != ReadState::Fragmented {
                    return Err(TransportError::InvalidInput(
                        "continuation frame without a started message".into(),
                    ));
                }
                if self.rx_fragment.len() + frame.payload.len() > MAX_FRAME_PAYLOAD {
                    return Err(TransportError::InvalidInput(
                        "fragmented message exceeds cap".into(),
                    ));
                }
                self.rx_fragment.extend_from_slice(&frame.payload);
                if frame.fin {
                    let complete = self.rx_fragment.split().freeze();
                    self.rx_plain.push_back(complete);
                    self.read_state = ReadState::Open;
                }
                Ok(true)
            }
            Opcode::Ping => {
                self.queue_pong(&frame.payload);
                Ok(true)
            }
            Opcode::Pong => Ok(true),
            Opcode::Close => {
                // Reply then EOF (xray connection close semantics).
                self.queue_close();
                self.read_state = ReadState::ReplyingClose;
                Ok(false)
            }
        }
    }

    /// Parse as many frames as the raw buffer holds.
    fn drain_frames(&mut self) -> TransportResult<()> {
        while matches!(self.read_state, ReadState::Open | ReadState::Fragmented) {
            let frame = match parse_frame_masked(&mut self.rx_raw, self.role)? {
                Some(frame) => frame,
                None => break,
            };
            if !self.dispatch_frame(frame)? {
                break;
            }
        }
        Ok(())
    }
}

/// Try to decode one frame from the front of `buffer`. `Ok(None)` when more
/// bytes are needed. Rejects unmasked client frames / masked server frames
/// (gorilla parity) and oversized payloads (bounded parsing). The mask key
/// sits between the header and the payload, so it is captured before the
/// payload split.
fn parse_frame_masked(buffer: &mut BytesMut, role: Role) -> TransportResult<Option<Frame>> {
    if buffer.len() < 2 {
        return Ok(None);
    }
    let b0 = buffer[0];
    let b1 = buffer[1];
    let fin = b0 & 0x80 != 0;
    let rsv = b0 & 0x70;
    if rsv != 0 {
        return Err(TransportError::InvalidInput(format!(
            "unexpected RSV bits 0x{rsv:02x}"
        )));
    }
    let opcode = Opcode::from_u8(b0 & 0x0F)?;
    let masked = b1 & 0x80 != 0;
    let len7 = (b1 & 0x7F) as usize;

    let want_masked = role == Role::Server;
    if masked != want_masked {
        return Err(TransportError::InvalidInput(format!(
            "frame masking violation: expected masked={want_masked}, got masked={masked}"
        )));
    }
    if opcode.is_control() {
        if !fin {
            return Err(TransportError::InvalidInput(
                "fragmented control frame".into(),
            ));
        }
        if len7 > 125 {
            return Err(TransportError::InvalidInput(
                "control frame payload exceeds 125 bytes".into(),
            ));
        }
    }

    let ext_len = if len7 == 126 {
        2
    } else if len7 == 127 {
        8
    } else {
        0
    };
    let mask_len = if masked { 4 } else { 0 };
    let header_len = 2 + ext_len + mask_len;
    if buffer.len() < header_len {
        return Ok(None);
    }
    let payload_len = match len7 {
        126 => u16::from_be_bytes([buffer[2], buffer[3]]) as usize,
        127 => {
            let raw = u64::from_be_bytes([
                buffer[2], buffer[3], buffer[4], buffer[5], buffer[6], buffer[7], buffer[8],
                buffer[9],
            ]);
            if raw > MAX_FRAME_PAYLOAD as u64 {
                return Err(TransportError::InvalidInput(format!(
                    "frame payload {raw} exceeds cap"
                )));
            }
            raw as usize
        }
        _ => len7,
    };
    if payload_len > MAX_FRAME_PAYLOAD {
        return Err(TransportError::InvalidInput(format!(
            "frame payload {payload_len} exceeds cap"
        )));
    }
    if buffer.len() < header_len + payload_len {
        return Ok(None);
    }

    let mask = if masked {
        let offset = 2 + ext_len;
        [
            buffer[offset],
            buffer[offset + 1],
            buffer[offset + 2],
            buffer[offset + 3],
        ]
    } else {
        [0u8; 4]
    };

    buffer.advance(header_len);
    let mut payload = buffer.split_to(payload_len);
    if masked {
        mask_apply(&mut payload, &mask);
    }
    Ok(Some(Frame {
        opcode,
        fin,
        payload: payload.freeze(),
    }))
}

impl<S: AsyncRead + AsyncWrite + Unpin> WebSocketStream<S> {
    /// Client-side handshake over an established connection: send the
    /// upgrade request, read and validate the 101 response. Returns the
    /// stream plus any leftover response bytes the server pipelined after
    /// the head.
    pub async fn connect(
        mut inner: S,
        config: &WebSocketConfig,
        host: &str,
        early_data: Option<&[u8]>,
    ) -> TransportResult<(Self, Bytes)> {
        let mut key = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut key);
        let request = build_client_request(config, host, &key, early_data)?;
        inner.write_all(request.as_bytes()).await?;

        let (mut raw, head_len) = read_head_stream(
            &mut inner,
            MAX_HANDSHAKE_HEAD,
            "connection closed during websocket handshake",
            "handshake response exceeds cap",
        )
        .await
        .map_err(crate::error::handshake_head_error)?;
        let head = parse_complete_head(&raw[..head_len])?;
        validate_server_response(&head, &key)?;
        raw.advance(head_len);
        // Bytes the server pipelined after the 101 head go straight into the
        // frame parser; a copy is returned for the caller's accounting.
        let leftover = raw.freeze();
        let mut stream = Self::new(inner, Role::Client, None);
        stream.rx_raw.extend_from_slice(&leftover);
        Ok((stream, leftover))
    }

    /// Server-side handshake over an accepted connection: read the upgrade
    /// request, validate against the configured path/host, write the 101.
    /// Returns the stream plus early data and pipelined leftover bytes.
    pub async fn accept(
        mut inner: S,
        config: &WebSocketConfig,
        expected_host: Option<&str>,
    ) -> TransportResult<(Self, Bytes, Bytes)> {
        let (mut raw, head_len) = read_head_stream(
            &mut inner,
            MAX_HANDSHAKE_HEAD,
            "connection closed before websocket request head completed",
            "handshake request exceeds cap",
        )
        .await
        .map_err(crate::error::handshake_head_error)?;
        let head = parse_complete_head(&raw[..head_len])?;
        let early =
            match validate_client_request(&head, &config.normalized_path_owned(), expected_host) {
                Ok(early) => early,
                Err(e) => {
                    // xray's gorilla hub answers a failed validation with a bare
                    // `WriteHeader(404)`, then closes.
                    let _ = inner
                        .write_all(
                            b"HTTP/1.1 404 Not Found\r\n\
                                           Connection: close\r\n\
                                           Content-Length: 0\r\n\
                                           \r\n",
                        )
                        .await;
                    return Err(e);
                }
            };

        // 101 response with the accept key; echo Sec-WebSocket-Protocol when
        // early data was accepted (xray hub behavior).
        let key = head
            .get("sec-websocket-key")
            .unwrap_or_default()
            .to_string();
        let mut response = String::with_capacity(160);
        response.push_str("HTTP/1.1 101 Switching Protocols\r\n");
        response.push_str("Upgrade: websocket\r\n");
        response.push_str("Connection: Upgrade\r\n");
        response.push_str("Sec-WebSocket-Accept: ");
        response.push_str(&accept_key(&key));
        response.push_str("\r\n");
        if early.is_some()
            && let Some(value) = head.get("sec-websocket-protocol")
        {
            response.push_str("Sec-WebSocket-Protocol: ");
            response.push_str(value);
            response.push_str("\r\n");
        }
        response.push_str("\r\n");
        inner.write_all(response.as_bytes()).await?;

        raw.advance(head_len);
        let leftover = raw.freeze();
        // Early data lives inside the stream (xray `extraReader` feeds the
        // app reader ahead of frame payloads); pipelined bytes after the
        // request head are fed into the frame parser. Copies of both are
        // returned for the caller's logging/size accounting.
        let mut stream = Self::new(inner, Role::Server, early.clone());
        stream.rx_raw.extend_from_slice(&leftover);
        Ok((stream, early.unwrap_or_default(), leftover))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WebSocketStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.idle_reader = None;
        loop {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            // 1. Early data first (server side of an `ed` handshake).
            if let Some(early) = this.rx_early.as_mut() {
                let n = early.len().min(buf.remaining());
                buf.put_slice(&early[..n]);
                early.advance(n);
                if early.is_empty() {
                    this.rx_early = None;
                }
                return Poll::Ready(Ok(()));
            }
            // 2. Already-decoded payloads, oldest frame first. Keep filling
            // the caller's buffer across queued frames — the staging
            // `BytesMut` this replaces also returned as much as fit in one
            // call, and a read that returns less than it could would just
            // move syscalls into the relay loop. Empty front entries are
            // dropped (an empty binary frame queues nothing to deliver).
            while buf.remaining() > 0 {
                while this.rx_plain.front().is_some_and(Bytes::is_empty) {
                    this.rx_plain.pop_front();
                }
                let Some(chunk) = this.rx_plain.front_mut() else {
                    break;
                };
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                chunk.advance(n);
                if chunk.is_empty() {
                    this.rx_plain.pop_front();
                }
            }
            if !buf.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            if this.read_state == ReadState::Closed {
                return Poll::Ready(Ok(()));
            }
            // 3. Decode more frames from buffered raw bytes.
            match this.drain_frames() {
                Ok(()) => {}
                Err(e) => {
                    // Fatal protocol error: surface as an io error and stop.
                    this.read_state = ReadState::Closed;
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        e.to_string(),
                    )));
                }
            }
            // Flush queued control frames (pong/close) before blocking on
            // the socket: gorilla answers pings inside the read pump, and a
            // pong that waits for the next write would stall keepalive.
            let output = if this.needs_flush || !this.tx_control.is_empty() {
                this.poll_output(true, cx, flush_output)
            } else {
                Poll::Ready(Ok(()))
            };
            match output {
                Poll::Ready(result) => result?,
                Poll::Pending if !this.tx_control.is_empty() && this.rx_plain.is_empty() => {
                    return Poll::Pending;
                }
                Poll::Pending
                    if this.read_state == ReadState::ReplyingClose && this.rx_plain.is_empty() =>
                {
                    return Poll::Pending;
                }
                Poll::Pending => {}
            }
            if !this.rx_plain.is_empty() {
                continue;
            }
            if this.read_state == ReadState::ReplyingClose {
                this.read_state = ReadState::Closed;
                return Poll::Ready(Ok(()));
            }
            // 4. Need more raw bytes; keep headroom (see mux read_task for
            // the reserve-before-read discipline).
            this.rx_raw.reserve(16 * 1024);
            // Standard BytesMut ⇄ ReadBuf idiom (same as tokio's read_buf):
            // read into the spare capacity, then advance by the filled count.
            // SAFETY: `as_uninit_slice_mut` borrows `rx_raw`'s spare capacity
            // exclusively for the duration of the poll_read call;
            // `advance_mut` only marks bytes ReadBuf initialized as usable.
            let spare = this.rx_raw.chunk_mut();
            // SAFETY: the slice is unaliased (owned by `this.rx_raw`).
            let spare = unsafe { spare.as_uninit_slice_mut() };
            let mut rb = tokio::io::ReadBuf::uninit(spare);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => {
                    this.idle_reader = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(result) => result?,
            }
            let n = rb.filled().len();
            if n == 0 {
                // Peer closed mid-stream: EOF (a close frame may still be in
                // the buffer; the next loop reports it or the read ends).
                this.read_state = ReadState::Closed;
                continue;
            }
            // SAFETY: `n` bytes were initialized by poll_read above.
            unsafe {
                this.rx_raw.advance_mut(n);
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> WebSocketStream<S> {
    fn poll_data(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let this = self;
        // Data frames are accepted only in `Open`: a frame sent after the
        // queued close frame would violate RFC 6455 §5.5.1. The closing
        // sequence itself is not blocked here — the queued close frame goes
        // out via `poll_flush` / `poll_shutdown` / the read path.
        match this.write_state {
            WriteState::Open => {}
            WriteState::Closing => {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "websocket write side closing",
                )));
            }
            WriteState::Closed => {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "websocket write side closed",
                )));
            }
        }

        // Everything queued before this frame — control frames and any
        // still-draining scratch frame — goes out first.
        ready!(flush_pending(this, cx))?;

        // Server fast path: the frame is unmasked, so header and payload
        // can go to the inner writer as two slices without copying the
        // payload. Only taken when the writer really supports vectored
        // writes (the default `poll_write_vectored` drops trailing slices).
        if this.role == Role::Server && this.inner.is_write_vectored() {
            let mut header = [0u8; 10];
            let header_len = unmasked_header(buf.len(), &mut header);
            let total = header_len + buf.len();
            match Pin::new(&mut this.inner).poll_write_vectored(
                cx,
                &[IoSlice::new(&header[..header_len]), IoSlice::new(buf)],
            ) {
                Poll::Ready(Ok(n)) if n == total => return Poll::Ready(Ok(buf.len())),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => {
                    if n < header_len {
                        this.tx_scratch.extend_from_slice(&header[n..header_len]);
                    }
                    this.tx_scratch
                        .extend_from_slice(&buf[n.saturating_sub(header_len)..]);
                    return Poll::Ready(Ok(buf.len()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        // Client path (and vectored fallback): encode into the reused
        // scratch — the mask must be applied to a copy anyway, and the
        // allocation survives across frames.
        encode_frame(&mut this.tx_scratch, this.role, Opcode::Binary, buf);
        let first = Pin::new(&mut this.inner).poll_write(cx, &this.tx_scratch);
        match first {
            Poll::Ready(Ok(n)) if n > 0 => {
                this.tx_flushed = n;
                if n == this.tx_scratch.len() {
                    this.tx_scratch.clear();
                    this.tx_flushed = 0;
                }
            }
            other => {
                this.tx_scratch.clear();
                return other.map(|r| r.and_then(|_| Err(std::io::ErrorKind::WriteZero.into())));
            }
        }
        Poll::Ready(Ok(buf.len()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WebSocketStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let result = this.poll_output(false, cx, |s, cx| s.poll_data(cx, buf));
        if matches!(result, Poll::Ready(Ok(_))) {
            this.needs_flush = true;
            if let Some(reader) = this.idle_reader.take() {
                reader.wake();
            }
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.poll_output(false, cx, flush_output)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // Close frame first (xray connection.Close: close + TCP close).
        // `queue_close` no-ops unless the write side is still open, so it is
        // the single entry point for the Open -> Closing transition.
        this.queue_close();
        this.poll_output(false, cx, |s, cx| {
            ready!(flush_pending(s, cx))?;
            s.write_state = WriteState::Closed;
            let result = Pin::new(&mut s.inner).poll_shutdown(cx);
            if matches!(result, Poll::Ready(Ok(()))) {
                s.needs_flush = false;
            }
            result
        })
    }
}

fn flush_output<S: AsyncWrite + Unpin>(
    this: &mut WebSocketStream<S>,
    cx: &mut Context<'_>,
) -> Poll<std::io::Result<()>> {
    ready!(flush_pending(this, cx))?;
    ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
    this.needs_flush = false;
    Poll::Ready(Ok(()))
}

/// Finish the accepted data frame before writing queued control replies.
fn flush_pending<S: AsyncWrite + Unpin>(
    this: &mut WebSocketStream<S>,
    cx: &mut Context<'_>,
) -> Poll<std::io::Result<()>> {
    while this.tx_flushed < this.tx_scratch.len() {
        let n =
            ready!(Pin::new(&mut this.inner).poll_write(cx, &this.tx_scratch[this.tx_flushed..]))?;
        if n == 0 {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "websocket frame write made no progress",
            )));
        }
        this.tx_flushed += n;
    }
    // Frame fully out: recycle the scratch (clear keeps the capacity).
    this.tx_scratch.clear();
    this.tx_flushed = 0;
    while let Some(pending) = this.tx_control.front_mut() {
        let n = ready!(Pin::new(&mut this.inner).poll_write(cx, pending))?;
        if n == 0 {
            return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
        }
        pending.advance(n);
        this.needs_flush = true;
        if pending.is_empty() {
            this.tx_control.pop_front();
        }
    }
    Poll::Ready(Ok(()))
}

#[cfg(test)]
mod audit_five {
    use super::*;
    use tokio::io::{AsyncReadExt, duplex};

    #[tokio::test]
    async fn bare_stream_eof_is_independent_of_buffered_data_writes() {
        let (inner, mut peer) = duplex(1);
        let mut ws = WebSocketStream::new(inner, Role::Server, None);
        ws.write_all(b"outbound").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..2 {
            let mut byte = [0];
            let mut buf = ReadBuf::new(&mut byte);
            assert!(matches!(
                Pin::new(&mut ws).poll_read(&mut cx, &mut buf),
                Poll::Ready(Ok(()))
            ));
            assert!(buf.filled().is_empty());
        }
    }

    #[derive(Default)]
    struct WakeCount(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for WakeCount {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn audit_five_split_waiters_survive_either_poll_order() {
        use std::sync::{Arc, atomic::Ordering};
        for writer_first in [false, true] {
            let (inner, mut peer) = duplex(1);
            let mut ws = WebSocketStream::new(inner, Role::Server, None);
            ws.write_all(b"a").await.unwrap();
            let reader = Arc::<WakeCount>::default();
            let writer = Arc::<WakeCount>::default();
            let rw = reader.clone().into();
            let ww = writer.clone().into();
            for poll_writer in [writer_first, !writer_first] {
                if poll_writer {
                    assert!(
                        Pin::new(&mut ws)
                            .poll_flush(&mut Context::from_waker(&ww))
                            .is_pending()
                    );
                } else {
                    assert!(
                        Pin::new(&mut ws)
                            .poll_read(&mut Context::from_waker(&rw), &mut ReadBuf::new(&mut [0]))
                            .is_pending()
                    );
                }
            }
            assert_eq!(reader.0.load(Ordering::Relaxed), 0);
            assert_eq!(writer.0.load(Ordering::Relaxed), 0);
            assert_eq!(peer.read_u8().await.unwrap(), 0x82);
            assert!(reader.0.load(Ordering::Relaxed) > 0);
            assert!(writer.0.load(Ordering::Relaxed) > 0);
            for expected in [1, b'a'] {
                assert!(
                    Pin::new(&mut ws)
                        .poll_read(&mut Context::from_waker(&rw), &mut ReadBuf::new(&mut [0]))
                        .is_pending()
                );
                assert_eq!(peer.read_u8().await.unwrap(), expected);
            }
        }
    }

    #[tokio::test]
    async fn audit_five_eof_waits_for_buffered_close_flush() {
        let (inner, mut peer) = duplex(6);
        let mut writer = tokio::io::BufWriter::new(inner);
        writer.write_all(b"padding").await.unwrap();
        let mut ws = WebSocketStream::new(writer, Role::Server, None);
        peer.write_all(b"\x88\x80mask").await.unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            Pin::new(&mut ws)
                .poll_read(&mut cx, &mut ReadBuf::new(&mut [0]))
                .is_pending()
        );
        let mut prefix = [0; 6];
        peer.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"paddin");
        assert_eq!(ws.read(&mut [0]).await.unwrap(), 0);
        let mut tail = [0; 5];
        peer.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"g\x88\x02\x03\xe8");
    }

    #[tokio::test]
    async fn audit_five_read_flushes_buffered_data_and_control_replies() {
        let (inner, mut peer) = duplex(64);
        let mut ws = WebSocketStream::new(tokio::io::BufWriter::new(inner), Role::Server, None);
        ws.write_all(b"d").await.unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for (incoming, expected) in [
            (&b""[..], &b"\x82\x01d"[..]),
            (&b"\x89\x80mask"[..], &b"\x8a\x00"[..]),
            (&b"\x88\x80mask"[..], &b"\x88\x02\x03\xe8"[..]),
        ] {
            peer.write_all(incoming).await.unwrap();
            let poll = Pin::new(&mut ws).poll_read(&mut cx, &mut ReadBuf::new(&mut [0]));
            if incoming.starts_with(&[0x88]) {
                assert!(matches!(poll, Poll::Ready(Ok(()))));
            } else {
                assert!(poll.is_pending());
            }
            let mut bytes = [0; 16];
            let mut rb = ReadBuf::new(&mut bytes);
            assert!(matches!(
                Pin::new(&mut peer).poll_read(&mut cx, &mut rb),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(rb.filled(), expected);
        }
    }

    #[tokio::test]
    async fn decoded_payload_is_readable_while_pong_is_backpressured() {
        let (mut inner, mut peer) = duplex(16);
        inner.write_all(&[0; 16]).await.unwrap();
        let mut ws = WebSocketStream::new(inner, Role::Client, None);
        peer.write_all(b"\x82\x01x\x89\x01p").await.unwrap();
        let mut byte = [0];
        let mut output = ReadBuf::new(&mut byte);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            Pin::new(&mut ws).poll_read(&mut cx, &mut output),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(output.filled(), b"x");
    }

    #[tokio::test]
    async fn audit_five_read_completes_masked_request_without_flush() {
        let (inner, mut peer) = duplex(1);
        let mut ws = WebSocketStream::new(inner, Role::Client, None);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            Pin::new(&mut ws).poll_write(&mut cx, b"abcd"),
            Poll::Ready(Ok(4))
        ));
        let peer_task = async {
            let mut wire = [0; 10];
            peer.read_exact(&mut wire).await.unwrap();
            assert_eq!(wire[..2], [0x82, 0x84]);
            for i in 0..4 {
                assert_eq!(wire[6 + i] ^ wire[2 + i], b"abcd"[i]);
            }
            peer.write_all(b"\x82\x01x").await.unwrap();
        };
        let (byte, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(ws.read_u8(), peer_task)
        })
        .await
        .unwrap();
        assert_eq!(byte.unwrap(), b'x');
    }

    #[tokio::test]
    async fn audit_five_read_finishes_close_reply_before_eof() {
        let (inner, mut peer) = duplex(1);
        let mut ws = WebSocketStream::new(inner, Role::Server, None);
        let peer_task = async {
            peer.write_all(b"\x88\x80mask").await.unwrap();
            let mut reply = Vec::new();
            peer.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"\x88\x02\x03\xe8");
        };
        let reader = async {
            assert_eq!(ws.read(&mut [0]).await.unwrap(), 0);
            drop(ws);
        };
        tokio::join!(reader, peer_task);
    }

    async fn check_short_write(prefix: usize, ping: bool) {
        let (mut inner, mut peer) = duplex(64);
        let mut padding = vec![0; 64 - prefix];
        inner.write_all(&padding).await.unwrap();
        let mut ws = WebSocketStream::new(inner, Role::Server, None);
        let payload = b"abcd";
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let accepted = match Pin::new(&mut ws).poll_write(&mut cx, payload) {
            Poll::Pending => 0,
            Poll::Ready(n) => n.unwrap(),
        };
        peer.read_exact(&mut padding).await.unwrap();
        if ping {
            peer.write_all(&[0x89, 0x81, 1, 2, 3, 4, b'p' ^ 1])
                .await
                .unwrap();
            let mut byte = [0];
            assert!(
                Pin::new(&mut ws)
                    .poll_read(&mut cx, &mut ReadBuf::new(&mut byte))
                    .is_pending()
            );
        }
        ws.write_all(&payload[accepted..]).await.unwrap();
        ws.flush().await.unwrap();
        drop(ws);
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        let mut expected = b"\x82\x04abcd".to_vec();
        if ping {
            expected.extend_from_slice(b"\x8a\x01p");
        }
        assert_eq!(wire, expected, "short write after {prefix} bytes");
    }

    #[tokio::test]
    async fn audit_five_close_follows_started_binary_frame() {
        let (mut inner, mut peer) = duplex(64);
        let mut padding = [0; 63];
        inner.write_all(&padding).await.unwrap();
        let mut ws = WebSocketStream::new(inner, Role::Server, None);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let result = Pin::new(&mut ws).poll_write(&mut cx, b"abcd");
        assert!(matches!(result, Poll::Pending | Poll::Ready(Ok(4))));
        peer.read_exact(&mut padding).await.unwrap();
        ws.shutdown().await.unwrap();
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        assert_eq!(wire, b"\x82\x04abcd\x88\x02\x03\xe8");
    }

    #[tokio::test]
    async fn audit_five_short_write_delivers_payload_once() {
        for prefix in 1..6 {
            check_short_write(prefix, false).await;
        }
    }

    #[tokio::test]
    async fn audit_five_pong_follows_partial_binary_frame() {
        for prefix in 1..6 {
            check_short_write(prefix, true).await;
        }
    }
}
