//! The padded Vision envelope codec: framing writer, decoding reader and
//! their duplex join. Wire semantics in the parent module's docs.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tracing::info;
use xray_tls::sniff::{APPLICATION_DATA_RECORD_START, complete_record_len};

use super::{
    COMMAND_PADDING_CONTINUE, COMMAND_PADDING_DIRECT, COMMAND_PADDING_END, DEFAULT_TEST_SEED,
    DirectHook, FIRST_FRAME_OVERHEAD, FRAME_HEADER_LEN, HIGH_WATERMARK, MAX_FRAME_CONTENT,
    UUID_LEN, VisionShared, filter::FilterVerdict, generate_padding_len,
};

/// Phase of the padded writer side. Mirrors [`ReadState`] on the reader side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteState {
    /// Padding phase: writes are framed and padded, but no frame has
    /// been emitted yet, so the next frame must carry the UUID prefix.
    PaddingFirst,
    /// Padding phase with framing under way: the UUID prefix has already
    /// been emitted, so frames no longer carry it.
    PaddingEstablished,
    /// The terminal `Direct` frame has been emitted but has not left `out`
    /// yet; the direct hook fires once it does.
    DirectPending,
    /// The terminal `Direct` frame is on the wire; raw passthrough, hook
    /// already fired.
    Direct,
    /// Padding ended with `End`; raw passthrough, no hook.
    Plain,
}

impl WriteState {
    /// Whether the writer is still in the padding phase.
    fn is_padding(self) -> bool {
        matches!(self, Self::PaddingFirst | Self::PaddingEstablished)
    }

    /// Consume the pending UUID prefix, returning whether the frame being
    /// built must carry it.
    fn take_pending_uuid(&mut self) -> bool {
        if matches!(self, Self::PaddingFirst) {
            *self = Self::PaddingEstablished;
            true
        } else {
            false
        }
    }
}

/// The command that closes the padding envelope, as a type rather than a wire
/// byte.
///
/// [`WriteState`] is chosen from this value, so only the two legal terminals
/// can drive a transition; an arbitrary byte can no longer be interpreted as
/// "not Direct, therefore Plain" by accident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminalCommand {
    /// Padding ends; the stream stays on the encrypted record layer.
    End,
    /// Padding ends and both peers switch to raw copy.
    Direct,
}

impl TerminalCommand {
    /// The wire byte of the terminal frame.
    fn wire(self) -> u8 {
        match self {
            Self::End => COMMAND_PADDING_END,
            Self::Direct => COMMAND_PADDING_DIRECT,
        }
    }

    /// The writer state entered once the terminal frame is queued.
    fn next_state(self) -> WriteState {
        match self {
            Self::End => WriteState::Plain,
            Self::Direct => WriteState::DirectPending,
        }
    }
}

/// Padded writer side of the Vision flow.
pub(crate) struct VisionWriter<W> {
    io: W,
    shared: Arc<VisionShared>,
    hook: Option<DirectHook>,
    seed: [u32; 4],
    /// Phase of the padding envelope.
    state: WriteState,
    /// Raw bytes awaiting framing decisions.
    pending: BytesMut,
    /// Prefix already framed by flush, retained only for record detection.
    framed: usize,
    /// Encoded frames waiting for the inner writer.
    out: BytesMut,
    /// Post-`Direct`-frame bytes, held back until the raw-copy switch has
    /// fired so they reach the inner writer unencrypted (see
    /// [`Self::fire_hook_if_due`]).
    raw_pending: BytesMut,
}

impl<W> VisionWriter<W> {
    /// Wrap a writer for the padding phase.
    pub fn new(io: W, shared: Arc<VisionShared>, hook: Option<DirectHook>) -> Self {
        Self::with_seed(io, shared, hook, DEFAULT_TEST_SEED)
    }

    /// Wrap a writer with an explicit padding seed.
    pub fn with_seed(
        io: W,
        shared: Arc<VisionShared>,
        hook: Option<DirectHook>,
        seed: [u32; 4],
    ) -> Self {
        Self {
            io,
            shared,
            hook,
            seed,
            state: WriteState::PaddingFirst,
            pending: BytesMut::new(),
            framed: 0,
            out: BytesMut::new(),
            raw_pending: BytesMut::new(),
        }
    }

    /// Emit one padding frame with empty content (the padding-only `[nil]`
    /// frame).
    ///
    /// Used by the client right after the VLESS request header to hide the
    /// header's length signature when no early data is pending.
    pub async fn write_padding_only_frame(&mut self) -> io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if !self.state.is_padding() {
            return Ok(());
        }
        let mut frame = BytesMut::new();
        let uuid_pending = self.state.take_pending_uuid();
        append_frame(
            &mut frame,
            &self.shared,
            uuid_pending,
            COMMAND_PADDING_CONTINUE,
            &[],
            true,
            &self.seed,
        );
        self.io.write_all(&frame).await
    }

    /// Apply framing decisions to `pending`, moving encoded frames to `out`.
    fn try_frame(&mut self) {
        while self.state.is_padding() && !self.pending.is_empty() {
            let (verdict, filter_exhausted) = {
                let filter = self.shared.filter.lock();
                (filter.verdict(), filter.remaining_packets_to_filter() <= 1)
            };
            let is_tls = verdict.is_tls();
            let early_finish = matches!(
                verdict,
                FilterVerdict::NotTls | FilterVerdict::HandshakeSeen
            ) && filter_exhausted
                || matches!(
                    verdict,
                    FilterVerdict::FrozenNotTls | FilterVerdict::FrozenHandshakeSeen
                );

            // Terminal frame: the first complete inner-TLS application-data
            // record while the stream is TLS.
            if is_tls && self.pending.starts_with(&APPLICATION_DATA_RECORD_START) {
                match complete_record_len(&self.pending) {
                    Some(record_len) => {
                        let command = if verdict.enable_xtls() {
                            TerminalCommand::Direct
                        } else {
                            TerminalCommand::End
                        };
                        let take = (record_len - self.framed).min(MAX_FRAME_CONTENT);
                        self.discard_framed();
                        let content = self.pending.split_to(take);
                        self.emit_frame(command.wire(), &content, true);
                        self.finish_padding(command);
                        self.forward_pending_raw();
                        continue;
                    }
                    None => {
                        if early_finish {
                            self.emit_terminal_rest(TerminalCommand::End);
                            continue;
                        }
                        break;
                    }
                }
            }

            if early_finish {
                self.emit_terminal_rest(TerminalCommand::End);
                continue;
            }

            if is_tls && APPLICATION_DATA_RECORD_START.starts_with(&self.pending) {
                break;
            }

            self.discard_framed();
            let long_padding = is_tls;
            let take = self.pending.len().min(MAX_FRAME_CONTENT);
            let content = self.pending.split_to(take);
            self.emit_frame(COMMAND_PADDING_CONTINUE, &content, long_padding);
        }
    }

    fn discard_framed(&mut self) {
        if self.framed != 0 {
            let _ = self.pending.split_to(std::mem::take(&mut self.framed));
        }
    }

    fn emit_unframed(&mut self, last_command: u8, long_padding: bool) {
        let end = self.pending.len();
        while self.framed < end {
            let next = end.min(self.framed + MAX_FRAME_CONTENT);
            let command = if next == end {
                last_command
            } else {
                COMMAND_PADDING_CONTINUE
            };
            append_frame(
                &mut self.out,
                &self.shared,
                self.state.take_pending_uuid(),
                command,
                &self.pending[self.framed..next],
                long_padding,
                &self.seed,
            );
            self.framed = next;
        }
    }

    fn emit_terminal_rest(&mut self, command: TerminalCommand) {
        self.discard_framed();
        let long_padding = self.shared.filter.lock().verdict().is_tls();
        let take = self.pending.len().min(MAX_FRAME_CONTENT);
        let content = self.pending.split_to(take);
        self.emit_frame(command.wire(), &content, long_padding);
        self.finish_padding(command);
        self.forward_pending_raw();
    }

    /// Bytes still buffered past the terminal frame are post-padding raw
    /// payload: the peer leaves its framing reader on the terminal command,
    /// so they must continue unframed. Dropping them here would strand a
    /// partial read's tail (everything beyond one frame) forever.
    ///
    /// For a `Direct` terminal the tail is held in [`Self::raw_pending`]
    /// instead of `out`: the wire's encrypted region must end exactly at the
    /// Direct frame (the transport-level raw copy on both peers assumes
    /// that), so the tail may only reach the inner writer after the
    /// raw-copy switch has fired — see [`Self::fire_hook_if_due`].
    fn forward_pending_raw(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        debug_assert!(
            !self.state.is_padding(),
            "the padding tail may only be released after a terminal frame"
        );
        if self.state == WriteState::DirectPending {
            self.raw_pending.extend_from_slice(&self.pending.split());
        } else {
            // Plain (End command): padding ended but the stream stays
            // encrypted; the tail rides `out` like any framed byte range.
            // `Direct` also lands here: the hook already fired, so its tail
            // must reach the inner writer raw.
            self.out.extend_from_slice(&self.pending.split());
        }
    }

    fn emit_frame(&mut self, command: u8, content: &[u8], long_padding: bool) {
        let uuid_pending = self.state.take_pending_uuid();
        append_frame(
            &mut self.out,
            &self.shared,
            uuid_pending,
            command,
            content,
            long_padding,
            &self.seed,
        );
    }

    fn finish_padding(&mut self, command: TerminalCommand) {
        debug_assert!(
            self.state.is_padding(),
            "the padding phase can only finish once"
        );
        self.state = command.next_state();
    }

    /// Fire the Direct hook once the terminal frame has fully left `out` and
    /// entered the inner writer's encryption queue, then release the held
    /// raw tail. Firing earlier would switch the transport to raw copy while
    /// the (encrypted) Direct frame is still buffered here and leave the
    /// wire unencrypted-framed mid-frame; the tail must wait for the same
    /// reason in reverse: past the frame it is payload, and the encrypted
    /// region has to end at the frame boundary (the writer stops
    /// encrypting immediately after the terminal Direct frame, and the
    /// peer's transport-level raw copy hands its own read-ahead through as
    /// unencrypted bytes on that assumption).
    fn fire_hook_if_due(&mut self) {
        if self.state == WriteState::DirectPending && self.out.is_empty() {
            info!("[VISION] direct copy engaged (write side)");
            if let Some(hook) = self.hook.clone() {
                hook();
            }
            if !self.raw_pending.is_empty() {
                self.out.extend_from_slice(&self.raw_pending.split());
            }
            self.state = WriteState::Direct;
        }
    }
}

impl<W: AsyncWrite + Unpin> VisionWriter<W> {
    fn drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.out.is_empty() {
            match Pin::new(&mut self.io).poll_write(cx, &self.out) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    let _ = self.out.split_to(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

fn append_frame(
    out: &mut BytesMut,
    shared: &VisionShared,
    uuid_prefix: bool,
    command: u8,
    content: &[u8],
    long_padding: bool,
    seed: &[u32; 4],
) {
    let padding_len = generate_padding_len(content.len(), long_padding, seed);
    if uuid_prefix {
        out.put_slice(shared.user_uuid());
    }
    out.reserve(FRAME_HEADER_LEN + content.len() + padding_len);
    out.put_u8(command);
    out.put_u16(content.len() as u16);
    out.put_u16(padding_len as u16);
    out.put_slice(content);
    // Padding is zero-filled.
    out.resize(out.len() + padding_len, 0);
}

impl<W: AsyncWrite + Unpin> AsyncWrite for VisionWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // A previous write may have drained its frames since; switch before
        // any further bytes are handed to the inner writer.
        this.fire_hook_if_due();

        // Raw passthrough fast path: once the hook has fired and both queues
        // are empty (the steady state of the post-Direct bulk transfer),
        // `buf` can go to the inner writer without the staging copy through
        // `out`. A partial acceptance surfaces as `Ok(n < buf.len())` per
        // the `AsyncWrite` contract — the caller retries with the remainder;
        // `Pending` here has consumed nothing. With either queue non-empty
        // the buffered path below preserves the FIFO order instead.
        if this.state == WriteState::Direct && this.out.is_empty() && this.raw_pending.is_empty() {
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }

        if this.state.is_padding() {
            // Apply backpressure before consuming, so a retry never
            // double-feeds the filter or re-frames the chunk. `pending` is
            // bounded by one TLS record, so a `Pending` return always
            // coincides with a non-empty `out` whose inner writer has
            // registered our waker.
            if this.out.len() + this.pending.len() > HIGH_WATERMARK {
                try_ready!(this.drain_out(cx));
                if this.out.len() + this.pending.len() > HIGH_WATERMARK && !this.out.is_empty() {
                    return Poll::Pending;
                }
            }
            this.shared.filter.lock().filter_tls(buf);
            this.pending.extend_from_slice(buf);
            this.try_frame();
        } else {
            // Same backpressure discipline as the padding path: drain
            // before consuming, so returning `Pending` never doubles the
            // chunk on the caller's retry. The held raw tail counts toward
            // the watermark; it is released by the fire below once `out`
            // empties.
            if this.out.len() + this.raw_pending.len() > HIGH_WATERMARK {
                try_ready!(this.drain_out(cx));
                if this.out.len() + this.raw_pending.len() > HIGH_WATERMARK && !this.out.is_empty()
                {
                    return Poll::Pending;
                }
            }
            if this.state == WriteState::DirectPending {
                // The transport is still encrypting the terminal frame; this
                // chunk belongs to the post-frame payload and must reach the
                // wire unencrypted, so hold it for the fire below.
                this.raw_pending.extend_from_slice(buf);
            } else {
                this.out.extend_from_slice(buf);
            }
        }

        // `buf` is consumed; from here on the data lives in the internal
        // queue. Drain what the inner writer accepts now, but never return
        // `Pending` — a retry would double-feed it. Anything left is
        // drained by the next write, `poll_flush` or `poll_shutdown`, and
        // write errors surface through the watermark guard or the flush.
        let _ = this.drain_out(cx);
        this.fire_hook_if_due();
        let _ = this.drain_out(cx);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.state.is_padding() {
            this.emit_unframed(COMMAND_PADDING_CONTINUE, true);
        }
        this.fire_hook_if_due();
        try_ready!(this.drain_out(cx));
        this.fire_hook_if_due();
        try_ready!(this.drain_out(cx));
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.state.is_padding() && !this.pending.is_empty() {
            let long_padding = this.shared.filter.lock().verdict().is_tls();
            if this.framed == this.pending.len() {
                this.emit_frame(COMMAND_PADDING_END, &[], false);
            } else {
                this.emit_unframed(COMMAND_PADDING_END, long_padding);
            }
            this.discard_framed();
            this.finish_padding(TerminalCommand::End);
        }
        this.fire_hook_if_due();
        try_ready!(this.drain_out(cx));
        this.fire_hook_if_due();
        try_ready!(this.drain_out(cx));
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// Unpadded reader side of the Vision flow.
pub(crate) struct VisionReader<R> {
    io: R,
    shared: Arc<VisionShared>,
    hook: Option<DirectHook>,
    state: ReadState,
    inbuf: BytesMut,
    out: BytesMut,
}

enum ReadState {
    /// Collect the first bytes and match the UUID prefix.
    Probe,
    /// Reading the 5-byte frame header.
    FrameHeader,
    /// Inside a frame's content/padding.
    FramePayload {
        command: u8,
        content_remaining: usize,
        padding_remaining: usize,
    },
    /// Padding ended (`End` or `Direct`): raw passthrough.
    Plain,
}

impl<R> VisionReader<R> {
    /// Wrap a reader for the padding phase.
    pub fn new(io: R, shared: Arc<VisionShared>, hook: Option<DirectHook>) -> Self {
        Self::with_prefix(io, Bytes::new(), shared, hook)
    }

    /// Wrap a reader that first decodes `prefix` (bytes already consumed
    /// from the wire before this reader was installed, e.g. Vision frames
    /// coalesced behind the VLESS request header), then continues from
    /// `io`.
    ///
    /// The prefix holds Vision frames, not plain payload, so it goes
    /// through the same decoder; delivering it raw would leak framing
    /// bytes into the content stream.
    pub fn with_prefix(
        io: R,
        prefix: Bytes,
        shared: Arc<VisionShared>,
        hook: Option<DirectHook>,
    ) -> Self {
        let mut reader = Self {
            io,
            shared,
            hook,
            state: ReadState::Probe,
            inbuf: BytesMut::new(),
            out: BytesMut::new(),
        };
        reader.inbuf.extend_from_slice(&prefix);
        reader.decode();
        reader
    }

    fn decode(&mut self) {
        loop {
            match self.state {
                ReadState::Plain => {
                    if !self.inbuf.is_empty() {
                        self.out.extend_from_slice(&self.inbuf.split());
                    }
                    return;
                }
                ReadState::Probe => {
                    if self.inbuf.len() < FIRST_FRAME_OVERHEAD {
                        return;
                    }
                    if self.inbuf[..UUID_LEN] == *self.shared.user_uuid() {
                        let _ = self.inbuf.split_to(UUID_LEN);
                        self.state = ReadState::FrameHeader;
                    } else {
                        // Not Vision-framed: pass through defensively.
                        self.state = ReadState::Plain;
                    }
                }
                ReadState::FrameHeader => {
                    if self.inbuf.len() < FRAME_HEADER_LEN {
                        return;
                    }
                    let command = self.inbuf[0];
                    let content = u16::from_be_bytes([self.inbuf[1], self.inbuf[2]]) as usize;
                    let padding = u16::from_be_bytes([self.inbuf[3], self.inbuf[4]]) as usize;
                    let _ = self.inbuf.split_to(FRAME_HEADER_LEN);
                    self.state = ReadState::FramePayload {
                        command,
                        content_remaining: content,
                        padding_remaining: padding,
                    };
                }
                ReadState::FramePayload {
                    command,
                    mut content_remaining,
                    mut padding_remaining,
                } => {
                    let content_take = content_remaining.min(self.inbuf.len());
                    if content_take > 0 {
                        self.out
                            .extend_from_slice(&self.inbuf.split_to(content_take));
                    }
                    content_remaining -= content_take;
                    if content_remaining == 0 {
                        let padding_skip = padding_remaining.min(self.inbuf.len());
                        let _ = self.inbuf.split_to(padding_skip);
                        padding_remaining -= padding_skip;
                    }

                    if content_remaining > 0 || padding_remaining > 0 {
                        self.state = ReadState::FramePayload {
                            command,
                            content_remaining,
                            padding_remaining,
                        };
                        return;
                    }
                    match command {
                        COMMAND_PADDING_CONTINUE => self.state = ReadState::FrameHeader,
                        COMMAND_PADDING_END => self.state = ReadState::Plain,
                        COMMAND_PADDING_DIRECT => {
                            info!("[VISION] peer switched to direct copy (read side)");
                            if let Some(hook) = self.hook.clone() {
                                hook();
                            }
                            self.state = ReadState::Plain;
                        }
                        _ => {
                            // Unknown command: exit the padding reader (a
                            // fail-closed response to unexpected state).
                            self.state = ReadState::Plain;
                        }
                    }
                }
            }
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for VisionReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.out.is_empty() {
                let n = this.out.len().min(buf.remaining());
                let chunk = this.out.split_to(n);
                buf.put_slice(&chunk);
                this.shared.filter.lock().filter_read(&chunk);
                return Poll::Ready(Ok(()));
            }
            if matches!(this.state, ReadState::Plain) {
                return Pin::new(&mut this.io).poll_read(cx, buf);
            }

            this.inbuf.reserve(8192);
            let mut read_buf = ReadBuf::uninit(this.inbuf.spare_capacity_mut());
            match Pin::new(&mut this.io).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
            let filled = read_buf.filled().len();
            if filled == 0 {
                // EOF during padding: surface whatever decoded so far, then
                // EOF on the next call.
                this.state = ReadState::Plain;
                continue;
            }
            // SAFETY: `read_buf` was created from `inbuf`'s spare capacity
            // and `filled` bytes were initialized into it by the inner read.
            unsafe {
                this.inbuf.advance_mut(filled);
            }
            this.decode();
        }
    }
}

/// Full-duplex join of one connection's [`VisionReader`] and
/// [`VisionWriter`], so the pair can be used where a single duplex stream
/// is expected (e.g. the transport relay, which splits it again).
pub(crate) struct VisionStream<R, W> {
    reader: VisionReader<R>,
    writer: VisionWriter<W>,
}

impl<R, W> VisionStream<R, W> {
    /// Join a reader and writer over one connection's halves.
    pub fn new(reader: VisionReader<R>, writer: VisionWriter<W>) -> Self {
        Self { reader, writer }
    }
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for VisionStream<R, W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, buf)
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for VisionStream<R, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

/// White-box tests for `VisionWriter` internals that sibling-module tests
/// cannot reach (private fields).
#[cfg(test)]
mod double_feed_tests {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::AsyncWrite;

    const TEST_UUID: [u8; 16] = [7u8; 16];

    /// An inner writer that accepts at most 1024 bytes per poll and Pends
    /// on the next call, forcing `VisionWriter::poll_write` to decide
    /// between buffering internally (correct) and returning `Pending`
    /// after already consuming the chunk (would double-feed on retry).
    struct TrickleWriter {
        accepted: Vec<u8>,
        pend_next: bool,
        zero_once: bool,
    }

    impl TrickleWriter {
        fn new() -> Self {
            Self {
                accepted: Vec::new(),
                pend_next: false,
                zero_once: false,
            }
        }
    }

    impl AsyncWrite for TrickleWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if std::mem::take(&mut self.zero_once) {
                return Poll::Ready(Ok(0));
            }
            if self.pend_next {
                self.pend_next = false;
                return Poll::Pending;
            }
            let n = buf.len().min(1024);
            self.accepted.extend_from_slice(&buf[..n]);
            self.pend_next = true;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn flush_stops_on_zero_write() {
        let mut inner = TrickleWriter::new();
        inner.zero_once = true;
        let mut writer = VisionWriter::new(inner, VisionShared::new(TEST_UUID), None);
        writer.pending.extend_from_slice(&[0x17]);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            matches!(Pin::new(&mut writer).poll_flush(&mut cx), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::WriteZero)
        );
    }

    /// A consumed chunk must never be re-fed: `poll_write` returns `Ok`
    /// once the bytes are buffered, even while the inner writer is still
    /// draining, and the inner stream sees each byte exactly once.
    #[test]
    fn test_writer_poll_write_never_double_feeds() {
        use std::task::{Context, Waker};

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let inner = TrickleWriter::new();
        let shared = VisionShared::new(TEST_UUID);
        let mut writer = VisionWriter::new(inner, shared, None);
        writer.state = WriteState::Plain; // raw pass-through mode

        let buf = [0xA5u8; 8192];
        let polled = Pin::new(&mut writer).poll_write(&mut cx, &buf);
        match polled {
            Poll::Ready(Ok(n)) => assert_eq!(n, buf.len()),
            Poll::Ready(Err(e)) => panic!("poll_write errored: {e}"),
            Poll::Pending => panic!("poll_write returned Pending after consuming the chunk"),
        }

        // Flush everything and verify no byte was written twice. The
        // trickle writer Pends between accepts, so keep polling; draining
        // never re-feeds, so immediate retries are safe.
        let mut flushed = false;
        for _ in 0..100 {
            if matches!(
                Pin::new(&mut writer).poll_flush(&mut cx),
                Poll::Ready(Ok(()))
            ) {
                flushed = true;
                break;
            }
        }
        assert!(flushed, "flush did not complete");
        let accepted = writer.io.accepted.clone();
        assert_eq!(accepted.len(), buf.len());
        assert!(accepted.iter().all(|&b| b == 0xA5));
    }
}

/// Contract tests for the terminal transition (`Padding` → `DirectPending` →
/// `Direct`, or `Padding` → `Plain`). The wire-order invariant itself is
/// pinned by `test_writer_holds_direct_tail_until_switch` in the sibling test
/// module; these tests pin that decision.
#[cfg(test)]
mod direction_tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const TEST_UUID: [u8; 16] = [0x2Au8; 16];

    /// Inner writer that keeps every accepted byte range in order.
    struct RecVec(Arc<Mutex<Vec<u8>>>);

    impl AsyncWrite for RecVec {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn tls_record(content_type: u8, version: [u8; 2], payload: &[u8]) -> Vec<u8> {
        let mut out = vec![content_type, version[0], version[1]];
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn handshake(msg_type: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len() as u32;
        let mut out = vec![msg_type, (len >> 16) as u8, (len >> 8) as u8, len as u8];
        out.extend_from_slice(body);
        out
    }

    fn client_hello_record() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0xA5u8; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&[0x00, 0x00]);
        tls_record(0x16, [0x03, 0x01], &handshake(0x01, &body))
    }

    fn server_hello_record(cipher: u16) -> Vec<u8> {
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        extensions.extend_from_slice(&[0x00, 0x33, 0x00, 0x24]);
        extensions.extend_from_slice(&[0x00, 0x1d, 0x00, 0x20]);
        extensions.extend_from_slice(&[0x11u8; 32]);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x5Au8; 32]);
        body.push(0x20);
        body.extend_from_slice(&[0x42u8; 32]);
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0x00);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        tls_record(0x16, [0x03, 0x03], &handshake(0x02, &body))
    }

    fn appdata_record(payload: &[u8]) -> Vec<u8> {
        tls_record(0x17, [0x03, 0x03], payload)
    }

    fn counting_hook(fired: &Arc<AtomicUsize>) -> DirectHook {
        let fired = fired.clone();
        Arc::new(move || {
            fired.fetch_add(1, Ordering::Relaxed);
        })
    }

    #[tokio::test]
    async fn flush_delivers_fragments_once_and_direct_preserves_raw_tail() {
        use tokio::io::AsyncReadExt;

        let record = appdata_record(&vec![42; MAX_FRAME_CONTENT + 10]);
        for split in [1, 2, 3, 4, 5, 8, MAX_FRAME_CONTENT + 1] {
            let shared = VisionShared::new(TEST_UUID);
            shared
                .filter
                .lock()
                .filter_tls(&server_hello_record(0x1301));
            let fired = Arc::new(AtomicUsize::new(0));
            let mut writer = VisionWriter::new(Vec::new(), shared, Some(counting_hook(&fired)));
            writer.write_all(&record[..split]).await.unwrap();
            writer.flush().await.unwrap();
            writer.flush().await.unwrap();
            assert_eq!(fired.load(Ordering::Relaxed), 0);
            let mut decoded = Vec::new();
            VisionReader::new(writer.io.as_slice(), VisionShared::new(TEST_UUID), None)
                .read_to_end(&mut decoded)
                .await
                .unwrap();
            assert_eq!(decoded.len(), split);
            assert_eq!(decoded, record[..split]);

            writer.write_all(&record[split..]).await.unwrap();
            writer.flush().await.unwrap();
            assert_eq!(fired.load(Ordering::Relaxed), 1);
            let raw_start = record.len().min(split + MAX_FRAME_CONTENT);
            let framed_len = writer.io.len() - (record.len() - raw_start);
            assert_eq!(
                frame_commands(&writer.io[..framed_len]).last(),
                Some(&COMMAND_PADDING_DIRECT)
            );
            assert_eq!(writer.io[framed_len..], record[raw_start..]);
            decoded.clear();
            VisionReader::new(writer.io.as_slice(), VisionShared::new(TEST_UUID), None)
                .read_to_end(&mut decoded)
                .await
                .unwrap();
            assert_eq!(decoded, record);
        }
    }

    #[tokio::test]
    async fn shutdown_after_repeated_flush_never_replays_tls_fragments() {
        use tokio::io::AsyncReadExt;

        for bytes in [
            &b"x"[..],
            b"xy",
            b"\x17",
            b"\x17\x03",
            b"\x17\x03\x03\x00\x05abc",
        ] {
            let shared = VisionShared::new(TEST_UUID);
            shared.filter.lock().filter_tls(&client_hello_record());
            let mut writer = VisionWriter::new(Vec::new(), shared, None);
            writer.write_all(bytes).await.unwrap();
            writer.flush().await.unwrap();
            assert!(!writer.io.is_empty());
            writer.flush().await.unwrap();
            writer.shutdown().await.unwrap();
            if bytes[0] == 0x17 {
                assert_eq!(
                    frame_commands(&writer.io).last(),
                    Some(&COMMAND_PADDING_END)
                );
            }
            let mut decoded = Vec::new();
            VisionReader::new(writer.io.as_slice(), VisionShared::new(TEST_UUID), None)
                .read_to_end(&mut decoded)
                .await
                .unwrap();
            assert_eq!(decoded, bytes);
        }
    }

    #[tokio::test]
    async fn opposite_direction_never_contributes_to_server_hello() {
        use tokio::io::AsyncReadExt;

        let hello = server_hello_record(0x1301);
        for split in [1, 2, 3, 4, 5, 70] {
            let shared = VisionShared::new(TEST_UUID);
            let mut peer = VisionWriter::new(Vec::new(), VisionShared::new(TEST_UUID), None);
            peer.write_all(&hello).await.unwrap();
            peer.flush().await.unwrap();
            let mut reader = VisionReader::new(peer.io.as_slice(), shared.clone(), None);
            let mut writer = VisionWriter::new(Vec::new(), shared.clone(), None);
            let mut buf = vec![0; hello.len()];
            reader.read_exact(&mut buf[..split]).await.unwrap();
            writer.write_all(&hello[split..]).await.unwrap();
            assert!(!shared.filter.lock().enable_xtls());
            reader.read_exact(&mut buf[split..]).await.unwrap();
            assert!(shared.filter.lock().enable_xtls());
        }
    }

    #[test]
    fn audit_five_direct_hook_waits_for_last_frame_byte_before_raw_tail() {
        let shared = VisionShared::new(TEST_UUID);
        shared.filter.lock().filter_tls(&client_hello_record());
        shared
            .filter
            .lock()
            .filter_tls(&server_hello_record(0x1301));
        let (inner, mut peer) = tokio::io::duplex(1);
        let fired = Arc::new(AtomicUsize::new(0));
        let mut writer = VisionWriter::new(inner, shared, Some(counting_hook(&fired)));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let record = appdata_record(b"first-record");
        let input = [record.as_slice(), b"tail-A"].concat();
        for buf in [input.as_slice(), b"tail-B"] {
            assert!(matches!(
                Pin::new(&mut writer).poll_write(&mut cx, buf),
                Poll::Ready(Ok(n)) if n == buf.len()
            ));
            assert_eq!(fired.load(Ordering::Relaxed), 0);
        }

        let mut wire = Vec::new();
        let mut switched_at = None;
        assert!(Pin::new(&mut writer).poll_flush(&mut cx).is_pending());
        assert_eq!(fired.load(Ordering::Relaxed), 0);
        loop {
            let flushed = Pin::new(&mut writer).poll_flush(&mut cx);
            let mut byte = [0];
            let mut read = ReadBuf::new(&mut byte);
            assert!(matches!(
                Pin::new(&mut peer).poll_read(&mut cx, &mut read),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(read.filled().len(), 1);
            wire.push(byte[0]);
            if fired.load(Ordering::Relaxed) != 0 {
                switched_at.get_or_insert(wire.len());
            }
            if let Poll::Ready(result) = flushed {
                result.unwrap();
                break;
            }
            assert!(wire.len() < FIRST_FRAME_OVERHEAD + input.len() + u16::MAX as usize + 6);
        }

        assert_eq!(&wire[..UUID_LEN], &TEST_UUID);
        let header = &wire[UUID_LEN..FIRST_FRAME_OVERHEAD];
        assert_eq!(header[0], COMMAND_PADDING_DIRECT);
        assert_eq!(
            u16::from_be_bytes([header[1], header[2]]) as usize,
            record.len()
        );
        let content_end = FIRST_FRAME_OVERHEAD + record.len();
        let frame_end = content_end + u16::from_be_bytes([header[3], header[4]]) as usize;
        assert_eq!(switched_at, Some(frame_end));
        assert_eq!(fired.load(Ordering::Relaxed), 1);
        assert_eq!(&wire[FIRST_FRAME_OVERHEAD..content_end], record.as_slice());
        assert_eq!(&wire[frame_end..], b"tail-Atail-B");
    }

    /// Once the Direct frame is queued and the hook fires, the writer stays
    /// `Direct`: later data is raw passthrough and the hook never fires
    /// again. This is the one-way half of the direction switch on the codec
    /// side.
    #[tokio::test]
    async fn writer_direct_state_is_terminal() {
        let fired = Arc::new(AtomicUsize::new(0));
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = VisionShared::new(TEST_UUID);
        let mut writer = VisionWriter::new(
            RecVec(written.clone()),
            shared.clone(),
            Some(counting_hook(&fired)),
        );

        writer.write_all(&client_hello_record()).await.unwrap();
        assert_eq!(writer.state, WriteState::PaddingEstablished);
        writer
            .write_all(&server_hello_record(0x1301))
            .await
            .unwrap();
        assert_eq!(writer.state, WriteState::PaddingEstablished);
        assert!(shared.filter.lock().enable_xtls());

        writer
            .write_all(&appdata_record(b"first-record"))
            .await
            .unwrap();
        writer.flush().await.unwrap();
        assert_eq!(writer.state, WriteState::Direct);
        assert_eq!(fired.load(Ordering::Relaxed), 1);

        writer.write_all(b"RAW-AFTER-DIRECT").await.unwrap();
        writer.flush().await.unwrap();
        assert_eq!(writer.state, WriteState::Direct);
        assert_eq!(fired.load(Ordering::Relaxed), 1, "hook fires exactly once");
        assert!(
            written.lock().unwrap().ends_with(b"RAW-AFTER-DIRECT"),
            "post-Direct data is raw, not framed"
        );
    }

    /// A TLS 1.2 terminal emits `End`, so the writer enters `Plain` — it
    /// never passes through `DirectPending` and never fires the hook.
    #[tokio::test]
    async fn writer_end_terminal_never_enters_direct_pending() {
        let fired = Arc::new(AtomicUsize::new(0));
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = VisionShared::new(TEST_UUID);
        let mut writer = VisionWriter::new(
            RecVec(written.clone()),
            shared.clone(),
            Some(counting_hook(&fired)),
        );

        writer.write_all(&client_hello_record()).await.unwrap();
        writer
            .write_all(&server_hello_record(0x002f))
            .await
            .unwrap();
        assert!(!shared.filter.lock().enable_xtls());

        writer.write_all(&appdata_record(b"tls12")).await.unwrap();
        writer.flush().await.unwrap();
        assert_eq!(writer.state, WriteState::Plain);
        assert_eq!(fired.load(Ordering::Relaxed), 0);
        assert!(writer.raw_pending.is_empty());

        writer.write_all(b"TAIL").await.unwrap();
        writer.flush().await.unwrap();
        assert!(written.lock().unwrap().ends_with(b"TAIL"));
    }

    /// Shutdown during padding finalizes the envelope with `End`; it is the
    /// other `Padding -> Plain` write site and must not fire the hook.
    #[tokio::test]
    async fn writer_shutdown_during_padding_ends_without_direct() {
        let fired = Arc::new(AtomicUsize::new(0));
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = VisionShared::new(TEST_UUID);
        let mut writer = VisionWriter::new(RecVec(written), shared, Some(counting_hook(&fired)));

        writer.write_all(&client_hello_record()).await.unwrap();
        // A truncated application-data record keeps the decoder waiting for
        // the rest, so `pending` is non-empty when shutdown arrives.
        writer
            .write_all(&[APPLICATION_DATA_RECORD_START[0], 0x03, 0x03, 0x00, 0x10])
            .await
            .unwrap();
        assert_eq!(writer.state, WriteState::PaddingEstablished);
        assert!(!writer.pending.is_empty());

        writer.shutdown().await.unwrap();
        assert_eq!(writer.state, WriteState::Plain);
        assert_eq!(fired.load(Ordering::Relaxed), 0);
    }

    fn uuid_occurrences(wire: &[u8]) -> usize {
        wire.windows(UUID_LEN)
            .filter(|window| *window == TEST_UUID)
            .count()
    }

    fn frame_commands(wire: &[u8]) -> Vec<u8> {
        let mut commands = Vec::new();
        let mut offset = UUID_LEN;
        while offset < wire.len() {
            commands.push(wire[offset]);
            let content = u16::from_be_bytes([wire[offset + 1], wire[offset + 2]]) as usize;
            let padding = u16::from_be_bytes([wire[offset + 3], wire[offset + 4]]) as usize;
            offset += FRAME_HEADER_LEN + content + padding;
        }
        assert_eq!(offset, wire.len());
        commands
    }

    #[tokio::test]
    async fn padding_only_frames_carry_uuid_exactly_once_in_first_frame() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = VisionShared::new(TEST_UUID);
        let mut writer = VisionWriter::new(RecVec(written.clone()), shared, None);

        writer.write_padding_only_frame().await.unwrap();
        writer.write_padding_only_frame().await.unwrap();

        let wire = written.lock().unwrap();
        assert!(wire.starts_with(&TEST_UUID));
        assert_eq!(uuid_occurrences(&wire), 1);
        assert_eq!(
            frame_commands(&wire),
            [COMMAND_PADDING_CONTINUE, COMMAND_PADDING_CONTINUE]
        );
    }

    #[tokio::test]
    async fn continued_frames_carry_uuid_exactly_once() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = VisionShared::new(TEST_UUID);
        let mut writer = VisionWriter::new(RecVec(written.clone()), shared, None);

        writer.write_all(&client_hello_record()).await.unwrap();
        writer
            .write_all(&server_hello_record(0x1301))
            .await
            .unwrap();
        writer.write_all(b"ordinary-one").await.unwrap();
        writer.write_all(b"ordinary-two").await.unwrap();
        writer.write_all(b"ordinary-three").await.unwrap();
        writer.flush().await.unwrap();

        let wire = written.lock().unwrap();
        assert!(wire.starts_with(&TEST_UUID));
        assert_eq!(uuid_occurrences(&wire), 1);
        let commands = frame_commands(&wire);
        assert_eq!(commands.len(), 5);
        assert!(commands.iter().all(|&c| c == COMMAND_PADDING_CONTINUE));
    }

    #[tokio::test]
    async fn shutdown_as_first_emitter_carries_uuid_only_in_first_frame() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let shared = VisionShared::new(TEST_UUID);
        shared.filter.lock().filter_tls(&client_hello_record());
        let mut writer = VisionWriter::new(RecVec(written.clone()), shared, None);

        let mut payload = vec![0x17, 0x03, 0x03, 0xFF, 0xFF];
        payload.resize(5 + 9000, 0x5Au8);
        writer.write_all(&payload).await.unwrap();
        assert!(written.lock().unwrap().is_empty());
        assert!(!writer.pending.is_empty());

        writer.shutdown().await.unwrap();

        let wire = written.lock().unwrap();
        assert!(wire.starts_with(&TEST_UUID));
        assert_eq!(uuid_occurrences(&wire), 1);
        let commands = frame_commands(&wire);
        assert_eq!(commands.len(), 2);
        assert_eq!(commands[0], COMMAND_PADDING_CONTINUE);
        assert_eq!(*commands.last().unwrap(), COMMAND_PADDING_END);
    }
}
