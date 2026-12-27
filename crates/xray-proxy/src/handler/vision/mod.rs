//! XTLS Vision flow (`xtls-rprx-vision`) framing and connection-shared
//! state; the padded codec lives in `codec`, the inner-TLS detection in
//! `filter`. The filter shares the inspection budget and verdict
//! across directions, but keeps record fragments direction-local.
//!
//! Byte-level semantics: a
//! padding-frame envelope carries the inner (end-to-end TLS) stream over the
//! proxy transport, the first packets are inspected for TLS records, and both
//! directions switch to raw copy once the inner TLS 1.3 application-data
//! phase is confirmed.
//!
//! Frame format (both directions; lengths big-endian):
//! - first frame: `[UUID 16B][command 1B][contentLen 2B][paddingLen 2B][content][padding]`
//! - later frames: `[command 1B][contentLen 2B][paddingLen 2B][content][padding]`
//! - commands: `0x00` continue, `0x01` end padding, `0x02` direct (raw copy)
//!
//! [`VisionWriter`] pads outbound data and
//! [`VisionReader`] strips the envelope; both share one
//! [`VisionShared`] per proxy connection (the machine-side pair). When a
//! direction switches to raw copy, the registered
//! [`DirectHook`] fires so the owner can bypass the outer record layer
//! (e.g. REALITY) on the underlying stream.

use std::sync::Arc;

use parking_lot::Mutex;
use rand::Rng;

/// Propagate an inner-stream poll result: errors and `Pending` early-return,
/// success yields the value.
///
/// Textually declared before the child modules so they can expand it
/// (`macro_rules!` scoping follows source order).
macro_rules! try_ready {
    ($expr:expr) => {
        match $expr {
            Poll::Ready(Ok(value)) => value,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        }
    };
}

mod codec;
mod filter;

pub(crate) use codec::{VisionReader, VisionStream, VisionWriter};
pub(crate) use filter::TlsFilterState;

/// Frame command: more padding frames follow.
pub(crate) const COMMAND_PADDING_CONTINUE: u8 = 0x00;
/// Frame command: padding ends, subsequent bytes are plain transport payload.
pub(crate) const COMMAND_PADDING_END: u8 = 0x01;
/// Frame command: padding ends and raw copy begins (bypasses the outer
/// record layer on both peers).
pub(crate) const COMMAND_PADDING_DIRECT: u8 = 0x02;

const UUID_LEN: usize = 16;
/// Frame header: command (1) + content length (2) + padding length (2).
const FRAME_HEADER_LEN: usize = 5;
/// Overhead of the first frame (UUID + header); also the probe threshold.
const FIRST_FRAME_OVERHEAD: usize = UUID_LEN + FRAME_HEADER_LEN;
/// Transport buffer bound: frames never carry more content.
const MAX_FRAME_CONTENT: usize = 8192 - 21;

/// Padding size seed (default `testseed`):
/// `[long_threshold, long_range, long_base, short_range]`.
const DEFAULT_TEST_SEED: [u32; 4] = [900, 500, 900, 256];

/// Upper bound for internally buffered (not yet handed to the inner writer)
/// frame data before `poll_write` applies backpressure.
const HIGH_WATERMARK: usize = 1024 * 1024;

/// Callback fired exactly once per direction when raw copy begins.
pub(crate) type DirectHook = Arc<dyn Fn() + Send + Sync>;

/// Per-connection state shared between one connection's
/// [`VisionReader`] and
/// [`VisionWriter`] (the machine-side pair): the connection's VLESS `user_uuid` and the
/// inner-TLS detection `filter`.
pub(crate) struct VisionShared {
    user_uuid: [u8; 16],
    filter: Mutex<TlsFilterState>,
}

impl VisionShared {
    /// Create shared state for a connection bound to a VLESS user.
    pub fn new(user_uuid: [u8; 16]) -> Arc<Self> {
        Arc::new(Self {
            user_uuid,
            filter: Mutex::new(TlsFilterState::default()),
        })
    }

    /// The UUID prefixing each direction's first Vision frame.
    pub fn user_uuid(&self) -> &[u8; 16] {
        &self.user_uuid
    }
}

/// Compute the padding length for a frame.
///
/// Long padding flattens the frame total to roughly 900–1399 bytes while the
/// stream still looks like a TLS handshake; afterwards a short random tail is
/// used. The result is capped so header + content + padding stay within a
/// transport buffer.
fn generate_padding_len(content_len: usize, long_padding: bool, seed: &[u32; 4]) -> usize {
    let mut rng = rand::thread_rng();
    let len = if long_padding && (content_len as u32) < seed[0] {
        rng.gen_range(0..seed[1].max(1)) as usize + seed[2] as usize - content_len
    } else {
        rng.gen_range(0..seed[3].max(1)) as usize
    };
    len.min(MAX_FRAME_CONTENT.saturating_sub(content_len))
}
