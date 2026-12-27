//! HTTP/1.1 head parsing — the workspace's single authority for the wire
//! format shared by the proxy HTTP inbound, the control-plane API server,
//! and the WebSocket/HTTPUpgrade handshakes.
//!
//! One head is a request or status line plus header fields, terminated by
//! the empty line `\r\n\r\n`. This module owns the framing primitive
//! ([`find_head_end`]), the grammar ([`parse_http_head`]), and the typed
//! head ([`HttpHead`]). Consumers supply their own byte budget per call, so
//! each surface's limit (admin API, proxy inbound, handshake cap) stays
//! visible at its call site; read-loop policy (timeouts, chunk sizes,
//! error types) also stays local to each consumer.

use std::fmt;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Cap on one WebSocket/HTTPUpgrade handshake head, mirroring the xray hub
/// (`MaxHeaderBytes: 8192`) with slack for custom headers.
pub const MAX_HANDSHAKE_HEAD: usize = 16 * 1024;

/// Normalized request path (xray `GetNormalizedPath`): empty becomes `/`,
/// and a missing leading slash is added.
pub(crate) fn normalize_path_owned(path: &str) -> String {
    if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

/// Offset of the head-terminating `\r\n\r\n` in `buffer` (the terminator's
/// first byte), or `None` while the head is incomplete.
pub fn find_head_end(buffer: &[u8]) -> Option<usize> {
    find_head_end_from(buffer, 0)
}

/// Offset of the head-terminating `\r\n\r\n` at or after `from`, or `None`.
///
/// A reader that appends to one buffer can resume at `previous_len - 3`
/// instead of rescanning the whole head: a terminator starting earlier would
/// already have been found, and one starting later than that overlaps the
/// newly appended bytes.
#[inline]
pub fn find_head_end_from(buffer: &[u8], from: usize) -> Option<usize> {
    let tail = buffer.get(from..)?;
    if tail.len() <= 4 {
        return (tail == b"\r\n\r\n").then_some(from);
    }
    static END: std::sync::LazyLock<memchr::memmem::Finder<'static>> =
        std::sync::LazyLock::new(|| memchr::memmem::Finder::new(b"\r\n\r\n"));
    END.find(tail).map(|offset| from + offset)
}

/// Accumulate bytes from `r` until a complete HTTP head (through its
/// terminating `\r\n\r\n`) is buffered. The returned buffer holds the head
/// at its front, followed by any bytes read past it (pipeline leftovers);
/// the returned length separates the two.
///
/// Errors with `UnexpectedEof` carrying `closed_msg` when the peer closes
/// before the head completes, and `InvalidData` carrying `over_msg` once
/// the buffer exceeds `max_bytes` without a terminator — including a read
/// that overshoots the budget and completes the head in the same step, like
/// `parse_http_head` accepting a complete head past the budget. Parsing is
/// left to the caller ([`parse_http_head`]) so each surface keeps its own
/// error mapping. One `read_buf` await per iteration — cancel-safe, and no
/// timeouts are involved.
pub(crate) async fn read_head_stream<R: AsyncRead + Unpin>(
    r: &mut R,
    max_bytes: usize,
    closed_msg: &'static str,
    over_msg: &'static str,
) -> std::io::Result<(BytesMut, usize)> {
    let mut raw = BytesMut::with_capacity(1024);
    let mut scanned = 0usize;
    loop {
        raw.reserve(1024);
        let n = r.read_buf(&mut raw).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                closed_msg,
            ));
        }
        if let Some(end) = find_head_end_from(&raw, scanned.saturating_sub(3)) {
            return Ok((raw, end + 4));
        }
        scanned = raw.len();
        if raw.len() > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                over_msg,
            ));
        }
    }
}

/// A parsed HTTP/1.1 head: request/status line plus header fields.
///
/// Header names keep their original casing — the proxy forwards heads
/// verbatim upstream — while every lookup is case-insensitive.
#[derive(Debug, Default)]
pub struct HttpHead {
    /// Request method (server side); empty for a status line.
    method: String,
    /// Request target (server side).
    target: String,
    /// Status code (client side), 0 when the head is a request.
    status_code: u16,
    /// Header pairs in arrival order, original name casing.
    headers: Vec<(String, String)>,
    /// Bytes the head occupies, including the terminating empty line.
    head_len: usize,
}

impl HttpHead {
    /// Request method; empty when the head is a status line.
    pub fn method(&self) -> &str {
        &self.method
    }

    /// Request target (origin/authority/absolute form as received).
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Status code; 0 when the head is a request.
    pub(crate) fn status_code(&self) -> u16 {
        self.status_code
    }

    /// Header pairs in arrival order with original name casing.
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// Bytes the head occupies, including the terminating empty line.
    pub fn head_len(&self) -> usize {
        self.head_len
    }

    /// First value for a header name (case-insensitive lookup).
    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Token-list membership (RFC 7230), e.g. `Connection: keep-alive, Upgrade`.
    pub(crate) fn contains_token(&self, name: &str, token: &str) -> bool {
        self.get(name)
            .map(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
            .unwrap_or(false)
    }
}

/// Head parse failure: over budget, not UTF-8, or a grammar violation.
#[derive(Debug)]
pub enum HeadError {
    /// The head grew past the caller's budget while still incomplete.
    TooLarge(usize),
    /// The head bytes are not valid UTF-8.
    NotUtf8(std::str::Utf8Error),
    /// Grammar violation; `part` names the offending line kind and `line`
    /// quotes the line as received.
    Malformed {
        /// Which line kind violated the grammar ("request line"/"header line").
        part: &'static str,
        /// The offending line as received.
        line: String,
    },
}

impl fmt::Display for HeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(limit) => write!(f, "head exceeds {limit} bytes"),
            Self::NotUtf8(e) => write!(f, "head is not valid UTF-8: {e}"),
            Self::Malformed { part, line } => write!(f, "malformed {part}: {line:?}"),
        }
    }
}

impl std::error::Error for HeadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotUtf8(e) => Some(e),
            _ => None,
        }
    }
}

/// Parse a complete HTTP head out of `buffer` (bytes up to and including
/// the blank line). Returns `Ok(None)` while the head is incomplete;
/// [`HeadError::TooLarge`] once `buffer` exceeds `max_bytes` without a
/// terminator, and [`HeadError::Malformed`] for grammar violations.
pub fn parse_http_head(buffer: &[u8], max_bytes: usize) -> Result<Option<HttpHead>, HeadError> {
    parse_http_head_from(buffer, max_bytes, 0)
}

/// Parse a head in an append-only buffer, resuming the terminator search
/// at `from` as in [`find_head_end_from`]. No terminator may start before
/// `from`: use zero initially, then the previous length minus three
/// (saturating) only after an incomplete result.
pub fn parse_http_head_from(
    buffer: &[u8],
    max_bytes: usize,
    from: usize,
) -> Result<Option<HttpHead>, HeadError> {
    let Some(end) = find_head_end_from(buffer, from) else {
        if buffer.len() > max_bytes {
            return Err(HeadError::TooLarge(max_bytes));
        }
        return Ok(None);
    };
    parse_complete_head(&buffer[..end + 4]).map(Some)
}

pub(crate) fn parse_complete_head(buffer: &[u8]) -> Result<HttpHead, HeadError> {
    let text = std::str::from_utf8(buffer).map_err(HeadError::NotUtf8)?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();

    let mut head = HttpHead {
        head_len: buffer.len(),
        ..HttpHead::default()
    };
    if let Some(code) = status_line_code(request_line) {
        head.status_code = code;
    } else {
        let mut parts = request_line.splitn(3, ' ');
        let method = parts.next().unwrap_or_default();
        let target = parts.next().unwrap_or_default();
        let version = parts.next().unwrap_or_default();
        if method.is_empty() || target.is_empty() || !version.starts_with("HTTP/") {
            return Err(HeadError::Malformed {
                part: "request line",
                line: request_line.to_string(),
            });
        }
        head.method = method.to_string();
        head.target = target.to_string();
    }
    for line in lines {
        if line.is_empty() {
            continue;
        }
        // obs-fold (RFC 9112 §5.2): a continuation line is a framing
        // ambiguity — reject it instead of silently merging.
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HeadError::Malformed {
                part: "header line",
                line: line.to_string(),
            });
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(HeadError::Malformed {
                part: "header line",
                line: line.to_string(),
            });
        };
        let name = name.trim();
        if name.is_empty() || !name.bytes().all(is_field_name_byte) {
            return Err(HeadError::Malformed {
                part: "header line",
                line: line.to_string(),
            });
        }
        let value = value.trim();
        // Bare LF/CR or control characters inside a value would re-enter
        // every hand-built response head verbatim (CORS echoes, WebSocket
        // accept) — response-header injection from a pre-auth client.
        // RFC 9112 field-text (VCHAR / obs-text / SP / HTAB) only.
        if !value.bytes().all(is_field_value_byte) {
            return Err(HeadError::Malformed {
                part: "header line",
                line: line.to_string(),
            });
        }
        head.headers.push((name.to_string(), value.to_string()));
    }
    Ok(head)
}

/// `field-name` is a token: visible ASCII only (RFC 9110 §5.6.2).
fn is_field_name_byte(b: u8) -> bool {
    (0x21..=0x7e).contains(&b)
}

/// `field-value` field-text: VCHAR / obs-text / SP / HTAB (RFC 9112 §5).
fn is_field_value_byte(b: u8) -> bool {
    matches!(b, b'\t' | b' ' | 0x21..=0x7e | 0x80..=0xff)
}

/// If `line` is an HTTP/1.x status line, return its status code.
fn status_line_code(line: &str) -> Option<u16> {
    let rest = line.strip_prefix("HTTP/")?;
    // "1.1 101 Switching Protocols" → version, code, reason.
    let mut parts = rest.splitn(3, ' ');
    let _version = parts.next()?;
    parts.next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn resumed_scan_matches_first_literal_terminator(
            bytes in prop::collection::vec(prop_oneof![Just(b'\r'), Just(b'\n'), any::<u8>()], 0..128),
        ) {
            for from in 0..=bytes.len() + 1 {
                let expected = bytes.windows(4).enumerate().skip(from)
                    .find(|(_, window)| *window == b"\r\n\r\n")
                    .map(|(pos, _)| pos);
                prop_assert_eq!(find_head_end_from(&bytes, from), expected);
            }
        }
    }
}
