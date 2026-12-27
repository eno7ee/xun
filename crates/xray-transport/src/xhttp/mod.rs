//! XHTTP (splithttp) transport: config, normalization and shared types.
//!
//! Wire semantics are recorded in `docs/01a-protocol-details.md` §10;
//! section references in comments point there (e.g. `01a §10.2`).

pub mod client;
pub mod h1;
pub mod h2help;
pub mod padding;
pub mod pool;
pub mod queue;
pub mod server;

use rand::Rng;

/// Transport mode (01a §10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XHttpMode {
    /// Resolve by the auto rules (`""` and `"auto"`).
    #[default]
    Auto,
    /// Batched short POSTs with increasing `seq`.
    PacketUp,
    /// One streaming POST for the uplink.
    StreamUp,
    /// One full-duplex request for both directions.
    StreamOne,
}

impl XHttpMode {
    /// Parse the config string (`""`, `auto`, `packet-up`, `stream-up`,
    /// `stream-one`); anything else is a config error.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "" | "auto" => Ok(Self::Auto),
            "packet-up" => Ok(Self::PacketUp),
            "stream-up" => Ok(Self::StreamUp),
            "stream-one" => Ok(Self::StreamOne),
            other => Err(format!("unknown xhttp mode {other:?}")),
        }
    }

    /// Auto resolution (01a §10.2): with REALITY a configured download
    /// connection selects stream-up, otherwise stream-one; without REALITY
    /// packet-up.
    pub fn resolve_auto(reality: bool, has_download: bool) -> Self {
        if reality {
            if has_download {
                Self::StreamUp
            } else {
                Self::StreamOne
            }
        } else {
            Self::PacketUp
        }
    }

    /// Resolve this mode against the connection facts: an explicit mode
    /// stands, `Auto` follows [`XHttpMode::resolve_auto`].
    ///
    /// The single auto-resolution entry point: the client dialer resolves
    /// through here, so the rule lives in one place instead of being
    /// restated at every call site.
    pub fn resolve(self, reality: bool, has_download: bool) -> Self {
        match self {
            Self::Auto => Self::resolve_auto(reality, has_download),
            explicit => explicit,
        }
    }
}

/// HTTP version chosen for one connection (01a §10.2). rs only has `security =
/// none` (h1.1) or `reality` (h2, prior knowledge — REALITY never negotiates
/// ALPN), so the table collapses to these two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    /// HTTP/1.1 (`security = none`).
    H1,
    /// HTTP/2, h2c prior knowledge over REALITY.
    H2,
}

/// Decide the HTTP version for one connection (01a §10.2).
///
/// `tls_alpn` is the ALPN the TLS configuration sets, if the connection
/// speaks TLS: the *configured* list decides, so an empty list means
/// HTTP/2 and a single `http/1.1` entry means HTTP/1.1.
pub fn decide_http_version(reality: bool, tls_alpn: Option<&[String]>) -> HttpVersion {
    if reality {
        return HttpVersion::H2;
    }
    let Some(alpn) = tls_alpn else {
        return HttpVersion::H1;
    };
    if alpn.len() == 1 && alpn[0] == "http/1.1" {
        HttpVersion::H1
    } else {
        HttpVersion::H2
    }
}

/// Reject an XHTTP mode that the negotiated HTTP version cannot carry.
///
/// `stream-one` and `stream-up` need HTTP/2; `packet-up` works on both
/// versions and `auto` resolves to `packet-up` without REALITY. Shared by
/// configuration compilation and the dialer so both make the same decision.
pub fn validate_xhttp_mode(
    mode: XHttpMode,
    version: HttpVersion,
    reality: bool,
    has_download: bool,
) -> Result<(), String> {
    let resolved = mode.resolve(reality, has_download);
    if resolved == XHttpMode::PacketUp || version == HttpVersion::H2 {
        return Ok(());
    }
    let name = match resolved {
        XHttpMode::StreamOne => "stream-one",
        XHttpMode::StreamUp => "stream-up",
        XHttpMode::PacketUp => "packet-up",
        XHttpMode::Auto => "auto",
    };
    Err(format!(
        "xhttp mode \"{name}\" requires HTTP/2 (h2); plaintext connections and TLS \
         with ALPN limited to \"http/1.1\" negotiate HTTP/1.1, use mode \"auto\" \
         or \"packet-up\" instead"
    ))
}

/// Inclusive random range.
pub fn rand_between(range: (i64, i64)) -> i64 {
    if range.1 <= range.0 {
        return range.0;
    }
    rand::thread_rng().gen_range(range.0..=range.1)
}

/// XHTTP transport settings (the subset rs implements; deferred keys are
/// listed in docs/design/xhttp-transport.md).
#[derive(Debug, Clone)]
pub struct XHttpConfig {
    /// `host`: request Host/authority; empty falls back to the TLS/REALITY
    /// server name, then the dial address (01a §10.1).
    pub host: String,
    /// `path`: may carry a `?query` part.
    pub path: String,
    /// `mode`.
    pub mode: XHttpMode,
    /// `headers`: extra request headers, applied before the defaults.
    pub headers: Vec<(String, String)>,
    /// `xPaddingBytes` (inclusive range).
    pub x_padding_bytes: (i64, i64),
    /// `noGRPCHeader`.
    pub no_grpc_header: bool,
    /// `noSSEHeader`.
    pub no_sse_header: bool,
    /// `scMaxEachPostBytes` (inclusive range).
    pub sc_max_each_post_bytes: (i64, i64),
    /// `scMinPostsIntervalMs` (inclusive range).
    pub sc_min_posts_interval_ms: (i64, i64),
    /// `scMaxBufferedPosts` (upload queue bound).
    pub sc_max_buffered_posts: usize,
    /// `scStreamUpServerSecs` (inclusive range; server heartbeat).
    pub sc_stream_up_server_secs: (i64, i64),
}

impl Default for XHttpConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            path: "/".to_string(),
            mode: XHttpMode::Auto,
            headers: Vec::new(),
            x_padding_bytes: (100, 1000),
            no_grpc_header: false,
            no_sse_header: false,
            sc_max_each_post_bytes: (1_000_000, 1_000_000),
            sc_min_posts_interval_ms: (30, 30),
            sc_max_buffered_posts: 30,
            sc_stream_up_server_secs: (20, 80),
        }
    }
}

impl XHttpConfig {
    /// Normalized path: forced leading and trailing `/`, query stripped
    /// (01a §10.1).
    pub fn normalized_path(&self) -> String {
        let (path, _) = split_path_query(&self.path);
        normalize_path(path)
    }

    /// The fixed query carried by every request URL, `""` when none.
    pub fn normalized_query(&self) -> String {
        split_path_query(&self.path).1.to_string()
    }

    /// Build the full request-target path for one request: normalized path
    /// + optional session and seq segments + fixed query.
    ///
    /// Wire shape `{path}/{session}/{seq}`; the normalized path already ends
    /// with `/`.
    pub fn request_path(&self, session: &str, seq: Option<u64>) -> String {
        let mut path = self.normalized_path();
        if !session.is_empty() {
            path.push_str(session);
            if seq.is_some() {
                path.push('/');
            }
        }
        if let Some(seq) = seq {
            path.push_str(&seq.to_string());
        }
        let query = self.normalized_query();
        if query.is_empty() {
            path
        } else {
            format!("{path}?{query}")
        }
    }

    /// Normalized `xPaddingBytes`: a non-positive upper bound falls back to
    /// the default `{100, 1000}` (`GetNormalizedXPaddingBytes`).
    pub fn normalized_x_padding_bytes(&self) -> (i64, i64) {
        if self.x_padding_bytes.1 <= 0 {
            (100, 1000)
        } else {
            self.x_padding_bytes
        }
    }

    /// Normalized `scMaxEachPostBytes`: a non-positive upper bound falls
    /// back to the default `{1_000_000, 1_000_000}`.
    pub fn normalized_sc_max_each_post_bytes(&self) -> (i64, i64) {
        if self.sc_max_each_post_bytes.1 <= 0 {
            (1_000_000, 1_000_000)
        } else {
            self.sc_max_each_post_bytes
        }
    }

    /// Normalized `scMinPostsIntervalMs`: a non-positive upper bound falls
    /// back to the default `{30, 30}`. The lower bound stays: pacing sleeps
    /// only when `From > 0`, so `{0, N}` keeps the upload unthrottled.
    pub fn normalized_sc_min_posts_interval_ms(&self) -> (i64, i64) {
        if self.sc_min_posts_interval_ms.1 <= 0 {
            (30, 30)
        } else {
            self.sc_min_posts_interval_ms
        }
    }

    /// Normalized `scStreamUpServerSecs`: a non-positive upper bound falls
    /// back to the default `{20, 80}`.
    pub fn normalized_sc_stream_up_server_secs(&self) -> (i64, i64) {
        if self.sc_stream_up_server_secs.1 <= 0 {
            (20, 80)
        } else {
            self.sc_stream_up_server_secs
        }
    }
}

/// Split a raw config path into (path, query) at the first `?`
/// (`strings.SplitN(path, "?", 2)`).
pub fn split_path_query(raw: &str) -> (&str, &str) {
    match raw.split_once('?') {
        Some((path, query)) => (path, query),
        None => (raw, ""),
    }
}

/// Force leading and trailing slashes on a path part.
pub fn normalize_path(path: &str) -> String {
    let mut path = path.to_string();
    if path.is_empty() || !path.starts_with('/') {
        path.insert(0, '/');
    }
    if !path.ends_with('/') {
        path.push('/');
    }
    path
}

/// Fresh random session id: UUIDv4 lowercase string. The value is opaque
/// on the wire; only its single-path-segment form matters.
pub fn new_session_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_modes_require_h2_for_plaintext_and_http11_alpn() {
        let alpn_h1 = ["http/1.1".to_string()];
        let alpn_multi = ["h2".to_string(), "http/1.1".to_string()];
        assert_eq!(decide_http_version(false, None), HttpVersion::H1);
        assert_eq!(decide_http_version(false, Some(&alpn_h1)), HttpVersion::H1);
        assert_eq!(
            decide_http_version(false, Some(&alpn_multi)),
            HttpVersion::H2
        );
        assert_eq!(decide_http_version(false, Some(&[])), HttpVersion::H2);
        assert_eq!(decide_http_version(true, Some(&alpn_h1)), HttpVersion::H2);

        for version in [HttpVersion::H1] {
            for mode in [XHttpMode::StreamOne, XHttpMode::StreamUp] {
                let err = validate_xhttp_mode(mode, version, false, false).unwrap_err();
                assert!(err.contains("HTTP/2"), "{err}");
                assert!(err.contains("http/1.1"), "{err}");
                assert!(err.contains("plaintext"), "{err}");
                assert!(err.contains("TLS"), "{err}");
                assert!(err.contains("\"auto\""), "{err}");
                assert!(err.contains("\"packet-up\""), "{err}");
                assert!(!err.contains("security=reality"), "{err}");
                assert!(err.contains(if mode == XHttpMode::StreamOne {
                    "stream-one"
                } else {
                    "stream-up"
                }));
            }
            for mode in [XHttpMode::Auto, XHttpMode::PacketUp] {
                assert!(validate_xhttp_mode(mode, version, false, false).is_ok());
                assert!(validate_xhttp_mode(mode, version, false, true).is_ok());
            }
        }
        for mode in [
            XHttpMode::Auto,
            XHttpMode::PacketUp,
            XHttpMode::StreamUp,
            XHttpMode::StreamOne,
        ] {
            assert!(validate_xhttp_mode(mode, HttpVersion::H2, false, false).is_ok());
            assert!(validate_xhttp_mode(mode, HttpVersion::H2, true, true).is_ok());
        }
    }
}
