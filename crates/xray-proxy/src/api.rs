//! Minimal HTTP/1.1 JSON control-plane API.
//!
//! Endpoints follow the StatsService surface (see
//! `docs/design/control-plane-api.md`):
//!
//! - `GET /stats?name=<counter>&reset=<0|1>` — one counter; 404 when absent;
//! - `GET /stats/query?pattern=<regex>&reset=<0|1>` — filtered list, empty
//!   pattern returns everything;
//! - `GET /online?user=<email>` — the user's online gauge; 404 when the
//!   user has no gauge;
//! - `GET /sysstats` — process uptime and resident memory.
//! - `GET /status` — read-only runtime status snapshot with field
//!   definitions; protected by the same Bearer gate as `/stats`.
//! - `GET /readyz` — readiness gate: `200 ready` while the server is
//!   running, `503 stopping` from the first shutdown step through the drain
//!   window. Exempt from the Bearer gate: health probes carry no secret and
//!   the answer is a boolean; keep the listener local-only.
//!
//! Connections are protocol-sniffed: an HTTP/2 prior-knowledge preface
//! routes to the gRPC StatsService face (`crate::stats::grpc_stats`, see
//! `docs/design/grpc-stats-service.md`); anything else is served here.
//!
//! Authentication: when `api.token` is configured, requests on both faces
//! must carry `Authorization: Bearer <token>`; anything else gets `401`
//! with a `WWW-Authenticate: Bearer` challenge (gRPC: `Unauthenticated`),
//! and the secret is compared in constant time. Without `api.token` the
//! API stays open exactly as in the first version: bind it to a local
//! address and keep remote exposure behind a reverse proxy. Every response
//! closes the connection.

use std::sync::Arc;
use std::time::Duration;

use regex::Regex;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::debug;
use xray_transport::http_head::parse_http_head;

use crate::server::ServerState;
use crate::stats::{StatsRegistry, names};
use crate::status::RuntimeStatus;

/// Request-head budget; a longer head is malformed for this API.
const MAX_HEAD_BYTES: usize = 8 * 1024;
/// A client must send its complete request head within this window.
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// HTTP/2 prior-knowledge preface (RFC 9113 §3.4): h2c gRPC clients open
/// with exactly these 24 bytes.
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Accept loop for the API listener; ends when `cancel` fires.
///
/// `status` is the server's single lifecycle truth: `/readyz` derives its
/// answer from it instead of keeping a mirrored flag in sync.
pub(crate) async fn serve(
    listener: TcpListener,
    registry: Arc<StatsRegistry>,
    status: Arc<RuntimeStatus>,
    token: Option<String>,
    connections: TaskTracker,
    cancel: CancellationToken,
) {
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                debug!("control-plane API shutting down");
                break;
            }
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else {
                    continue;
                };
                let registry = Arc::clone(&registry);
                let status = Arc::clone(&status);
                let token = token.clone();
                let cancel = cancel.clone();
                connections.spawn(async move {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {}
                        _ = serve_connection(stream, registry, status, token) => {}
                    }
                });
            }
        }
    }
    drop(listener);
}

async fn serve_connection(
    mut stream: TcpStream,
    registry: Arc<StatsRegistry>,
    status: Arc<RuntimeStatus>,
    token: Option<String>,
) {
    // One buffer for the whole head: the h2c preface sniff fills it first,
    // and an HTTP/1.1 head continues from those bytes without re-reading.
    let mut head = bytes::BytesMut::with_capacity(512);
    if sniff_h2_preface(&mut stream, &mut head).await {
        crate::stats::grpc_stats::serve(stream, head.to_vec(), registry, token).await;
        return;
    }

    let Some((method, target, authorization)) = finish_request_head(&mut stream, &mut head).await
    else {
        return;
    };

    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target.as_str(), ""),
    };

    // `/readyz` is exempt from the Bearer gate: health probes carry no
    // secret, the answer is a boolean, and it must stay probeable while the
    // rest of the API is shutting down.
    if path == "/readyz" {
        // Readiness is the server state itself (`Running`), not a flag
        // mirrored alongside it: the two could otherwise disagree.
        let ready = status.state() == ServerState::Running;
        let response = if ready {
            plain_response(200, "ready\n")
        } else {
            plain_response(503, "stopping\n")
        };
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
        return;
    }

    if !is_authorized(token.as_deref(), authorization.as_deref()) {
        let response = unauthorized_response();
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
        return;
    }

    let response = if method == "GET" {
        if path == "/status" {
            status_response(&status).await
        } else {
            route(path, query, &registry)
        }
    } else {
        json_response(405, &serde_json::json!({"error": "method not allowed"}))
    };

    let _ = stream.write_all(&response).await;
    let _ = stream.shutdown().await;
}

/// Read the connection's first bytes up to the full h2c preface length,
/// stopping at the first mismatching byte (an HTTP/1.1 request line never
/// matches the preface's 'P'). Reads land in `buf` in bulk (`read_buf`),
/// so the buffer may end up holding bytes past the preface (an h2 client
/// batches its first frames with it) — the verdict is a prefix match, not
/// an exact-length one. Whatever was consumed stays there for
/// [`grpc_stats::serve`] (full replay) and [`finish_request_head`], which
/// re-reads nothing. Returns whether the client speaks HTTP/2 prior
/// knowledge.
async fn sniff_h2_preface(stream: &mut TcpStream, buf: &mut bytes::BytesMut) -> bool {
    while buf.len() < H2_PREFACE.len() && buf.as_ref() == &H2_PREFACE[..buf.len()] {
        let read = tokio::time::timeout(HEAD_TIMEOUT, stream.read_buf(buf)).await;
        match read {
            Ok(Ok(n)) if n > 0 => {}
            // EOF, timeout, or error: keep the partial bytes (they are an
            // HTTP/1.1 head prefix or a malformed connection; either way
            // the caller proceeds down the HTTP/1.1 path or drops it).
            _ => break,
        }
    }
    buf.len() >= H2_PREFACE.len() && &buf[..H2_PREFACE.len()] == H2_PREFACE
}

/// Continue filling `buf` until it holds one complete request head
/// ("METHOD TARGET HTTP/1.x\r\n...\r\n\r\n") bounded by [`MAX_HEAD_BYTES`]
/// and [`HEAD_TIMEOUT`]. The h2c sniff's bytes are already in `buf` and
/// are part of the head. Returns `(method, target, authorization)` with
/// the `Authorization` header value when present (header names match
/// case-insensitively); `None` on any failure — malformed heads are
/// dropped like any other failure rather than served best-effort.
async fn finish_request_head(
    stream: &mut TcpStream,
    buf: &mut bytes::BytesMut,
) -> Option<(String, String, Option<String>)> {
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() >= MAX_HEAD_BYTES {
            return None;
        }
        let read = tokio::time::timeout(HEAD_TIMEOUT, stream.read_buf(buf))
            .await
            .ok()?
            .ok()?;
        if read == 0 {
            return None;
        }
    }
    let parsed = match parse_http_head(buf, MAX_HEAD_BYTES) {
        Ok(Some(parsed)) => parsed,
        _ => return None,
    };
    Some((
        parsed.method().to_string(),
        parsed.target().to_string(),
        parsed.get("authorization").map(str::to_string),
    ))
}

/// Bearer gate. `None` token keeps the API open (first-version behavior);
/// otherwise the request must present `Authorization: Bearer <token>`. The
/// scheme match is case-insensitive (RFC 9110 §11.1 treats auth-scheme as
/// case-insensitive); the secret comparison is constant time so request
/// timing does not probe the token.
pub(crate) fn is_authorized(token: Option<&str>, authorization: Option<&str>) -> bool {
    let Some(expected) = token else {
        return true;
    };
    let Some(header) = authorization else {
        return false;
    };
    let mut parts = header.splitn(2, ' ');
    match (parts.next(), parts.next()) {
        (Some(scheme), Some(value)) if scheme.eq_ignore_ascii_case("bearer") => {
            secrets_match(expected, value.trim())
        }
        _ => false,
    }
}

/// Constant-time secret equality. The length check leaks the length, which
/// is the accepted tradeoff for bearer tokens (comparing differing lengths
/// in constant time requires padding machinery out of scope here).
fn secrets_match(expected: &str, presented: &str) -> bool {
    let (a, b) = (expected.as_bytes(), presented.as_bytes());
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// 401 shape for a Bearer-protected resource (RFC 6750 §3 challenge).
fn unauthorized_response() -> Vec<u8> {
    let body = serde_json::json!({"error": "unauthorized"}).to_string();
    format!(
        "HTTP/1.1 401 Unauthorized\r\n\
         WWW-Authenticate: Bearer\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    )
    .into_bytes()
}

/// Plain-text response for the non-JSON health endpoint (`/readyz`).
fn plain_response(status: u16, body: &str) -> Vec<u8> {
    let reason = if status == 200 {
        "OK"
    } else {
        "Service Unavailable"
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    )
    .into_bytes()
}

async fn status_response(status: &RuntimeStatus) -> Vec<u8> {
    status.refresh_config_state().await;
    let snapshot = status.snapshot().await;
    match serde_json::to_value(&snapshot) {
        Ok(body) => json_response(200, &body),
        Err(error) => json_response(
            500,
            &serde_json::json!({"error": format!("failed to encode status: {error}")}),
        ),
    }
}

fn route(path: &str, query: &str, registry: &StatsRegistry) -> Vec<u8> {
    let params = parse_query(query);
    match path {
        "/stats" => {
            let Some(name) = param(&params, "name").filter(|n| !n.is_empty()) else {
                return json_response(400, &serde_json::json!({"error": "missing name parameter"}));
            };
            let value = if flag(&params, "reset") {
                registry.get_and_reset(name)
            } else {
                registry.get(name)
            };
            match value {
                Some(value) => json_response(
                    200,
                    &serde_json::json!({"stat": {"name": name, "value": value}}),
                ),
                None => json_response(
                    404,
                    &serde_json::json!({"error": format!("stat {name:?} not found")}),
                ),
            }
        }
        "/stats/query" => {
            let pattern = match param(&params, "pattern") {
                None | Some("") => None,
                Some(raw) => match Regex::new(raw) {
                    Ok(re) => Some(re),
                    Err(e) => {
                        return json_response(
                            400,
                            &serde_json::json!({"error": format!("invalid pattern: {e}")}),
                        );
                    }
                },
            };
            let reset = flag(&params, "reset");
            let stats = registry.query(pattern.as_ref(), reset);
            let items: Vec<_> = stats
                .iter()
                .map(|(name, value)| serde_json::json!({"name": name, "value": value}))
                .collect();
            json_response(200, &serde_json::json!({ "stats": items }))
        }
        "/online" => {
            let Some(user) = param(&params, "user").filter(|u| !u.is_empty()) else {
                return json_response(400, &serde_json::json!({"error": "missing user parameter"}));
            };
            let name = names::user_online(user);
            match registry.get(&name) {
                Some(value) => json_response(
                    200,
                    &serde_json::json!({"stat": {"name": name, "value": value}}),
                ),
                None => json_response(
                    404,
                    &serde_json::json!({"error": format!("no online gauge for {user:?}")}),
                ),
            }
        }
        "/sysstats" => json_response(
            200,
            &serde_json::json!({
                "uptime": registry.uptime_secs(),
                "mem_alloc_bytes": resident_memory_bytes(),
            }),
        ),
        _ => json_response(404, &serde_json::json!({"error": "not found"})),
    }
}

/// Decode `key=value` pairs; keys and values are percent-decoded and `+`
/// is treated as a space in values.
fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((key, value)) => (percent_decode(key), percent_decode(value)),
            None => (percent_decode(part), String::new()),
        })
        .collect()
}

/// Value of the first `key` occurrence in parsed query params.
fn param<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}
/// Boolean query flag: any value other than "0"/"" counts as true
/// (`reset=1` is the canonical form).
fn flag(params: &[(String, String)], key: &str) -> bool {
    params
        .iter()
        .any(|(k, v)| k == key && !v.is_empty() && v != "0")
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                let value = hex.and_then(|hex| u8::from_str_radix(hex, 16).ok());
                match value {
                    Some(value) => {
                        out.push(value);
                        i += 3;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Resident memory of this process in bytes: current RSS from
/// `/proc/self/status` on Linux, getrusage peak RSS on other unix targets
/// (Darwin reports `ru_maxrss` in bytes), 0 where neither exists (Windows
/// today — the field keeps its shape so the control-plane contract stays
/// platform-stable). GetSysStats' minimal memory figure.
#[cfg(unix)]
pub(crate) fn resident_memory_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
            return 0;
        };
        for line in status.lines() {
            let Some(value) = line.strip_prefix("VmRSS:") else {
                continue;
            };
            let mut fields = value.split_whitespace();
            let Some(kb) = fields.next() else {
                continue;
            };
            if fields.next() == Some("kB") {
                return kb.parse::<u64>().unwrap_or(0) * 1024;
            }
        }
        0
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
        // SAFETY: `usage` is only read after getrusage reports success.
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
            return 0;
        }
        // SAFETY: initialized by the successful getrusage call above.
        let usage = unsafe { usage.assume_init() };
        usage.ru_maxrss as u64
    }
}

/// Windows: the working-set figure from `GetProcessMemoryInfo`, matching the
/// resident-memory meaning of the unix variants (private bytes would report
/// swapped-out demand instead of what is resident).
#[cfg(windows)]
pub(crate) fn resident_memory_bytes() -> u64 {
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..PROCESS_MEMORY_COUNTERS::default()
    };
    // SAFETY: `counters.cb` is initialized to the struct size and the handle
    // is the current pseudo-handle, which GetProcessMemoryInfo accepts.
    let ok = unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut counters,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
    };
    if ok == 0 {
        return 0;
    }
    counters.WorkingSetSize as u64
}

/// Non-unix, non-windows: no portable resident-memory source today; see the
/// unix variant.
#[cfg(not(any(unix, windows)))]
pub(crate) fn resident_memory_bytes() -> u64 {
    0
}

fn json_response(status: u16, body: &serde_json::Value) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let body = body.to_string();
    format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    )
    .into_bytes()
}
