//! gRPC StatsService compatibility layer over h2c, served on the
//! `api.listen` port.
//!
//! Connections whose first bytes match the HTTP/2 prior-knowledge preface
//! are routed here by [`crate::api`]; everything else stays on the
//! HTTP/1.1 JSON face. Framing, trailers and error codes follow the gRPC
//! over HTTP/2 specification; message codecs come from
//! [`crate::stats::stats_proto`]. Method semantics (verification details in
//! `docs/design/grpc-stats-service.md`):
//!
//! - dual service registration: `xray.app.stats.command.StatsService` plus
//!   the `v2ray.core.app.stats.command.StatsService` alias;
//! - `GetStats`: an absent counter answers `NotFound` with `"<name> not found."`;
//! - `QueryStats`: substring match (not regex, unlike the HTTP/JSON face);
//! - `GetSysStats`: runtime figures are approximated by rs (see
//!   `dispatch`);
//! - the online methods read the per-user online IP tables
//!   ([`crate::stats::StatsRegistry`]): `GetStatsOnline` is the
//!   deduplicated IP count, `GetStatsOnlineIpList` the `ip → last_seen`
//!   map, `GetAllOnlineUsers` the full online counter names with a live
//!   IP, and `GetUsersStats` (introduced in v26.10.17)
//!   the per-user IP lists plus optional traffic counters — absent tables
//!   answer `NotFound` on the first three;
//! - `authorization` metadata carries the same Bearer token as the HTTP/1.1
//!   face; without `api.token` the port stays open.

use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use h2::RecvStream;
use h2::server::SendResponse;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use tokio::net::TcpStream as TokioTcpStream;
use tracing::debug;
use xray_transport::Prefixed;

use crate::stats::StatsRegistry;
use crate::stats::stats_proto::{
    DecodeError, GetAllOnlineUsersRequest, GetAllOnlineUsersResponse, GetStatsOnlineIpListResponse,
    GetStatsRequest, GetStatsResponse, GetUsersStatsRequest, GetUsersStatsResponse, OnlineIpEntry,
    QueryStatsRequest, QueryStatsResponse, Stat, SysStatsRequest, SysStatsResponse,
    TrafficUserStat, UserStat,
};

/// Registered service names: the primary name first, v2ray alias second.
const SERVICES: [&str; 2] = [
    "xray.app.stats.command.StatsService",
    "v2ray.core.app.stats.command.StatsService",
];

/// gRPC status codes used on this surface (subset of the standard codes).
const CODE_INVALID_ARGUMENT: u32 = 3;
const CODE_NOT_FOUND: u32 = 5;
const CODE_RESOURCE_EXHAUSTED: u32 = 8;
const CODE_INTERNAL: u32 = 13;
const CODE_UNIMPLEMENTED: u32 = 12;
const CODE_UNAUTHENTICATED: u32 = 16;

/// Request-message budget; StatsService messages are tiny, so anything
/// larger is rejected instead of buffering unbounded client input.
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Accept loop for one sniffed h2c connection; `prefix` holds the
/// already-consumed HTTP/2 preface bytes the handshake expects to re-read.
pub(crate) async fn serve(
    stream: TokioTcpStream,
    prefix: Vec<u8>,
    registry: Arc<StatsRegistry>,
    token: Option<String>,
) {
    // The sniffed preface is replayed ahead of the real stream so the h2
    // handshake reads the bytes the protocol sniffer already consumed.
    let io = Prefixed::new(prefix, stream);
    let mut connection = match h2::server::handshake(io).await {
        Ok(connection) => connection,
        Err(error) => {
            debug!("gRPC handshake failed: {error}");
            return;
        }
    };
    let mut handlers = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = connection.accept() => {
                match accepted {
                    Some(Ok((request, respond))) => {
                        let registry = Arc::clone(&registry);
                        let token = token.clone();
                        handlers.spawn(handle(request, respond, registry, token));
                    }
                    Some(Err(error)) => {
                        debug!("gRPC connection error: {error}");
                        break;
                    }
                    None => break,
                }
            }
            Some(_) = handlers.join_next(), if !handlers.is_empty() => {}
        }
    }
    handlers.abort_all();
    while handlers.join_next().await.is_some() {}
}

/// Serve one unary RPC: authenticate, drain the request body, dispatch,
/// and answer with a framed message plus `grpc-status: 0` trailers or a
/// trailers-only error response.
async fn handle(
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    registry: Arc<StatsRegistry>,
    token: Option<String>,
) {
    let authorization = request
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    if !crate::api::is_authorized(token.as_deref(), authorization) {
        let _ = fail(&mut respond, CODE_UNAUTHENTICATED, "unauthorized");
        return;
    }

    let path = request.uri().path().to_owned();
    let mut body = request.into_body();
    let mut raw = Vec::new();
    while let Some(chunk) = body.data().await {
        match chunk {
            Ok(chunk) => {
                if raw.len() + chunk.len() > MAX_MESSAGE_BYTES {
                    let _ = fail(
                        &mut respond,
                        CODE_RESOURCE_EXHAUSTED,
                        "grpc: request message too large",
                    );
                    return;
                }
                raw.extend_from_slice(&chunk);
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            Err(error) => {
                debug!("gRPC request body error: {error}");
                return;
            }
        }
    }

    match dispatch(&path, &raw, &registry) {
        Ok(message) => {
            let _ = succeed(&mut respond, message);
        }
        Err((code, message)) => {
            let _ = fail(&mut respond, code, &message);
        }
    }
}

/// Route one unary call by method path and produce the encoded response
/// message, or a `(status code, message)` gRPC error.
fn dispatch(path: &str, raw: &[u8], registry: &StatsRegistry) -> Result<Vec<u8>, (u32, String)> {
    let (message, compressed) = parse_grpc_frame(raw)?;
    if compressed {
        return Err((
            CODE_UNIMPLEMENTED,
            "grpc: Decompressor is not installed for grpc".to_string(),
        ));
    }

    let (service, method) = split_path(path)?;

    match method {
        "GetStats" => {
            let request = decode_message(GetStatsRequest::decode(message))?;
            let value = if request.reset {
                registry.get_and_reset(&request.name)
            } else {
                registry.get(&request.name)
            };
            match value {
                Some(value) => Ok(GetStatsResponse {
                    stat: Some(Stat {
                        name: request.name,
                        value,
                    }),
                }
                .encode()),
                None => Err((CODE_NOT_FOUND, format!("{} not found.", request.name))),
            }
        }
        "QueryStats" => {
            let request = decode_message(QueryStatsRequest::decode(message))?;
            // Empty pattern matches every counter.
            let pattern = (!request.pattern.is_empty()).then_some(request.pattern.as_str());
            let matched = registry.query_substring(pattern, request.reset);
            Ok(QueryStatsResponse {
                stat: matched
                    .into_iter()
                    .map(|(name, value)| Stat { name, value })
                    .collect(),
            }
            .encode())
        }
        "GetStatsOnline" => {
            let request = decode_message(GetStatsRequest::decode(message))?;
            match registry.online_count(&request.name) {
                Some(count) => Ok(GetStatsResponse {
                    stat: Some(Stat {
                        name: request.name,
                        value: count,
                    }),
                }
                .encode()),
                None => Err((CODE_NOT_FOUND, format!("{} not found.", request.name))),
            }
        }
        "GetStatsOnlineIpList" => {
            let request = decode_message(GetStatsRequest::decode(message))?;
            match registry.online_ip_map(&request.name) {
                Some(ips) => Ok(GetStatsOnlineIpListResponse {
                    name: request.name,
                    ips,
                }
                .encode()),
                None => Err((CODE_NOT_FOUND, format!("{} not found.", request.name))),
            }
        }
        "GetAllOnlineUsers" => {
            decode_message(GetAllOnlineUsersRequest::decode(message))?;
            Ok(GetAllOnlineUsersResponse {
                users: registry.online_users(),
            }
            .encode())
        }
        "GetUsersStats" => {
            let request = decode_message(GetUsersStatsRequest::decode(message))?;
            let users = registry
                .online_users_stats(request.include_traffic, request.reset)
                .into_iter()
                .map(|report| UserStat {
                    email: report.email,
                    ips: report
                        .ips
                        .into_iter()
                        .map(|(ip, last_seen)| OnlineIpEntry { ip, last_seen })
                        .collect(),
                    traffic: report
                        .traffic
                        .map(|(uplink, downlink)| TrafficUserStat { uplink, downlink }),
                })
                .collect();
            Ok(GetUsersStatsResponse { users }.encode())
        }
        "GetSysStats" => {
            decode_message(SysStatsRequest::decode(message))?;
            // Approximation of the runtime figures: rs reports process
            // uptime and resident memory (`alloc`); the remaining counters
            // have no runtime equivalent and stay zero (registered in
            // docs/design/grpc-stats-service.md).
            Ok(SysStatsResponse {
                uptime: registry.uptime_secs().min(u32::MAX as u64) as u32,
                alloc: crate::api::resident_memory_bytes(),
                ..SysStatsResponse::default()
            }
            .encode())
        }
        _ => Err((
            CODE_UNIMPLEMENTED,
            format!("unknown method {method} for service {service}"),
        )),
    }
}

fn decode_message<T>(decoded: Result<T, DecodeError>) -> Result<T, (u32, String)> {
    decoded.map_err(|error| {
        (
            CODE_INTERNAL,
            format!("grpc: error unmarshalling request: {}", error.0),
        )
    })
}

/// Split `/<service>/<Method>` after validating the service name.
fn split_path(path: &str) -> Result<(&str, &str), (u32, String)> {
    let Some((service, method)) = path.strip_prefix('/').and_then(|rest| rest.split_once('/'))
    else {
        return Err((
            CODE_UNIMPLEMENTED,
            format!("malformed method path {path:?}"),
        ));
    };
    if !SERVICES.contains(&service) {
        return Err((CODE_UNIMPLEMENTED, format!("unknown service {service}")));
    }
    Ok((service, method))
}

/// Parse the 5-byte gRPC frame prefix (compression flag + big-endian
/// length); returns `(payload, compressed)`.
fn parse_grpc_frame(raw: &[u8]) -> Result<(&[u8], bool), (u32, String)> {
    if raw.len() < 5 {
        return Err((
            CODE_INVALID_ARGUMENT,
            format!(
                "grpc: received message smaller than header ({} bytes)",
                raw.len()
            ),
        ));
    }
    let compressed = raw[0] != 0;
    let len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
    if raw.len() - 5 != len {
        return Err((
            CODE_INTERNAL,
            format!(
                "grpc: received message length mismatch (header {len}, body {})",
                raw.len() - 5
            ),
        ));
    }
    Ok((&raw[5..], compressed))
}

/// Success path: response headers, one framed DATA frame, then
/// `grpc-status: 0` trailers.
fn succeed(respond: &mut SendResponse<Bytes>, message: Vec<u8>) -> Result<(), h2::Error> {
    let response = grpc_response_builder().body(()).expect("static response");
    let mut stream = respond.send_response(response, false)?;
    let mut framed = BytesMut::with_capacity(5 + message.len());
    framed.put_u8(0);
    framed.put_u32(message.len() as u32);
    framed.put_slice(&message);
    stream.send_data(framed.freeze(), false)?;
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    stream.send_trailers(trailers)
}

/// Error path: a trailers-only response carrying `grpc-status` and the
/// percent-encoded `grpc-message` (gRPC over HTTP/2 mapping).
fn fail(respond: &mut SendResponse<Bytes>, code: u32, message: &str) -> Result<(), h2::Error> {
    let response = grpc_response_builder()
        .header("grpc-status", HeaderValue::from(code))
        .header(
            "grpc-message",
            HeaderValue::from_str(&percent_encode_grpc_message(message))
                .expect("percent-encoding keeps header-visible ASCII"),
        )
        .body(())
        .expect("static response");
    respond.send_response(response, true)?;
    Ok(())
}

fn grpc_response_builder() -> http::response::Builder {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
}

/// Percent-encode a `grpc-message` per the gRPC HTTP/2 spec: bytes outside
/// `0x20..=0x7E` and `%` itself are `%XX`-escaped (uppercase hex).
fn percent_encode_grpc_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    for &byte in message.as_bytes() {
        match byte {
            0x20..=0x7e if byte != b'%' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}
