use super::*;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Version, uri::Authority};
use http_body_util::{BodyExt, Empty, combinators::UnsyncBoxBody};
use hyper::body::{Frame, SizeHint};
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio_util::task::AbortOnDropHandle;

pub(super) type Body = UnsyncBoxBody<Bytes, hyper::Error>;

struct Forwarded {
    body: Incoming,
    _driver: AbortOnDropHandle<hyper::Result<()>>,
}

impl hyper::body::Body for Forwarded {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<hyper::Result<Frame<Bytes>>>> {
        Pin::new(&mut self.get_mut().body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

pub(super) fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Empty::new().map_err(|never| match never {}).boxed_unsync());
    *response.status_mut() = status;
    if !status.is_success() {
        persistence(response.headers_mut(), false);
    }
    response
}

fn persistence(headers: &mut HeaderMap, keep: bool) {
    let value = HeaderValue::from_static(if keep { "keep-alive" } else { "close" });
    headers.insert(header::CONNECTION, value.clone());
    headers.insert("proxy-connection", value);
    if keep {
        headers.insert("keep-alive", HeaderValue::from_static("timeout=60"));
    }
}

pub(super) fn destination(authority: &Authority, default: Option<u16>) -> Option<Destination> {
    let host = authority.host();
    if host.is_empty() || authority.as_str().contains('@') {
        return None;
    }
    let port = if authority.as_str() == host {
        default?
    } else {
        authority.port_u16()?
    };
    let host = if let Some(v6) = host.strip_prefix('[') {
        let v6 = v6.strip_suffix(']')?;
        v6.parse::<std::net::Ipv6Addr>().ok()?;
        v6
    } else {
        host
    };
    Some(Destination::from_host(host, port))
}

pub(super) fn valid_encoding(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::TRANSFER_ENCODING).iter();
    values
        .next()
        .is_none_or(|v| v.as_bytes().eq_ignore_ascii_case(b"chunked") && values.next().is_none())
}

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

fn tokens(headers: &HeaderMap, field: HeaderName) -> impl Iterator<Item = &str> {
    headers
        .get_all(field)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(super) fn connection_token(headers: &HeaderMap, name: &str) -> bool {
    tokens(headers, header::CONNECTION).any(|s| s.eq_ignore_ascii_case(name))
}

fn strip_hop(headers: &mut HeaderMap, allow_trailers: bool) -> bool {
    if headers
        .get_all(header::CONNECTION)
        .iter()
        .any(|v| v.to_str().is_err())
    {
        return false;
    }
    let dynamic = tokens(headers, header::CONNECTION)
        .map(|s| HeaderName::from_bytes(s.as_bytes()))
        .collect::<Result<std::collections::HashSet<_>, _>>();
    let Ok(dynamic) = dynamic else { return false };
    let mut trailers = Vec::new();
    if allow_trailers && headers.contains_key(header::TRANSFER_ENCODING) {
        for field in tokens(headers, header::TRAILER) {
            let Ok(name) = HeaderName::from_bytes(field.as_bytes()) else {
                return false;
            };
            if !dynamic.contains(&name)
                && !HOP_BY_HOP.contains(&name.as_str())
                && !matches!(
                    name.as_str(),
                    "authorization"
                        | "cookie"
                        | "set-cookie"
                        | "www-authenticate"
                        | "authentication-info"
                        | "proxy-authentication-info"
                        | "cache-control"
                        | "content-encoding"
                        | "content-length"
                        | "content-range"
                        | "content-type"
                        | "host"
                        | "max-forwards"
                        | "expect"
                        | "range"
                )
            {
                trailers.push(field);
            }
        }
    }
    let declaration = trailers.join(", ");
    for name in dynamic {
        if name == header::CONTENT_LENGTH
            || name == header::TRANSFER_ENCODING
            || name == header::HOST
        {
            return false;
        }
        headers.remove(name);
    }
    for &name in HOP_BY_HOP {
        headers.remove(name);
    }
    if !declaration.is_empty() {
        let Ok(value) = HeaderValue::from_str(&declaration) else {
            return false;
        };
        headers.insert(header::TRAILER, value);
    }
    true
}

fn prepare(req: &mut Request<Incoming>, transparent: bool) -> Option<Destination> {
    let uri = req.uri();
    let authority = match uri.scheme_str() {
        Some("http") => uri.authority()?.clone(),
        None if transparent && uri.path().starts_with('/') => req
            .headers()
            .get(header::HOST)?
            .to_str()
            .ok()?
            .parse()
            .ok()?,
        _ => return None,
    };
    let dest = destination(&authority, Some(80))?;
    let mut target = uri.path().to_owned();
    if target.is_empty() {
        target.push('/');
    }
    if let Some(query) = uri.query() {
        target.push('?');
        target.push_str(query);
    }
    *req.uri_mut() = target.parse().ok()?;
    *req.version_mut() = Version::HTTP_11;
    let headers = req.headers_mut();
    let chunked = headers.contains_key(header::TRANSFER_ENCODING);
    if !strip_hop(headers, true) {
        return None;
    }
    headers.insert(
        header::HOST,
        HeaderValue::from_str(authority.as_str()).ok()?,
    );
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    if chunked {
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    Some(dest)
}

impl HttpInbound {
    pub(super) async fn forward(
        &self,
        mut req: Request<Incoming>,
        peer: SocketAddr,
        idle: &Arc<SharedIdleTimer>,
    ) -> Response<Body> {
        let reuse = req
            .headers()
            .get("proxy-connection")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"keep-alive"))
            && !connection_token(req.headers(), "close");
        let head = req.method() == Method::HEAD;
        let trailers = !head
            && req.version() == Version::HTTP_11
            && tokens(req.headers(), header::TE).any(|s| s.eq_ignore_ascii_case("trailers"));
        let Some(dest) = prepare(&mut req, self.allow_transparent) else {
            return empty(StatusCode::BAD_REQUEST);
        };
        let (tag, remote) = match self
            .dispatcher
            .connect_tcp(&self.tag, &dest, Some(peer))
            .await
        {
            Ok(pair) => pair,
            Err(e) => {
                debug!("[HTTP] {dest}: route failed: {e}");
                return empty(StatusCode::SERVICE_UNAVAILABLE);
            }
        };
        let remote = Tracked::upstream(remote, idle, self, tag);
        let Ok((mut sender, conn)) = hyper::client::conn::http1::Builder::new()
            .title_case_headers(true)
            .max_header_size(MAX_HEAD_BYTES)
            .max_buf_size(MAX_HEAD_BYTES)
            .handshake(TokioIo::new(remote))
            .await
        else {
            return empty(StatusCode::SERVICE_UNAVAILABLE);
        };
        let driver = AbortOnDropHandle::new(tokio::spawn(conn));
        let Ok(mut response) = sender.send_request(req).await else {
            return empty(StatusCode::SERVICE_UNAVAILABLE);
        };
        let status = response.status();
        if status == StatusCode::SWITCHING_PROTOCOLS
            || !valid_encoding(response.headers())
            || !strip_hop(response.headers_mut(), trailers)
        {
            return empty(StatusCode::BAD_GATEWAY);
        }
        let bounded = head
            || status == StatusCode::NO_CONTENT
            || status == StatusCode::NOT_MODIFIED
            || response.headers().contains_key(header::CONTENT_LENGTH);
        persistence(response.headers_mut(), reuse && bounded);
        response.map(|body| {
            Forwarded {
                body,
                _driver: driver,
            }
            .boxed_unsync()
        })
    }
}
