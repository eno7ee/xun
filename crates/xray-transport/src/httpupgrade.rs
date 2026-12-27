//! Minimal HTTPUpgrade transport (self-built per the xray-tls
//! precedent).
//!
//! Wire behavior is recorded in `docs/01a-protocol-details.md` §9.3:
//!
//! - A **pseudo-upgrade**: `GET` + `Connection: Upgrade` + `Upgrade:
//!   websocket`, no `Sec-WebSocket-Key` and no framing. After the `101`
//!   both sides speak a bare byte stream (pure passthrough here).
//! - Server validation: host (validated when configured), exact normalized
//!   path, and the two upgrade headers as lowercase-equal values. On
//!   mismatch the connection is closed **without any HTTP response** (no 404).
//! - Server reply is exactly `HTTP/1.1 101 Switching Protocols` with
//!   `Connection: Upgrade` and `Upgrade: websocket`.
//! - Client validation: status 101 plus both upgrade headers,
//!   case-insensitive; anything else is "unrecognized reply".
//! - The `?ed=` path query parses in the config but carries **no** handshake
//!   data on this transport (unlike ws); it only defers the client's 101
//!   read. We always validate the 101 eagerly, which interoperates because
//!   the server replies before any app data.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::error::{TransportError, TransportResult};
use crate::http_head::{HttpHead, MAX_HANDSHAKE_HEAD, parse_complete_head, read_head_stream};
use crate::websocket::host_matches;

/// HTTPUpgrade transport settings (`host`, `path`, `headers`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpUpgradeConfig {
    /// Path as configured; normalized to start with `/` on use.
    pub path: String,
    /// Host header value; empty lets the dialer fall back
    /// (serverName → dial address).
    pub host: String,
    /// Extra request headers (client); the server only validates, it never
    /// echoes custom headers.
    pub headers: Vec<(String, String)>,
}

impl HttpUpgradeConfig {
    /// Normalized path for the HTTP request line (xray
    /// `GetNormalizedPath`: empty → `/`, missing leading slash added).
    pub(crate) fn normalized_path_owned(&self) -> String {
        crate::http_head::normalize_path_owned(&self.path)
    }
}

/// Build the client upgrade request (xray dialer: `http.Request.Write` with
/// `Connection`/`Upgrade` set last).
pub(crate) fn build_client_request(config: &HttpUpgradeConfig, host: &str) -> String {
    let mut request = String::with_capacity(192);
    request.push_str("GET ");
    request.push_str(&config.normalized_path_owned());
    request.push_str(" HTTP/1.1\r\n");
    request.push_str("Host: ");
    request.push_str(host);
    request.push_str("\r\n");
    for (name, value) in &config.headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("Connection: Upgrade\r\n");
    request.push_str("Upgrade: websocket\r\n");
    request.push_str("\r\n");
    request
}

/// Validate the server's 101 reply (client side, mirroring the xray dialer's
/// `ConnRF.Read` checks).
fn validate_response(head: &HttpHead) -> TransportResult<()> {
    if head.status_code() != 101 {
        return Err(TransportError::InvalidInput(format!(
            "httpupgrade handshake rejected with status {}",
            head.status_code()
        )));
    }
    if !head.contains_token("upgrade", "websocket") || !head.contains_token("connection", "upgrade")
    {
        return Err(TransportError::InvalidInput(
            "unrecognized httpupgrade reply".into(),
        ));
    }
    Ok(())
}

/// Validate a client upgrade request (server side, mirroring the xray hub):
/// GET method, matching host (when configured) and exact path, both upgrade
/// headers present as lowercase-equal values.
fn validate_request(
    head: &HttpHead,
    expected_path: &str,
    expected_host: Option<&str>,
) -> TransportResult<()> {
    if head.method() != "GET" {
        return Err(TransportError::InvalidInput(format!(
            "expected GET, got {}",
            head.method()
        )));
    }
    if head.target() != expected_path {
        return Err(TransportError::InvalidInput(format!(
            "bad path: {}",
            head.target()
        )));
    }
    if let Some(configured) = expected_host.filter(|h| !h.is_empty()) {
        // xray hub: `len(s.config.Host) > 0 && !IsValidHTTPHost(host, ...)`.
        // An absent Host header leaves the request host empty, which fails
        // the match against any configured host.
        let request_host = head.get("host").unwrap_or_default();
        if !host_matches(request_host, configured) {
            return Err(TransportError::InvalidInput(format!(
                "bad host: {request_host}"
            )));
        }
    }
    let connection = head
        .get("connection")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let upgrade = head.get("upgrade").unwrap_or_default().to_ascii_lowercase();
    if connection != "upgrade" || upgrade != "websocket" {
        return Err(TransportError::InvalidInput(
            "unrecognized httpupgrade request".into(),
        ));
    }
    Ok(())
}

/// A post-handshake HTTPUpgrade stream: a bare byte stream with the
/// handshake leftover bytes (pipelined app data) served first.
pub struct HttpUpgradeStream<S> {
    inner: S,
    /// Bytes read together with the handshake head but belonging to the
    /// application stream.
    pending: Bytes,
}

impl<S: AsyncRead + AsyncWrite + Unpin> HttpUpgradeStream<S> {
    /// Client-side handshake over an established connection: send the
    /// upgrade request, read and validate the 101 reply. Returns the stream
    /// plus any bytes the server pipelined after the reply head.
    pub async fn connect(
        mut inner: S,
        config: &HttpUpgradeConfig,
        host: &str,
    ) -> TransportResult<(Self, Bytes)> {
        let request = build_client_request(config, host);
        tokio::io::AsyncWriteExt::write_all(&mut inner, request.as_bytes()).await?;

        let (mut raw, head_len) = read_head_stream(
            &mut inner,
            MAX_HANDSHAKE_HEAD,
            "connection closed during httpupgrade handshake",
            "handshake response exceeds cap",
        )
        .await
        .map_err(crate::error::handshake_head_error)?;
        let head = parse_complete_head(&raw[..head_len])?;
        validate_response(&head)?;
        raw.advance(head_len);
        let leftover = raw.freeze();
        let stream = Self {
            inner,
            pending: leftover.slice(..),
        };
        Ok((stream, leftover))
    }

    /// Server-side handshake over an accepted connection: read the upgrade
    /// request, validate against the configured path/host, write the 101.
    /// Returns the stream plus any pipelined leftover bytes. On validation
    /// failure nothing is written — the caller closes the connection (xray
    /// hub behavior: log and close, no error response).
    pub async fn accept(
        mut inner: S,
        config: &HttpUpgradeConfig,
        expected_host: Option<&str>,
    ) -> TransportResult<(Self, Bytes)> {
        let (mut raw, head_len) = read_head_stream(
            &mut inner,
            MAX_HANDSHAKE_HEAD,
            "connection closed before httpupgrade request head completed",
            "handshake request exceeds cap",
        )
        .await
        .map_err(crate::error::handshake_head_error)?;
        let head = parse_complete_head(&raw[..head_len])?;
        validate_request(&head, &config.normalized_path_owned(), expected_host)?;

        // Exact xray hub reply: 101 + the two upgrade headers, nothing else.
        let response = "HTTP/1.1 101 Switching Protocols\r\n\
                        Connection: Upgrade\r\n\
                        Upgrade: websocket\r\n\
                        \r\n";
        tokio::io::AsyncWriteExt::write_all(&mut inner, response.as_bytes()).await?;

        raw.advance(head_len);
        let leftover = raw.freeze();
        let stream = Self {
            inner,
            pending: leftover.slice(..),
        };
        Ok((stream, leftover))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HttpUpgradeStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.pending.is_empty() {
            let n = this.pending.len().min(buf.remaining());
            buf.put_slice(&this.pending[..n]);
            this.pending.advance(n);
            if this.pending.is_empty() {
                this.pending = Bytes::new();
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpUpgradeStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn pipelined_payload_survives_partial_reads_and_precedes_later_bytes() {
        let (mut peer, io) = tokio::io::duplex(1024);
        let config = HttpUpgradeConfig::default();
        let request = build_client_request(&config, "example.org");
        let payload = b"\xff\r\n\r\n";
        peer.write_all(request.as_bytes()).await.unwrap();
        peer.write_all(payload).await.unwrap();
        let (mut stream, leftover) = HttpUpgradeStream::accept(io, &config, None).await.unwrap();
        peer.write_all(b"next").await.unwrap();
        peer.shutdown().await.unwrap();
        for expected in payload {
            assert_eq!(stream.read_u8().await.unwrap(), *expected);
        }
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"next");
        assert_eq!(leftover.as_ref(), payload);
    }
}
