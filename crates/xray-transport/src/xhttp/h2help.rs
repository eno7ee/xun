//! h2 crate adapters shared by the XHTTP client and server: body reader with
//! flow-control release, and a downlink/uplink pump that feeds a
//! `SendStream` from a channel with capacity waits.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::mpsc;

/// h2 flow-control windows advertised by XHTTP endpoints (both sides; the
/// server's window bounds uploads, the client's bounds the download — the
/// heavy direction). The h2 crate defaults to the spec floor (64 KiB per
/// stream and per connection): on loopback that binds nothing (RTT ≈ 0),
/// but over a real-RTT path a single stream tops out near `window / RTT`.
/// Measured by `xhttp_throughput_10mib_delayed` (rs REALITY+xhttp, 10 MiB
/// round trip): at a 25 ms injected path delay the 64 KiB default took
/// 6.6 s; 1 MiB per stream / 4 MiB per connection took 0.70 s — exactly
/// the `window / RTT` bound — and the undelayed shape dropped from
/// ~105 ms to ~34 ms. SETTINGS values are ordinary legal HTTP/2
/// parameters, and the `xhttp_interop` functional tests cover the wire
/// behavior.
pub const H2_STREAM_WINDOW: u32 = 1 << 20;
/// Connection-level HTTP/2 flow-control window advertised to the peer.
pub const H2_CONNECTION_WINDOW: u32 = 4 << 20;

/// Convert an `h2::Error` into an io error (connection resets map to
/// `ConnectionReset` so the relay treats them as transport deaths).
pub fn h2_io_error(e: &h2::Error) -> std::io::Error {
    let kind = if e.is_reset() || e.is_io() {
        std::io::ErrorKind::ConnectionReset
    } else {
        std::io::ErrorKind::Other
    };
    std::io::Error::new(kind, format!("h2: {e}"))
}

/// `h2::RecvStream` as an [`AsyncRead`]: yields DATA frames and releases
/// flow-control capacity as bytes leave the buffer (the server stalls
/// otherwise).
pub struct H2BodyReader {
    inner: h2::RecvStream,
    buffered: Bytes,
}

impl H2BodyReader {
    /// Wrap the receive side of one h2 stream.
    pub fn new(inner: h2::RecvStream) -> Self {
        Self {
            inner,
            buffered: Bytes::new(),
        }
    }

    /// Next DATA frame as an owned `Bytes`, or `None` at end of stream.
    /// Zero-copy: the frame's bytes move straight to the caller, skipping
    /// the staging hop [`AsyncReadExt::read`](tokio::io::AsyncReadExt::read)
    /// adds for slice consumers (bulk
    /// collectors want the frame itself, not a copy of it).
    pub async fn next_frame(&mut self) -> std::io::Result<Option<Bytes>> {
        loop {
            if !self.buffered.is_empty() {
                return Ok(Some(std::mem::take(&mut self.buffered)));
            }
            if self.inner.is_end_stream() {
                return Ok(None);
            }
            match std::future::poll_fn(|cx| self.inner.poll_data(cx)).await {
                None => return Ok(None),
                Some(Err(e)) => return Err(h2_io_error(&e)),
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let len = chunk.len();
                    if let Err(e) = self.inner.flow_control().release_capacity(len) {
                        return Err(h2_io_error(&e));
                    }
                    self.buffered = chunk;
                }
            }
        }
    }
}

impl AsyncRead for H2BodyReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.buffered.is_empty() {
                let n = buf.remaining().min(this.buffered.len());
                buf.put_slice(&this.buffered.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.inner.is_end_stream() {
                return Poll::Ready(Ok(()));
            }
            match this.inner.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(h2_io_error(&e))),
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let len = chunk.len();
                    if let Err(e) = this.inner.flow_control().release_capacity(len) {
                        return Poll::Ready(Err(h2_io_error(&e)));
                    }
                    this.buffered = chunk;
                }
            }
        }
    }
}

/// Feed an h2 `SendStream` from a channel, waiting for the flow-control
/// window between pieces and splitting each chunk to the granted capacity;
/// closes the stream (empty DATA + END_STREAM) when the channel closes.
/// Every chunk is flushed individually. Shared by the server downlink and the
/// client's streaming request bodies.
pub async fn pump_to_send_stream(mut stream: h2::SendStream<Bytes>, mut rx: mpsc::Receiver<Bytes>) {
    'outer: loop {
        let mut remaining = tokio::select! {
            _ = std::future::poll_fn(|cx| stream.poll_reset(cx)) => return,
            chunk = rx.recv() => match chunk {
                Some(chunk) => chunk,
                None => break,
            },
        };
        while !remaining.is_empty() {
            stream.reserve_capacity(remaining.len());
            match std::future::poll_fn(|cx| stream.poll_capacity(cx)).await {
                Some(Ok(0)) => continue,
                Some(Ok(cap)) => {
                    let piece = remaining.split_to(cap.min(remaining.len()));
                    if stream.send_data(piece, false).is_err() {
                        break 'outer;
                    }
                }
                _ => break 'outer,
            }
        }
    }
    // Channel closed: clean END_STREAM.
    let _ = stream.send_data(Bytes::new(), true);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn peer_cancel_closes_idle_pump_receiver() {
        let (client, peer) = tokio::io::duplex(16 * 1024);
        let (tx, rx) = mpsc::channel(1);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(peer).await.unwrap();
            let (_, mut respond) = conn.accept().await.unwrap().unwrap();
            let stream = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            tokio::select! {
                () = pump_to_send_stream(stream, rx) => {}
                _ = conn.accept() => panic!("expected only a stream reset"),
            }
        });
        let (mut client, conn) = h2::client::handshake(client).await.unwrap();
        tokio::spawn(conn);
        let req = http::Request::get("http://localhost/").body(()).unwrap();
        let (response, mut stream) = client.send_request(req, true).unwrap();
        let _response = response.await.unwrap();
        stream.send_reset(h2::Reason::CANCEL);
        tokio::time::timeout(std::time::Duration::from_secs(5), tx.closed())
            .await
            .expect("peer cancellation must close the receiver without another chunk");
        server.await.unwrap();
    }
}
