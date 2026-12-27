//! Stream wrapper replaying bytes that were already consumed off the wire.
//!
//! Two protocol paths need the same trick: the HTTP inbound replays bytes
//! the client pipelined behind the request head into the tunnel, and the
//! gRPC stats plane replays the sniffed h2c preface so the h2 handshake can
//! read it. [`Prefixed`] serves the buffered bytes first — split across
//! reads at the caller's buffer size — then delegates to the inner stream,
//! never fabricating an EOF while the prefix lasts.

use std::io::Cursor;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A stream that yields `prefix` before reading from `inner`.
///
/// Writes, flushes and shutdowns pass through untouched: the prefix only
/// concerns bytes already read from `inner`, never bytes to be written.
pub struct Prefixed<S> {
    prefix: Option<Prefix>,
    inner: S,
}

enum Prefix {
    Owned(Cursor<Vec<u8>>),
    Shared(Bytes),
}

impl<S> Prefixed<S> {
    /// Wrap `inner`, replaying `prefix` before its first real read.
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix: (!prefix.is_empty()).then_some(Prefix::Owned(Cursor::new(prefix))),
            inner,
        }
    }

    /// Replay an existing byte buffer without copying its payload.
    pub fn from_bytes(prefix: Bytes, inner: S) -> Self {
        Self {
            prefix: (!prefix.is_empty()).then_some(Prefix::Shared(prefix)),
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let prefix: &mut dyn Buf = match &mut self.prefix {
            Some(Prefix::Owned(cursor)) => cursor,
            Some(Prefix::Shared(bytes)) => bytes,
            None => return Pin::new(&mut self.inner).poll_read(cx, buf),
        };
        let chunk = prefix.chunk();
        let n = chunk.len().min(buf.remaining());
        buf.put_slice(&chunk[..n]);
        prefix.advance(n);
        if !prefix.has_remaining() {
            self.prefix = None;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test]
    async fn replays_owned_vec_with_spare_capacity_before_inner_bytes() {
        let mut prefix = Vec::with_capacity(67);
        prefix.extend_from_slice(b"pre");
        let ptr = prefix.as_ptr();
        let mut io = Prefixed::new(prefix, &b"inner"[..]);
        let Some(Prefix::Owned(cursor)) = &io.prefix else {
            panic!("expected the original vector");
        };
        assert_eq!(cursor.get_ref().as_ptr(), ptr);
        let mut buf = [0; 2];
        assert_eq!(io.read(&mut buf).await.unwrap(), 2);
        assert_eq!(&buf, b"pr");
        assert_eq!(io.read(&mut buf).await.unwrap(), 1);
        assert_eq!(buf[0], b'e');
        assert!(io.prefix.is_none());
        let mut out = Vec::new();
        io.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"inner");
    }

    #[tokio::test]
    async fn small_reads_replay_shared_bytes_and_release_on_last_chunk() {
        let owner: Arc<[u8]> = Arc::from(&b"0123456"[..]);
        let weak = Arc::downgrade(&owner);
        let ptr = owner.as_ptr();
        let mut io = Prefixed::from_bytes(Bytes::from_owner(owner), &b"XYZ"[..]);
        let mut buf = [0; 3];
        for (i, chunk) in b"0123456".chunks(3).enumerate() {
            let Some(Prefix::Shared(bytes)) = &io.prefix else {
                panic!("expected the original bytes");
            };
            assert_eq!(bytes.as_ptr(), ptr.wrapping_add(i * 3));
            let n = io.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], chunk);
        }
        assert!(weak.upgrade().is_none());
        assert_eq!(io.read(&mut buf).await.unwrap(), 3);
        assert_eq!(&buf, b"XYZ");
    }

    #[test]
    fn empty_prefix_releases_owner_at_construction() {
        let owner: Arc<[u8]> = Arc::from(&b"x"[..]);
        let weak = Arc::downgrade(&owner);
        let mut prefix = Bytes::from_owner(owner);
        prefix.advance(1);
        assert!(weak.upgrade().is_some());
        let _io = Prefixed::from_bytes(prefix, tokio::io::empty());
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn empty_prefix_is_pure_passthrough_including_eof() {
        let (mut tx, rx) = duplex(64);
        tokio::spawn(async move {
            tx.write_all(b"body").await.unwrap();
            // Dropping tx ends the stream: EOF must reach the reader.
        });
        let mut io = Prefixed::new(Vec::with_capacity(64), rx);
        assert!(io.prefix.is_none());
        let mut out = Vec::new();
        io.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"body");
    }

    #[tokio::test]
    async fn writes_reach_the_inner_stream() {
        let (tx, mut rx) = duplex(64);
        let mut io = Prefixed::new(b"ignored".to_vec(), tx);
        io.write_all(b"payload").await.unwrap();
        io.flush().await.unwrap();
        let mut buf = [0u8; 7];
        rx.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"payload");
    }
}
