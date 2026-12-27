use super::*;
use crate::handler::traffic::{Attribution, attribute};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::ReadBuf;

pub(super) async fn expired(timer: &SharedIdleTimer) {
    while !timer.remaining().is_zero() {
        tokio::time::sleep_until(timer.deadline_instant()).await;
    }
}

pub(super) struct Tracked<S> {
    account: Option<UpstreamAccount>,
    inner: S,
    timer: Arc<SharedIdleTimer>,
}

struct UpstreamAccount {
    stats: Arc<StatsRegistry>,
    inbound: String,
    outbound: String,
    written: u64,
    read: u64,
}

impl<S> Tracked<S> {
    pub(super) fn client(inner: S, timer: &Arc<SharedIdleTimer>) -> Self {
        Self {
            inner,
            account: None,
            timer: timer.clone(),
        }
    }

    pub(super) fn upstream(
        inner: S,
        timer: &Arc<SharedIdleTimer>,
        proxy: &HttpInbound,
        outbound: String,
    ) -> Self {
        Self {
            inner,
            timer: timer.clone(),
            account: Some(UpstreamAccount {
                stats: proxy.stats.clone(),
                inbound: proxy.tag.clone(),
                outbound,
                written: 0,
                read: 0,
            }),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tracked<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        if n > 0 {
            self.timer.touch();
            if let Some(account) = &mut self.account {
                account.read += n as u64;
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tracked<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result
            && n > 0
        {
            self.timer.touch();
            if let Some(account) = &mut self.account {
                account.written += n as u64;
            }
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Drop for UpstreamAccount {
    fn drop(&mut self) {
        attribute(
            &self.stats,
            Attribution {
                inbound: &self.inbound,
                outbound: Some(&self.outbound),
                user: None,
            },
            self.written,
            self.read,
        );
    }
}
