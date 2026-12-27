//! Client-side h2 connection pool for XHTTP stream-one sessions.
//!
//! Without a pool, every short-lived proxy connection pays a fresh TCP dial,
//! REALITY handshake, h2 handshake and GET head. The pool keeps a bounded
//! set of healthy h2 connections alive across sessions and hands out
//! stream-one requests on them. Wire behavior is unchanged: one full-duplex
//! request per proxy session, on whatever h2 connection serves it (the
//! server treats each stream independently; h2 multiplexing keeps stalled
//! sessions from blocking others).
//!
//! Scope: stream-one only. packet-up / stream-up pair a session's GET with
//! uplink requests and can share one connection via session affinity;
//! pooling that pairing is deliberately out of scope. The auto mode rule
//! picks stream-one for REALITY without `downloadSettings`, which is the
//! main path this pool serves.

use std::io;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::time::Instant;

use bytes::Bytes;
use parking_lot::Mutex;
use tracing::debug;

use super::client::{StreamFactory, XHttpDialPlan, XhttpStream, h2_connect, issue_h2_stream_one};
use super::h2help::h2_io_error;

/// Pooled h2 connections kept for future sessions.
const POOL_CAP: usize = 8;

/// A pooled connection is dropped (and its underlying connection closes
/// with it) once this idle age since its last successful borrow is exceeded.
/// Checked lazily on take/insert; there is no reaper task.
const IDLE_TTL: Duration = Duration::from_secs(60);

struct Entry {
    send: h2::client::SendRequest<Bytes>,
    last_borrowed: Instant,
}

/// One pool per dial plan + stream factory, held by the outbound for its
/// lifetime (`Arc` at the proxy layer). `Clone`-cheap `SendRequest` handles
/// serve individual sessions; each pooled entry keeps its own handle so the
/// connection outlives any single session until evicted or dead.
pub struct XhttpStreamPool {
    /// LIFO candidates: the most recently inserted connection is the
    /// warmest bet (its REALITY/TCP state is freshest).
    inner: Mutex<Vec<Entry>>,
    plan: XHttpDialPlan,
    factory: StreamFactory,
}

impl XhttpStreamPool {
    /// Build a pool for one dial plan + factory. Both are shared by every
    /// fresh dial the pool performs; the factory must dial the same
    /// endpoint for the pool's lifetime (it is the outbound's own closure).
    pub fn new(plan: XHttpDialPlan, factory: StreamFactory) -> Self {
        Self {
            inner: Mutex::new(Vec::new()),
            plan,
            factory,
        }
    }

    /// One stream-one proxy session: reuse a healthy pooled h2 connection
    /// when available, else dial fresh. A fresh connection is inserted for
    /// future sessions; a pooled connection stays pooled after use.
    pub async fn dial_stream_one(&self) -> io::Result<XhttpStream> {
        if let Some(send) = self.take_ready_at(Instant::now()) {
            let stream = issue_h2_stream_one(&self.plan, send).await?;
            debug!("[XHTTP-OUT] stream-one served on a pooled connection");
            return Ok(stream);
        }

        let send = h2_connect(&self.factory).await?;
        let stream = issue_h2_stream_one(&self.plan, send.clone()).await?;
        self.insert_at(send, Instant::now());
        Ok(stream)
    }

    /// Take a ready handle off the pool, evicting dead/expired entries on
    /// the way. `None` when no pooled connection can serve right now.
    fn take_ready_at(&self, now: Instant) -> Option<h2::client::SendRequest<Bytes>> {
        let mut inner = self.inner.lock();
        inner.retain(|entry| now.saturating_duration_since(entry.last_borrowed) < IDLE_TTL);
        for idx in (0..inner.len()).rev() {
            let mut candidate = inner[idx].send.clone();
            match poll_ready_once(&mut candidate) {
                Some(Ok(())) => {
                    inner[idx].last_borrowed = inner[idx].last_borrowed.max(now);
                    return Some(candidate);
                }
                Some(Err(_)) => {
                    debug!("[XHTTP-OUT] pooled connection dead; evicting");
                    inner.remove(idx);
                }
                None => {}
            }
        }
        None
    }

    /// Insert a freshly dialed connection, honoring the cap and dropping
    /// expired entries first.
    fn insert_at(&self, send: h2::client::SendRequest<Bytes>, now: Instant) {
        let mut inner = self.inner.lock();
        inner.retain(|entry| now.saturating_duration_since(entry.last_borrowed) < IDLE_TTL);
        if inner.len() < POOL_CAP {
            inner.push(Entry {
                send,
                last_borrowed: now,
            });
        }
    }
}

/// One-shot readiness probe: `Some(Ok)` ready to issue, `Some(Err)` dead,
/// `None` pending (busy). Uses a no-op waker — the probe never waits.
fn poll_ready_once(send: &mut h2::client::SendRequest<Bytes>) -> Option<io::Result<()>> {
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    match send.poll_ready(&mut cx) {
        Poll::Ready(result) => Some(result.map_err(|e| h2_io_error(&e))),
        Poll::Pending => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xhttp::client::BoxDuplex;
    use crate::xhttp::{HttpVersion, XHttpMode};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test(start_paused = true)]
    async fn idle_ttl_is_measured_from_last_successful_borrow() {
        use std::collections::VecDeque;

        let mut clients = VecDeque::new();
        let mut servers = Vec::new();
        for _ in 0..2 {
            let (client, peer) = tokio::io::duplex(16 * 1024);
            clients.push_back(client);
            servers.push(peer);
        }
        let clients = Mutex::new(clients);
        let dials = Arc::new(AtomicUsize::new(0));
        let dials_factory = dials.clone();
        let plan = XHttpDialPlan {
            cfg: Default::default(),
            host: "localhost".into(),
            mode: XHttpMode::StreamOne,
            version: HttpVersion::H2,
            reality: false,
        };
        let pool = XhttpStreamPool::new(
            plan,
            Arc::new(move || {
                dials_factory.fetch_add(1, Ordering::SeqCst);
                let io = clients.lock().pop_front().expect("unexpected dial");
                Box::pin(async move { Ok(Box::new(io) as BoxDuplex) })
            }),
        );
        let requests = Arc::new(AtomicUsize::new(0));
        let server_tasks: Vec<_> = servers
            .into_iter()
            .map(|peer| {
                let requests = requests.clone();
                tokio::spawn(async move {
                    let mut conn = h2::server::handshake(peer).await.unwrap();
                    while let Some(result) = conn.accept().await {
                        let Ok((request, mut respond)) = result else {
                            break;
                        };
                        assert_eq!(request.method(), http::Method::POST);
                        requests.fetch_add(1, Ordering::SeqCst);
                        let response = http::Response::builder().status(200).body(()).unwrap();
                        respond.send_response(response, true).unwrap();
                    }
                })
            })
            .collect();

        drop(pool.dial_stream_one().await.unwrap());
        assert_eq!(
            (
                dials.load(Ordering::SeqCst),
                requests.load(Ordering::SeqCst)
            ),
            (1, 1)
        );

        tokio::time::advance(Duration::from_secs(30)).await;
        drop(pool.dial_stream_one().await.unwrap());
        assert_eq!(
            (
                dials.load(Ordering::SeqCst),
                requests.load(Ordering::SeqCst)
            ),
            (1, 2)
        );

        tokio::time::advance(Duration::from_secs(40)).await;
        drop(pool.dial_stream_one().await.unwrap());
        assert_eq!(
            (
                dials.load(Ordering::SeqCst),
                requests.load(Ordering::SeqCst)
            ),
            (1, 3)
        );

        tokio::time::advance(Duration::from_secs(60)).await;
        drop(pool.dial_stream_one().await.unwrap());
        assert_eq!(
            (
                dials.load(Ordering::SeqCst),
                requests.load(Ordering::SeqCst)
            ),
            (2, 4)
        );

        drop(pool);
        for task in server_tasks {
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn rejected_pooled_request_is_not_replayed_and_connection_remains_reusable() {
        let (client, peer) = tokio::io::duplex(16 * 1024);
        let client = Mutex::new(Some(client));
        let plan = XHttpDialPlan {
            cfg: Default::default(),
            host: "localhost".into(),
            mode: XHttpMode::StreamOne,
            version: HttpVersion::H2,
            reality: false,
        };
        let pool = XhttpStreamPool::new(
            plan,
            Arc::new(move || {
                let io = client.lock().take().expect("unexpected second dial");
                Box::pin(async move { Ok(Box::new(io) as BoxDuplex) })
            }),
        );
        let requests = AtomicUsize::new(0);
        let server = async {
            let mut conn = h2::server::handshake(peer).await.unwrap();
            while let Some(request) = conn.accept().await {
                let (request, mut respond) = request.unwrap();
                assert_eq!(request.method(), http::Method::POST);
                let status = [200, 403, 200][requests.fetch_add(1, Ordering::SeqCst)];
                let response = http::Response::builder().status(status).body(()).unwrap();
                respond.send_response(response, true).unwrap();
            }
        };
        let sessions = async {
            drop(pool.dial_stream_one().await.unwrap());
            assert_eq!(requests.load(Ordering::SeqCst), 1);
            let rejected = pool.dial_stream_one().await;
            assert_eq!(requests.load(Ordering::SeqCst), 2);
            assert!(rejected.err().unwrap().to_string().contains("403"));
            drop(pool.dial_stream_one().await.unwrap());
            assert_eq!(requests.load(Ordering::SeqCst), 3);
            drop(pool);
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, sessions);
        })
        .await
        .unwrap();
    }
}
