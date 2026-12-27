//! XHTTP client dialer (01a §10.5): mode decision, the download GET, the
//! three upload shapes, and the split stream handed to the VLESS layer.
//!
//! The dialer is generic over the underlying stream factory so REALITY (each
//! `factory()` call performs its own handshake) and plain TCP share one
//! implementation. Two factories exist because `downloadSettings` may point
//! the downlink at a different address.
//!
//! h2 handle note: capacity feeding (`reserve_capacity`/`poll_capacity`/
//! `send_data`) applies to the most recent stream created *by that handle
//! instance*, so the pump always keeps the handle that issued the request.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;
use tracing::debug;

use super::h1::{H1BodyReader, H1UploadConn, HEAD_BUDGET, PostError};
use super::h2help::{
    H2_CONNECTION_WINDOW, H2_STREAM_WINDOW, H2BodyReader, h2_io_error, pump_to_send_stream,
};
use super::padding::{build_referer_with_padding, generate_padding, random_padding_length};
use super::{HttpVersion, XHttpConfig, XHttpMode, new_session_id, rand_between};

/// Object-safe cover trait for boxed duplex streams (a trait object cannot
/// carry `AsyncRead + AsyncWrite` directly).
pub trait BoxedDuplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> BoxedDuplex for T {}

/// A fresh underlying stream (TCP, or a REALITY handshake over TCP).
pub type BoxDuplex = Box<dyn BoxedDuplex>;

/// Produces one fresh underlying stream per call.
pub type StreamFactory =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<BoxDuplex>> + Send>> + Send + Sync>;

/// Per-connection dial plan resolved from config + security facts.
#[derive(Debug, Clone)]
pub struct XHttpDialPlan {
    /// Transport settings (host, path, mode, padding ranges...).
    pub cfg: XHttpConfig,
    /// Resolved authority (host → server name → dial address).
    pub host: String,
    /// Configured mode (`Auto` is resolved in [`dial`]).
    pub mode: XHttpMode,
    /// HTTP version of the uplink connection.
    pub version: HttpVersion,
    /// Whether the uplink connection rides REALITY (drives mode auto, 01a §10.2).
    pub reality: bool,
}

/// Dialer for the separate download connection (`downloadSettings`, 01a
/// §10.5): its own dial plan (authority, path, padding) and its own
/// underlying-stream factory. The session id is shared with the uplink; the
/// server ties both connections together by it, so a split deployment must
/// land both on the same hub.
#[derive(Clone)]
pub struct DownloadDialer {
    /// The download connection's own dial plan (authority, path, padding,
    /// mode, HTTP version, security).
    pub plan: XHttpDialPlan,
    /// Produces the download connection's underlying streams (plain TCP,
    /// REALITY, or any other self-contained duplex source).
    pub factory: StreamFactory,
}

/// One established proxy connection: a split stream over HTTP requests.
///
/// Writes and flushes only hand bytes to the bounded uplink queue. Packet-up
/// shutdown closes admission and waits for the batcher, not the download.
/// The batcher drains each h2 response after sending END_STREAM. Its last
/// h1 POST is flushed but has no subsequent POST to drain its status.
pub struct XhttpStream {
    reader: DownloadReader,
    writer: Option<PollSender<Bytes>>,
    upload: Upload,
}

enum Upload {
    Streaming,
    /// Dropping the sender starts draining. Cancelling shutdown leaves this
    /// handle in place; dropping the stream detaches rather than aborts it.
    Batching(tokio::task::JoinHandle<io::Result<()>>),
    Drained,
    Failed(io::ErrorKind),
}

impl Upload {
    fn poll_result(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = match self {
            Self::Streaming | Self::Drained => return Poll::Ready(Ok(())),
            Self::Failed(kind) => return Poll::Ready(Err((*kind).into())),
            Self::Batching(task) => match std::task::ready!(Pin::new(task).poll(cx)) {
                Ok(result) => result,
                Err(e) => Err(io::Error::other(e)),
            },
        };
        *self = match &result {
            Ok(()) => Self::Drained,
            Err(e) => Self::Failed(e.kind()),
        };
        Poll::Ready(result)
    }
}

enum DownloadReader {
    /// h2 response body (stream-down / stream-one downlink).
    H2(H2BodyReader),
    /// h1 GET body (everything after the head, to EOF).
    H1(H1BodyReader<BoxDuplex>),
}

/// Writer-side bound: chunks queued ahead of the pumps, so a fast local
/// producer cannot balloon memory against a stalled uplink (a small multiple
/// of one POST's worth behaves the same under the relay's write pacing).
const WRITE_QUEUE_CHUNKS: usize = 8;

impl AsyncRead for XhttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.reader {
            DownloadReader::H2(reader) => Pin::new(reader).poll_read(cx, buf),
            DownloadReader::H1(reader) => Pin::new(reader).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for XhttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(sender) = self.writer.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "xhttp uplink closed",
            )));
        };
        if buf.is_empty() {
            // Ok(0) is the convention for an empty write.
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(64 * 1024);
        match sender.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "xhttp uplink closed",
            ))),
            Poll::Ready(Ok(())) => {
                sender
                    .send_item(Bytes::copy_from_slice(&buf[..chunk_len]))
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                Poll::Ready(Ok(chunk_len))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(&self.upload, Upload::Batching(task) if !task.is_finished()) {
            return Poll::Ready(Ok(()));
        }
        self.upload.poll_result(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer.take();
        self.upload.poll_result(cx)
    }
}

fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name))
}

/// Defaults for one request's browser-masquerade headers (01a §10.3): rs
/// sends a fixed coherent chrome/fetch set (registered deviation, see
/// `docs/01a-protocol-details.md` §10.3; servers never validate these
/// headers).
fn default_headers(cfg: &XHttpConfig) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = cfg.headers.clone();
    if !has_header(&headers, "User-Agent") {
        headers.push(("User-Agent".into(), "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36".into()));
        headers.push((
            "Sec-CH-UA".into(),
            "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"".into(),
        ));
        headers.push(("Sec-CH-UA-Mobile".into(), "?0".into()));
        headers.push(("Sec-CH-UA-Platform".into(), "\"Windows\"".into()));
        headers.push(("DNT".into(), "1".into()));
        headers.push(("Accept-Language".into(), "en-US,en;q=0.9".into()));
    }
    if !has_header(&headers, "Sec-Fetch-Mode") {
        headers.push(("Sec-Fetch-Mode".into(), "cors".into()));
    }
    if !has_header(&headers, "Sec-Fetch-Dest") {
        headers.push(("Sec-Fetch-Dest".into(), "empty".into()));
    }
    if !has_header(&headers, "Sec-Fetch-Site") {
        headers.push(("Sec-Fetch-Site".into(), "same-origin".into()));
    }
    if !has_header(&headers, "Priority") {
        headers.push(("Priority".into(), "u=1, i".into()));
    }
    if !has_header(&headers, "Cache-Control") {
        headers.push(("Cache-Control".into(), "no-cache".into()));
    }
    if !has_header(&headers, "Pragma") {
        headers.push(("Pragma".into(), "no-cache".into()));
    }
    if !has_header(&headers, "Accept") {
        headers.push(("Accept".into(), "*/*".into()));
    }
    headers
}

/// Request headers for one request: defaults + padding Referer
/// (+ Content-Type for streaming uploads).
fn request_headers(
    cfg: &XHttpConfig,
    url_with_query: &str,
    padding: &str,
    grpc_content_type: bool,
) -> Vec<(String, String)> {
    let mut headers = default_headers(cfg);
    let referer = build_referer_with_padding(url_with_query, padding);
    headers.push(("Referer".into(), referer));
    if grpc_content_type && !cfg.no_grpc_header {
        headers.push(("Content-Type".into(), "application/grpc".into()));
    }
    headers
}

/// One request's target path and header list (browser defaults + padding
/// Referer), the preamble shared by every request shape.
fn build_request(
    plan: &XHttpDialPlan,
    session: &str,
    seq: Option<u64>,
    grpc_content_type: bool,
) -> (String, Vec<(String, String)>) {
    let padding = generate_padding(random_padding_length(plan.cfg.normalized_x_padding_bytes()));
    let path = plan.cfg.request_path(session, seq);
    let url = format!("https://{}{}", plan.host, path);
    let headers = request_headers(&plan.cfg, &url, &padding, grpc_content_type);
    (path, headers)
}

/// Establish one proxy connection.
///
/// `uplink_factory` produces the uplink connections' underlying streams;
/// `download` (when present) dials the separate download connection — its
/// GET uses the download dialer's own factory and plan. `plan.reality` and
/// the dialer's presence decide the auto mode (01a §10.2).
pub async fn dial(
    plan: XHttpDialPlan,
    uplink_factory: StreamFactory,
    download: Option<DownloadDialer>,
) -> io::Result<XhttpStream> {
    let mode = plan.mode.resolve(plan.reality, download.is_some());

    super::validate_xhttp_mode(plan.mode, plan.version, plan.reality, download.is_some())
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;

    let session = if mode == XHttpMode::StreamOne {
        String::new()
    } else {
        new_session_id()
    };

    debug!(
        "[XHTTP-OUT] dialing, mode {mode:?}, version {:?}, host {}, session {session}",
        plan.version, plan.host
    );

    match (plan.version, mode) {
        (HttpVersion::H2, XHttpMode::StreamOne) => dial_h2_stream_one(&plan, uplink_factory).await,
        (HttpVersion::H2, XHttpMode::StreamUp) => {
            dial_h2_stream_up(&plan, uplink_factory, download, &session).await
        }
        (HttpVersion::H2, XHttpMode::PacketUp) => {
            dial_h2_packet_up(&plan, uplink_factory, download, &session).await
        }
        (HttpVersion::H1, XHttpMode::PacketUp) => {
            dial_h1_packet_up(&plan, uplink_factory, download, &session).await
        }
        // Auto resolved above; h1 stream-up/stream-one rejected by the guard above.
        (_, XHttpMode::Auto | XHttpMode::StreamUp | XHttpMode::StreamOne) => {
            unreachable!("mode/version rejected or resolved above")
        }
    }
}

/// h2 over one fresh underlying stream: handshake + detached connection
/// driver. The driver task runs until every stream handle is dropped, then
/// the underlying connection closes with it. Shared with the session pool
/// (`pool.rs`), which dials fresh connections through the same path.
pub async fn h2_connect(factory: &StreamFactory) -> io::Result<h2::client::SendRequest<Bytes>> {
    let io = factory().await?;
    let (send_request, connection) = h2::client::Builder::new()
        .initial_window_size(H2_STREAM_WINDOW)
        .initial_connection_window_size(H2_CONNECTION_WINDOW)
        .handshake(io)
        .await
        .map_err(|e| h2_io_error(&e))?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            debug!("[XHTTP-OUT] h2 connection driver ended: {e}");
        }
    });
    Ok(send_request)
}

fn h2_request(
    method: &str,
    authority: &str,
    path: &str,
    headers: &[(String, String)],
) -> http::Request<()> {
    let mut builder = http::Request::builder()
        .method(method)
        .uri(format!("https://{authority}{path}"));
    for (name, value) in headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder.body(()).expect("static request parts")
}

/// Open the session's download GET (h2) and check its status.
async fn open_h2_download(
    send_request: &mut h2::client::SendRequest<Bytes>,
    plan: &XHttpDialPlan,
    session: &str,
) -> io::Result<H2BodyReader> {
    let (path, headers) = build_request(plan, session, None, false);

    wait_send_ready(send_request).await?;
    let (response, _stream) = send_request
        .send_request(h2_request("GET", &plan.host, &path, &headers), true)
        .map_err(|e| h2_io_error(&e))?;
    let response = response.await.map_err(|e| h2_io_error(&e))?;
    if response.status() != 200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!("xhttp download got status {}", response.status()),
        ));
    }
    Ok(H2BodyReader::new(response.into_body()))
}

/// Wait until the connection handle can issue another request
/// (`SendRequest::ready` consumes the handle, so poll `poll_ready`).
async fn wait_send_ready(send_request: &mut h2::client::SendRequest<Bytes>) -> io::Result<()> {
    std::future::poll_fn(|cx| send_request.poll_ready(cx))
        .await
        .map_err(|e| h2_io_error(&e))
}

/// Open the session's download GET on the configured download dialer: h2
/// prior-knowledge or h1 per its own plan (mixed shapes are legal —
/// e.g. a REALITY h2 uplink with a plain h1 download through a CDN).
async fn open_download(
    download_plan: &XHttpDialPlan,
    factory: &StreamFactory,
    session: &str,
) -> io::Result<DownloadReader> {
    match download_plan.version {
        HttpVersion::H2 => {
            let mut send_request = h2_connect(factory).await?;
            open_h2_download(&mut send_request, download_plan, session)
                .await
                .map(DownloadReader::H2)
        }
        HttpVersion::H1 => open_h1_download(factory.clone(), download_plan, session).await,
    }
}

/// Download GET over h1 on its own raw connection.
async fn open_h1_download(
    factory: StreamFactory,
    plan: &XHttpDialPlan,
    session: &str,
) -> io::Result<DownloadReader> {
    let mut down_conn = factory().await?;
    let (get_path, mut get_headers) = build_request(plan, session, None, false);
    // The download GET carries `Connection: close` so the body ends with the
    // connection and no middlebox may keep (or buffer) the stream alive.
    get_headers.push(("connection".to_string(), "close".to_string()));

    super::h1::write_request_head(
        &mut down_conn,
        "GET",
        &get_path,
        &plan.host,
        &get_headers,
        None,
    )
    .await?;
    let (reader, status) = H1BodyReader::connect(down_conn, HEAD_BUDGET).await?;
    if status != 200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!("xhttp download got status {status}"),
        ));
    }
    Ok(DownloadReader::H1(reader))
}

async fn dial_h2_stream_one(
    plan: &XHttpDialPlan,
    factory: StreamFactory,
) -> io::Result<XhttpStream> {
    let send_request = h2_connect(&factory).await?;
    issue_h2_stream_one(plan, send_request).await
}

/// Issue the sessionless stream-one POST on an existing h2 handle: request
/// body is the uplink, response body the downlink (01a §10.5). Shared by
/// the one-shot dial and the session pool, which hands out pooled handles.
pub async fn issue_h2_stream_one(
    plan: &XHttpDialPlan,
    mut send_request: h2::client::SendRequest<Bytes>,
) -> io::Result<XhttpStream> {
    let (path, headers) = build_request(plan, "", None, true);

    wait_send_ready(&mut send_request).await?;
    let (response_fut, send_stream) = send_request
        .send_request(h2_request("POST", &plan.host, &path, &headers), false)
        .map_err(|e| h2_io_error(&e))?;

    let (up_tx, up_rx) = mpsc::channel(WRITE_QUEUE_CHUNKS);
    // The body of THIS request is fed through its own send stream; detached,
    // it ends with the channel.
    tokio::spawn(pump_to_send_stream(send_stream, up_rx));

    let response = response_fut.await.map_err(|e| h2_io_error(&e))?;
    if response.status() != 200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!("xhttp stream-one got status {}", response.status()),
        ));
    }

    Ok(XhttpStream {
        reader: DownloadReader::H2(H2BodyReader::new(response.into_body())),
        writer: Some(PollSender::new(up_tx)),
        upload: Upload::Streaming,
    })
}

async fn dial_h2_stream_up(
    plan: &XHttpDialPlan,
    uplink: StreamFactory,
    download: Option<DownloadDialer>,
    session: &str,
) -> io::Result<XhttpStream> {
    // Downlink GET opens first: on the download dialer's own connection
    // when configured, else both directions share one h2 connection.
    let (reader, mut up_request) = match download.as_ref() {
        Some(dialer) => {
            let reader = open_download(&dialer.plan, &dialer.factory, session).await?;
            let up_request = h2_connect(&uplink).await?;
            (reader, up_request)
        }
        None => {
            let mut down_request = h2_connect(&uplink).await?;
            let reader =
                DownloadReader::H2(open_h2_download(&mut down_request, plan, session).await?);
            let up_request = down_request.clone();
            (reader, up_request)
        }
    };

    let (path, headers) = build_request(plan, session, None, true);

    wait_send_ready(&mut up_request).await?;
    let (upload_response, send_stream) = up_request
        .send_request(h2_request("POST", &plan.host, &path, &headers), false)
        .map_err(|e| h2_io_error(&e))?;

    // The upload response (heartbeat X-bytes when a Referer was sent) must
    // be drained or the server's heartbeat stalls on flow control.
    tokio::spawn(drain_upload_response(upload_response));

    let (up_tx, up_rx) = mpsc::channel(WRITE_QUEUE_CHUNKS);
    // Detached: the pump owns the send stream and ends with the channel.
    tokio::spawn(pump_to_send_stream(send_stream, up_rx));

    Ok(XhttpStream {
        reader,
        writer: Some(PollSender::new(up_tx)),
        upload: Upload::Streaming,
    })
}

/// Drain stream-up heartbeats so flow control never stalls the server side.
/// Non-200 statuses are logged but not fatal: the download connection
/// decides the session's fate.
async fn drain_upload_response(response: h2::client::ResponseFuture) {
    match response.await {
        Ok(response) => {
            if response.status() != 200 {
                debug!("[XHTTP-OUT] upload response status {}", response.status());
            }
            let mut body = response.into_body();
            while let Some(Ok(chunk)) = std::future::poll_fn(|cx| body.poll_data(cx)).await {
                let _ = body.flow_control().release_capacity(chunk.len());
            }
        }
        Err(e) => debug!("[XHTTP-OUT] upload response failed: {e}"),
    }
}

async fn dial_h2_packet_up(
    plan: &XHttpDialPlan,
    uplink: StreamFactory,
    download: Option<DownloadDialer>,
    session: &str,
) -> io::Result<XhttpStream> {
    // Downlink GET first: on the download dialer's own connection when
    // configured, else on a connection from the uplink factory (uploads
    // always dial separately below).
    let reader = match download.as_ref() {
        Some(dialer) => open_download(&dialer.plan, &dialer.factory, session).await?,
        None => {
            let mut down_request = h2_connect(&uplink).await?;
            open_h2_download(&mut down_request, plan, session)
                .await
                .map(DownloadReader::H2)?
        }
    };

    // Uplink POSTs ride one h2 connection carrying many requests.
    let up_request = h2_connect(&uplink).await?;

    let sink = BatchSink::H2 {
        send: up_request,
        uplink: Arc::clone(&uplink),
    };
    Ok(packet_stream(reader, plan, session, sink))
}

fn packet_stream(
    reader: DownloadReader,
    plan: &XHttpDialPlan,
    session: &str,
    sink: BatchSink,
) -> XhttpStream {
    let (up_tx, up_rx) = mpsc::channel(WRITE_QUEUE_CHUNKS);
    let plan = plan.clone();
    let session = session.to_owned();
    let task = tokio::spawn(async move { batch_loop(up_rx, &plan, &session, sink).await });
    XhttpStream {
        reader,
        writer: Some(PollSender::new(up_tx)),
        upload: Upload::Batching(task),
    }
}

/// One POST sink for the packet-up batch loop.
enum BatchSink {
    H2 {
        send: h2::client::SendRequest<Bytes>,
        /// Fresh h2 connections when the pooled one dies between POSTs
        /// (rs redials once per POST — see [`BatchSink::post_pieces`]).
        uplink: StreamFactory,
    },
    H1 {
        uplink: StreamFactory,
        conn: Option<H1UploadConn<BoxDuplex>>,
    },
}

async fn h1_upload_conn<'a>(
    conn: &'a mut Option<H1UploadConn<BoxDuplex>>,
    uplink: &StreamFactory,
) -> io::Result<&'a mut H1UploadConn<BoxDuplex>> {
    if conn.as_ref().is_none_or(|c| c.is_dead()) {
        *conn = Some(H1UploadConn::new(uplink().await?, HEAD_BUDGET));
    }
    Ok(conn.as_mut().expect("fresh conn"))
}

impl BatchSink {
    /// Send one full POST with `seq`'s path and fresh padding from `pieces`
    /// (the HTTP body is their concatenation, `total_len` bytes) — zero
    /// copy: the batch loop hands over the queued chunks as they are.
    async fn post_pieces(
        &mut self,
        plan: &XHttpDialPlan,
        session: &str,
        seq: u64,
        total_len: usize,
        pieces: &[Bytes],
    ) -> io::Result<()> {
        let (path, headers) = build_request(plan, session, Some(seq), false);

        match self {
            BatchSink::H2 { send, uplink } => {
                match h2_begin_post(send, h2_request("POST", &plan.host, &path, &headers)).await {
                    Ok((response_fut, send_stream)) => {
                        h2_finish_post(response_fut, send_stream, pieces).await
                    }
                    Err(_) => {
                        // The h2 connection died before this seq put any byte
                        // on the wire: redial once and begin again on the
                        // fresh connection. Once HEADERS are out the seq
                        // cannot be replayed — h2_finish_post failures
                        // interrupt the upload pipe and kill the batch
                        // instead of duplicating the seq against upstreams
                        // that do not dedupe.
                        debug!("[XHTTP-OUT] h2 uplink connection died; redialing");
                        let mut fresh = h2_connect(uplink).await?;
                        debug!("[XHTTP-OUT] h2 uplink redialed; resending seq");
                        let result = match h2_begin_post(
                            &mut fresh,
                            h2_request("POST", &plan.host, &path, &headers),
                        )
                        .await
                        {
                            Ok((response_fut, send_stream)) => {
                                h2_finish_post(response_fut, send_stream, pieces).await
                            }
                            Err(e) => Err(e),
                        };
                        *send = fresh;
                        result
                    }
                }
            }
            BatchSink::H1 { uplink, conn } => {
                let live = h1_upload_conn(conn, uplink).await?;
                match live
                    .try_post_bytes(&path, &plan.host, &headers, total_len, pieces)
                    .await
                {
                    Ok(()) => return Ok(()),
                    Err(PostError::Terminal(e)) => return Err(e),
                    Err(PostError::Unsent(_)) => {}
                }
                let mut fresh = H1UploadConn::new(uplink().await?, HEAD_BUDGET);
                fresh
                    .post_bytes(&path, &plan.host, &headers, total_len, pieces)
                    .await?;
                *conn = Some(fresh);
                Ok(())
            }
        }
    }
}

/// Shared packet-up batching loop: coalesce queued chunks into POSTs of up
/// to one `scMaxEachPostBytes` draw, `seq` increasing from 0, spaced by
/// `scMinPostsIntervalMs`. Chunks stay `Bytes` until they cross a POST
/// boundary: a whole chunk passes to the sink zero-copy, only a
/// boundary-straddling chunk is split (`split_to`, also zero copy).
async fn batch_loop(
    mut rx: mpsc::Receiver<Bytes>,
    plan: &XHttpDialPlan,
    session: &str,
    mut sink: BatchSink,
) -> io::Result<()> {
    let chunk_target = rand_between(plan.cfg.normalized_sc_max_each_post_bytes()).max(1) as usize;
    // Pacing: the interval is redrawn per POST and the wait is
    // `drawn - since(last_write)`, so the first POST never waits (the
    // last-write clock starts at the zero time) and a draw below the elapsed
    // time does not sleep. `From = 0` disables the wait entirely.
    let interval_range = plan.cfg.normalized_sc_min_posts_interval_ms();
    let mut seq: u64 = 0;
    let mut pending: VecDeque<Bytes> = VecDeque::new();
    let mut pending_len = 0usize;
    let mut last_post: Option<tokio::time::Instant> = None;

    loop {
        if pending_len == 0 {
            match rx.recv().await {
                Some(chunk) if !chunk.is_empty() => {
                    pending_len += chunk.len();
                    pending.push_back(chunk);
                }
                Some(_) => continue,
                None => return Ok(()),
            }
        }
        let collect_batch = async {
            while pending_len < chunk_target {
                match tokio::time::timeout(Duration::from_millis(5), rx.recv()).await {
                    Ok(Some(chunk)) if !chunk.is_empty() => {
                        pending_len += chunk.len();
                        pending.push_back(chunk);
                    }
                    Ok(Some(_)) => continue,
                    Ok(None) | Err(_) => break,
                }
            }
        };
        let batch_ready_at = if let (0, BatchSink::H1 { uplink, conn }) = (seq, &mut sink) {
            let (ready_at, conn) = tokio::join!(
                async {
                    collect_batch.await;
                    tokio::time::Instant::now()
                },
                h1_upload_conn(conn, uplink)
            );
            conn?;
            Some(ready_at)
        } else {
            collect_batch.await;
            None
        };
        // Split one POST's body off the front, zero-copy.
        let mut pieces: Vec<Bytes> = Vec::new();
        let mut taken = 0usize;
        while taken < chunk_target && pending_len > 0 {
            let want = chunk_target - taken;
            let front = pending.pop_front().expect("pending nonempty");
            if front.len() <= want {
                taken += front.len();
                pending_len -= front.len();
                pieces.push(front);
            } else {
                let mut front = front;
                pieces.push(front.split_to(want));
                pending_len -= want;
                pending.push_front(front);
                taken += want;
            }
        }
        if interval_range.0 > 0 {
            let drawn = Duration::from_millis(rand_between(interval_range).max(0) as u64);
            if let Some(last) = last_post {
                let elapsed = last.elapsed();
                if elapsed < drawn {
                    tokio::time::sleep(drawn - elapsed).await;
                }
            }
        }
        last_post = Some(batch_ready_at.unwrap_or_else(tokio::time::Instant::now));

        sink.post_pieces(plan, session, seq, taken, &pieces).await?;
        seq += 1;
    }
}

/// Begin one full-body POST over h2: readiness wait + HEADERS. Returns the
/// response future and the request's send stream. Errors here mean the
/// connection died before this request put any byte on the wire, so the
/// caller may redial and begin again (the retry cannot duplicate the seq).
async fn h2_begin_post(
    send_request: &mut h2::client::SendRequest<Bytes>,
    request: http::Request<()>,
) -> io::Result<(h2::client::ResponseFuture, h2::SendStream<Bytes>)> {
    wait_send_ready(send_request).await?;
    send_request
        .send_request(request, false)
        .map_err(|e| h2_io_error(&e))
}

/// Feed the body and drain the 200 response of a begun POST. The request is
/// already on the wire: any failure here is non-replayable (the server may
/// have consumed the seq), so the caller must propagate instead of
/// resending.
async fn h2_finish_post(
    response_fut: h2::client::ResponseFuture,
    mut send_stream: h2::SendStream<Bytes>,
    pieces: &[Bytes],
) -> io::Result<()> {
    // The body is fed through the send stream this request created: each
    // piece splits further on capacity grants (one HTTP body, any number of
    // DATA frames).
    for piece in pieces {
        let mut remaining = piece.clone();
        while !remaining.is_empty() {
            send_stream.reserve_capacity(remaining.len());
            let granted = match std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await {
                Some(Ok(0)) => continue,
                Some(Ok(cap)) => cap,
                Some(Err(e)) => return Err(h2_io_error(&e)),
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "h2 capacity stream gone",
                    ));
                }
            };
            let chunk = remaining.split_to(granted.min(remaining.len()));
            if send_stream.send_data(chunk, false).is_err() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "h2 send_data failed",
                ));
            }
        }
    }
    if send_stream.send_data(Bytes::new(), true).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "h2 send_data failed",
        ));
    }

    // Drain the 200 response (body empty; non-200 fails the batcher).
    let response = response_fut.await.map_err(|e| h2_io_error(&e))?;
    if response.status() != 200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!("xhttp upload got status {}", response.status()),
        ));
    }
    let mut body = response.into_body();
    while let Some(chunk) = body.data().await {
        let len = chunk.map_err(|e| h2_io_error(&e))?.len();
        body.flow_control()
            .release_capacity(len)
            .map_err(|e| h2_io_error(&e))?;
    }
    Ok(())
}

async fn dial_h1_packet_up(
    plan: &XHttpDialPlan,
    uplink: StreamFactory,
    download: Option<DownloadDialer>,
    session: &str,
) -> io::Result<XhttpStream> {
    // Downlink GET on its own connection: on the download dialer's own
    // factory when configured, else on a fresh connection from the uplink
    // factory.
    let reader = match download.as_ref() {
        Some(dialer) => open_download(&dialer.plan, &dialer.factory, session).await?,
        None => open_h1_download(uplink.clone(), plan, session).await?,
    };

    // Uplink pool: one live raw conn at a time, redialed on death.
    let sink = BatchSink::H1 { uplink, conn: None };
    Ok(packet_stream(reader, plan, session, sink))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream};

    async fn post_h2_seq(sink: &mut BatchSink) -> io::Result<()> {
        let plan = XHttpDialPlan {
            cfg: Default::default(),
            host: "localhost".into(),
            mode: XHttpMode::PacketUp,
            version: HttpVersion::H2,
            reality: false,
        };
        tokio::time::timeout(
            Duration::from_secs(5),
            sink.post_pieces(&plan, "session", 1, 2, &[Bytes::from_static(b"ab")]),
        )
        .await
        .unwrap()
    }

    fn local_h2_uplink() -> (StreamFactory, mpsc::UnboundedReceiver<DuplexStream>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let factory: StreamFactory = Arc::new(move || {
            let (client, server) = tokio::io::duplex(8192);
            tx.send(server).unwrap();
            Box::pin(async move { Ok(Box::new(client) as BoxDuplex) })
        });
        (factory, rx)
    }

    #[tokio::test]
    async fn h2_closed_before_headers_redials_once_and_delivers_seq() {
        let (client, server) = tokio::io::duplex(8192);
        let (send, driver) = h2::client::handshake(client).await.unwrap();
        drop(server);
        driver.await.unwrap_err();
        let (uplink, mut peers) = local_h2_uplink();
        let mut sink = BatchSink::H2 { send, uplink };
        let client = async {
            post_h2_seq(&mut sink).await.unwrap();
            drop(sink);
        };
        let server = async {
            let mut conn = h2::server::handshake(peers.recv().await.unwrap())
                .await
                .unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            assert_eq!(req.uri().path(), "/session/1");
            let driver = tokio::spawn(async move {
                assert!(conn.accept().await.is_none());
            });
            let mut body = req.into_body();
            let mut bytes = Vec::new();
            while let Some(chunk) = body.data().await {
                bytes.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(bytes, b"ab");
            respond
                .send_response(http::Response::new(()), true)
                .unwrap();
            driver.await.unwrap();
            assert!(peers.recv().await.is_none());
        };
        tokio::join!(client, server);
    }

    #[tokio::test]
    async fn h2_reset_during_response_body_fails_without_replaying_seq() {
        let (uplink, mut peers) = local_h2_uplink();
        let (send, connection) = h2::client::Builder::new()
            .initial_window_size(1)
            .handshake(uplink().await.unwrap())
            .await
            .unwrap();
        tokio::spawn(connection);
        let peer = peers.recv().await.unwrap();
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(peer).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            assert_eq!(req.uri().path(), "/session/1");
            let driver = tokio::spawn(async move {
                assert!(conn.accept().await.is_none());
            });
            let mut request = req.into_body();
            while let Some(chunk) = request.data().await {
                chunk.unwrap();
            }
            let mut body = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            body.send_data(Bytes::from_static(b"x"), false).unwrap();
            body.reserve_capacity(1);
            std::future::poll_fn(|cx| body.poll_capacity(cx))
                .await
                .unwrap()
                .unwrap();
            body.send_reset(h2::Reason::CANCEL);
            driver.await.unwrap();
        });
        let mut sink = BatchSink::H2 { send, uplink };
        let result = post_h2_seq(&mut sink).await;
        drop(sink);
        assert_eq!(peers.len(), 0);
        server.await.unwrap();
        assert!(result.is_err());
    }

    struct ScriptWriter {
        writes: &'static [usize],
        flush_error: bool,
    }

    impl AsyncWrite for ScriptWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let Some((&limit, rest)) = self.writes.split_first() else {
                return Poll::Ready(Ok(buf.len()));
            };
            self.writes = rest;
            Poll::Ready(if limit == 0 {
                Err(io::ErrorKind::BrokenPipe.into())
            } else {
                Ok(limit.min(buf.len()))
            })
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(if self.flush_error {
                Err(io::ErrorKind::BrokenPipe.into())
            } else {
                Ok(())
            })
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn scripted_stream(
        response: &'static [u8],
        writes: &'static [usize],
        flush_error: bool,
    ) -> BoxDuplex {
        Box::new(tokio::io::join(
            response,
            ScriptWriter {
                writes,
                flush_error,
            },
        ))
    }

    async fn scripted_post(
        writes: &'static [usize],
        flush_error: bool,
        previous_response: Option<&'static [u8]>,
        retry_writes: &'static [usize],
    ) -> (io::Result<()>, usize) {
        let mut conn = H1UploadConn::new(
            scripted_stream(previous_response.unwrap_or_default(), writes, flush_error),
            HEAD_BUDGET,
        );
        if previous_response.is_some() {
            conn.post("/session/0", "localhost", &[], b"x")
                .await
                .unwrap();
        }
        post_with_redial(conn, retry_writes).await
    }

    async fn post_with_redial(
        conn: H1UploadConn<BoxDuplex>,
        retry_writes: &'static [usize],
    ) -> (io::Result<()>, usize) {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut sink = BatchSink::H1 {
            conn: Some(conn),
            uplink: Arc::new(move || {
                tx.send(()).unwrap();
                Box::pin(async move { Ok(scripted_stream(b"", retry_writes, false)) })
            }),
        };
        let plan = XHttpDialPlan {
            cfg: Default::default(),
            host: "localhost".into(),
            mode: XHttpMode::PacketUp,
            version: HttpVersion::H1,
            reality: false,
        };
        let result = sink
            .post_pieces(&plan, "session", 1, 2, &[Bytes::from_static(b"ab")])
            .await;
        (result, rx.len())
    }

    #[tokio::test]
    async fn h1_first_write_error_after_inner_progress_is_terminal() {
        struct Layer(DuplexStream);

        impl AsyncWrite for Layer {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                assert!(matches!(
                    Pin::new(&mut self.0).poll_write(cx, &buf[..1]),
                    Poll::Ready(Ok(1))
                ));
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }

        let (inner, mut peer) = tokio::io::duplex(1);
        let conn = H1UploadConn::new(
            Box::new(tokio::io::join(&b""[..], Layer(inner))) as BoxDuplex,
            HEAD_BUDGET,
        );
        let (result, redials) = post_with_redial(conn, &[]).await;
        assert_eq!(peer.read_u8().await.unwrap(), b'P');
        assert_eq!(redials, 0);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn h1_post_is_not_replayed_after_write_progress() {
        for (writes, flush_error) in [
            (&[1, 0][..], false),
            (&[usize::MAX, 1, 0], false),
            (&[], true),
        ] {
            let (result, redials) = scripted_post(writes, flush_error, None, &[]).await;
            assert_eq!(redials, 0);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        }
    }

    #[tokio::test]
    async fn failed_h1_upload_connection_refuses_further_posts() {
        let stream = tokio::io::join(
            &b""[..],
            ScriptWriter {
                writes: &[1, 0],
                flush_error: false,
            },
        );
        let mut conn = H1UploadConn::new(stream, HEAD_BUDGET);
        assert!(
            conn.post("/session/0", "localhost", &[], b"a")
                .await
                .is_err()
        );
        assert!(conn.is_dead());
        assert!(
            conn.post("/session/1", "localhost", &[], b"b")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cancelled_h1_post_leaves_connection_dead() {
        let (stream, mut peer) = tokio::io::duplex(1);
        let mut conn = H1UploadConn::new(stream, HEAD_BUDGET);
        tokio::select! {
            biased;
            _ = conn.post("/session/0", "localhost", &[], b"a") => panic!("head should be blocked"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(peer.read_u8().await.unwrap(), b'P');
        assert!(conn.is_dead());
        assert!(
            conn.post("/session/1", "localhost", &[], b"b")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn h1_drain_failure_retries_once_unless_peer_rejected() {
        for retry_fails in [false, true] {
            let retry = if retry_fails { &[0][..] } else { &[] };
            let (result, redials) = scripted_post(&[], false, Some(b""), retry).await;
            assert_eq!(redials, 1);
            assert_eq!(result.is_err(), retry_fails);
        }
        let (result, redials) =
            scripted_post(&[], false, Some(b"HTTP/1.1 413 Rejected\r\n\r\n"), &[]).await;
        assert_eq!(redials, 0);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    fn h1_fixture(
        cap: i64,
        delay_ms: u64,
    ) -> (
        XHttpDialPlan,
        BatchSink,
        mpsc::Receiver<BufReader<DuplexStream>>,
    ) {
        let (dials, peers) = mpsc::channel(1);
        let sink = BatchSink::H1 {
            uplink: Arc::new(move || {
                let (client, peer) = tokio::io::duplex(128 * 1024);
                dials.try_send(BufReader::new(peer)).unwrap();
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    Ok(Box::new(client) as BoxDuplex)
                })
            }),
            conn: None,
        };
        let plan = XHttpDialPlan {
            cfg: XHttpConfig {
                sc_max_each_post_bytes: (cap, cap),
                ..Default::default()
            },
            host: "localhost".into(),
            mode: XHttpMode::PacketUp,
            version: HttpVersion::H1,
            reality: false,
        };
        (plan, sink, peers)
    }

    fn h1_upload(
        cap: i64,
        delay_ms: u64,
    ) -> (mpsc::Sender<Bytes>, mpsc::Receiver<BufReader<DuplexStream>>) {
        let (plan, sink, peers) = h1_fixture(cap, delay_ms);
        let (tx, rx) = mpsc::channel(WRITE_QUEUE_CHUNKS);
        tokio::spawn(async move { batch_loop(rx, &plan, "session", sink).await.unwrap() });
        (tx, peers)
    }

    async fn read_post(peer: &mut BufReader<DuplexStream>, seq: usize) -> Vec<u8> {
        let mut line = String::new();
        peer.read_line(&mut line).await.unwrap();
        assert_eq!(line, format!("POST /session/{seq} HTTP/1.1\r\n"));
        let mut len = None;
        loop {
            line.clear();
            assert_ne!(peer.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some(value) = line.strip_prefix("Content-Length: ") {
                len = Some(value.trim().parse().unwrap());
            }
        }
        let mut body = vec![0; len.unwrap()];
        peer.read_exact(&mut body).await.unwrap();
        body
    }

    async fn download_tail() -> DownloadReader {
        let (client, mut peer) = tokio::io::duplex(128);
        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntail")
            .await
            .unwrap();
        let (reader, _) = H1BodyReader::connect(Box::new(client) as BoxDuplex, HEAD_BUDGET)
            .await
            .unwrap();
        DownloadReader::H1(reader)
    }

    #[tokio::test]
    async fn h2_flush_returns_before_response_but_shutdown_observes_it() {
        let (uplink, mut peers) = local_h2_uplink();
        let send = h2_connect(&uplink).await.unwrap();
        let plan = XHttpDialPlan {
            cfg: Default::default(),
            host: "localhost".into(),
            mode: XHttpMode::PacketUp,
            version: HttpVersion::H2,
            reality: false,
        };
        let mut stream = packet_stream(
            download_tail().await,
            &plan,
            "session",
            BatchSink::H2 { send, uplink },
        );
        stream.write_all(b"ab").await.unwrap();
        let mut conn = h2::server::handshake(peers.recv().await.unwrap())
            .await
            .unwrap();
        let (req, mut respond) = conn.accept().await.unwrap().unwrap();
        let driver = tokio::spawn(async move { assert!(conn.accept().await.is_none()) });
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
        let mut body = req.into_body();
        let mut bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes, b"ab");
        respond
            .send_response(http::Response::new(()), true)
            .unwrap();
        stream.shutdown().await.unwrap();
        driver.await.unwrap();
        assert!(peers.recv().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_shutdown_resumes_split_tail_without_waiting_for_final_h1_status() {
        let (plan, sink, mut peers) = h1_fixture(4, 10);
        let mut stream = packet_stream(download_tail().await, &plan, "session", sink);
        stream.write_all(b"ab").await.unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        stream.write_all(b"cdef").await.unwrap();
        assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
        assert_eq!(
            stream.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        let mut peer = peers.recv().await.unwrap();
        assert_eq!(read_post(&mut peer, 0).await, b"abcd");
        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        stream.shutdown().await.unwrap();
        assert_eq!(read_post(&mut peer, 1).await, b"ef");
        assert!(peer.fill_buf().await.unwrap().is_empty());
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"tail");
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_post_fails_drain_without_sending_queued_tail() {
        let (plan, sink, mut peers) = h1_fixture(2, 1);
        let mut stream = packet_stream(download_tail().await, &plan, "session", sink);
        stream.write_all(b"abcd").await.unwrap();
        let mut peer = peers.recv().await.unwrap();
        assert_eq!(read_post(&mut peer, 0).await, b"ab");
        peer.write_all(b"HTTP/1.1 413 Rejected\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(
            stream.shutdown().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            stream.flush().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            stream.shutdown().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(peer.fill_buf().await.unwrap().is_empty());
        assert!(peers.recv().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn h1_dial_preserves_rolling_batch_window_and_post_interval() {
        let (tx, mut peers) = h1_upload(100_000, 20);
        let start = tokio::time::Instant::now();
        tx.try_send(Bytes::from_static(b"ab")).unwrap();
        tokio::time::sleep(Duration::from_millis(4)).await;
        tx.try_send(Bytes::from_static(b"cd")).unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
        tx.try_send(Bytes::from_static(b"ef")).unwrap();
        tokio::time::sleep(Duration::from_millis(6)).await;
        tx.try_send(Bytes::from_static(b"gh")).unwrap();
        drop(tx);
        let mut peer = peers.recv().await.unwrap();
        assert_eq!(read_post(&mut peer, 0).await, b"abcdef");
        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(read_post(&mut peer, 1).await, b"gh");
        assert_eq!(start.elapsed(), Duration::from_millis(41));
        assert!(peers.recv().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn h1_first_nonempty_write_overlaps_dial_with_batch_collection() {
        for delay_ms in [1, 10, 20] {
            let (tx, mut peers) = h1_upload(100_000, delay_ms);
            tx.try_send(Bytes::new()).unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(peers.is_empty());
            let start = tokio::time::Instant::now();
            tx.try_send(Bytes::from_static(b"ab")).unwrap();
            let mut peer = peers.recv().await.unwrap();
            assert_eq!(read_post(&mut peer, 0).await, b"ab");
            assert_eq!(start.elapsed(), Duration::from_millis(delay_ms.max(5)));
            drop(tx);
            assert!(peers.recv().await.is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn prequeued_h1_burst_fills_posts_before_sending_tail() {
        let (tx, mut peers) = h1_upload(100_000, 20);
        let mut burst = Vec::new();
        for value in 0..8 {
            let chunk = vec![value; 64 * 1024];
            burst.extend_from_slice(&chunk);
            tx.try_send(Bytes::from(chunk)).unwrap();
        }
        drop(tx);
        let mut peer = peers.recv().await.unwrap();
        for (seq, expected) in burst.chunks(100_000).enumerate() {
            if seq != 0 {
                peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
            assert_eq!(read_post(&mut peer, seq).await, expected);
        }
        assert!(peer.fill_buf().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn dial_rejects_stream_modes_over_h1_without_dialing() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let alpn_h1 = ["http/1.1".to_string()];
        for (reality, tls_alpn) in [(false, None), (false, Some(alpn_h1.as_slice()))] {
            let version = crate::xhttp::decide_http_version(reality, tls_alpn);
            assert_eq!(version, HttpVersion::H1);
            for mode in [XHttpMode::StreamOne, XHttpMode::StreamUp] {
                let dials = Arc::new(AtomicUsize::new(0));
                let counter = Arc::clone(&dials);
                let factory: StreamFactory = Arc::new(move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async move {
                        Err::<BoxDuplex, _>(io::Error::other("factory must not be called"))
                    })
                });
                let plan = XHttpDialPlan {
                    cfg: XHttpConfig::default(),
                    host: "localhost".into(),
                    mode,
                    version,
                    reality,
                };
                let err = match dial(plan, factory, None).await {
                    Ok(_) => panic!("stream modes over h1 must be rejected"),
                    Err(err) => err,
                };
                assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
                assert_eq!(dials.load(Ordering::SeqCst), 0);
                let message = err.to_string();
                assert!(message.contains("HTTP/2"), "{message}");
                assert!(message.contains("http/1.1"), "{message}");
                assert!(message.contains("plaintext"), "{message}");
                assert!(message.contains("\"auto\""), "{message}");
                assert!(message.contains("\"packet-up\""), "{message}");
                assert!(!message.contains("security=reality"), "{message}");
            }
        }
    }

    #[tokio::test]
    async fn dial_allows_auto_and_packet_up_over_h1() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        for mode in [XHttpMode::Auto, XHttpMode::PacketUp] {
            let dials = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&dials);
            let factory: StreamFactory = Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move { Err::<BoxDuplex, _>(io::Error::other("fake dial failure")) })
            });
            let plan = XHttpDialPlan {
                cfg: XHttpConfig::default(),
                host: "localhost".into(),
                mode,
                version: HttpVersion::H1,
                reality: false,
            };
            let err = match dial(plan, factory, None).await {
                Ok(_) => panic!("fake dial must fail"),
                Err(err) => err,
            };
            assert_ne!(err.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(err.to_string(), "fake dial failure");
            assert_eq!(dials.load(Ordering::SeqCst), 1);
        }
    }
}
