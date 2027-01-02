use super::*;
use tokio::io::{AsyncReadExt, BufWriter, duplex};

const RESPONSE_ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

fn handler(sniff: bool, dispatcher: Dispatcher) -> HttpInbound {
    let config = serde_json::from_value(serde_json::json!({
        "protocol":"http","port":1080,"tag":"web",
        "sniffing":{"enabled":sniff,"destOverride":["http"]}
    }))
    .unwrap();
    HttpInbound::new(
        &config,
        HttpSettings::default(),
        Arc::new(dispatcher),
        Arc::new(StatsRegistry::new()),
    )
}

#[tokio::test(start_paused = true)]
async fn connect_flushes_before_sniffing_but_not_before_unsniffed_dial() {
    for sniff in [true, false] {
        let proxy = handler(sniff, Dispatcher::empty());
        let (mut client, socket) = duplex(4096);
        client
            .write_all(b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org\r\n\r\n")
            .await
            .unwrap();
        let task = tokio::spawn(async move {
            proxy
                .handle_connection(
                    BufWriter::new(socket),
                    "127.0.0.1:1".parse().unwrap(),
                    HANDSHAKE_TIMEOUT,
                )
                .await
        });
        let mut buf = [0; RESPONSE_ESTABLISHED.len()];
        if sniff {
            tokio::time::timeout(Duration::from_millis(10), client.read_exact(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(buf, RESPONSE_ESTABLISHED);
        } else {
            assert_eq!(client.read(&mut buf).await.unwrap(), 0);
        }
        drop(client);
        assert!(task.await.unwrap().is_err());
    }
}

fn direct() -> HttpInbound {
    let outbound =
        serde_json::from_value(serde_json::json!({"protocol":"freedom","tag":"direct"})).unwrap();
    handler(false, Dispatcher::build(None, &[], &[outbound]).unwrap())
}

fn run(proxy: HttpInbound) -> tokio::io::DuplexStream {
    let (client, socket) = duplex(8192);
    tokio::spawn(async move {
        let _ = proxy
            .handle_connection(socket, "127.0.0.1:1".parse().unwrap(), HANDSHAKE_TIMEOUT)
            .await;
    });
    client
}

async fn head(stream: &mut (impl AsyncRead + Unpin)) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(stream.read_u8().await.unwrap());
        assert!(bytes.len() <= MAX_HEAD_BYTES);
    }
    String::from_utf8(bytes).unwrap().to_ascii_lowercase()
}

#[tokio::test]
async fn keepalive_switches_origin_on_the_same_client() {
    tokio::time::timeout(Duration::from_secs(4), async {
        let mut client = run(direct());
        let a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for (origin, path) in [(&a, "a"), (&b, "b")] {
            let addr = origin.local_addr().unwrap();
            let get = format!(
                "GET http://{addr}/{path} HTTP/1.1\r\nHost: {addr}\r\nProxy-Connection: keep-alive\r\n\r\n"
            );
            client.write_all(get.as_bytes()).await.unwrap();
            let (mut socket, _) = origin.accept().await.unwrap();
            let request = head(&mut socket).await;
            assert!(request.starts_with(&format!("get /{path} http/1.1\r\n")));
            assert!(request.contains(&format!("host: {addr}\r\n")));
            let response = format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{path}");
            socket.write_all(response.as_bytes()).await.unwrap();
            assert!(head(&mut client).await.contains("proxy-connection: keep-alive"));
            assert_eq!(client.read_u8().await.unwrap(), path.as_bytes()[0]);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn streams_chunked_then_reuses_only_the_client_after_a_bounded_response() {
    tokio::time::timeout(Duration::from_secs(3), chunked_exchange())
        .await
        .unwrap();
}

async fn chunked_exchange() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client = run(direct());
    client.write_all(format!("POST http://{addr}?q=1 HTTP/1.1\r\nHost: wrong\r\nProxy-Connection: keep-alive\r\nTransfer-Encoding: chunked\r\nTrailer: X-Trailer, X-Drop, Authorization, Content-Length\r\nTrailer: Proxy-Authorization, Cookie, Transfer-Encoding\r\nConnection: X-Drop, keep-alive\r\nX-Drop: private\r\nKeep-Alive: timeout=5\r\nExpect: 100-continue\r\n\r\n").as_bytes()).await.unwrap();
    let (mut origin, _) = listener.accept().await.unwrap();
    let request = head(&mut origin).await;
    assert!(request.starts_with("post /?q=1 http/1.1"), "{request}");
    assert!(request.contains("transfer-encoding: chunked"));
    assert!(!request.contains("private") && !request.contains("keep-alive"));
    assert!(request.contains("trailer: x-trailer\r\n"), "{request}");
    assert!(!request.contains("authorization") && !request.contains("cookie"));
    assert!(head(&mut client).await.contains("100 continue"));
    origin
        .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
        .await
        .unwrap();
    client.write_all(b"3\r\nabc\r\n").await.unwrap();
    let mut chunk = [0; 8];
    origin.read_exact(&mut chunk).await.unwrap();
    assert_eq!(&chunk, b"3\r\nabc\r\n");
    client
        .write_all(
            format!("0\r\nX-Trailer: good\r\nX-Drop: private\r\nProxy-Authorization: private\r\nCookie: private\r\nX-Undeclared: private\r\n\r\nHEAD http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
    assert_eq!(head(&mut origin).await, "0\r\nx-trailer: good\r\n\r\n");
    origin.write_all(b"HTTP/1.1 200 OK\r\nConnection: close, X-Hide\r\nX-Hide: private\r\nContent-Length: 2\r\n\r\nokEXTRA").await.unwrap();
    let response = head(&mut client).await;
    assert!(response.starts_with("http/1.1 200 "));
    assert!(response.contains("proxy-connection: keep-alive") && !response.contains("private"));
    assert_eq!(client.read_u16().await.unwrap(), u16::from_be_bytes(*b"ok"));
    let (mut next, _) = listener.accept().await.unwrap();
    assert!(head(&mut next).await.starts_with("head / http/1.1"));
    next.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 77\r\n\r\n")
        .await
        .unwrap();
    assert!(head(&mut client).await.contains("content-length: 77"));
    assert_eq!(client.read(&mut chunk).await.unwrap(), 0);
}

#[tokio::test]
async fn cancelling_a_partial_response_closes_the_driver_and_settles_once() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy = direct();
        let stats = proxy.stats.clone();
        let (mut client, socket) = duplex(4096);
        let task = tokio::spawn(async move {
            proxy
                .handle_connection(socket, "127.0.0.1:1".parse().unwrap(), HANDSHAKE_TIMEOUT)
                .await
        });
        client
            .write_all(format!("GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let (mut origin, _) = listener.accept().await.unwrap();
        let sent = head(&mut origin).await;
        let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx";
        origin.write_all(partial).await.unwrap();
        assert!(head(&mut client).await.contains("200 ok"));
        assert_eq!(client.read_u8().await.unwrap(), b'x');
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(origin.read(&mut [0]).await.unwrap(), 0);
        for tag in ["inbound>>>web", "outbound>>>direct"] {
            assert_eq!(
                stats.get(&format!("{tag}>>>traffic>>>uplink")),
                Some(sent.len() as i64)
            );
            assert_eq!(
                stats.get(&format!("{tag}>>>traffic>>>downlink")),
                Some(partial.len() as i64)
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fixed_body_stops_at_the_next_request_and_reauthenticates() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut proxy = direct();
    proxy.auth = HttpAuth::with_accounts(HashMap::from([("u".into(), "p".into())]));
    let stats = proxy.stats.clone();
    let mut client = run(proxy);
    let request = format!(
        "POST http://{addr}/ HTTP/1.1\r\nHost: other\r\nProxy-Authorization: bASiC dTpw\r\nProxy-Connection: keep-alive\r\nContent-Length: 4\r\n\r\ndataGET http://{addr}/ HTTP/1.1\r\nHost: other\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let (mut origin, _) = listener.accept().await.unwrap();
    let sent = head(&mut origin).await;
    assert!(sent.contains("content-length: 4") && sent.contains(&format!("host: {addr}")));
    assert!(!sent.contains("proxy-authorization"));
    let mut data = [0; 4];
    origin.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"data");
    let reply = b"HTTP/1.1 204 No Content\r\n\r\n";
    origin.write_all(reply).await.unwrap();
    assert!(head(&mut client).await.contains("204 no content"));
    assert!(
        head(&mut client)
            .await
            .contains("proxy-authenticate: basic")
    );
    assert_eq!(origin.read(&mut data).await.unwrap(), 0);
    for tag in ["inbound>>>web", "outbound>>>direct"] {
        assert_eq!(
            stats.get(&format!("{tag}>>>traffic>>>uplink")),
            Some((sent.len() + 4) as i64)
        );
        assert_eq!(
            stats.get(&format!("{tag}>>>traffic>>>downlink")),
            Some(reply.len() as i64)
        );
    }
}

#[tokio::test]
async fn connect_replays_buffered_payload_once() {
    for sniff in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut proxy = direct();
        proxy.sniffing = handler(sniff, Dispatcher::empty()).sniffing;
        let mut client = run(proxy);
        client
            .write_all(format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\npayload").as_bytes())
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        assert!(
            head(&mut client)
                .await
                .contains("200 connection established")
        );
        let (mut origin, _) = listener.accept().await.unwrap();
        let mut payload = Vec::new();
        origin.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"payload");
    }
}

#[tokio::test]
async fn no_body_does_not_forward_pipelined_bytes_or_reuse_an_unknown_length_response() {
    for reply in [
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\n\r\nok",
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = run(direct());
        let request = format!(
            "GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\nProxy-Connection: keep-alive\r\n\r\n"
        );
        client
            .write_all(request.repeat(2).as_bytes())
            .await
            .unwrap();
        let (mut origin, _) = listener.accept().await.unwrap();
        assert!(head(&mut origin).await.contains("connection: close"));
        origin.write_all(reply.as_bytes()).await.unwrap();
        origin.shutdown().await.unwrap();
        assert!(head(&mut client).await.contains("connection: close"));
        let mut data = Vec::new();
        client.read_to_end(&mut data).await.unwrap();
        assert!(data.windows(2).any(|w| w == b"ok"));
        assert_eq!(origin.read(&mut [0; 1]).await.unwrap(), 0);
    }
}

#[tokio::test]
async fn refuses_invalid_framing_and_unsupported_upgrades_before_dial() {
    for (headers, status) in [
        ("Content-Length: 1\r\nContent-Length: 3", 400),
        ("Transfer-Encoding: gzip, chunked", 400),
        ("Connection: Content-Length\r\nContent-Length: 4", 400),
        ("Upgrade: websocket\r\nConnection: Upgrade", 501),
    ] {
        let mut client = run(handler(false, Dispatcher::empty()));
        client
            .write_all(
                format!(
                    "GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n{headers}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        assert!(
            head(&mut client)
                .await
                .starts_with(&format!("http/1.1 {status}"))
        );
    }
}

#[tokio::test(start_paused = true)]
async fn incomplete_request_expires_under_one_header_budget() {
    let (mut client, socket) = duplex(1024);
    client.write_all(b"GET /").await.unwrap();
    let proxy = handler(false, Dispatcher::empty());
    let started = tokio::time::Instant::now();
    let result = proxy
        .handle_connection(socket, "127.0.0.1:1".parse().unwrap(), HANDSHAKE_TIMEOUT)
        .await;
    assert!(matches!(result, Err(ProxyError::Timeout)));
    assert_eq!(started.elapsed(), HANDSHAKE_TIMEOUT);
}

#[tokio::test]
async fn https_absolute_uri_is_rejected_before_dispatch() {
    let mut client = run(handler(false, Dispatcher::empty()));
    client
        .write_all(b"GET https://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n")
        .await
        .unwrap();
    assert!(head(&mut client).await.starts_with("http/1.1 400"));
}

#[test]
fn basic_scheme_is_case_insensitive_but_credentials_are_not() {
    assert_eq!(
        parse_basic_auth("bAsIc dTpw"),
        Some(("u".into(), "p".into()))
    );
    assert_eq!(parse_basic_auth("Bearer dTpw"), None);
}

#[tokio::test]
async fn forwards_declared_response_trailers_only_to_accepting_clients() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    for te in ["TE: trailers\r\nConnection: TE\r\n", ""] {
        let mut client = run(direct());
        client
            .write_all(
                format!("GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n{te}\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let (mut origin, _) = listener.accept().await.unwrap();
        let _ = head(&mut origin).await;
        origin.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum, Set-Cookie, X-Hide\r\nConnection: X-Hide\r\n\r\n2\r\nok\r\n0\r\nX-Checksum: good\r\nSet-Cookie: private\r\nX-Hide: private\r\n\r\n").await.unwrap();
        let response = head(&mut client).await;
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).await.unwrap();
        let body = String::from_utf8(bytes).unwrap().to_ascii_lowercase();
        assert_eq!(
            response.contains("trailer: x-checksum\r\n"),
            !te.is_empty(),
            "{response}"
        );
        assert_eq!(body.contains("x-checksum: good"), !te.is_empty(), "{body}");
        assert!(!body.contains("private"));
    }
}
