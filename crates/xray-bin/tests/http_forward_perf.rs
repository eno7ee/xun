#![cfg(target_os = "linux")]

mod common;

use common::config::temp_config;
use common::net::{loopback_addr, wait_listening};
use common::pattern::pattern_byte;
use common::proc::snapshot;
use common::spawn_xray::spawn_xray_rs;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

const CHUNK: usize = 64 * 1024;
const UPLOAD: usize = 16 * 1024 * 1024;
const FD_SLACK: u64 = 4;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "release HTTP forward stress with Linux process accounting"]
async fn content_length_responses_reuse_client_connections() {
    run("GET", 256, 8, 128 * 1024).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "release HTTP forward stress with Linux process accounting"]
async fn chunked_posts_stream_before_upload_completion() {
    run("POST", 8, 1, 64 * 1024).await;
}

async fn run(method: &'static str, clients: usize, rounds: usize, growth_kib: u64) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(loopback_addr(0)).unwrap();
    let listener = socket.listen(1024).unwrap();
    let origin = listener.local_addr().unwrap();
    let reserved = std::net::TcpListener::bind(loopback_addr(0)).unwrap();
    let proxy = reserved.local_addr().unwrap();
    let config = serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": proxy.port(), "protocol": "http",
            "settings": {}, "tag": "http-in"
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}]
    });
    let path = temp_config("http-forward-perf", method, &config.to_string());
    drop(reserved);
    let server = spawn_xray_rs(&path);
    wait_listening(proxy, "HTTP proxy");
    let pid = server.child.id();
    let base = snapshot(pid);
    println!("{method} pid={pid} baseline: {base}");

    let requests = clients * rounds;
    let uploading = method == "POST";
    let gate = Arc::new(Barrier::new(
        1 + clients + if uploading { clients } else { 0 },
    ));
    let mut workers = JoinSet::new();
    let started = Instant::now();
    for id in 0..clients {
        let gate = gate.clone();
        workers.spawn(async move {
            let socket = TcpStream::connect(proxy).await.unwrap();
            socket.set_nodelay(true).unwrap();
            let mut stream = BufReader::new(socket);
            let mut samples = Vec::with_capacity(rounds);
            for round in 0..rounds {
                let path = format!("/{id}/{round}");
                let framing = if uploading {
                    "Transfer-Encoding: chunked"
                } else {
                    "Proxy-Connection: keep-alive"
                };
                let request = format!(
                    "{method} http://{origin}{path} HTTP/1.1\r\nHost: {origin}\r\n{framing}\r\n\r\n"
                );
                let start = Instant::now();
                stream.write_all(request.as_bytes()).await.unwrap();
                if uploading {
                    upload(stream.get_mut(), id, &gate).await;
                }
                let response = head(&mut stream).await;
                assert_eq!(response[0], "HTTP/1.1 200 OK");
                assert!(response.contains(&format!("content-length: {}", path.len())));
                if !uploading {
                    assert!(response.iter().any(|h| h == "proxy-connection: keep-alive"));
                }
                let mut body = vec![0; path.len()];
                stream.read_exact(&mut body).await.unwrap();
                assert_eq!(body, path.as_bytes());
                if uploading || round > 0 {
                    samples.push(start.elapsed());
                }
            }
            samples
        });
    }

    let serve = async {
        let mut handlers = JoinSet::new();
        for _ in 0..requests {
            let (socket, _) = listener.accept().await.unwrap();
            handlers.spawn(handle(socket, method, gate.clone()));
        }
        while let Some(result) = handlers.join_next().await {
            result.unwrap();
        }
    };
    let sample = async {
        timeout(Duration::from_secs(30), gate.wait())
            .await
            .expect("first requests must reach origin before release");
        let held = snapshot(pid);
        println!("{method} in flight: {held}");
        let sockets = 2 * clients as u64;
        assert!(
            held.fd_growth(&base).abs_diff(sockets) <= FD_SLACK,
            "expected {sockets} active sockets: {held}"
        );
        gate.wait().await;
    };
    let collect = async {
        let mut samples = Vec::with_capacity(requests);
        while let Some(result) = workers.join_next().await {
            samples.extend(result.unwrap());
        }
        samples
    };
    let (_, _, mut samples) = timeout(Duration::from_secs(120), async {
        tokio::join!(serve, sample, collect)
    })
    .await
    .expect("HTTP forward workload stalled");
    let elapsed = started.elapsed().as_secs_f64();
    let measured = if uploading {
        requests
    } else {
        requests - clients
    };
    assert_eq!(samples.len(), measured);
    samples.sort_unstable();
    let percentile = |p: usize| samples[(measured * p).div_ceil(100) - 1];
    let phase = if uploading { "upload" } else { "reused" };
    println!(
        "{method} clients={clients} rounds={rounds} {:.1} requests/s, {phase} latency n={measured} p50={:?} p95={:?} p99={:?} max={:?}",
        requests as f64 / elapsed,
        percentile(50),
        percentile(95),
        percentile(99),
        samples.last().unwrap()
    );
    if uploading {
        println!(
            "POST {:.1} MiB/s",
            (clients * UPLOAD) as f64 / 1048576.0 / elapsed
        );
    }

    let released = timeout(Duration::from_secs(15), async {
        loop {
            let current = snapshot(pid);
            if current.fd_growth(&base) <= FD_SLACK {
                break current;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("FDs did not recover: {}", snapshot(pid)));
    println!("{method} released: {released}");
    sleep(Duration::from_secs(15)).await;
    let idle = snapshot(pid);
    println!("{method} released +15s: {idle}");
    assert!(idle.fd_growth(&base) <= FD_SLACK);
    #[cfg(target_env = "gnu")]
    assert!(
        idle.rss_kib <= base.rss_kib + 10 * 1024,
        "idle RSS growth exceeded 10 MiB: {idle}"
    );
    assert!(
        idle.peak_kib <= base.peak_kib + growth_kib,
        "HWM growth exceeded {growth_kib} KiB: {idle}"
    );
}

async fn head(stream: &mut BufReader<TcpStream>) -> Vec<String> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert!(line.ends_with("\r\n"), "incomplete HTTP line");
        if line == "\r\n" {
            return lines;
        }
        if !lines.is_empty() {
            line.make_ascii_lowercase();
        }
        lines.push(line.trim_end().to_owned());
    }
}

async fn handle(socket: TcpStream, method: &str, gate: Arc<Barrier>) {
    let mut stream = BufReader::new(socket);
    let request = head(&mut stream).await;
    let path = request[0]
        .strip_prefix(method)
        .unwrap()
        .strip_prefix(" /")
        .unwrap()
        .strip_suffix(" HTTP/1.1")
        .unwrap();
    let (id, round) = path.split_once('/').unwrap();
    if method == "POST" {
        assert!(request.iter().any(|h| h == "transfer-encoding: chunked"));
        assert!(!request.iter().any(|h| h.starts_with("content-length:")));
        check_chunks(&mut stream, id.parse().unwrap(), &gate).await;
    } else if round == "0" {
        hold(&gate).await;
    }
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n/{path}",
        path.len() + 1
    );
    stream.write_all(response.as_bytes()).await.unwrap();
}

async fn hold(gate: &Barrier) {
    gate.wait().await;
    gate.wait().await;
}

fn payload(id: usize, offset: usize) -> u8 {
    pattern_byte(offset + offset / CHUNK + id * 17)
}

async fn upload(stream: &mut TcpStream, id: usize, gate: &Barrier) {
    let mut buf = vec![0; CHUNK];
    let size = format!("{CHUNK:x}\r\n");
    for offset in (0..UPLOAD).step_by(CHUNK) {
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = payload(id, offset + i);
        }
        stream.write_all(size.as_bytes()).await.unwrap();
        stream.write_all(&buf).await.unwrap();
        stream.write_all(b"\r\n").await.unwrap();
        if offset == 0 {
            hold(gate).await;
        }
    }
    stream.write_all(b"0\r\n\r\n").await.unwrap();
}

async fn check_chunks(stream: &mut BufReader<TcpStream>, id: usize, gate: &Barrier) {
    let mut buf = vec![0; CHUNK];
    let mut offset = 0;
    loop {
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        let hex = line.strip_suffix("\r\n").unwrap();
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
        let size = usize::from_str_radix(hex, 16).unwrap();
        assert!(size <= UPLOAD - offset);
        let mut remaining = size;
        while remaining > 0 {
            let n = remaining.min(buf.len());
            stream.read_exact(&mut buf[..n]).await.unwrap();
            for (i, &byte) in buf[..n].iter().enumerate() {
                assert_eq!(
                    byte,
                    payload(id, offset + i),
                    "upload {id} byte {}",
                    offset + i
                );
            }
            if offset == 0 {
                hold(gate).await;
            }
            offset += n;
            remaining -= n;
        }
        let mut end = [0; 2];
        stream.read_exact(&mut end).await.unwrap();
        assert_eq!(&end, b"\r\n");
        if size == 0 {
            assert_eq!(offset, UPLOAD);
            return;
        }
    }
}
