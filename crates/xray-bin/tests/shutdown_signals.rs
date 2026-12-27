//! Process-level shutdown semantics: signal-driven exit codes, the drain
//! window's `/readyz` state, and port release after exit.
//!
//! Each test spawns one XUN process serving a no-auth SOCKS5 inbound, a
//! freedom outbound and the local stats API, then drives OS signals and
//! asserts the exit-code matrix:
//!
//! - idle server: SIGINT or SIGTERM drains instantly and exits 0, the
//!   listening port is released;
//! - a held connection (SOCKS CONNECT to a local echo, never closed) keeps
//!   a relay task active: `/readyz` reports `503 stopping` during the drain,
//!   and budget expiry force-exits 2;
//! - a second signal while draining skips the rest of the budget and exits 2
//!   immediately;
//! - `shutdownGracePeriod: 0` skips the drain and force-exits 2 right away.
//!
//! Unix-only: SIGTERM/SIGINT delivery has no portable Windows equivalent
//! (there the binary keeps Ctrl-C best-effort and this harness compiles to
//! nothing).
//!
//! Ports: SOCKS 10830/10833/10834/10835/10836, API 10904-10908, echo
//! 19198/19212/19213 (one disjoint set per test; e2e binaries run in
//! parallel).

#![cfg(unix)]

use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

mod common;
use common::guard::ProcessGuard;
use common::net::{self, wait_listening};
use common::socks;
use common::spawn_xray::spawn_xray_rs;

const EXIT_TIMEOUT: Duration = Duration::from_secs(15);
/// Budget for a still-active second-signal abort: long enough that the
/// drain cannot finish on its own, short enough to bound a stuck run.
const LONG_GRACE_SECS: u64 = 30;
/// Budget for the natural-expiry forced exit: short but probeable.
const DRAIN_GRACE_SECS: u64 = 2;

fn temp_config(name: &str, content: String) -> String {
    common::config::temp_config("shutdown-e2e", name, &content)
}

fn server_config(grace: u64, socks_port: u16, api_port: u16) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "tag": "socks-in"
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"}
        ],
        "api": {"listen": format!("127.0.0.1:{api_port}")},
        "shutdownGracePeriod": grace
    })
    .to_string()
}

fn spawn_server(grace: u64, socks_port: u16, api_port: u16) -> ProcessGuard {
    let name = format!("server-{socks_port}.json");
    let path = temp_config(&name, server_config(grace, socks_port, api_port));
    let guard = spawn_xray_rs(&path);
    wait_listening(net::loopback_addr(socks_port), "XUN SOCKS inbound");
    guard
}

/// A SOCKS CONNECT to the echo that stays open, holding one relay task
/// across the shutdown. The returned stream must live until the signal.
async fn hold_connection(socks_port: u16, echo_port: u16) -> TcpStream {
    socks::connect_async(
        net::loopback_addr(socks_port),
        net::loopback_addr(echo_port),
    )
    .await
    .expect("socks connect to echo")
}

impl ProcessGuard {
    /// Poll the child until it exits or the timeout passes; `None` means
    /// still running at the deadline.
    fn wait_for(&mut self, timeout: Duration) -> Option<i32> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.child.try_wait().expect("poll child") {
                Some(status) => return status.code(),
                None if Instant::now() >= deadline => return None,
                None => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }
}

fn send_signal(guard: &ProcessGuard, sig: libc::c_int) {
    let pid = guard.child.id() as libc::pid_t;
    // SAFETY: `pid` is the live child's pid and `kill` only reads the two
    // scalars.
    assert_eq!(unsafe { libc::kill(pid, sig) }, 0, "kill({sig})");
}

/// One `/readyz` probe; the API never needs a token.
async fn readyz(api_port: u16) -> (u16, String) {
    let mut stream = TcpStream::connect(net::loopback_addr(api_port))
        .await
        .expect("connect api");
    stream
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: api\r\nConnection: close\r\n\r\n")
        .await
        .expect("write readyz request");
    let mut raw = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("readyz timeout")
        .expect("read readyz response");
    assert!(read > 0, "empty readyz response");
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n").expect("response shape");
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("status line");
    (status, body.to_string())
}

/// Poll `/readyz` until it reports the draining state (503), giving the
/// signal a moment to land.
async fn wait_stopping(api_port: u16) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (status, body) = readyz(api_port).await;
        if status == 503 && body.contains("stopping") {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "/readyz never reported stopping (last: {status} {body})"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// After the process is gone nothing may accept on the port.
async fn assert_port_closed(port: u16) {
    for _ in 0..50 {
        if TcpStream::connect(net::loopback_addr(port)).await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("port {port} still accepting after the process exited");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigint_idle_exits_zero() {
    let mut server = spawn_server(15, 10830, 10904);
    let (status, body) = readyz(10904).await;
    assert_eq!(status, 200, "{body}");

    send_signal(&server, libc::SIGINT);
    assert_eq!(server.wait_for(EXIT_TIMEOUT), Some(0), "SIGINT must exit 0");
    assert_port_closed(10830).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_idle_exits_zero() {
    let mut server = spawn_server(15, 10833, 10905);

    send_signal(&server, libc::SIGTERM);
    assert_eq!(
        server.wait_for(EXIT_TIMEOUT),
        Some(0),
        "clean SIGTERM drain must exit 0"
    );
    assert_port_closed(10833).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drain_reports_stopping_then_forces_exit_2() {
    net::spawn_tcp_echo_thread(net::loopback_addr(19198));
    let mut server = spawn_server(DRAIN_GRACE_SECS, 10834, 10906);
    let _held = hold_connection(10834, 19198).await;

    send_signal(&server, libc::SIGTERM);
    wait_stopping(10906).await;

    // The drain cannot finish (held relay): budget expiry force-exits 2.
    assert_eq!(
        server.wait_for(EXIT_TIMEOUT),
        Some(2),
        "expired drain with active connections must exit 2"
    );
    assert_port_closed(10834).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_signal_aborts_drain_with_exit_2() {
    net::spawn_tcp_echo_thread(net::loopback_addr(19212));
    let mut server = spawn_server(LONG_GRACE_SECS, 10835, 10907);
    let _held = hold_connection(10835, 19212).await;

    send_signal(&server, libc::SIGTERM);
    wait_stopping(10907).await;
    send_signal(&server, libc::SIGTERM);

    // Far below the 30 s budget: the abort, not the expiry, ended it.
    assert_eq!(
        server.wait_for(Duration::from_secs(5)),
        Some(2),
        "second signal must abort the drain with exit 2"
    );
    assert_port_closed(10835).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_grace_forces_exit_2_immediately() {
    net::spawn_tcp_echo_thread(net::loopback_addr(19213));
    let mut server = spawn_server(0, 10836, 10908);
    let _held = hold_connection(10836, 19213).await;

    send_signal(&server, libc::SIGTERM);
    assert_eq!(
        server.wait_for(Duration::from_secs(5)),
        Some(2),
        "zero grace must force-exit 2 without draining"
    );
    assert_port_closed(10836).await;
}
