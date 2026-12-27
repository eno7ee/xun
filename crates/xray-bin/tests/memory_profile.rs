//! Manual heap profile of the held-connection state.
//!
//! Builds the full REALITY server in-process (same config shape as the
//! perf_baseline binary run), opens `CONNECTIONS` connections with the
//! perf_baseline protocol (handshake + VLESS + prime + 1 KiB probe
//! roundtrip), holds them, and reports DHAT heap deltas around the
//! connection phase. `dhat-heap.json` is written for per-backtrace
//! attribution of the live bytes.
//!
//! The client side (RealityConnector + its transports) shares the heap;
//! its allocations carry distinct backtraces, so the JSON attribution
//! separates them from server-side state.
//!
//! Run:
//! ```text
//! cargo test --release -p xray-bin --features dhat-heap \
//!   --test memory_profile -- --ignored --nocapture
//! ```
#![cfg(feature = "dhat-heap")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use dhat::Alloc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[global_allocator]
static ALLOC: Alloc = Alloc;

use xray_proxy::config::Config;
use xray_proxy::inbound::{InboundConnection, InboundManager};
use xray_proxy::stats::StatsRegistry;
use xray_reality::handshake::RealityConnector;

mod common;
use common::{net, reality, vless};

const CONNECTIONS: usize = 1000;
const PROBE_BYTES: usize = 1024;

const PRIVATE_KEY: &str = "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE";
const PUBLIC_KEY: &str = "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4";
const SERVER_NAME: &str = "addons.mozilla.org";
const SHORT_ID: &str = "abcd1234";
const UUID: &str = "12345678-1234-1234-1234-123456789abc";

fn server_config(echo_addr: SocketAddr, port: u16) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [common::inbound::reality_inbound(
            port,
            &echo_addr.to_string(),
            UUID,
            SERVER_NAME,
            PRIVATE_KEY,
            SHORT_ID,
            Some(60000),
        )],
        "outbounds": [{"protocol": "freedom", "settings": {
            "finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]
        }}]
    })
    .to_string()
}

fn print_stats(label: &str, stats: dhat::HeapStats) {
    println!(
        "{:<28} total {:>10} blocks {:>12} bytes | live {:>9} blocks {:>11} bytes",
        label, stats.total_blocks, stats.total_bytes, stats.curr_blocks, stats.curr_bytes,
    );
}

/// Bind a listener for the REALITY inbound, build the in-process server
/// from `json`, and serve until the process exits.
async fn start_in_process_server(json: &str, listener: TcpListener) {
    let config = Config::from_json(json).expect("parse server config");
    let compiled = config.compile().expect("compile server config");
    let manager = InboundManager::new();
    manager
        .init(&compiled, Arc::new(StatsRegistry::new()))
        .await
        .expect("init inbounds");
    let handler = manager
        .get_handler("vless-reality-in")
        .await
        .expect("reality handler registered");

    tokio::spawn(async move {
        loop {
            let (socket, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            socket.set_nodelay(true).ok();
            let handler = handler.clone();
            tokio::spawn(async move {
                let _ = handler
                    .handle(InboundConnection {
                        source: peer,
                        local_addr: None,
                        original_dest: None,
                        tls_info: None,
                        stream: Box::new(socket),
                    })
                    .await;
            });
        }
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual memory profile; run with cargo test --release -p xray-bin --features dhat-heap --test memory_profile -- --ignored --nocapture"]
async fn memory_profile() {
    let dhat = dhat::Profiler::builder()
        .file_name(std::env::temp_dir().join("xun-dhat-heap.json"))
        .build();

    let echo_addr: SocketAddr = "127.0.0.1:19196".parse().unwrap();
    net::tcp_echo_on(echo_addr).await;

    // Bind the REALITY listener first so the config can carry its port.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let server_addr = listener.local_addr().unwrap();
    start_in_process_server(&server_config(echo_addr, server_addr.port()), listener).await;

    let connector = RealityConnector::new(reality::client_config(
        PUBLIC_KEY,
        SERVER_NAME,
        SHORT_ID,
        "chrome",
    ))
    .expect("connector")
    .with_timeout(Duration::from_secs(10));
    let request = vless::request_bytes(UUID, echo_addr.port());

    // Warm one connection so one-time lazy init (tables, fingerprint, ...)
    // lands outside the measured window.
    {
        let mut warm = reality::open_connection(&connector, server_addr, &request).await;
        warm.shutdown().await.ok();
    }

    let before = dhat::HeapStats::get();
    print_stats("before connections", before.clone());

    let mut transports = Vec::with_capacity(CONNECTIONS);
    let mut probe = vec![0u8; PROBE_BYTES];
    for i in 0..CONNECTIONS {
        let mut transport = reality::open_connection(&connector, server_addr, &request).await;
        transport.write_all(&probe).await.expect("probe write");
        transport.read_exact(&mut probe).await.expect("probe read");
        transports.push(transport);
        if (i + 1) % 250 == 0 {
            println!("  {} connections established", i + 1);
        }
    }

    tokio::time::sleep(Duration::from_millis(1500)).await;
    let held = dhat::HeapStats::get();
    println!("\n=== held: {} connections ===", CONNECTIONS);
    print_stats("after connect+hold", held.clone());
    let live_delta = held.curr_bytes as i64 - before.curr_bytes as i64;
    let per_conn_bytes = live_delta as f64 / CONNECTIONS as f64;
    let per_conn_blocks =
        (held.curr_blocks as i64 - before.curr_blocks as i64) as f64 / CONNECTIONS as f64;
    println!(
        "live heap delta: {} bytes total, {:.1} bytes/conn ({:.1} KiB/conn), {:.1} blocks/conn",
        live_delta,
        per_conn_bytes,
        per_conn_bytes / 1024.0,
        per_conn_blocks,
    );
    assert!(
        per_conn_bytes <= 208.0 * 1024.0,
        "live heap grew to {per_conn_bytes:.1} bytes/conn, budget is 208 KiB/conn"
    );
    assert!(
        per_conn_blocks <= 40.0,
        "live blocks grew to {per_conn_blocks:.1} blocks/conn, budget is 40"
    );
    println!(
        "profile json: {}",
        std::env::temp_dir().join("xun-dhat-heap.json").display()
    );

    drop(transports);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let freed = dhat::HeapStats::get();
    println!("\n=== after dropping client transports ===");
    print_stats("after drop", freed);
    drop(dhat);
}
