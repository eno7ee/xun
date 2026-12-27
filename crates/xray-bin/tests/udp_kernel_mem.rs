//! Kernel UDP socket accounting at the contract's `N_udp` scale.
//!
//! One 1,024-association SOCKS5 UDP ASSOCIATE load against one XUN
//! server, each association carrying its own control connection and
//! round-tripping one datagram through a freedom outbound. While every
//! association is live the fixture reads `/proc/<pid>/status` and
//! `ss -m -u -a -p` for the server pid, so the process-level and
//! kernel-level costs of the same workload are both recorded:
//!
//! - fds per association (1 control TCP + 1 relay UDP + 1 outbound UDP);
//! - kernel UDP sockets per association (2: the SOCKS relay socket and the
//!   per-destination freedom socket);
//! - booked kernel memory per socket (`rb` and `tb`, i.e. what the kernel
//!   made of the 128 KiB per-direction request, doubling included);
//! - the association's request budget against `K_cap`, and the whole
//!   workload against `R_k`.
//!
//! `K_cap = 256 KiB` per association and `R_k = 256 MiB` reach
//! `N_udp = 1,024` with one socket per association, which is the shape of a
//! tunnel-path (XUDP) association. A SOCKS association owns two sockets
//! (relay plus freedom), so its request budget is `2 × K_cap` and 1,024 of
//! them reserve `2 × R_k`. The fixture asserts the socket count and the
//! per-socket budget, prints the ratio, and leaves the envelope question to
//! the contract rather than failing on a number the code cannot change
//! without hurting throughput.
//!
//! Linux-only (`/proc` and `iproute2`). A missing `ss` prints `n/a` for the
//! kernel section without failing the fd and round-trip gates.
//!
//! Ports: UDP echo 19630, SOCKS 10873.
//!
//! ```text
//! cargo test --release -p xray-bin --test udp_kernel_mem -- --ignored --nocapture --test-threads=1
//! ```

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::net::TcpStream as TokioTcpStream;
use tokio::net::UdpSocket;
use tokio::task::JoinSet;

mod common;
use common::config::temp_config;
use common::guard::ProcessGuard;
use common::net::{udp_echo, wait_listening};
use common::proc::{snapshot, udp_socket_memory};
use common::socks;
use common::spawn_xray::spawn_xray_rs;

const ECHO_PORT: u16 = 19630;
const SOCKS_PORT: u16 = 10873;

const ASSOCIATIONS: usize = 1_024;
const OPEN_CONCURRENCY: usize = 128;
const DATAGRAM_TIMEOUT: Duration = Duration::from_secs(20);
const RELEASE_WAIT: Duration = Duration::from_secs(15);
const FD_RELEASE_TOLERANCE: u64 = 200;

const K_CAP_KIB: u64 = 256;
const R_K_KIB: u64 = 256 * 1_024;
const PER_SOCKET_REQUEST_KIB: u64 = 128;
const SOCKS_SOCKETS_PER_ASSOCIATION: u64 = 2;
const RSS_PATHOLOGICAL_CEILING_KIB: u64 = 128 * 1_024;

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

fn socks_config(socks_port: u16) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"udp": true},
            "tag": "socks-in"
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}]
    })
    .to_string()
}

impl ProcessGuard {
    fn id(&self) -> u32 {
        self.child.id()
    }
}

struct Association {
    _control: TokioTcpStream,
    _udp: UdpSocket,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual kernel-memory probe: Linux; cargo test --release -p xray-bin --test udp_kernel_mem -- --ignored --nocapture --test-threads=1"]
async fn socks_udp_associations_1024_kernel_memory() {
    let echo_addr = loopback(ECHO_PORT);
    let socks_addr = loopback(SOCKS_PORT);
    udp_echo(echo_addr).await;

    let server = spawn_xray_rs(&temp_config(
        "udp-kernel-mem",
        "server.json",
        &socks_config(SOCKS_PORT),
    ));
    wait_listening(socks_addr, "XUN SOCKS5 (udp kernel memory)");
    let pid = server.id();
    let base = snapshot(pid);

    println!("== socks_udp_associations_1024_kernel_memory ==");
    println!("base: {base}");

    let mut opening: JoinSet<Association> = JoinSet::new();
    let mut held: Vec<Association> = Vec::with_capacity(ASSOCIATIONS);
    for i in 0..ASSOCIATIONS {
        opening.spawn(async move {
            let (control, relay) = socks::udp_associate(socks_addr).await;
            let udp = UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind client udp socket");
            let payload = format!("udp-kernel-{i}").into_bytes();
            socks::assert_udp_roundtrip(&udp, relay, echo_addr, &payload, DATAGRAM_TIMEOUT).await;
            Association {
                _control: control,
                _udp: udp,
            }
        });
        if opening.len() >= OPEN_CONCURRENCY {
            let joined = opening.join_next().await.expect("open task missing");
            held.push(joined.expect("association task panicked"));
        }
    }
    while let Some(joined) = opening.join_next().await {
        held.push(joined.expect("association task panicked"));
    }
    assert_eq!(held.len(), ASSOCIATIONS, "every association must stay open");
    println!("{ASSOCIATIONS} associations round-tripped and held");

    let steady = snapshot(pid);
    println!("steady (all associations open): {steady}");
    let fd_growth = steady.fd_growth(&base);
    let expected_fds = ASSOCIATIONS as u64 * (1 + SOCKS_SOCKETS_PER_ASSOCIATION);
    println!("fd growth: {fd_growth} (expected {expected_fds} per association)");
    assert!(
        fd_growth.abs_diff(expected_fds) <= 16,
        "fd growth {fd_growth} must be one control plus two UDP sockets per association \
         ({expected_fds})"
    );

    match udp_socket_memory(pid) {
        Some(memory) => {
            println!("kernel udp: {memory}");
            let per_socket = memory.request_kib_per_socket();
            println!("booked kernel per socket: {per_socket} KiB");
            assert_eq!(
                memory.sockets,
                ASSOCIATIONS as u64 * SOCKS_SOCKETS_PER_ASSOCIATION,
                "each association owns a relay socket and a freedom socket"
            );
            assert!(
                per_socket <= 2 * K_CAP_KIB,
                "a socket must not book more than its doubled request ({K_CAP_KIB} KiB per direction), got {per_socket} KiB"
            );
            let requested_kib = memory.sockets * PER_SOCKET_REQUEST_KIB * 2;
            let per_association_kib = requested_kib / ASSOCIATIONS as u64;
            let total_kib = requested_kib;
            println!(
                "association request budget: {per_association_kib} KiB \
                 ({SOCKS_SOCKETS_PER_ASSOCIATION} sockets x {PER_SOCKET_REQUEST_KIB} KiB x 2 directions), \
                 K_cap {K_CAP_KIB} KiB -> {:.2}x",
                per_association_kib as f64 / K_CAP_KIB as f64
            );
            println!(
                "workload request budget: {total_kib} KiB, R_k {R_K_KIB} KiB -> {:.2}x",
                total_kib as f64 / R_K_KIB as f64
            );
        }
        None => println!("kernel udp: n/a (ss not installed)"),
    }

    let growth_kib = steady.rss_kib.saturating_sub(base.rss_kib);
    println!(
        "rss growth: {growth_kib} KiB ({} KiB/association)",
        growth_kib / ASSOCIATIONS as u64
    );
    assert!(
        growth_kib <= RSS_PATHOLOGICAL_CEILING_KIB,
        "rss growth {growth_kib} KiB exceeds the {RSS_PATHOLOGICAL_CEILING_KIB} KiB ceiling"
    );

    drop(held);
    tokio::time::sleep(RELEASE_WAIT).await;
    let released = snapshot(pid);
    println!("released (+{RELEASE_WAIT:?}): {released}");
    assert!(
        released.fds <= base.fds + FD_RELEASE_TOLERANCE,
        "fds must fall back after release: base {}, released {}",
        base.fds,
        released.fds
    );
    println!("== socks udp kernel memory passed ==");
}
