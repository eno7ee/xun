//! Integration test (manual, report-only): DNS resolution performance of
//! the rs resolver's cache, measured end-to-end. The resolver-level cache
//! (`CacheEntry`/`cache_get_ttl`/`cache_put`, docs/design/resource-contract.md
//! §1.5) had no perf data: every sample below rides a real XUN process —
//! a SOCKS UDP association to the port-53 routing rule and the `dns`
//! outbound (the wiring dns_hijack_e2e proves), so each sample is the full
//! client → resolver → client round trip.
//!
//! 1. cache miss — 200 distinct names (`n<i>.perf.test`), each resolved
//!    once: the fake upstream answers every query and the resolver caches
//!    the record, so the distribution carries one full upstream round trip
//!    per sample;
//! 2. cache hit — one warm name resolved 5000 times consecutively: the
//!    upstream query counter must not move during the scenario (asserted —
//!    this is the correctness guard that proves the hits came from the
//!    cache), and the distribution shows the in-process hit cost.
//!
//! Latency lines are REPORT-ONLY; the upstream query-count asserts are the
//! only hard failures. Everything stays on loopback; no /proc usage.
//!
//! Ports (avoid every other test file): XUN SOCKS 19340; the fake
//! nameserver binds an ephemeral port — the test owns the process that
//! configures it, like the fake upstreams in dns_freedom_e2e/dns_hijack_e2e.
//! Run: `cargo test --release -p xray-bin --test dns_perf -- --ignored --nocapture`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod common;
use common::config::temp_config;
use common::dns;
use common::guard::ProcessGuard;
use common::net::wait_listening;
use common::socks::{udp_associate, udp_frame_ipv4};
use common::spawn_xray::spawn_xray_rs;

const RS_SOCKS: u16 = 19340;
/// Separate SOCKS port for the flood scenario; the server process of the
/// latency test is still running while cargo may run this test in parallel.
const FLOOD_SOCKS: u16 = 19341;
/// Entries beyond the cache cap: the flood must exercise the eviction path.
const FLOOD_NAMES: usize = 65_536;
/// Pathological ceiling for the resolver process during the flood, twice the
/// 64 MiB cache budget to absorb allocator retention.
const FLOOD_PEAK_BUDGET_KIB: u64 = 128 * 1024;

impl ProcessGuard {
    /// The server pid, for `/proc` samples.
    fn id(&self) -> u32 {
        self.child.id()
    }
}

/// One `/proc/<pid>/status` field in KiB.
fn status_kib(pid: u32, prefix: &str) -> u64 {
    let status =
        std::fs::read_to_string(format!("/proc/{pid}/status")).expect("read server status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            return rest
                .trim()
                .trim_end_matches(" kB")
                .parse()
                .unwrap_or_else(|e| panic!("parse {prefix}: {e}"));
        }
    }
    panic!("{prefix} not found in /proc/{pid}/status");
}

/// Scenario sizes: distinct cold names (misses) and consecutive warm
/// lookups (hits).
const MISS_NAMES: usize = 200;
const HIT_LOOKUPS: usize = 5000;

/// The fake upstream's canned A answer; the TTL outlasts the whole run so
/// every warm lookup stays a cache hit.
const ANSWER_IP: [u8; 4] = [198, 18, 0, 7];
const ANSWER_TTL: u32 = 300;

/// The DNS target the client datagrams address; the port-53 routing rule
/// sends them to the dns outbound (dns_hijack_e2e's fixture).
const DNS_TARGET: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)), 53);

/// Budget for one answer through the association; a timeout here means the
/// instrument broke, not a slow sample.
const ANSWER_BUDGET: Duration = Duration::from_secs(10);

/// Shared fake-upstream state: `(name, is A query)` → request count.
struct FakeDns {
    counts: Mutex<HashMap<(String, bool), usize>>,
}

impl FakeDns {
    /// Total queries of one record type across all names.
    fn total(&self, is_a: bool) -> usize {
        self.counts
            .lock()
            .unwrap()
            .iter()
            .filter(|((_, entry_is_a), _)| *entry_is_a == is_a)
            .map(|(_, n)| *n)
            .sum()
    }
}

type AnswerFn = Arc<dyn Fn(&str, bool) -> (u16, Vec<Vec<u8>>) + Send + Sync>;

/// A fake UDP nameserver on an ephemeral port: counts every parsed query
/// and answers from the canned closure `(rcode, records)`. The port goes
/// into the child's config, so it must be bound before the config is
/// written — the return pair is `(state, port)`.
fn spawn_fake_dns(answer: AnswerFn) -> (Arc<FakeDns>, u16) {
    let state = Arc::new(FakeDns {
        counts: Mutex::new(HashMap::new()),
    });
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind fake dns");
    let port = socket.local_addr().expect("fake dns local addr").port();
    let thread_state = Arc::clone(&state);
    std::thread::spawn(move || {
        let mut buffer = [0u8; 512];
        while let Ok((read, peer)) = socket.recv_from(&mut buffer) {
            let Some((id, name, qtype)) = dns::parse_query(&buffer[..read]) else {
                continue;
            };
            let is_a = qtype == 1;
            *thread_state
                .counts
                .lock()
                .unwrap()
                .entry((name.clone(), is_a))
                .or_insert(0) += 1;
            let (rcode, records) = answer(&name, is_a);
            let message = dns::build_message(id, rcode, &name, is_a, &records);
            let _ = socket.send_to(&message, peer);
        }
    });
    (state, port)
}

/// Skip a (possibly compression-pointer) wire-format name.
fn skip_name(message: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *message.get(at)?;
        if len & 0xC0 == 0xC0 {
            return Some(at + 2);
        }
        at += 1;
        if len == 0 {
            return Some(at);
        }
        at += len as usize;
    }
}

/// The answer facts the guard needs: `(id, rcode, first A record)`.
fn parse_answer(message: &[u8]) -> Option<(u16, u16, Option<Ipv4Addr>)> {
    if message.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([message[0], message[1]]);
    let rcode = u16::from_be_bytes([message[2], message[3]]) & 0x000F;
    let ancount = u16::from_be_bytes([message[6], message[7]]) as usize;

    let mut at = skip_name(message, 12)?; // question name
    at += 4; // QTYPE + QCLASS
    let mut ip = None;
    for _ in 0..ancount {
        at = skip_name(message, at)?;
        let rtype = u16::from_be_bytes([*message.get(at)?, *message.get(at + 1)?]);
        at += 8; // TYPE + CLASS + TTL
        let rdlength = u16::from_be_bytes([*message.get(at)?, *message.get(at + 1)?]) as usize;
        at += 2;
        let rdata = message.get(at..at + rdlength)?;
        at += rdlength;
        if rtype == 1 && rdlength == 4 {
            ip = Some(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
        }
    }
    Some((id, rcode, ip))
}

/// XUN server: SOCKS (UDP on) routing port 53 to the dns outbound backed
/// by the fake upstream (dns_hijack_e2e's shape, minus the rule matrix —
/// everything hijacks).
fn rs_config(socks_port: u16, upstream_port: u16) -> String {
    format!(
        r#"{{
    "log": {{"loglevel": "warning"}},
    "dns": {{"servers": ["udp://127.0.0.1:{upstream_port}"]}},
    "inbounds": [
        {{
            "listen": "127.0.0.1",
            "port": {socks_port},
            "protocol": "socks",
            "settings": {{"udp": true}},
            "tag": "socks-in"
        }}
    ],
    "outbounds": [
        {{"protocol": "dns", "tag": "dns-out"}},
        {{"protocol": "freedom", "tag": "direct"}}
    ],
    "routing": {{
        "rules": [
            {{"type": "field", "port": "53", "outboundTag": "dns-out"}}
        ]
    }}
}}"#
    )
}

static QUERY_ID: AtomicU16 = AtomicU16::new(1);

/// One A lookup over the established association: send the query, wait for
/// the answer, return the elapsed time. Every answer is checked (id,
/// NOERROR, the canned A record) so each sample is known-good; a violation
/// fails the run instead of entering the distribution.
async fn timed_resolve(
    udp: &tokio::net::UdpSocket,
    relay_addr: SocketAddr,
    name: &str,
) -> Duration {
    let id = QUERY_ID.fetch_add(1, Ordering::Relaxed);
    let query = dns::query(id, name, 1);
    let started = Instant::now();
    udp.send_to(&udp_frame_ipv4(DNS_TARGET, &query), relay_addr)
        .await
        .expect("send dns query");

    let mut buffer = vec![0u8; 2048];
    let (n, from) = tokio::time::timeout(ANSWER_BUDGET, udp.recv_from(&mut buffer))
        .await
        .expect("dns answer timed out")
        .expect("recv dns answer");
    let elapsed = started.elapsed();

    assert_eq!(from, relay_addr, "unexpected datagram source");
    assert!(n >= 10, "reply too short: {n} bytes");
    let (answer_id, rcode, ip) = parse_answer(&buffer[10..n]).expect("parse dns answer");
    assert_eq!(answer_id, id, "answer for a different query id");
    assert_eq!(rcode, 0, "answer rcode must be NOERROR");
    assert_eq!(
        ip,
        Some(Ipv4Addr::from(ANSWER_IP)),
        "answer must carry the fake upstream's A record"
    );
    elapsed
}

/// Arithmetic mean of a sample.
fn avg(samples: &[Duration]) -> Duration {
    samples.iter().sum::<Duration>() / samples.len() as u32
}

/// Nearest-rank percentile over a sorted sample.
fn percentile(sorted: &[Duration], pct: usize) -> Duration {
    let rank = (pct * sorted.len()).div_ceil(100);
    sorted[rank - 1]
}

fn as_ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn as_us(d: Duration) -> f64 {
    d.as_secs_f64() * 1_000_000.0
}

/// The manual perf run: miss distribution over distinct names, hit
/// distribution over one warm name, with the upstream counters as the
/// correctness guards. Latency numbers are printed, never asserted.
#[tokio::test]
#[ignore = "manual DNS resolution performance; run with cargo test --release -p xray-bin --test dns_perf -- --ignored --nocapture"]
async fn dns_cache_miss_and_hit_latency() {
    let (upstream, upstream_port) = spawn_fake_dns(Arc::new(|name, is_a| {
        (
            0,
            if is_a && name.ends_with(".perf.test") {
                vec![dns::answer_a(ANSWER_IP, ANSWER_TTL)]
            } else {
                Vec::new()
            },
        )
    }));
    let server = spawn_xray_rs(&temp_config(
        "dns-perf",
        "dns-perf-miss-hit",
        &rs_config(RS_SOCKS, upstream_port),
    ));
    let socks_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), RS_SOCKS);
    wait_listening(socks_addr, "XUN socks (dns perf)");

    // One association serves every lookup; the control stream must stay
    // open or the relay tears down.
    let (control, relay_addr) = udp_associate(socks_addr).await;
    let udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind udp client");

    // Scenario 1: distinct names, one lookup each — guaranteed misses.
    let mut misses = Vec::with_capacity(MISS_NAMES);
    for i in 0..MISS_NAMES {
        let name = format!("n{i}.perf.test");
        misses.push(timed_resolve(&udp, relay_addr, &name).await);
    }
    misses.sort_unstable();
    let miss_queries = upstream.total(true);
    assert_eq!(
        miss_queries, MISS_NAMES,
        "every cache miss must reach the upstream exactly once (saw {miss_queries} A queries)"
    );
    assert_eq!(
        upstream.total(false),
        0,
        "A-only hijack lookups must not leak AAAA queries upstream"
    );

    // Scenario 2: one warm name, consecutive lookups — must all hit the
    // resolver cache. The priming lookup is itself a miss, so the counter
    // snapshot is taken after it.
    let warm = "warm.perf.test";
    let _prime_miss = timed_resolve(&udp, relay_addr, warm).await;
    let upstream_after_prime = upstream.total(true);
    let mut hits = Vec::with_capacity(HIT_LOOKUPS);
    for _ in 0..HIT_LOOKUPS {
        hits.push(timed_resolve(&udp, relay_addr, warm).await);
    }
    hits.sort_unstable();
    let hit_new_queries = upstream.total(true) - upstream_after_prime;
    assert_eq!(
        hit_new_queries, 0,
        "cache hits must not reach the upstream (counter moved by {hit_new_queries} during the hit scenario)"
    );

    let (miss_avg, miss_p50, miss_p95, miss_max) = (
        avg(&misses),
        percentile(&misses, 50),
        percentile(&misses, 95),
        misses[misses.len() - 1],
    );
    let (hit_avg, hit_p50, hit_p95) = (avg(&hits), percentile(&hits, 50), percentile(&hits, 95));

    println!();
    println!("=== DNS resolution performance (rs resolver, local upstream) ===");
    println!(
        "cache miss: M={MISS_NAMES} distinct names, one upstream round trip each
  avg {:.3} ms | p50 {:.3} ms | p95 {:.3} ms | max {:.3} ms",
        as_ms(miss_avg),
        as_ms(miss_p50),
        as_ms(miss_p95),
        as_ms(miss_max),
    );
    println!(
        "cache hit : H={HIT_LOOKUPS} consecutive lookups of one warm name, resolver cache
  avg {:.3} ms | p50 {:.3} ms ({:.1} us) | p95 {:.3} ms",
        as_ms(hit_avg),
        as_ms(hit_p50),
        as_us(hit_p50),
        as_ms(hit_p95),
    );
    println!(
        "miss p50 - hit p50 = {:.3} ms (the upstream query the cache saves)",
        as_ms(miss_p50) - as_ms(hit_p50)
    );
    println!(
        "upstream A queries: miss scenario {miss_queries}/{MISS_NAMES} (asserted); hit scenario \
         +{hit_new_queries} over the priming lookup, upstream total {} (asserted)",
        upstream.total(true),
    );

    drop(control); // close the association before the server goes away
    drop(server);
}

/// Unique-name flood through the real resolver: the cache must cap itself,
/// and the process RSS at the cap must stay under the pathological ceiling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual DNS cache peak RSS; run with cargo test --release -p xray-bin --test dns_perf dns_unique_name_flood_peak_rss -- --ignored --nocapture"]
async fn dns_unique_name_flood_peak_rss() {
    let (upstream, upstream_port) = spawn_fake_dns(Arc::new(|name, is_a| {
        (
            0,
            if is_a && name.ends_with(".flood.test") {
                vec![dns::answer_a(ANSWER_IP, ANSWER_TTL)]
            } else {
                Vec::new()
            },
        )
    }));
    let server = spawn_xray_rs(&temp_config(
        "dns-perf",
        "dns-flood",
        &rs_config(FLOOD_SOCKS, upstream_port),
    ));
    let socks_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), FLOOD_SOCKS);
    wait_listening(socks_addr, "XUN socks (dns flood)");
    let pid = server.id();
    let base = status_kib(pid, "VmRSS:");

    let (control, relay_addr) = udp_associate(socks_addr).await;
    let udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind flood client");

    let started = Instant::now();
    for i in 0..=FLOOD_NAMES {
        timed_resolve(&udp, relay_addr, &format!("flood-{i}.flood.test")).await;
    }
    let elapsed = started.elapsed();

    let rss = status_kib(pid, "VmRSS:");
    let hwm = status_kib(pid, "VmHWM:");
    let growth = hwm.saturating_sub(base);
    let per_entry = rss.saturating_sub(base) as f64 * 1024.0 / FLOOD_NAMES as f64;
    let upstream_queries = upstream.total(true);

    println!();
    println!("=== DNS unique-name flood ({} names) ===", FLOOD_NAMES + 1);
    println!(
        "elapsed {:.2} s | base {} KiB | rss {} KiB | peak {} KiB | growth {} KiB | {:.1} bytes/entry",
        elapsed.as_secs_f64(),
        base,
        rss,
        hwm,
        growth,
        per_entry,
    );
    println!("upstream A queries: {upstream_queries}");

    assert_eq!(
        upstream_queries,
        FLOOD_NAMES + 1,
        "every cold name must reach the upstream exactly once (saw {upstream_queries})"
    );
    assert!(
        growth <= FLOOD_PEAK_BUDGET_KIB,
        "peak RSS grew {growth} KiB above base, ceiling is {FLOOD_PEAK_BUDGET_KIB} KiB"
    );

    drop(control);
    drop(server);
}
