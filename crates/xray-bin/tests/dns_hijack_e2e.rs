//! Integration tests: the DNS outbound hijack. A real XUN
//! server routes SOCKS traffic on port 53 to a `"protocol": "dns"`
//! outbound backed by two fake upstream nameservers (UDP + TCP, fixed
//! ports); which answers come back — and which upstreams see queries —
//! proves each rule action.
//!
//! 1. `udp_hijack_answers_locally_and_unrouted_names_still_answer` — no
//!    rules: A/AAAA hijack answers from the local resolver over a SOCKS UDP
//!    association, and a name the matrix config would drop still gets an
//!    (empty NOERROR) answer here — the mutation check for the drop rule.
//! 2. `udp_matrix_drop_direct_and_return` — drop leaves the association
//!    alive and silent, `direct` forwards the raw message upstream, and the
//!    answers ride the same association back.
//! 3. `tcp_matrix_hijack_drop_return_direct` — the full rule matrix over a
//!    framed TCP connection: hijack never leaks upstream, drop keeps the
//!    connection usable, `return` carries the rule rcode, `direct` pipes
//!    the framed message to the TCP upstream.
//! 4. `parity_with_xray_core_over_the_tcp_matrix` — the same config and
//!    fakes through xray-core; both implementations must produce the same
//!    answers (rcodes, record sets) and the same upstream silence/traffic.
//!
//! Ports (avoid every other test file): XUN SOCKS 19315-19318,
//! xray-core SOCKS 19319; the fake upstreams bind ephemeral ports (the
//! test owns the process that configures them).
//! Run: `cargo nextest run -p xray-bin --test dns_hijack_e2e`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod common;
use common::config::temp_config;
use common::dns;
use common::net::wait_listening;
use common::socks::{connect as socks_connect, udp_associate, udp_frame_ipv4};
use common::spawn_xray::{spawn_xray_core, spawn_xray_rs};

const RS_PLAIN: u16 = 19315;
const RS_TCP_MATRIX: u16 = 19316;
const RS_UDP_MATRIX: u16 = 19317;
const RS_PARITY: u16 = 19318;
const CORE_PARITY: u16 = 19319;

const DNS_TARGET: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)), 53);
const HIJACK_IP: [u8; 4] = [198, 18, 0, 1];
const DIRECT_IP: [u8; 4] = [198, 18, 0, 2];

/// Reading a framed answer is allowed to take this long; the drop cases
/// assert silence with the same budget.
const ANSWER_BUDGET: Duration = Duration::from_millis(1500);

/// Shared fake-upstream state: `(name, qtype)` → request count.
struct FakeUpstream {
    counts: Mutex<HashMap<(String, u16), usize>>,
}

impl FakeUpstream {
    fn count(&self, name: &str, qtype: u16) -> usize {
        self.counts
            .lock()
            .unwrap()
            .get(&(name.to_string(), qtype))
            .copied()
            .unwrap_or(0)
    }
}

/// The canned answer table both transports serve: `hijack.test` is the
/// resolver's answer source, `direct.test` only ever reaches the upstream
/// through a `direct` rule, everything else gets NOERROR with no records.
fn canned_answer(name: &str, qtype: u16) -> (u16, Vec<Vec<u8>>) {
    let record = match (qtype, name) {
        (1, "hijack.test") => a_record(HIJACK_IP),
        (1, "direct.test") => a_record(DIRECT_IP),
        _ => return (0, Vec::new()),
    };
    (0, vec![record])
}

fn a_record(ip: [u8; 4]) -> Vec<u8> {
    let mut out = vec![0xC0, 0x0C]; // pointer to the question name
    out.extend_from_slice(&1u16.to_be_bytes()); // A
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out.extend_from_slice(&300u32.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip);
    out
}

fn frame_dns(message: &[u8]) -> Vec<u8> {
    let mut frame = (message.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(message);
    frame
}

/// Test-side response parse (compression-tolerant, A/AAAA records
/// collected): id, rcode, answer count and the record addresses.
#[derive(Debug, PartialEq)]
struct ParsedAnswer {
    id: u16,
    rcode: u16,
    ancount: usize,
    ips: Vec<IpAddr>,
}

fn parse_dns_answer(message: &[u8]) -> Option<ParsedAnswer> {
    if message.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([message[0], message[1]]);
    let flags = u16::from_be_bytes([message[2], message[3]]);
    let rcode = flags & 0x000F;
    let ancount = u16::from_be_bytes([message[6], message[7]]) as usize;

    let mut at = 12;
    let skip_name = |at: &mut usize| -> Option<()> {
        loop {
            let &len = message.get(*at)?;
            *at += 1;
            if len == 0 {
                return Some(());
            }
            if len & 0xC0 == 0xC0 {
                *at += 1;
                return Some(());
            }
            *at += len as usize;
        }
    };
    for _ in 0..u16::from_be_bytes([message[4], message[5]]) {
        skip_name(&mut at)?;
        at += 4; // QTYPE + QCLASS
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        skip_name(&mut at)?;
        let rtype = u16::from_be_bytes([*message.get(at)?, *message.get(at + 1)?]);
        at += 8; // TYPE + CLASS + TTL
        let rdlength = u16::from_be_bytes([*message.get(at)?, *message.get(at + 1)?]) as usize;
        at += 2;
        let rdata = message.get(at..at + rdlength)?;
        at += rdlength;
        match (rtype, rdlength) {
            (1, 4) => ips.push(IpAddr::from([rdata[0], rdata[1], rdata[2], rdata[3]])),
            (28, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                ips.push(IpAddr::from(octets));
            }
            _ => {}
        }
    }
    Some(ParsedAnswer {
        id,
        rcode,
        ancount,
        ips,
    })
}

/// A fake DNS server on a loopback ephemeral port; counts every parsed
/// query and answers from the canned table. The port goes into the child
/// config, so it must be bound before the config is written — the return
/// pair is `(state, port)`.
fn spawn_udp_upstream() -> (Arc<FakeUpstream>, u16) {
    let state = Arc::new(FakeUpstream {
        counts: Mutex::new(HashMap::new()),
    });
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind fake udp dns");
    let port = socket.local_addr().expect("fake dns local addr").port();
    let thread_state = Arc::clone(&state);
    std::thread::spawn(move || {
        let mut buffer = [0u8; 512];
        while let Ok((read, peer)) = socket.recv_from(&mut buffer) {
            let Some((id, name, qtype)) = dns::parse_query(&buffer[..read]) else {
                continue;
            };
            *thread_state
                .counts
                .lock()
                .unwrap()
                .entry((name.clone(), qtype))
                .or_insert(0) += 1;
            let (rcode, records) = canned_answer(&name, qtype);
            let mut message = Vec::with_capacity(12 + 64);
            message.extend_from_slice(&id.to_be_bytes());
            message.extend_from_slice(&(0x8000 | rcode).to_be_bytes());
            message.extend_from_slice(&1u16.to_be_bytes());
            message.extend_from_slice(&(records.len() as u16).to_be_bytes());
            message.extend_from_slice(&[0, 0, 0, 0]);
            message.extend_from_slice(&question_section(&name, qtype));
            for record in records {
                message.extend_from_slice(&record);
            }
            let _ = socket.send_to(&message, peer);
        }
    });
    (state, port)
}

/// A fake framed-TCP DNS server on a loopback ephemeral port; one thread
/// per connection, answers from the same canned table.
fn spawn_tcp_upstream() -> (Arc<FakeUpstream>, u16) {
    let state = Arc::new(FakeUpstream {
        counts: Mutex::new(HashMap::new()),
    });
    let listener =
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind fake tcp dns");
    let port = listener
        .local_addr()
        .expect("fake tcp dns local addr")
        .port();
    let thread_state = Arc::clone(&state);
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let conn_state = Arc::clone(&thread_state);
            std::thread::spawn(move || {
                loop {
                    let mut prefix = [0u8; 2];
                    if conn.read_exact(&mut prefix).is_err() {
                        return;
                    }
                    let len = u16::from_be_bytes(prefix) as usize;
                    let mut message = vec![0u8; len];
                    if conn.read_exact(&mut message).is_err() {
                        return;
                    }
                    let Some((id, name, qtype)) = dns::parse_query(&message) else {
                        continue;
                    };
                    *conn_state
                        .counts
                        .lock()
                        .unwrap()
                        .entry((name.clone(), qtype))
                        .or_insert(0) += 1;
                    let (rcode, records) = canned_answer(&name, qtype);
                    let mut answer = Vec::with_capacity(12 + 64);
                    answer.extend_from_slice(&id.to_be_bytes());
                    answer.extend_from_slice(&(0x8000 | rcode).to_be_bytes());
                    answer.extend_from_slice(&1u16.to_be_bytes());
                    answer.extend_from_slice(&(records.len() as u16).to_be_bytes());
                    answer.extend_from_slice(&[0, 0, 0, 0]);
                    answer.extend_from_slice(&question_section(&name, qtype));
                    for record in records {
                        answer.extend_from_slice(&record);
                    }
                    if conn.write_all(&frame_dns(&answer)).is_err() {
                        return;
                    }
                }
            });
        }
    });
    (state, port)
}

fn question_section(name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out
}

/// The rule matrix: drop one name, return ANY on another with RCODE 5,
/// forward a third upstream; everything else hijacks.
fn matrix_rules() -> &'static str {
    r#"[
            {"action": "drop", "domain": ["dropped.test"]},
            {"action": "return", "qType": "255", "domain": ["any.test"], "rCode": 5},
            {"action": "direct", "domain": ["direct.test"]}
        ]"#
}

/// One config shape serves both implementations: SOCKS (UDP on) routing
/// port 53 to the dns outbound (rewrite target = the matching fake
/// upstream); freedom stays as the default route for everything else.
fn dns_outbound_config(
    socks_port: u16,
    rules: Option<&str>,
    rewrite_network: &str,
    rewrite_port: u16,
    resolver_port: u16,
) -> String {
    let rules_block = rules
        .map(|rules| format!("\"rules\": {rules},"))
        .unwrap_or_default();
    format!(
        r#"{{
    "log": {{"loglevel": "warning"}},
    "dns": {{"servers": ["udp://127.0.0.1:{resolver_port}"]}},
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
        {{
            "protocol": "dns",
            "tag": "dns-out",
            "settings": {{
                {rules_block}
                "rewriteNetwork": "{rewrite_network}",
                "rewriteAddress": "127.0.0.1",
                "rewritePort": {rewrite_port}
            }}
        }},
        {{"protocol": "freedom", "tag": "direct"}}
    ],
    "routing": {{
        "rules": [
            {{"type": "field", "port": "53", "outboundTag": "dns-out"}}
        ]
    }}
}}"#,
        rewrite_network = rewrite_network,
        rewrite_port = rewrite_port,
    )
}

/// SOCKS UDP ASSOCIATE + one query to the DNS target; returns the answer
/// datagram payload or `None` when nothing arrived within `budget`, plus
/// the socket and relay address for follow-up queries on the same
/// association. The caller must keep the returned control stream alive:
/// closing it tears the association down.
async fn socks_udp_exchange(
    socks_port: u16,
    query: &[u8],
    budget: Duration,
) -> (
    Option<Vec<u8>>,
    tokio::net::UdpSocket,
    SocketAddr,
    tokio::net::TcpStream,
) {
    let socks_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), socks_port);
    let (control, relay_addr) = udp_associate(socks_addr).await;
    let udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind udp client");
    udp.send_to(&udp_frame_ipv4(DNS_TARGET, query), relay_addr)
        .await
        .expect("send udp query");
    let mut buffer = vec![0u8; 2048];
    let received = tokio::time::timeout(budget, udp.recv_from(&mut buffer)).await;
    let payload = received
        .ok()
        .and_then(|result| result.ok())
        .map(|(n, _)| buffer[10..n].to_vec()); // strip the SOCKS5 datagram header
    (payload, udp, relay_addr, control)
}

/// SOCKS5 CONNECT to the DNS target for the framed-TCP tests.
fn socks_connect_dns(socks_port: u16) -> TcpStream {
    let socks_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), socks_port);
    let stream = socks_connect(socks_addr, DNS_TARGET).expect("socks5 connect to dns target");
    stream
        .set_read_timeout(Some(ANSWER_BUDGET))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("write timeout");
    stream
}

/// Read one framed DNS message; `None` when the budget passed silently
/// (the drop cases). The stream stays usable afterwards.
fn read_framed_dns(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut prefix = [0u8; 2];
    match stream.read_exact(&mut prefix) {
        Ok(_) => {}
        Err(_) => return None,
    }
    let len = u16::from_be_bytes(prefix) as usize;
    let mut message = vec![0u8; len];
    stream.read_exact(&mut message).ok()?;
    Some(message)
}

/// Test 1: with no rules the default hijack answers A queries over the UDP
/// path from the local resolver, and `dropped.test` — silent under the
/// matrix config (test 3) — still gets its (empty NOERROR) answer here.
#[tokio::test]
async fn udp_hijack_answers_locally_and_unrouted_names_still_answer() {
    let (upstream, upstream_port) = spawn_udp_upstream();
    let _server = spawn_xray_rs(&temp_config(
        "dns-hijack",
        "rs-plain",
        &dns_outbound_config(RS_PLAIN, None, "udp", upstream_port, upstream_port),
    ));
    wait_listening(
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), RS_PLAIN),
        "XUN socks (dns plain)",
    );

    // The hijacked name: the resolver's upstream answers 198.18.0.1 and the
    // hijack answer carries it.
    let query = dns::query(0x1111, "hijack.test", 1);
    let (answer, _udp, _relay, _control) =
        socks_udp_exchange(RS_PLAIN, &query, Duration::from_secs(5)).await;
    let parsed = parse_dns_answer(&answer.expect("hijack answer")).expect("parsable answer");
    assert_eq!(parsed.id, 0x1111);
    assert_eq!(parsed.rcode, 0);
    assert_eq!(parsed.ips, vec![IpAddr::from(HIJACK_IP)]);
    assert!(
        upstream.count("hijack.test", 1) >= 1,
        "the resolver must ask its upstream"
    );

    // The name the matrix config would drop: without rules it is hijacked
    // too — the empty upstream answer comes back as NOERROR with no
    // records.
    let query = dns::query(0x2222, "dropped.test", 1);
    let (answer, _udp, _relay, _control) =
        socks_udp_exchange(RS_PLAIN, &query, Duration::from_secs(5)).await;
    let parsed = parse_dns_answer(&answer.expect("unrouted answer")).expect("parsable answer");
    assert_eq!(parsed.rcode, 0);
    assert!(parsed.ips.is_empty());
}

/// Test 2: on the UDP matrix, drop is silent but the association stays
/// alive, `direct` reaches the upstream raw and its answer rides back.
#[tokio::test]
async fn udp_matrix_drop_direct_and_return() {
    let (upstream, upstream_port) = spawn_udp_upstream();
    let _server = spawn_xray_rs(&temp_config(
        "dns-hijack",
        "rs-udp-matrix",
        &dns_outbound_config(
            RS_UDP_MATRIX,
            Some(matrix_rules()),
            "udp",
            upstream_port,
            upstream_port,
        ),
    ));
    wait_listening(
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), RS_UDP_MATRIX),
        "XUN socks (dns udp matrix)",
    );

    // Drop: silence within the budget...
    let query = dns::query(0x3333, "dropped.test", 1);
    let (answer, udp, relay, _control) =
        socks_udp_exchange(RS_UDP_MATRIX, &query, ANSWER_BUDGET).await;
    assert!(
        answer.is_none(),
        "dropped query must get no answer: {answer:?}"
    );

    // ...and the same association still resolves a hijacked name.
    let query = dns::query(0x3334, "hijack.test", 1);
    udp.send_to(&udp_frame_ipv4(DNS_TARGET, &query), relay)
        .await
        .expect("send hijack query");
    let mut buffer = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buffer))
        .await
        .expect("association alive after drop")
        .expect("recv hijack answer");
    let parsed = parse_dns_answer(&buffer[10..n]).expect("parsable answer");
    assert_eq!(parsed.ips, vec![IpAddr::from(HIJACK_IP)]);

    // Direct: the upstream sees the raw query and its answer rides back.
    let query = dns::query(0x3335, "direct.test", 1);
    let (answer, _udp, _relay, _control) =
        socks_udp_exchange(RS_UDP_MATRIX, &query, Duration::from_secs(5)).await;
    let parsed = parse_dns_answer(&answer.expect("direct answer")).expect("parsable answer");
    assert_eq!(parsed.ips, vec![IpAddr::from(DIRECT_IP)]);
    assert!(
        upstream.count("direct.test", 1) >= 1,
        "upstream must see the direct query"
    );

    // Return: ANY on the return name carries the rule rcode, no records.
    let query = dns::query(0x3336, "any.test", 255);
    let (answer, _udp, _relay, _control) =
        socks_udp_exchange(RS_UDP_MATRIX, &query, Duration::from_secs(5)).await;
    let parsed = parse_dns_answer(&answer.expect("return answer")).expect("parsable answer");
    assert_eq!(parsed.rcode, 5);
    assert_eq!(parsed.ancount, 0);
}

/// Test 3: the full matrix over one framed TCP connection — hijack stays
/// local (the TCP upstream never sees it), drop keeps the connection
/// usable, return carries the rcode, direct pipes upstream.
#[test]
fn tcp_matrix_hijack_drop_return_direct() {
    let (tcp_upstream, tcp_port) = spawn_tcp_upstream();
    // The resolver still answers through a UDP fake; the rewrite target
    // for `direct` is the TCP fake.
    let (_resolver_upstream, resolver_port) = spawn_udp_upstream();
    let _server = spawn_xray_rs(&temp_config(
        "dns-hijack",
        "rs-tcp-matrix",
        &dns_outbound_config(
            RS_TCP_MATRIX,
            Some(matrix_rules()),
            "tcp",
            tcp_port,
            resolver_port,
        ),
    ));
    wait_listening(
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), RS_TCP_MATRIX),
        "XUN socks (dns tcp matrix)",
    );

    let mut stream = socks_connect_dns(RS_TCP_MATRIX);

    // Hijack: answered from the resolver; the TCP upstream stays silent.
    let query = dns::query(0x4441, "hijack.test", 1);
    stream
        .write_all(&frame_dns(&query))
        .expect("send hijack query");
    let answer = read_framed_dns(&mut stream).expect("hijack answer within budget");
    let parsed = parse_dns_answer(&answer).expect("parsable answer");
    assert_eq!(parsed.rcode, 0);
    assert_eq!(parsed.ips, vec![IpAddr::from(HIJACK_IP)]);
    assert_eq!(
        tcp_upstream.count("hijack.test", 1),
        0,
        "hijack must not leak upstream"
    );

    // Drop: silence within the budget, then the connection still works.
    let query = dns::query(0x4442, "dropped.test", 1);
    stream
        .write_all(&frame_dns(&query))
        .expect("send dropped query");
    assert!(
        read_framed_dns(&mut stream).is_none(),
        "dropped query must get no answer"
    );
    let query = dns::query(0x4443, "hijack.test", 1);
    stream
        .write_all(&frame_dns(&query))
        .expect("send hijack query after drop");
    let answer = read_framed_dns(&mut stream).expect("connection alive after drop");
    assert_eq!(
        parse_dns_answer(&answer).expect("parsable").ips,
        vec![IpAddr::from(HIJACK_IP)]
    );

    // Return: the rule rcode rides the header, no records.
    let query = dns::query(0x4444, "any.test", 255);
    stream
        .write_all(&frame_dns(&query))
        .expect("send any query");
    let answer = read_framed_dns(&mut stream).expect("return answer");
    let parsed = parse_dns_answer(&answer).expect("parsable answer");
    assert_eq!(parsed.rcode, 5);
    assert_eq!(parsed.ancount, 0);

    // Direct: the framed message is piped to the TCP upstream and the
    // upstream answer comes back framed.
    let query = dns::query(0x4445, "direct.test", 1);
    stream
        .write_all(&frame_dns(&query))
        .expect("send direct query");
    let answer = read_framed_dns(&mut stream).expect("direct answer");
    let parsed = parse_dns_answer(&answer).expect("parsable answer");
    assert_eq!(parsed.ips, vec![IpAddr::from(DIRECT_IP)]);
    assert!(
        tcp_upstream.count("direct.test", 1) >= 1,
        "upstream must see the direct query"
    );
}

/// What one implementation answers for the matrix names, for the parity
/// comparison.
#[derive(Debug)]
struct MatrixResults {
    hijack: ParsedAnswer,
    any: ParsedAnswer,
    direct: ParsedAnswer,
}

/// Walk the matrix over one framed TCP connection against `socks_port`.
fn collect_matrix_results(socks_port: u16) -> MatrixResults {
    let mut stream = socks_connect_dns(socks_port);
    let ask = |stream: &mut TcpStream, id: u16, name: &str, qtype: u16| {
        stream
            .write_all(&frame_dns(&dns::query(id, name, qtype)))
            .expect("send query");
        read_framed_dns(stream).expect("answer within budget")
    };
    let hijack = parse_dns_answer(&ask(&mut stream, 0x5541, "hijack.test", 1)).expect("parsable");
    let any = parse_dns_answer(&ask(&mut stream, 0x5542, "any.test", 255)).expect("parsable");
    let direct = parse_dns_answer(&ask(&mut stream, 0x5543, "direct.test", 1)).expect("parsable");
    MatrixResults {
        hijack,
        any,
        direct,
    }
}

/// Test 4: the same config and fakes through xray-core and XUN must
/// produce the same answers — rcodes and record sets agree, and drop is
/// silent on both (asserted on the rs side in test 3).
#[test]
fn parity_with_xray_core_over_the_tcp_matrix() {
    let (tcp_upstream, tcp_port) = spawn_tcp_upstream();
    let (_resolver_upstream, resolver_port) = spawn_udp_upstream();
    let rs = spawn_xray_rs(&temp_config(
        "dns-hijack",
        "rs-parity",
        &dns_outbound_config(
            RS_PARITY,
            Some(matrix_rules()),
            "tcp",
            tcp_port,
            resolver_port,
        ),
    ));
    let core = spawn_xray_core(&temp_config(
        "dns-hijack",
        "core-parity",
        &dns_outbound_config(
            CORE_PARITY,
            Some(matrix_rules()),
            "tcp",
            tcp_port,
            resolver_port,
        ),
    ));
    wait_listening(
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), RS_PARITY),
        "XUN socks (dns parity)",
    );
    wait_listening(
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), CORE_PARITY),
        "xray-core socks (dns parity)",
    );

    let rs_results = collect_matrix_results(RS_PARITY);
    let core_results = collect_matrix_results(CORE_PARITY);

    assert_eq!(
        rs_results.hijack.ips, core_results.hijack.ips,
        "hijack records"
    );
    assert_eq!(rs_results.hijack.rcode, core_results.hijack.rcode);
    assert_eq!(rs_results.any.rcode, core_results.any.rcode, "return rcode");
    assert_eq!(rs_results.any.ancount, core_results.any.ancount);
    assert_eq!(
        rs_results.direct.ips, core_results.direct.ips,
        "direct records"
    );
    assert_eq!(rs_results.direct.rcode, core_results.direct.rcode);
    assert_eq!(rs_results.direct.ips, vec![IpAddr::from(DIRECT_IP)]);
    assert_eq!(rs_results.hijack.ips, vec![IpAddr::from(HIJACK_IP)]);
    assert!(
        tcp_upstream.count("direct.test", 1) >= 2,
        "both implementations must forward direct"
    );

    drop(rs);
    drop(core);
}
