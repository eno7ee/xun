//! DNS resolver tests: in-process fake UDP/TCP nameservers plus canned
//! answers prove the hosts/cache/sort/serial semantics against real socket
//! traffic. Schema spellings and nameserver address parsing are covered
//! with pure parse tests.

use std::collections::HashMap;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use xray_tls::x509::TrustStore;

use super::wire::testutil::{answer_a, answer_aaaa, header, parse_query, question};
use super::*;
use crate::config::dns::NameServerObject;
use crate::config::{DnsConfig, FreedomSettings, HostValue, NameServerConfig};

/// Shared fake-server state: which queries reached the wire.
#[derive(Default)]
struct FakeDns {
    /// `(name, is A query)` → request count.
    queries: Mutex<HashMap<(String, bool), usize>>,
}

impl FakeDns {
    fn count(&self, name: &str, is_a: bool) -> usize {
        self.queries
            .lock()
            .unwrap()
            .get(&(name.to_string(), is_a))
            .copied()
            .unwrap_or(0)
    }

    fn total(&self) -> usize {
        self.queries.lock().unwrap().values().sum()
    }
}

type AnswerFn = Arc<dyn Fn(&str, bool) -> (u16, Vec<Vec<u8>>) + Send + Sync>;

/// A fake UDP nameserver: counts every parsed query and answers from the
/// canned closure `(rcode, records)`.
async fn spawn_udp_dns(state: Arc<FakeDns>, answer: AnswerFn) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 512];
        loop {
            let (read, peer) = match socket.recv_from(&mut buffer).await {
                Ok(x) => x,
                Err(_) => return,
            };
            let Some((id, name, is_a)) = parse_query(&buffer[..read]) else {
                continue;
            };
            *state
                .queries
                .lock()
                .unwrap()
                .entry((name.clone(), is_a))
                .or_insert(0) += 1;
            let (rcode, records) = answer(&name, is_a);
            let message = build_message(id, rcode, &name, is_a, &records);
            let _ = socket.send_to(&message, peer).await;
        }
    });
    addr
}

/// A fake TCP nameserver with the same contract; one framed query/response
/// exchange per connection, looping while the client keeps asking.
async fn spawn_tcp_dns(state: Arc<FakeDns>, answer: AnswerFn) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (mut stream, state, answer) = (stream, state.clone(), answer.clone());
            tokio::spawn(async move {
                let mut length = [0u8; 2];
                while stream.read_exact(&mut length).await.is_ok() {
                    let size = u16::from_be_bytes(length) as usize;
                    let mut query = vec![0u8; size];
                    if stream.read_exact(&mut query).await.is_err() {
                        return;
                    }
                    let Some((id, name, is_a)) = parse_query(&query) else {
                        return;
                    };
                    *state
                        .queries
                        .lock()
                        .unwrap()
                        .entry((name.clone(), is_a))
                        .or_insert(0) += 1;
                    let (rcode, records) = answer(&name, is_a);
                    let message = build_message(id, rcode, &name, is_a, &records);
                    let mut framed = Vec::with_capacity(message.len() + 2);
                    framed.extend_from_slice(&(message.len() as u16).to_be_bytes());
                    framed.extend_from_slice(&message);
                    if stream.write_all(&framed).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

fn build_message(id: u16, rcode: u16, name: &str, is_a: bool, records: &[Vec<u8>]) -> Vec<u8> {
    let mut message = header(id, rcode, 1, records.len());
    message.extend_from_slice(&question(name, is_a));
    for record in records {
        message.extend_from_slice(record);
    }
    message
}

/// A nameserver that answers every A query with one address (NOERROR).
async fn spawn_single_a(ip: [u8; 4]) -> (Arc<FakeDns>, SocketAddr) {
    let state = Arc::new(FakeDns::default());
    let addr = spawn_udp_dns(
        state.clone(),
        Arc::new(move |_name, is_a| {
            (
                0,
                if is_a {
                    vec![answer_a(ip, 300)]
                } else {
                    Vec::new()
                },
            )
        }),
    )
    .await;
    (state, addr)
}

#[tokio::test]
async fn tcp_nameserver_transport_answers() {
    let state = Arc::new(FakeDns::default());
    let addr = spawn_tcp_dns(
        state.clone(),
        Arc::new(|_name, is_a| {
            (
                0,
                if is_a {
                    vec![answer_a([192, 0, 2, 53], 300)]
                } else {
                    Vec::new()
                },
            )
        }),
    )
    .await;
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!("tcp://{addr}"))],
        vec![],
        None,
    ));

    let ips = resolver.query("a.example", Families::BOTH).await;
    assert_eq!(&*ips, vec!["192.0.2.53".parse::<IpAddr>().unwrap()]);
    assert_eq!(state.count("a.example", true), 1);
}

fn name_server(address: String, domains: &[&str], skip_fallback: bool) -> NameServerConfig {
    NameServerConfig::Object(NameServerObject {
        address,
        port: None,
        domains: domains.iter().map(|d| d.to_string()).collect(),
        skip_fallback,
    })
}

fn dns_config(
    servers: Vec<NameServerConfig>,
    hosts: Vec<(&str, HostValue)>,
    query_strategy: Option<&str>,
) -> DnsConfig {
    DnsConfig {
        servers,
        hosts: hosts
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
        query_strategy: query_strategy.map(str::to_string),
        disable_cache: false,
    }
}

fn build_resolver(config: &DnsConfig) -> DnsResolver {
    let mut geo = crate::matcher::GeoAssets::default();
    DnsResolver::from_config(config, &mut geo, None, TrustStore::new())
        .unwrap_or_else(|e| panic!("valid dns config: {e}"))
}

/// A flood of unique names must not grow the cache past its entry budget;
/// an insert at the cap evicts one resident entry.
#[test]
fn cache_stays_within_the_entry_limit_under_unique_name_flood() {
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address("udp://192.0.2.10".into())],
        vec![],
        None,
    ));
    let ip: Arc<[IpAddr]> = Arc::from(vec![IpAddr::from([192, 0, 2, 10])]);
    for i in 0..(CACHE_ENTRY_LIMIT + 1) {
        resolver.cache_put(
            &format!("flood-{i}.example"),
            Families::IP4,
            Arc::clone(&ip),
            60,
        );
    }
    assert_eq!(
        resolver.cache.lock().len(),
        CACHE_ENTRY_LIMIT,
        "unique-name flood must stop at the entry budget"
    );
}

/// A panic while holding a cache lock must not permanently disable the
/// cache: the mutex does not poison, so later queries keep working. With
/// the std poisoned mutex this turned every later query into a panic.
#[test]
fn cache_lock_survives_a_panicking_holder() {
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address("udp://192.0.2.10".into())],
        vec![],
        None,
    ));

    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = resolver.cache.lock();
        panic!("poison the lock");
    }))
    .unwrap_err();

    resolver.cache_put(
        "example.com",
        Families::IP4,
        Arc::from(vec![IpAddr::from([192, 0, 2, 10])]),
        60,
    );
    assert!(
        resolver
            .cache_get_ttl("example.com", Families::IP4)
            .is_some(),
        "cache must still serve after a panicking holder"
    );
}

#[tokio::test]
async fn freedom_dials_static_and_cached_upstream_answers() {
    use crate::handler::direct::DirectOutbound;
    use crate::outbound::Destination;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(5), async {
        let (state, addr) = spawn_single_a([127, 0, 0, 1]).await;
        let resolver = build_resolver(&dns_config(
            vec![NameServerConfig::Address(format!("udp://{addr}"))],
            vec![("static.test", HostValue::Single("127.0.0.1".into()))],
            None,
        ));
        let config = serde_json::from_value(
            serde_json::json!({"protocol":"freedom","settings":{"domainStrategy":"ForceIPv4"}}),
        )
        .unwrap();
        let direct = DirectOutbound::from_config(
            "direct",
            &config,
            &mut crate::matcher::GeoAssets::default(),
            Some(Arc::new(resolver)),
        )
        .unwrap();
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for (name, queries) in [
            ("static.test", 0),
            ("upstream.test", 1),
            ("upstream.test", 1),
        ] {
            let dest = Destination::from_host(name, origin.local_addr().unwrap().port());
            let mut stream = direct.connect_tcp(&dest, None, None).await.unwrap();
            let (mut peer, _) = origin.accept().await.unwrap();
            stream.write_all(name.as_bytes()).await.unwrap();
            let mut received = vec![0; name.len()];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(received, name.as_bytes());
            assert_eq!(state.total(), queries);
            assert_eq!(state.count("upstream.test", true), queries);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hosts_answer_before_servers_are_contacted() {
    let (state, addr) = spawn_single_a([192, 0, 2, 20]).await;
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!("udp://{addr}"))],
        vec![("a.example", HostValue::Single("192.0.2.10".into()))],
        None,
    ));

    let ips = resolver.query("a.example", Families::BOTH).await;
    assert_eq!(&*ips, vec!["192.0.2.10".parse::<IpAddr>().unwrap()]);
    assert_eq!(state.total(), 0, "hosts must answer before the servers");
}

#[tokio::test]
async fn overlapping_hosts_have_stable_specificity_and_tie_breaks() {
    let rules = [
        ("regexp:test$", "192.0.2.1"),
        ("keyword:demo", "192.0.2.2"),
        ("keyword:demo-long", "192.0.2.3"),
        ("domain:example.test", "192.0.2.4"),
        ("domain:demo.example.test", "192.0.2.5"),
        ("app.demo.example.test", "192.0.2.6"),
        ("regexp:.*test$", "192.0.2.7"),
    ];
    for offset in 0..rules.len() {
        let mut entries = rules;
        entries.rotate_left(offset);
        let resolver = build_resolver(&dns_config(
            vec![],
            entries
                .into_iter()
                .map(|(k, v)| (k, HostValue::Single(v.into())))
                .collect(),
            None,
        ));
        for (name, last) in [
            ("APP.demo.example.test.", 6),
            ("sub.demo.example.test", 5),
            ("demo-long.example.test", 4),
            ("demo-long.test", 3),
            ("demo.test", 2),
            ("other.test", 7),
        ] {
            assert_eq!(
                &*resolver.query(name, Families::BOTH).await,
                &[IpAddr::from([192, 0, 2, last])]
            );
        }
        assert!(
            resolver
                .query("app.demo.example.test", Families::IP6)
                .await
                .is_empty()
        );
    }
}

#[tokio::test]
async fn lookup_distinguishes_no_data_from_failed_exchanges() {
    for (rcode, expected) in [(0, DnsMiss::Empty), (2, DnsMiss::Failed)] {
        let addr = spawn_udp_dns(
            Arc::new(FakeDns::default()),
            Arc::new(move |_, _| (rcode, vec![])),
        )
        .await;
        let resolver = build_resolver(&dns_config(
            vec![NameServerConfig::Address(format!("udp://{addr}"))],
            vec![],
            None,
        ));
        assert_eq!(
            resolver
                .lookup("app.test", Families::BOTH)
                .await
                .unwrap_err(),
            expected
        );
        let config: crate::config::Config = serde_json::from_value(json!({
            "inbounds":[{"tag":"in","protocol":"socks","listen":"127.0.0.1","port":0}],
            "outbounds":[{"protocol":"freedom","tag":"direct"}],
            "routing":{"domainStrategy":"IPOnDemand","rules":[{"ip":["192.0.2.1"],"outboundTag":"direct"}]},
            "dns":{"servers":[format!("udp://{addr}")]}
        })).unwrap();
        let out = config
            .compile()
            .unwrap()
            .dispatcher
            .explain_route(crate::dispatcher::ExplainInput {
                inbound_tag: "in".into(),
                destination: crate::outbound::Destination::domain("app.test", 443),
                source: None,
                network: crate::router::Network::Tcp,
                assumed_protocol: None,
                assumed_sniff_domain: None,
                resolve: true,
            })
            .await
            .unwrap();
        assert_eq!(
            out.premises.dns.error.as_deref(),
            (rcode != 0).then_some("lookup_failed")
        );
        assert_eq!(out.premises.dns.resolved.as_deref(), Some(&[][..]));
        assert!(!out.rules[0].matched);
    }
}

#[tokio::test]
async fn hosts_family_mismatch_is_a_hard_empty() {
    let (state, addr) = spawn_single_a([192, 0, 2, 10]).await;
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!("udp://{addr}"))],
        vec![("a.example", HostValue::Single("192.0.2.10".into()))],
        None,
    ));

    // Recorded but no IPv6 address: hard empty, servers never consulted.
    let ips = resolver.query("a.example", Families::IP6).await;
    assert!(ips.is_empty());
    assert_eq!(state.total(), 0);
}

#[tokio::test]
async fn hosts_keys_match_exactly_by_default() {
    let (_, addr) = spawn_single_a([192, 0, 2, 20]).await;
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!("udp://{addr}"))],
        vec![
            ("a.example", HostValue::Single("192.0.2.10".into())),
            ("domain:b.example", HostValue::Single("192.0.2.11".into())),
        ],
        None,
    ));

    // `Full` default: a subdomain of the host key misses.
    let ips = resolver.query("ba.example", Families::BOTH).await;
    assert_eq!(&*ips, vec!["192.0.2.20".parse::<IpAddr>().unwrap()]);

    // `domain:` prefix: the name itself and subdomains hit.
    let ips = resolver.query("x.b.example", Families::BOTH).await;
    assert_eq!(&*ips, vec!["192.0.2.11".parse::<IpAddr>().unwrap()]);
}

#[tokio::test]
async fn hosts_multi_value_filters_by_family() {
    let (_, addr) = spawn_single_a([192, 0, 2, 20]).await;
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!("udp://{addr}"))],
        vec![(
            "a.example",
            HostValue::Multiple(vec!["192.0.2.10".into(), "2001:db8::10".into()]),
        )],
        None,
    ));

    let both = resolver.query("a.example", Families::BOTH).await;
    assert_eq!(
        &*both,
        vec![
            "192.0.2.10".parse::<IpAddr>().unwrap(),
            "2001:db8::10".parse::<IpAddr>().unwrap()
        ]
    );

    let v4 = resolver.query("a.example", Families::IP4).await;
    assert_eq!(&*v4, vec!["192.0.2.10".parse::<IpAddr>().unwrap()]);
}

#[tokio::test]
async fn server_domain_filters_take_priority() {
    // Server A serves only its zone (like a real filtered upstream):
    // names outside its filter return empty and the serial query moves on.
    let state_a = Arc::new(FakeDns::default());
    let addr_a = spawn_udp_dns(
        state_a.clone(),
        Arc::new(|name, is_a| {
            (
                0,
                if is_a && name == "a.example" {
                    vec![answer_a([192, 0, 2, 1], 300)]
                } else {
                    Vec::new()
                },
            )
        }),
    )
    .await;
    let state_b = Arc::new(FakeDns::default());
    let addr_b = spawn_udp_dns(
        state_b.clone(),
        Arc::new(|_name, is_a| {
            (
                0,
                if is_a {
                    vec![answer_a([192, 0, 2, 2], 300)]
                } else {
                    Vec::new()
                },
            )
        }),
    )
    .await;

    let resolver = build_resolver(&dns_config(
        vec![
            name_server(format!("udp://{addr_a}"), &["a.example"], false),
            NameServerConfig::Address(format!("udp://{addr_b}")),
        ],
        vec![],
        None,
    ));

    // The filtered server answers the matching domain.
    let ips = resolver.query("a.example", Families::BOTH).await;
    assert_eq!(&*ips, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);

    // Other domains flow through the unfiltered server: the filter only
    // orders the sequence, so A is
    // asked first and comes up empty.
    let ips = resolver.query("b.example", Families::BOTH).await;
    assert_eq!(&*ips, vec!["192.0.2.2".parse::<IpAddr>().unwrap()]);
    assert_eq!(state_a.count("b.example", true), 1, "A asked first");
    assert_eq!(state_b.count("b.example", true), 1, "then B answers");
}

#[tokio::test]
async fn serial_query_first_nonempty_answer_wins() {
    let state_a = Arc::new(FakeDns::default());
    let addr_a = spawn_udp_dns(state_a.clone(), Arc::new(|_name, _is_a| (0, Vec::new()))).await;
    let state_b = Arc::new(FakeDns::default());
    let addr_b = spawn_udp_dns(
        state_b.clone(),
        Arc::new(|_name, is_a| {
            (
                0,
                if is_a {
                    vec![answer_a([192, 0, 2, 2], 300)]
                } else {
                    Vec::new()
                },
            )
        }),
    )
    .await;

    let resolver = build_resolver(&dns_config(
        vec![
            NameServerConfig::Address(format!("udp://{addr_a}")),
            NameServerConfig::Address(format!("udp://{addr_b}")),
        ],
        vec![],
        None,
    ));

    let ips = resolver.query("a.example", Families::BOTH).await;
    assert_eq!(&*ips, vec!["192.0.2.2".parse::<IpAddr>().unwrap()]);
    assert_eq!(state_a.count("a.example", true), 1, "first server asked");
    assert_eq!(state_b.count("a.example", true), 1, "then the second");
}

#[tokio::test]
async fn skip_fallback_server_is_not_queried_for_unmatched_domains() {
    let state_a = Arc::new(FakeDns::default());
    let addr_a = spawn_udp_dns(
        state_a.clone(),
        Arc::new(|_name, is_a| {
            (
                0,
                if is_a {
                    vec![answer_a([192, 0, 2, 1], 300)]
                } else {
                    Vec::new()
                },
            )
        }),
    )
    .await;
    let state_b = Arc::new(FakeDns::default());
    let addr_b = spawn_udp_dns(
        state_b.clone(),
        Arc::new(|_name, is_a| {
            (
                0,
                if is_a {
                    vec![answer_a([192, 0, 2, 2], 300)]
                } else {
                    Vec::new()
                },
            )
        }),
    )
    .await;

    let resolver = build_resolver(&dns_config(
        vec![
            name_server(format!("udp://{addr_a}"), &["x.example"], true),
            NameServerConfig::Address(format!("udp://{addr_b}")),
        ],
        vec![],
        None,
    ));

    let ips = resolver.query("a.example", Families::BOTH).await;
    assert_eq!(&*ips, vec!["192.0.2.2".parse::<IpAddr>().unwrap()]);
    assert_eq!(state_a.total(), 0, "skipFallback excludes server A");
}

#[tokio::test]
async fn empty_sequence_falls_back_to_the_first_server() {
    let state_a = Arc::new(FakeDns::default());
    let addr_a = spawn_udp_dns(
        state_a.clone(),
        Arc::new(|_name, is_a| {
            (
                0,
                if is_a {
                    vec![answer_a([192, 0, 2, 1], 300)]
                } else {
                    Vec::new()
                },
            )
        }),
    )
    .await;

    // The only server has an unmatched filter and skipFallback: the
    // sequence is empty, so the resolver falls back to the first
    // configured server.
    let resolver = build_resolver(&dns_config(
        vec![name_server(format!("udp://{addr_a}"), &["x.example"], true)],
        vec![],
        None,
    ));

    let ips = resolver.query("a.example", Families::BOTH).await;
    assert_eq!(&*ips, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(state_a.count("a.example", true), 1);
}

#[tokio::test]
async fn nxdomain_falls_through_to_the_next_server() {
    let state_a = Arc::new(FakeDns::default());
    let addr_a = spawn_udp_dns(
        state_a.clone(),
        Arc::new(|_name, _is_a| (3, Vec::new())), // NXDOMAIN
    )
    .await;
    let state_b = Arc::new(FakeDns::default());
    let addr_b = spawn_udp_dns(
        state_b.clone(),
        Arc::new(|_name, is_a| {
            (
                0,
                if is_a {
                    vec![answer_a([192, 0, 2, 2], 300)]
                } else {
                    Vec::new()
                },
            )
        }),
    )
    .await;

    let resolver = build_resolver(&dns_config(
        vec![
            NameServerConfig::Address(format!("udp://{addr_a}")),
            NameServerConfig::Address(format!("udp://{addr_b}")),
        ],
        vec![],
        None,
    ));

    let ips = resolver.query("a.example", Families::BOTH).await;
    assert_eq!(&*ips, vec!["192.0.2.2".parse::<IpAddr>().unwrap()]);
}

#[tokio::test]
async fn all_servers_empty_yields_no_addresses() {
    let state_a = Arc::new(FakeDns::default());
    let addr_a = spawn_udp_dns(state_a.clone(), Arc::new(|_name, _is_a| (0, Vec::new()))).await;

    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!("udp://{addr_a}"))],
        vec![],
        None,
    ));

    let ips = resolver.query("a.example", Families::BOTH).await;
    assert!(ips.is_empty());
    assert_eq!(state_a.count("a.example", true), 1);
}

#[tokio::test]
async fn cache_reuses_answers_within_the_ttl() {
    let (state, addr) = spawn_single_a([192, 0, 2, 20]).await;
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!("udp://{addr}"))],
        vec![],
        None,
    ));

    let first = resolver.query("a.example", Families::BOTH).await;
    let second = resolver.query("a.example", Families::BOTH).await;
    assert_eq!(first, second);
    assert_eq!(state.count("a.example", true), 1, "second query is cached");

    // A different family key gets a separate cache entry.
    resolver.query("a.example", Families::IP4).await;
    assert_eq!(state.count("a.example", true), 2);
}

/// A cache hit is a borrowed lookup: no key text is formatted and no heap
/// allocation runs on the hit path. The counter is the test allocator's;
/// the resolver handle seeded here already owns its row.
#[test]
fn cache_hit_allocates_nothing() {
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address("udp://192.0.2.10".into())],
        vec![],
        None,
    ));
    resolver.cache_put(
        "hit.example",
        Families::BOTH,
        Arc::from(vec![IpAddr::from([192, 0, 2, 20])]),
        60,
    );

    let (hit, allocations) = crate::test_alloc::allocations_during(|| {
        resolver
            .cache_get_ttl("hit.example", Families::BOTH)
            .expect("the seeded row must hit")
    });
    assert_eq!(&*hit.0, [IpAddr::from([192, 0, 2, 20])]);
    assert!(hit.1 > 0, "a live entry must report a positive TTL");
    assert_eq!(allocations, 0, "a cache hit must not allocate");
}

#[tokio::test]
async fn cached_query_with_ttl_stays_small_and_allocation_free() {
    let (state, addr) = spawn_single_a([198, 18, 0, 7]).await;
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!("udp://{addr}"))],
        vec![],
        None,
    ));
    let (first, ttl) = resolver
        .query_with_ttl("Warm.Perf.Test.", Families::IP4)
        .await
        .unwrap();
    assert_eq!(ttl, 300);

    let query = resolver.query_with_ttl("warm.perf.test", Families::IP4);
    let size = std::mem::size_of_val(&query);
    let (result, allocations) = crate::test_alloc::allocations_during(|| {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        std::pin::pin!(query).poll(&mut cx)
    });
    let std::task::Poll::Ready(Some((hit, remaining))) = result else {
        panic!("a warm query must return an answer on the first poll");
    };
    assert!(Arc::ptr_eq(&hit, &first));
    assert!((1..=ttl).contains(&remaining));
    assert_eq!(state.total(), 1);
    assert_eq!(allocations, 0);
    assert!(size <= 2048, "cached query future grew to {size} bytes");
}

#[tokio::test]
async fn disable_cache_requeries_every_time() {
    let (state, addr) = spawn_single_a([192, 0, 2, 20]).await;
    let mut config = dns_config(
        vec![NameServerConfig::Address(format!("udp://{addr}"))],
        vec![],
        None,
    );
    config.disable_cache = true;
    let resolver = build_resolver(&config);

    resolver.query("a.example", Families::BOTH).await;
    resolver.query("a.example", Families::BOTH).await;
    assert_eq!(state.count("a.example", true), 2, "cache disabled");
}

#[tokio::test]
async fn zero_ttl_answers_are_not_cached() {
    let state = Arc::new(FakeDns::default());
    let addr = spawn_udp_dns(
        state.clone(),
        Arc::new(|_name, is_a| {
            (
                0,
                if is_a {
                    vec![answer_a([192, 0, 2, 1], 0)]
                } else {
                    Vec::new()
                },
            )
        }),
    )
    .await;
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!("udp://{addr}"))],
        vec![],
        None,
    ));

    resolver.query("a.example", Families::BOTH).await;
    resolver.query("a.example", Families::BOTH).await;
    assert_eq!(state.count("a.example", true), 2, "TTL 0 means no cache");
}

#[tokio::test]
async fn expired_cache_entries_are_dropped() {
    let (state, addr) = spawn_single_a([192, 0, 2, 20]).await;
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!("udp://{addr}"))],
        vec![],
        None,
    ));

    resolver.cache_put(
        "a.example",
        Families::BOTH,
        Arc::from(vec!["198.51.100.9".parse().unwrap()]),
        1,
    );
    {
        let mut cache = resolver.cache.lock();
        let row = cache.get_mut("a.example").expect("the inserted row");
        for slot in row.slots.iter_mut().flatten() {
            slot.valid_until = Instant::now() - Duration::from_secs(1);
        }
    }

    let ips = resolver.query("a.example", Families::BOTH).await;
    assert_eq!(&*ips, vec!["192.0.2.20".parse::<IpAddr>().unwrap()]);
    assert_eq!(state.count("a.example", true), 1, "expired entry dropped");
}

#[test]
fn query_strategy_spellings_match_core() {
    // The freedom
    // outbound's `domainStrategy` key accepts a narrower set without the
    // separator aliases; the two tables stay
    // apart.
    let cases: [(&[&str], QueryStrategy); 3] = [
        (&["useip", "use_ip", "use-ip"], QueryStrategy::Both),
        (
            &[
                "useip4",
                "useipv4",
                "use_ip4",
                "use_ipv4",
                "use_ip_v4",
                "use-ip4",
                "use-ipv4",
                "use-ip-v4",
            ],
            QueryStrategy::V4Only,
        ),
        (
            &[
                "useip6",
                "useipv6",
                "use_ip6",
                "use_ipv6",
                "use_ip_v6",
                "use-ip6",
                "use-ipv6",
                "use-ip-v6",
            ],
            QueryStrategy::V6Only,
        ),
    ];
    for (spellings, expected) in cases {
        for spelling in spellings {
            assert_eq!(
                QueryStrategy::parse(spelling).unwrap(),
                expected,
                "{spelling}"
            );
        }
    }

    // `UseSys` and the routing / freedom vocabularies are rejected
    // (registered divergence: unknown values would silently default
    // to UseIP).
    for rejected in ["usesys", "use_system", "ipifnonmatch", "useipv4v6"] {
        assert!(QueryStrategy::parse(rejected).is_err(), "{rejected}");
    }

    // The lenient path is only for FakeDNS pool auto-completion, where an
    // unknown spelling defaults to UseIP.
    assert_eq!(
        QueryStrategy::parse_lenient(Some("use_system")),
        QueryStrategy::Both
    );
    assert_eq!(QueryStrategy::parse_lenient(None), QueryStrategy::Both);
}

#[tokio::test]
async fn query_strategy_restricts_the_queried_families() {
    let state = Arc::new(FakeDns::default());
    let addr = spawn_udp_dns(
        state.clone(),
        Arc::new(|_name, is_a| {
            (
                0,
                if is_a {
                    vec![answer_a([192, 0, 2, 1], 300)]
                } else {
                    vec![answer_aaaa(Ipv6Addr::LOCALHOST.octets(), 300)]
                },
            )
        }),
    )
    .await;
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!("udp://{addr}"))],
        vec![],
        Some("UseIPv4"),
    ));

    let ips = resolver.query("a.example", Families::BOTH).await;
    assert_eq!(&*ips, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(state.count("a.example", false), 0, "AAAA not queried");

    // And the hard-empty case: nothing survives the intersection.
    let ips = resolver.query("b.example", Families::IP6).await;
    assert!(ips.is_empty());
    assert_eq!(state.total(), 1, "no server contact for the dead query");
}

#[tokio::test]
async fn lookup_for_ip_requeries_with_the_fallback_family() {
    let state = Arc::new(FakeDns::default());
    let addr = spawn_udp_dns(
        state.clone(),
        Arc::new(|_name, is_a| {
            (
                0,
                if is_a {
                    vec![answer_a([192, 0, 2, 1], 300)]
                } else {
                    Vec::new()
                },
            )
        }),
    )
    .await;
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!("udp://{addr}"))],
        vec![],
        None,
    ));

    // UseIPv6v4: prefer IPv6 (no answers), fall back to IPv4.
    let ips = resolver
        .lookup_for_ip("a.example", Families::IP6, Some(Families::IP4))
        .await;
    assert_eq!(&*ips, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(state.count("a.example", false), 1, "AAAA asked first");
    assert_eq!(state.count("a.example", true), 1, "then A via fallback");

    // No fallback: the empty primary answer stays empty.
    let ips = resolver
        .lookup_for_ip("a.example", Families::IP6, None)
        .await;
    assert!(ips.is_empty());
}

#[test]
fn nameserver_address_spellings_parse() {
    let NameserverTarget::Network(protocol, address) =
        parse_nameserver_address("udp://1.2.3.4:5353", None).unwrap()
    else {
        panic!("plain address")
    };
    assert_eq!(protocol, Protocol::Udp);
    assert_eq!(
        address,
        ServerAddress::Literal("1.2.3.4:5353".parse().unwrap())
    );

    let NameserverTarget::Network(protocol, address) =
        parse_nameserver_address("tcp://9.9.9.9", None).unwrap()
    else {
        panic!("plain address")
    };
    assert_eq!(protocol, Protocol::Tcp);
    assert_eq!(
        address,
        ServerAddress::Literal("9.9.9.9:53".parse().unwrap())
    );

    // Bare address: UDP, default port; the object `port` fills the gap.
    let NameserverTarget::Network(protocol, address) =
        parse_nameserver_address("1.1.1.1", Some(5353)).unwrap()
    else {
        panic!("plain address")
    };
    assert_eq!(protocol, Protocol::Udp);
    assert_eq!(
        address,
        ServerAddress::Literal("1.1.1.1:5353".parse().unwrap())
    );

    // IPv6 literals.
    let NameserverTarget::Network(_, address) = parse_nameserver_address("[::1]:53", None).unwrap()
    else {
        panic!("plain address")
    };
    assert_eq!(address, ServerAddress::Literal("[::1]:53".parse().unwrap()));
    let NameserverTarget::Network(_, address) =
        parse_nameserver_address("udp://[2001:db8::1]", Some(5353)).unwrap()
    else {
        panic!("plain address")
    };
    assert_eq!(
        address,
        ServerAddress::Literal("[2001:db8::1]:5353".parse().unwrap())
    );

    // A domain-named server stays unresolved until query time.
    let NameserverTarget::Network(_, address) =
        parse_nameserver_address("udp://dns.example:5353", None).unwrap()
    else {
        panic!("plain address")
    };
    assert_eq!(
        address,
        ServerAddress::Domain {
            host: "dns.example".into(),
            port: 5353,
        }
    );

    // The FakeDNS spelling: any transport prefix and port are accepted and
    // ignored (only the domain is checked).
    for spelling in ["fakedns", "udp://fakedns", "tcp://fakedns:53"] {
        assert_eq!(
            parse_nameserver_address(spelling, Some(5353)).unwrap(),
            NameserverTarget::Fakedns,
            "{spelling:?}"
        );
    }

    // Rejected loudly: unknown schemes, localhost, unbracketed IPv6,
    // garbage ports.
    for bad in [
        "quic://1.1.1.1",
        "localhost",
        "udp://localhost:53",
        "::1",
        "1.2.3.4:notaport",
        "udp://",
    ] {
        let error = parse_nameserver_address(bad, None)
            .err()
            .unwrap_or_else(|| panic!("{bad:?} must be rejected"));
        assert!(
            error.to_string().contains("dns servers"),
            "{bad:?}: {error}"
        );
    }
}

#[test]
fn doh_url_spellings_parse() {
    // Domain host: TLS on, path as configured, dial address unresolved
    // until query time, 443 default port.
    let NameserverTarget::Doh(endpoint) =
        parse_nameserver_address("https://dns.example.com/dns-query", None).unwrap()
    else {
        panic!("doh url")
    };
    assert!(endpoint.tls);
    assert_eq!(endpoint.host, "dns.example.com");
    assert_eq!(endpoint.authority, "dns.example.com");
    assert_eq!(endpoint.path, "/dns-query");
    assert_eq!(
        endpoint.address,
        ServerAddress::Domain {
            host: "dns.example.com".into(),
            port: 443,
        }
    );

    // IP literal with a port: no path defaults to `/`, and the authority
    // keeps the port exactly as configured.
    let NameserverTarget::Doh(endpoint) =
        parse_nameserver_address("https://192.0.2.1:8443", None).unwrap()
    else {
        panic!("doh url")
    };
    assert_eq!(
        endpoint.address,
        ServerAddress::Literal("192.0.2.1:8443".parse().unwrap())
    );
    assert_eq!(endpoint.authority, "192.0.2.1:8443");
    assert_eq!(endpoint.path, "/");

    // `h2c` is cleartext; a bracketed IPv6 host; the object `port` fills
    // the gap.
    let NameserverTarget::Doh(endpoint) =
        parse_nameserver_address("h2c://[2001:db8::1]", Some(5353)).unwrap()
    else {
        panic!("doh url")
    };
    assert!(!endpoint.tls);
    assert_eq!(endpoint.host, "2001:db8::1");
    assert_eq!(endpoint.authority, "[2001:db8::1]");
    assert_eq!(
        endpoint.address,
        ServerAddress::Literal("[2001:db8::1]:5353".parse().unwrap())
    );

    // The `+local` suffix is accepted and ignored (rs dials every upstream
    // directly).
    let https_local = NameserverTarget::Doh(DohEndpoint {
        host: "dns.example.com".into(),
        authority: "dns.example.com".into(),
        address: ServerAddress::Domain {
            host: "dns.example.com".into(),
            port: 443,
        },
        path: "/".into(),
        tls: true,
    });
    assert_eq!(
        parse_nameserver_address("https+local://dns.example.com", None).unwrap(),
        https_local
    );
    let NameserverTarget::Doh(endpoint) =
        parse_nameserver_address("h2c+local://dns.example.com", None).unwrap()
    else {
        panic!("doh url")
    };
    assert!(!endpoint.tls);

    // A bare `?query` gets the h2-required slash.
    let NameserverTarget::Doh(endpoint) =
        parse_nameserver_address("https://h.example?template", None).unwrap()
    else {
        panic!("doh url")
    };
    assert_eq!(endpoint.path, "/?template");

    // Rejected loudly: userinfo, fragments, empty hosts, bad ports,
    // localhost.
    for bad in [
        "https://user@dns.example.com/p",
        "https://dns.example.com/x#frag",
        "https://",
        "https:///path",
        "https://:8443",
        "https://host:notaport",
        "h2c://localhost",
    ] {
        let error = parse_nameserver_address(bad, None)
            .err()
            .unwrap_or_else(|| panic!("{bad:?} must be rejected"));
        assert!(
            error.to_string().contains("dns servers"),
            "{bad:?}: {error}"
        );
    }
}

#[test]
fn dns_config_schema_parses_and_rejects() {
    let config: DnsConfig = serde_json::from_value(json!({
        "servers": [
            "1.1.1.1",
            {
                "address": "tcp://9.9.9.9:53",
                "domains": ["domain:example.com"],
                "skipFallback": true
            },
            { "address": "udp://8.8.8.8", "port": 5353 }
        ],
        "hosts": {
            "a.example": "1.2.3.4",
            "b.example": ["5.6.7.8", "9.10.11.12"]
        },
        "queryStrategy": "use_ipv4",
        "disableCache": true
    }))
    .unwrap();
    assert_eq!(config.servers.len(), 3);
    assert_eq!(config.hosts.len(), 2);
    assert_eq!(config.query_strategy.as_deref(), Some("use_ipv4"));
    assert!(config.disable_cache);

    let mut geo = crate::matcher::GeoAssets::default();
    let resolver = DnsResolver::from_config(&config, &mut geo, None, TrustStore::new()).unwrap();
    assert_eq!(resolver.query_strategy, QueryStrategy::V4Only);

    // Empty queryStrategy means the default (UseIP).
    let config: DnsConfig =
        serde_json::from_value(json!({ "servers": ["1.1.1.1"], "queryStrategy": "" })).unwrap();
    let resolver = DnsResolver::from_config(&config, &mut geo, None, TrustStore::new()).unwrap();
    assert_eq!(resolver.query_strategy, QueryStrategy::Both);

    // Unknown keys fail loudly (top level and per-server object).
    assert!(serde_json::from_value::<DnsConfig>(json!({ "servers": [], "bogus": 1 })).is_err());
    assert!(
        serde_json::from_value::<DnsConfig>(json!({
            "servers": [{ "address": "1.1.1.1", "bogus": 1 }]
        }))
        .is_err()
    );

    // Unsupported queryStrategy spellings and bad hosts fail at compile
    // time — covered in from_config_rejects_* below.
}

#[test]
fn from_config_rejects_bad_hosts_and_empty_configs() {
    // Domain-valued hosts are rejected (no redirects in rs).
    let error = DnsResolver::from_config(
        &dns_config(
            vec![],
            vec![("a.example", HostValue::Single("other.example".into()))],
            None,
        ),
        &mut crate::matcher::GeoAssets::default(),
        None,
        TrustStore::new(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("not an IP address"), "{error}");

    // Empty hosts lists are rejected.
    let error = DnsResolver::from_config(
        &dns_config(
            vec![],
            vec![("a.example", HostValue::Multiple(vec![]))],
            None,
        ),
        &mut crate::matcher::GeoAssets::default(),
        None,
        TrustStore::new(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("empty"), "{error}");

    // A dns block with neither servers nor hosts is rejected.
    let error = DnsResolver::from_config(
        &dns_config(vec![], vec![], None),
        &mut crate::matcher::GeoAssets::default(),
        None,
        TrustStore::new(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("no servers"), "{error}");

    // An unknown queryStrategy spelling is rejected at compile time.
    let error = DnsResolver::from_config(
        &dns_config(
            vec![NameServerConfig::Address("1.1.1.1".into())],
            vec![],
            Some("UseSys"),
        ),
        &mut crate::matcher::GeoAssets::default(),
        None,
        TrustStore::new(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("dns.queryStrategy"), "{error}");

    // A fakedns server without the engine is rejected at compile time.
    let error = DnsResolver::from_config(
        &dns_config(
            vec![NameServerConfig::Address("fakedns".into())],
            vec![],
            None,
        ),
        &mut crate::matcher::GeoAssets::default(),
        None,
        TrustStore::new(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("fakeDns"), "{error}");
}

/// A nameserver that answers A queries with nothing and AAAA queries with
/// one address (NOERROR) — the fall-through partner for family tests.
async fn spawn_aaaa_only() -> (Arc<FakeDns>, SocketAddr) {
    let state = Arc::new(FakeDns::default());
    let addr = spawn_udp_dns(
        state.clone(),
        Arc::new(|_name, is_a| {
            (
                0,
                if is_a {
                    Vec::new()
                } else {
                    vec![answer_aaaa(
                        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                        300,
                    )]
                },
            )
        }),
    )
    .await;
    (state, addr)
}

#[tokio::test]
async fn fakedns_nameserver_answers_with_ttl_one_and_no_cache() {
    let engine = Arc::new(FakeDnsEngine::from_pools([("198.18.0.0/15", 16)]).unwrap());
    let config = dns_config(
        vec![NameServerConfig::Address("fakedns".into())],
        vec![],
        None,
    );
    let mut geo = crate::matcher::GeoAssets::default();
    let resolver =
        DnsResolver::from_config(&config, &mut geo, Some(engine.clone()), TrustStore::new())
            .unwrap();

    let (ips, ttl) = resolver
        .query_with_ttl("a.example", Families::BOTH)
        .await
        .expect("fakedns allocates an address");
    assert_eq!(ips.len(), 1);
    assert!(engine.is_ip_in_pool(ips[0]), "{ips:?}");
    assert_eq!(ttl, 1, "fakeIP ttl is 1");
    assert_eq!(
        engine.get_domain_from_fake_dns(ips[0]),
        Some("a.example".into())
    );

    // FakeDNS answers never enter the response cache: an eviction would
    // otherwise leave a dead address cached for other domains.
    assert!(
        resolver.cache.lock().is_empty(),
        "fake answers must not be cached"
    );
}

#[tokio::test]
async fn fakedns_family_mismatch_falls_through_to_the_next_server() {
    let (state, addr) = spawn_aaaa_only().await;
    // A v4-only engine cannot serve an IPv6 request: the fakedns server
    // returns empty and the serial query moves on.
    let engine = Arc::new(FakeDnsEngine::from_pools([("198.18.0.0/15", 16)]).unwrap());
    let config = dns_config(
        vec![
            NameServerConfig::Address("fakedns".into()),
            NameServerConfig::Address(format!("udp://{addr}")),
        ],
        vec![],
        None,
    );
    let mut geo = crate::matcher::GeoAssets::default();
    let resolver =
        DnsResolver::from_config(&config, &mut geo, Some(engine), TrustStore::new()).unwrap();

    let (ips, ttl) = resolver
        .query_with_ttl("v6.example", Families::IP6)
        .await
        .expect("the real server answers the AAAA query");
    assert_eq!(&*ips, vec!["2001:db8::1".parse::<IpAddr>().unwrap()]);
    assert_eq!(ttl, 300);
    assert_eq!(state.count("v6.example", false), 1);
}

#[test]
fn freedom_settings_parse_the_strategy_keys() {
    let settings: FreedomSettings = serde_json::from_value(json!({
        "domainStrategy": "UseIPv4",
        "targetStrategy": "",
        "finalRules": [],
        "someLegacyKey": true
    }))
    .unwrap();
    assert_eq!(settings.domain_strategy.as_deref(), Some("UseIPv4"));
    assert_eq!(
        settings.target_strategy.as_deref(),
        Some(""),
        "empty targetStrategy falls through to domainStrategy"
    );
    assert!(settings.final_rules.is_empty());
}

// ---- DoH nameservers ----

/// A staged per-domain behavior for the fake DoH server: every normal
/// domain still gets the canned `(rcode, records)` answer.
#[derive(Clone, Copy, Debug)]
enum DohBehavior {
    /// Delay the answer by this many seconds (a slow upstream: the client
    /// exchange hits its own query budget first).
    Delay(u64),
    /// Answer with this HTTP status instead of 200 (an application-level
    /// failure over a healthy connection).
    Status(u16),
    /// Reset the request stream without answering (a per-stream failure).
    Reset,
}

/// Shared fake DoH server state: handshakes and queries.
#[derive(Default)]
struct FakeDoh {
    /// Accepted TCP connections (h2 handshakes).
    handshakes: Mutex<usize>,
    /// `(name, is A query)` → request count.
    queries: Mutex<HashMap<(String, bool), usize>>,
    /// Per-domain staged behaviors.
    behavior: Mutex<HashMap<String, DohBehavior>>,
    /// How many of the next incoming connections to drop unaccepted
    /// (stages a dial that dies mid-handshake).
    reject_next: AtomicUsize,
    /// Registered accepted connections, so a test can kill them all while
    /// the listener keeps accepting (stages a dead pooled handle).
    conns: Mutex<Vec<std::net::TcpStream>>,
}

impl FakeDoh {
    fn count(&self, name: &str, is_a: bool) -> usize {
        self.queries
            .lock()
            .unwrap()
            .get(&(name.to_string(), is_a))
            .copied()
            .unwrap_or(0)
    }

    fn total_queries(&self) -> usize {
        self.queries.lock().unwrap().values().sum()
    }

    fn handshakes(&self) -> usize {
        *self.handshakes.lock().unwrap()
    }

    /// Stage a behavior for one domain.
    fn behave(&self, domain: &str, behavior: DohBehavior) {
        self.behavior
            .lock()
            .unwrap()
            .insert(domain.to_string(), behavior);
    }

    fn behavior_for(&self, domain: &str) -> Option<DohBehavior> {
        self.behavior.lock().unwrap().get(domain).copied()
    }

    /// Shut down every established connection (the listener keeps
    /// accepting): the client's pooled handle goes dead underneath it.
    fn kill_connections(&self) {
        let conns = std::mem::take(&mut *self.conns.lock().unwrap());
        for conn in conns {
            let _ = conn.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// A fake cleartext-h2 (`h2c://`) DoH server: every connection answers any
/// number of POSTs from the canned closure `(rcode, records)`.
async fn spawn_doh(state: Arc<FakeDoh>, answer: AnswerFn) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            // A staged dial death: the connection drops before the h2
            // handshake, so the client's dial fails.
            if state.reject_next.swap(0, Ordering::SeqCst) > 0 {
                continue;
            }
            *state.handshakes.lock().unwrap() += 1;
            // Register a clone so tests can kill the established
            // connection without touching the listener.
            let std_stream = tcp.into_std().expect("socket to std");
            if let Ok(registered) = std_stream.try_clone() {
                state.conns.lock().unwrap().push(registered);
            }
            let tcp = tokio::net::TcpStream::from_std(std_stream).expect("socket to tokio");
            let state = state.clone();
            let answer = answer.clone();
            tokio::spawn(answer_doh_posts(state, answer, tcp));
        }
    });
    addr
}

/// Serve h2 DoH POSTs on one connection (cleartext or TLS-wrapped): every
/// request gets the canned `(rcode, records)` answer with the echoed
/// question.
async fn answer_doh_posts(
    state: Arc<FakeDoh>,
    answer: AnswerFn,
    io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
) {
    let Ok(mut connection) = h2::server::handshake(io).await else {
        return;
    };
    while let Some(request) = connection.accept().await {
        let Ok((request, mut respond)) = request else {
            return;
        };
        let state = state.clone();
        let answer = answer.clone();
        tokio::spawn(async move {
            let (_, mut body) = request.into_parts();
            let mut message = Vec::new();
            while let Some(chunk) = body.data().await {
                let Ok(chunk) = chunk else {
                    return;
                };
                let _ = body.flow_control().release_capacity(chunk.len());
                message.extend_from_slice(&chunk);
            }
            let Some(parsed) = wire::parse_query(&message) else {
                return;
            };
            let is_a = parsed.qtype == 1;
            *state
                .queries
                .lock()
                .unwrap()
                .entry((parsed.domain.clone(), is_a))
                .or_insert(0) += 1;
            // A staged behavior overrides the canned answer for this
            // domain only.
            match state.behavior_for(&parsed.domain) {
                Some(DohBehavior::Delay(secs)) => {
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                }
                Some(DohBehavior::Reset) => {
                    respond.send_reset(h2::Reason::INTERNAL_ERROR);
                    return;
                }
                Some(DohBehavior::Status(status)) => {
                    let response = http::Response::builder().status(status).body(()).unwrap();
                    let _ = respond.send_response(response, true);
                    return;
                }
                None => {}
            }
            let (rcode, records) = answer(&parsed.domain, is_a);
            let mut reply = header(parsed.id, rcode, 1, records.len());
            reply.extend_from_slice(&question(&parsed.domain, is_a));
            for record in records {
                reply.extend_from_slice(&record);
            }
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/dns-message")
                .body(())
                .unwrap();
            let Ok(mut stream) = respond.send_response(response, false) else {
                return;
            };
            let _ = stream.send_data(reply.into(), true);
        });
    }
}

/// A test PKI fixture's PEM text (the shared xray-tls set; `leaf.pem`
/// carries IP SANs for the loopback and chains through the intermediate to
/// `root-ca.pem`).
fn pki(name: &str) -> String {
    let path = format!(
        "{}/../xray-tls/tests/fixtures/pki/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

/// The TLS (`https://`) variant of [`spawn_doh`]: the server presents the
/// shared PKI leaf (IP SANs for 127.0.0.1) with its intermediate.
async fn spawn_doh_tls(state: Arc<FakeDoh>, answer: AnswerFn) -> SocketAddr {
    let config = xray_tls::tls_server::TlsServerConfig::from_pem(
        &pki("leaf.pem"),
        &pki("intermediate-ca.pem"),
        &pki("leaf-key.pem"),
    )
    .expect("the test PKI must load")
    .with_alpn(["h2"]);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            // A staged dial death: the connection drops before the TLS
            // handshake, so the client's dial fails.
            if state.reject_next.swap(0, Ordering::SeqCst) > 0 {
                continue;
            }
            *state.handshakes.lock().unwrap() += 1;
            // Register a clone so tests can kill the established
            // connection without touching the listener.
            let std_stream = tcp.into_std().expect("socket to std");
            if let Ok(registered) = std_stream.try_clone() {
                state.conns.lock().unwrap().push(registered);
            }
            let tcp = tokio::net::TcpStream::from_std(std_stream).expect("socket to tokio");
            let Ok(tls) =
                xray_tls::tls_server::accept(tcp, config.clone(), Some(Duration::from_secs(5)))
                    .await
            else {
                return;
            };
            let state = state.clone();
            let answer = answer.clone();
            tokio::spawn(answer_doh_posts(state, answer, tls));
        }
    });
    addr
}

#[tokio::test]
async fn doh_answers_and_reuses_the_connection() {
    let state = Arc::new(FakeDoh::default());
    let addr = spawn_doh(
        state.clone(),
        Arc::new(|_, is_a| {
            (
                0,
                if is_a {
                    vec![answer_a([192, 0, 2, 71], 120)]
                } else {
                    vec![answer_aaaa(
                        [
                            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x71,
                        ],
                        60,
                    )]
                },
            )
        }),
    )
    .await;
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!("h2c://{addr}/dns-query"))],
        vec![],
        None,
    ));
    let v4 = "192.0.2.71".parse::<IpAddr>().unwrap();
    let v6 = "2001:db8::71".parse::<IpAddr>().unwrap();

    // Both families in one query; the TTL is the minimum record TTL.
    let (ips, ttl) = resolver
        .query_with_ttl("doh.example", Families::BOTH)
        .await
        .expect("doh answer");
    assert_eq!(&*ips, vec![v4, v6]);
    assert_eq!(ttl, 60);

    // A different domain forces another wire exchange; the first would
    // have been swallowed by the cache anyway.
    let ips = resolver.query("other.example", Families::IP4).await;
    assert_eq!(&*ips, vec![v4]);

    assert_eq!(
        *state.handshakes.lock().unwrap(),
        1,
        "one connection serves every exchange"
    );
    assert_eq!(state.total_queries(), 3);
}

#[tokio::test]
async fn doh_failure_falls_through_to_the_next_server() {
    // A port that refuses connections: bind and drop.
    let dead = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let (udp_state, udp_addr) = spawn_single_a([192, 0, 2, 20]).await;
    let resolver = build_resolver(&dns_config(
        vec![
            NameServerConfig::Address(format!("h2c://{dead}")),
            NameServerConfig::Address(format!("udp://{udp_addr}")),
        ],
        vec![],
        None,
    ));
    let ips = resolver.query("fallback.example", Families::IP4).await;
    assert_eq!(&*ips, vec!["192.0.2.20".parse::<IpAddr>().unwrap()]);
    assert_eq!(udp_state.total(), 1, "the UDP fallback answered");
}

#[tokio::test]
async fn doh_domain_filter_ranks_over_the_udp_fallback() {
    let doh_state = Arc::new(FakeDoh::default());
    let doh_addr = spawn_doh(
        doh_state.clone(),
        Arc::new(|_, _| (0, vec![answer_a([192, 0, 2, 7], 30)])),
    )
    .await;
    let (udp_state, udp_addr) = spawn_single_a([192, 0, 2, 8]).await;
    let resolver = build_resolver(&dns_config(
        vec![
            // UDP first: for an unfiltered domain it wins on configuration
            // order, so a DoH answer here proves the domain filter ranked
            // the DoH server ahead of it.
            NameServerConfig::Address(format!("udp://{udp_addr}")),
            name_server(
                format!("h2c://{doh_addr}"),
                &["full:filtered.example"],
                false,
            ),
        ],
        vec![],
        None,
    ));

    // The filtered domain goes to the DoH server first.
    let ips = resolver.query("filtered.example", Families::IP4).await;
    assert_eq!(&*ips, vec!["192.0.2.7".parse::<IpAddr>().unwrap()]);
    assert_eq!(udp_state.total(), 0, "the filter kept the UDP server out");

    // Everything else skips the filtered DoH server entirely.
    let ips = resolver.query("other.example", Families::IP4).await;
    assert_eq!(&*ips, vec!["192.0.2.8".parse::<IpAddr>().unwrap()]);
    assert_eq!(
        doh_state.count("other.example", true),
        0,
        "the DoH server stayed out"
    );
}

#[tokio::test]
async fn doh_tls_verifies_the_server_certificate() {
    let state = Arc::new(FakeDoh::default());
    let addr = spawn_doh_tls(
        state.clone(),
        Arc::new(|_, _| (0, vec![answer_a([192, 0, 2, 9], 30)])),
    )
    .await;

    // The PKI root anchors the presented chain (leaf + intermediate); the
    // IP SAN covers the loopback literal, so `https://` verifies.
    let mut roots = TrustStore::empty();
    roots
        .add_pem(&pki("root-ca.pem"))
        .expect("the root must load");
    let resolver = DnsResolver::from_config(
        &dns_config(
            vec![NameServerConfig::Address(format!(
                "https://127.0.0.1:{}/dns-query",
                addr.port()
            ))],
            vec![],
            None,
        ),
        &mut crate::matcher::GeoAssets::default(),
        None,
        roots,
    )
    .unwrap();
    let ips = resolver.query("tls.example", Families::IP4).await;
    assert_eq!(&*ips, vec!["192.0.2.9".parse::<IpAddr>().unwrap()]);
    assert_eq!(state.count("tls.example", true), 1);

    // The same server with the built-in Mozilla roots must fail the
    // verification and yield no address — the check is enforced, not
    // decorative.
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!(
            "https://127.0.0.1:{}/dns-query",
            addr.port()
        ))],
        vec![],
        None,
    ));
    let ips = resolver.query("tls.example", Families::IP4).await;
    assert!(ips.is_empty(), "an untrusted chain must not answer");
}

/// Whether the (single) DoH server of the resolver currently pools a
/// request handle.
fn doh_slot_filled(resolver: &DnsResolver) -> bool {
    resolver.servers.iter().any(|server| {
        matches!(
            server,
            NameServer::Doh { connection, .. } if connection.lock().is_some()
        )
    })
}

#[tokio::test]
async fn audit_five_late_doh_failure_preserves_replacement() {
    async fn pair() -> (
        SendRequest<Bytes>,
        h2::server::Connection<tokio::io::DuplexStream, Bytes>,
    ) {
        let (client, server) = tokio::io::duplex(8192);
        let (handle, peer) = tokio::join!(h2_handshake(client), h2::server::handshake(server));
        (handle.unwrap(), peer.unwrap())
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        let (old, mut old_peer) = pair().await;
        let (fresh, _fresh_peer) = pair().await;
        let slot = parking_lot::Mutex::new(Some(Arc::new(old)));
        let flight = tokio::sync::Mutex::new(());
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let endpoint = DohEndpoint {
            host: "localhost".into(),
            authority: "localhost".into(),
            address: ServerAddress::Literal(addr),
            path: "/dns-query".into(),
            tls: false,
        };
        let roots = TrustStore::empty();
        let query = doh_exchange(&endpoint, &slot, &flight, &roots, addr, b"query");
        tokio::pin!(query);
        let _old_request = tokio::select! {
            _ = &mut query => panic!("exchange ended before the request arrived"),
            request = old_peer.accept() => request.unwrap().unwrap(),
        };
        let fresh = Arc::new(fresh);
        *slot.lock() = Some(Arc::clone(&fresh));
        drop(old_peer);
        assert!(query.await.is_none());
        assert!(
            slot.lock().as_ref().is_some_and(|s| Arc::ptr_eq(s, &fresh)),
            "old exchange evicted the replacement"
        );
    })
    .await
    .expect("local h2 exchange stalled");
}

#[tokio::test]
async fn doh_concurrent_queries_share_one_connect() {
    let state = Arc::new(FakeDoh::default());
    let addr = spawn_doh(
        state.clone(),
        Arc::new(|_, _| (0, vec![answer_a([192, 0, 2, 30], 60)])),
    )
    .await;
    let mut config = dns_config(
        vec![NameServerConfig::Address(format!("h2c://{addr}/dns-query"))],
        vec![],
        None,
    );
    // Every query must reach the wire even when the domains repeat.
    config.disable_cache = true;
    let resolver = Arc::new(build_resolver(&config));
    let v4: IpAddr = "192.0.2.30".parse().unwrap();

    // Eight queries released simultaneously: the cold slot must produce
    // exactly one dial, and every query must ride the winner's handle.
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..8 {
        let resolver = resolver.clone();
        let barrier = barrier.clone();
        tasks.spawn(async move {
            barrier.wait().await;
            let ips = resolver
                .query(&format!("q{i}.example"), Families::IP4)
                .await;
            (i, ips)
        });
    }
    let mut results = Vec::new();
    while let Some(result) = tasks.join_next().await {
        results.push(result.unwrap());
    }
    assert_eq!(results.len(), 8, "every query completed");
    for (i, ips) in &results {
        assert_eq!(&**ips, &vec![v4][..], "q{i}.example must answer");
    }
    assert_eq!(
        state.handshakes(),
        1,
        "concurrent queries must dial the DoH endpoint exactly once"
    );
}

#[tokio::test]
async fn doh_family_halves_retry_dial_once_after_a_failed_preconnect() {
    // TLS staging: an `https://` dial must actually read the server's
    // handshake, so a connection the server drops makes the pre-connect
    // FAIL (an `h2c://` handshake would "succeed" after flushing the
    // preface, before the drop lands).
    let state = Arc::new(FakeDoh::default());
    state.reject_next.store(1, Ordering::SeqCst);
    let addr = spawn_doh_tls(
        state.clone(),
        Arc::new(|_, is_a| {
            (
                0,
                if is_a {
                    vec![answer_a([192, 0, 2, 31], 60)]
                } else {
                    vec![answer_aaaa(
                        [
                            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x31,
                        ],
                        60,
                    )]
                },
            )
        }),
    )
    .await;
    let mut roots = TrustStore::empty();
    roots
        .add_pem(&pki("root-ca.pem"))
        .expect("the root must load");
    let mut geo = crate::matcher::GeoAssets::default();
    let resolver = DnsResolver::from_config(
        &dns_config(
            vec![NameServerConfig::Address(format!(
                "https://127.0.0.1:{}/dns-query",
                addr.port()
            ))],
            vec![],
            None,
        ),
        &mut geo,
        None,
        roots,
    )
    .unwrap();
    let v4 = "192.0.2.31".parse::<IpAddr>().unwrap();
    let v6 = "2001:db8::31".parse::<IpAddr>().unwrap();

    // The first dial dies mid-handshake (the rejected pre-connect); the
    // A and AAAA halves then retry on their own — but they must share ONE
    // retry dial instead of opening one connection per family. Only
    // successful handshakes are counted.
    let ips = resolver.query("halves.example", Families::BOTH).await;
    assert_eq!(&*ips, vec![v4, v6]);
    assert_eq!(
        state.handshakes(),
        1,
        "exactly one shared retry dial after the rejected pre-connect"
    );
    assert_eq!(state.count("halves.example", true), 1);
    assert_eq!(state.count("halves.example", false), 1);
}

#[tokio::test]
async fn doh_per_stream_failure_keeps_the_pooled_connection() {
    let state = Arc::new(FakeDoh::default());
    // Both staged failures are per-request on a healthy connection: a
    // non-200 answer and a stream reset. Neither may evict the shared
    // pooled handle the sibling exchanges and later queries still use.
    state.behave("boom.example", DohBehavior::Status(500));
    state.behave("reset.example", DohBehavior::Reset);
    let addr = spawn_doh(
        state.clone(),
        Arc::new(|_, _| (0, vec![answer_a([192, 0, 2, 32], 60)])),
    )
    .await;
    let mut config = dns_config(
        vec![NameServerConfig::Address(format!("h2c://{addr}/dns-query"))],
        vec![],
        None,
    );
    config.disable_cache = true;
    let resolver = build_resolver(&config);
    let v4: IpAddr = "192.0.2.32".parse().unwrap();

    assert_eq!(
        resolver.query("warm.example", Families::IP4).await.as_ref(),
        [v4]
    );
    assert_eq!(state.handshakes(), 1);

    assert!(
        resolver
            .query("boom.example", Families::IP4)
            .await
            .is_empty(),
        "a non-200 answer yields no address"
    );
    assert!(
        resolver
            .query("reset.example", Families::IP4)
            .await
            .is_empty(),
        "a reset stream yields no address"
    );
    assert!(
        doh_slot_filled(&resolver),
        "per-stream failures must not evict the pooled connection"
    );

    // The surviving connection keeps serving queries without a redial.
    assert_eq!(
        &*resolver.query("after.example", Families::IP4).await,
        vec![v4]
    );
    assert_eq!(
        state.handshakes(),
        1,
        "the pooled connection must survive per-stream failures"
    );
}

#[tokio::test]
async fn doh_exchange_timeout_keeps_the_pooled_connection() {
    let state = Arc::new(FakeDoh::default());
    // A slow upstream: the answer would arrive (healthy connection), but
    // after this query's budget has expired.
    state.behave("slow.example", DohBehavior::Delay(12));
    let addr = spawn_doh(
        state.clone(),
        Arc::new(|_, _| (0, vec![answer_a([192, 0, 2, 33], 60)])),
    )
    .await;
    let mut config = dns_config(
        vec![NameServerConfig::Address(format!("h2c://{addr}/dns-query"))],
        vec![],
        None,
    );
    config.disable_cache = true;
    let resolver = build_resolver(&config);
    let v4: IpAddr = "192.0.2.33".parse().unwrap();

    assert!(
        resolver
            .query("slow.example", Families::IP4)
            .await
            .is_empty(),
        "the slow exchange yields no address within the query budget"
    );
    assert!(
        doh_slot_filled(&resolver),
        "one slow A record must not kill the pooled connection"
    );
    assert_eq!(
        &*resolver.query("fast.example", Families::IP4).await,
        vec![v4],
        "the next query rides the surviving connection"
    );
    assert_eq!(
        state.handshakes(),
        1,
        "the pooled connection must survive an exchange timeout"
    );
}

#[tokio::test]
async fn doh_dead_connection_recovers_on_the_next_query() {
    let state = Arc::new(FakeDoh::default());
    let addr = spawn_doh(
        state.clone(),
        Arc::new(|_, _| (0, vec![answer_a([192, 0, 2, 34], 60)])),
    )
    .await;
    let resolver = build_resolver(&dns_config(
        vec![NameServerConfig::Address(format!("h2c://{addr}/dns-query"))],
        vec![],
        None,
    ));
    let v4: IpAddr = "192.0.2.34".parse().unwrap();

    assert_eq!(
        &*resolver.query("alive1.example", Families::IP4).await,
        vec![v4]
    );
    assert_eq!(state.handshakes(), 1);

    // The server drops every established connection (the listener keeps
    // accepting): the pooled handle is dead underneath the slot.
    state.kill_connections();

    // The exchange that DISCOVERS the death moves on with no address
    // (serial move-on) and leaves the slot cleared.
    assert!(
        resolver
            .query("alive2.example", Families::IP4)
            .await
            .is_empty(),
        "the dead-handle exchange yields no address"
    );

    // The NEXT query redials the (still-listening) server and answers.
    assert_eq!(
        &*resolver.query("alive3.example", Families::IP4).await,
        vec![v4]
    );
    assert_eq!(
        state.handshakes(),
        2,
        "a dead pooled handle is redialled, not reused"
    );
    assert!(
        doh_slot_filled(&resolver),
        "the fresh connection is pooled again"
    );
}

#[test]
fn cache_rebuild_decision_mirrors_core() {
    // An emptied map rebuilds only from a large peak.
    assert_eq!(cache_rebuild_after_sweep(0, 0), CacheRebuild::None);
    assert_eq!(cache_rebuild_after_sweep(511, 0), CacheRebuild::None);
    assert_eq!(cache_rebuild_after_sweep(512, 0), CacheRebuild::Empty);
    // A shrunken map needs both an absolute and a relative reduction.
    assert_eq!(
        cache_rebuild_after_sweep(26_000, 26_000),
        CacheRebuild::None
    );
    // Reduction exactly at the absolute threshold is not enough.
    assert_eq!(cache_rebuild_after_sweep(14_000, 3_760), CacheRebuild::None);
    // Passes the absolute gate, fails the 65% ratio gate.
    assert_eq!(cache_rebuild_after_sweep(20_000, 8_000), CacheRebuild::None);
    // Both gates pass.
    assert_eq!(
        cache_rebuild_after_sweep(20_000, 6_000),
        CacheRebuild::Sized
    );
}

fn nameserver_for_sweep() -> NameServerConfig {
    NameServerConfig::Address("udp://127.0.0.1:1".into())
}

fn cache_row(valid_until: Instant) -> CacheRow {
    CacheRow {
        slots: [
            Some(CacheEntry {
                ips: Arc::from(vec!["192.0.2.1".parse::<IpAddr>().unwrap()]),
                valid_until,
            }),
            None,
            None,
            None,
        ],
    }
}

#[test]
fn sweep_drops_expired_and_keeps_valid_entries() {
    let resolver = build_resolver(&dns_config(vec![nameserver_for_sweep()], vec![], None));
    let now = Instant::now();
    {
        let mut cache = resolver.cache.lock();
        for i in 0..3 {
            cache.insert(
                format!("old{i}.example"),
                cache_row(now - Duration::from_secs(1)),
            );
        }
        cache.insert(
            "fresh.example".into(),
            cache_row(now + Duration::from_secs(300)),
        );
    }

    resolver.sweep_cache(now);

    let cache = resolver.cache.lock();
    assert_eq!(cache.len(), 1, "only the fresh entry survives");
    assert!(cache.contains_key("fresh.example"));
    assert_eq!(resolver.cache_peak.load(Ordering::Relaxed), 4);
}

#[test]
fn sweep_rebuilds_an_emptied_map_from_a_large_peak() {
    let resolver = build_resolver(&dns_config(vec![nameserver_for_sweep()], vec![], None));
    let now = Instant::now();
    {
        let mut cache = resolver.cache.lock();
        for i in 0..600 {
            cache.insert(
                format!("bulk{i}.example"),
                cache_row(now - Duration::from_secs(1)),
            );
        }
    }

    resolver.sweep_cache(now);

    let cache = resolver.cache.lock();
    assert!(cache.is_empty());
    assert_eq!(resolver.cache_peak.load(Ordering::Relaxed), 0);
}

#[test]
fn sweep_rebuilds_a_shrunken_map_to_released_capacity() {
    let resolver = build_resolver(&dns_config(vec![nameserver_for_sweep()], vec![], None));
    let now = Instant::now();
    {
        let mut cache = resolver.cache.lock();
        for i in 0..20_000 {
            cache.insert(
                format!("bulk{i}.example"),
                cache_row(now - Duration::from_secs(1)),
            );
        }
        for i in 0..6_000 {
            cache.insert(
                format!("keep{i}.example"),
                cache_row(now + Duration::from_secs(300)),
            );
        }
    }

    resolver.sweep_cache(now);

    let cache = resolver.cache.lock();
    assert_eq!(cache.len(), 6_000);
    assert!(
        cache.capacity() < 26_000,
        "the rebuilt map must not keep the peak-sized buckets"
    );
    assert_eq!(resolver.cache_peak.load(Ordering::Relaxed), 6_000);
}

#[tokio::test]
async fn sweeper_spawns_once_and_skips_a_disabled_cache() {
    let resolver = Arc::new(build_resolver(&dns_config(
        vec![nameserver_for_sweep()],
        vec![],
        None,
    )));
    resolver.spawn_sweeper();
    assert!(resolver.sweeper_started.load(Ordering::Relaxed));
    // A second call is a no-op (single-task guard).
    resolver.spawn_sweeper();
    assert!(resolver.sweeper_started.load(Ordering::Relaxed));

    let mut disabled = dns_config(vec![nameserver_for_sweep()], vec![], None);
    disabled.disable_cache = true;
    let disabled = Arc::new(build_resolver(&disabled));
    disabled.spawn_sweeper();
    assert!(!disabled.sweeper_started.load(Ordering::Relaxed));
}

#[tokio::test]
async fn sweeper_task_holds_only_a_weak_resolver() {
    let resolver = Arc::new(build_resolver(&dns_config(
        vec![nameserver_for_sweep()],
        vec![],
        None,
    )));
    let weak = Arc::downgrade(&resolver);
    resolver.spawn_sweeper();
    assert!(
        weak.upgrade().is_some(),
        "sanity: the test itself keeps the resolver alive"
    );
    // Every server restart drops its resolver; the sweeper task must not
    // pin it (and itself) forever.
    drop(resolver);
    assert!(
        weak.upgrade().is_none(),
        "the sweeper task must not keep the resolver alive"
    );
}
