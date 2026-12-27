use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::config::DnsConfig;
use crate::dns::DnsResolver;
use crate::geodata::fixtures;
use crate::matcher::GeoAssets;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

fn rule(domain: Option<Vec<&str>>, ip: Option<Vec<&str>>, tag: &str) -> RoutingRule {
    RoutingRule {
        rule_type: Some("field".into()),
        domain: domain.map(|d| d.into_iter().map(String::from).collect()),
        ip: ip.map(|d| d.into_iter().map(String::from).collect()),
        protocol: None,
        port: None,
        source_port: None,
        network: None,
        inbound_tag: None,
        outbound_tag: Some(tag.into()),
        balancer_tag: None,
    }
}

fn config(rules: Vec<RoutingRule>) -> RoutingConfig {
    RoutingConfig {
        domain_strategy: None,
        balancers: Vec::new(),
        rules,
        geo_asset_dir: None,
    }
}

fn config_with_geo(rules: Vec<RoutingRule>, dir: &Path) -> RoutingConfig {
    RoutingConfig {
        domain_strategy: None,
        balancers: Vec::new(),
        rules,
        geo_asset_dir: Some(dir.to_string_lossy().into_owned()),
    }
}

/// Per-test temp directory for generated `.dat` fixtures; removed
/// best-effort on drop so parallel tests never share files.
struct TempAssetDir(PathBuf);

impl TempAssetDir {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("xun-router-geo-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp asset dir");
        TempAssetDir(dir)
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.0.join(name), bytes).expect("write asset fixture");
    }
}

impl Drop for TempAssetDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ctx(address: &str, port: u16, network: Network) -> RoutingContext {
    RoutingContext::new("in", Destination::from_host(address, port), None, network)
}

/// The DNS-less walk completes on the first poll, so the existing sync
/// tests keep their shape: a per-call current-thread runtime drives `route`
/// and unwraps a direct-tag target (balancer targets are exercised
/// separately).
fn route_tag(router: &Router, address: &str, port: u16, network: Network) -> Option<String> {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(router.route(&mut ctx(address, port, network)))
        .and_then(|target| match target {
            RuleTarget::Tag(tag) => Some(tag),
            RuleTarget::Balancer(_) => None,
        })
}

#[test]
fn rule_domain_storage_fits_the_linear_list_header() {
    assert!(size_of::<RuleDomains>() <= size_of::<Vec<DomainMatcher>>());
}

#[test]
fn large_exact_and_mixed_domain_lists_preserve_routing_semantics() {
    let mut exact = vec!["FULL:İ.example"; 32];
    exact.extend(["full:last.example", "full:127.0.0.1", "full:alpha.example"]);
    let mut mixed = exact.clone();
    mixed.push("domain:suffix.example");
    let router = Router::from_config(&config(vec![
        rule(Some(exact), None, "first"),
        rule(Some(mixed), None, "second"),
    ]))
    .unwrap();
    for (address, expected) in [
        ("i\u{307}.EXAMPLE", Some("first")),
        ("LAST.example", Some("first")),
        ("alpha.example", Some("first")),
        ("sub.last.example", None),
        ("127.0.0.1", None),
        ("sub.suffix.example", Some("second")),
    ] {
        assert_eq!(
            route_tag(&router, address, 443, Network::Tcp).as_deref(),
            expected,
            "{address}",
        );
    }
    assert!(
        router.rules[0]
            .summary
            .starts_with("domain=[FULL:İ.example,FULL:İ.example,")
    );
}

#[test]
fn ip_literal_target_never_matches_domain_rules() {
    // An IP-literal destination has no target domain,
    // so domain rules never apply to it — not even patterns that would
    // match the address text (short-circuit in `route`).
    let router = Router::from_config(&config(vec![
        rule(Some(vec!["keyword:1.2"]), None, "by-keyword"),
        rule(Some(vec!["full:2001:db8::1"]), None, "by-full"),
        rule(None, Some(vec!["1.0.0.0/8"]), "by-ip"),
    ]))
    .unwrap();

    // v4 literal: `keyword:1.2` would match the address text, but the
    // domain dimension is skipped; the ip dimension matches instead.
    assert_eq!(
        route_tag(&router, "1.2.3.4", 443, Network::Tcp),
        Some("by-ip".into())
    );
    // v6 literal: `full:2001:db8::1` names the exact address; still no.
    assert_eq!(route_tag(&router, "2001:db8::1", 443, Network::Tcp), None);
    // Domain targets still match domain rules (keyword substring).
    assert_eq!(
        route_tag(&router, "a1.2.example.com", 443, Network::Tcp),
        Some("by-keyword".into())
    );
}

#[test]
fn domain_typed_ip_text_does_not_match_ip_rules() {
    // A SOCKS ATYP=3 request or a VLESS domain address can carry text
    // that looks like an IP. The target stays a domain, so IP
    // rules do not apply (AsIs never resolves) while domain rules still
    // see the text.
    let router = Router::from_config(&config(vec![
        rule(None, Some(vec!["1.0.0.0/8"]), "by-ip"),
        rule(Some(vec!["keyword:1.2"]), None, "by-keyword"),
    ]))
    .unwrap();

    let mut ctx = RoutingContext::new(
        "in",
        Destination::domain("1.2.3.4", 443),
        None,
        Network::Tcp,
    );
    assert_eq!(
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(router.route(&mut ctx)),
        Some(RuleTarget::Tag("by-keyword".into()))
    );
}

#[test]
fn test_default_outbound_used_when_no_rule_matches() {
    let mut router = Router::from_config(&config(vec![rule(
        Some(vec!["full:blocked.example"]),
        None,
        "block",
    )]))
    .unwrap();
    router.set_default_outbound("direct");

    assert_eq!(
        route_tag(&router, "blocked.example", 443, Network::Tcp),
        Some("block".into())
    );
    assert_eq!(
        route_tag(&router, "other.example", 443, Network::Tcp),
        Some("direct".into())
    );
}

#[test]
fn test_first_matching_rule_wins() {
    let router = Router::from_config(&config(vec![
        rule(Some(vec!["keyword:shared"]), None, "first"),
        rule(Some(vec!["keyword:shared"]), None, "second"),
    ]))
    .unwrap();

    assert_eq!(
        route_tag(&router, "shared.example", 443, Network::Tcp),
        Some("first".into())
    );
}

#[test]
fn test_domain_prefix_semantics() {
    let router = Router::from_config(&config(vec![rule(
        Some(vec![
            "domain:suffix.example",
            "full:exact.example",
            "keyword:needle",
        ]),
        None,
        "block",
    )]))
    .unwrap();

    // domain: matches the apex and any subdomain, but not a longer name.
    assert_eq!(
        route_tag(&router, "suffix.example", 443, Network::Tcp),
        Some("block".into())
    );
    assert_eq!(
        route_tag(&router, "sub.suffix.example", 443, Network::Tcp),
        Some("block".into())
    );
    assert_ne!(
        route_tag(&router, "notsuffix.example", 443, Network::Tcp),
        Some("block".into())
    );

    // full: exact only.
    assert_eq!(
        route_tag(&router, "exact.example", 443, Network::Tcp),
        Some("block".into())
    );
    assert_ne!(
        route_tag(&router, "sub.exact.example", 443, Network::Tcp),
        Some("block".into())
    );

    // A plain string is a keyword (substring match).
    assert_eq!(
        route_tag(&router, "www.needle.org", 443, Network::Tcp),
        Some("block".into())
    );
}

#[test]
fn test_domain_matching_is_case_insensitive() {
    let router = Router::from_config(&config(vec![rule(
        Some(vec!["full:Blocked.Example"]),
        None,
        "block",
    )]))
    .unwrap();

    assert_eq!(
        route_tag(&router, "blocked.example", 443, Network::Tcp),
        Some("block".into())
    );
}

#[test]
fn test_regexp_matching_is_real() {
    let router = Router::from_config(&config(vec![rule(
        Some(vec!["regexp:^block\\.example$"]),
        None,
        "block",
    )]))
    .unwrap();

    assert_eq!(
        route_tag(&router, "block.example", 443, Network::Tcp),
        Some("block".into())
    );
    assert_ne!(
        route_tag(&router, "sub.block.example", 443, Network::Tcp),
        Some("block".into())
    );
}

#[test]
fn test_invalid_regexp_fails_config() {
    let result = Router::from_config(&config(vec![rule(
        Some(vec!["regexp:([unclosed"]),
        None,
        "block",
    )]));
    assert!(result.is_err(), "invalid regexp must fail at startup");
}

#[test]
fn test_geoip_private_matches_rfc1918_and_locals() {
    let router = Router::from_config(&config(vec![rule(
        None,
        Some(vec!["geoip:private"]),
        "block",
    )]))
    .unwrap();

    for ip in [
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "fd00::1",
    ] {
        assert_eq!(
            route_tag(&router, ip, 443, Network::Tcp),
            Some("block".into()),
            "geoip:private must match {ip}"
        );
    }

    for ip in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "2001:db8::1"] {
        assert_ne!(
            route_tag(&router, ip, 443, Network::Tcp),
            Some("block".into()),
            "geoip:private must not match {ip}"
        );
    }
}

#[test]
fn test_geo_country_lookup_without_assets_fails_loudly() {
    let missing =
        std::env::temp_dir().join(format!("xun-router-geo-absent-{}", std::process::id()));
    let result = Router::from_config(&config_with_geo(
        vec![rule(None, Some(vec!["geoip:cn"]), "block")],
        &missing,
    ));
    assert!(
        result.is_err(),
        "geoip:<country> without assets must fail loudly"
    );

    let result = Router::from_config(&config_with_geo(
        vec![rule(Some(vec!["geosite:cn"]), None, "block")],
        &missing,
    ));
    assert!(
        result.is_err(),
        "geosite:<tag> without assets must fail loudly"
    );
}

#[test]
fn test_geosite_entries_route_by_entry_kind() {
    let assets = TempAssetDir::new("geosite-kinds");
    assets.write(
        "geosite.dat",
        &fixtures::geo_site_list(&[fixtures::geo_site(
            "CN",
            &[
                fixtures::domain(0, "fixture-plain"),
                fixtures::domain(1, r"^ads?\.fixture$"),
                fixtures::domain(2, "domain.fixture"),
                fixtures::domain(3, "full.fixture"),
            ],
        )]),
    );
    let router = Router::from_config(&config_with_geo(
        vec![rule(Some(vec!["geosite:cn"]), None, "block")],
        &assets.0,
    ))
    .unwrap();

    assert_eq!(
        route_tag(&router, "www.fixture-plain.net", 443, Network::Tcp),
        Some("block".into())
    );
    assert_eq!(
        route_tag(&router, "ad.fixture", 443, Network::Tcp),
        Some("block".into())
    );
    assert_ne!(
        route_tag(&router, "x.ad.fixture", 443, Network::Tcp),
        Some("block".into())
    );
    // Domain: apex and subdomains, not a longer label.
    assert_eq!(
        route_tag(&router, "domain.fixture", 443, Network::Tcp),
        Some("block".into())
    );
    assert_eq!(
        route_tag(&router, "sub.domain.fixture", 443, Network::Tcp),
        Some("block".into())
    );
    assert_ne!(
        route_tag(&router, "evildomain.fixture", 443, Network::Tcp),
        Some("block".into())
    );
    assert_eq!(
        route_tag(&router, "full.fixture", 443, Network::Tcp),
        Some("block".into())
    );
    assert_ne!(
        route_tag(&router, "sub.full.fixture", 443, Network::Tcp),
        Some("block".into())
    );
}

#[test]
fn geosite_and_geoip_resolve_out_of_order_using_the_first_section_per_file() {
    let assets = TempAssetDir::new("section-order");
    let site = |code, name| fixtures::geo_site(code, &[fixtures::domain(3, name)]);
    let country = |code, last| fixtures::geo_ip(code, &[fixtures::cidr(&[192, 0, 2, last], 32)]);
    assets.write(
        "geosite.dat",
        &fixtures::geo_site_list(&[
            site("A", "first.test"),
            site("A", "duplicate.test"),
            site("B", "last.test"),
        ]),
    );
    assets.write(
        "geoip.dat",
        &fixtures::geo_ip_list(&[country("A", 1), country("A", 2), country("B", 3)]),
    );
    let router = Router::from_config(&config_with_geo(
        vec![
            rule(Some(vec!["geosite:b"]), None, "b"),
            rule(None, Some(vec!["geoip:b"]), "b"),
            rule(Some(vec!["geosite:a"]), None, "a"),
            rule(None, Some(vec!["geoip:a"]), "a"),
        ],
        &assets.0,
    ))
    .unwrap();
    for (host, expected) in [
        ("first.test", Some("a")),
        ("192.0.2.1", Some("a")),
        ("duplicate.test", None),
        ("192.0.2.2", None),
        ("last.test", Some("b")),
        ("192.0.2.3", Some("b")),
    ] {
        assert_eq!(
            route_tag(&router, host, 443, Network::Tcp).as_deref(),
            expected,
            "{host}"
        );
    }
}

#[test]
fn geosite_lookup_stops_at_the_requested_section_and_repeats_structural_errors() {
    let assets = TempAssetDir::new("section-errors");
    let mut bytes = fixtures::geo_site_list(&[
        fixtures::geo_site("BAD", &[fixtures::domain(9, "bad.test")]),
        fixtures::geo_site("OK", &[fixtures::domain(3, "ok.test")]),
    ]);
    bytes.extend(fixtures::len_delimited(1, &[0x0a, 0x01, 0xff]));
    bytes.extend(fixtures::geo_site_list(&[fixtures::geo_site("LATE", &[])]));
    assets.write("geosite.dat", &bytes);

    let mut geo = GeoAssets::with_dir(Some(assets.0.clone()));
    assert!(geo.site("ok").unwrap().matches("ok.test"));
    for tag in ["late", "missing"] {
        let error = geo.site(tag).unwrap_err();
        assert!(error.to_string().contains("invalid UTF-8"), "{error}");
    }
    let error = geo.site("bad").unwrap_err();
    assert!(error.to_string().contains("domain type 9"), "{error}");
}

#[test]
fn test_geoip_country_routes_loaded_cidrs() {
    let assets = TempAssetDir::new("geoip-cidr");
    assets.write(
        "geoip.dat",
        &fixtures::geo_ip_list(&[fixtures::geo_ip(
            "T1",
            &[fixtures::cidr(&[198, 51, 100, 0], 24)],
        )]),
    );
    let router = Router::from_config(&config_with_geo(
        vec![rule(None, Some(vec!["geoip:t1"]), "block")],
        &assets.0,
    ))
    .unwrap();

    assert_eq!(
        route_tag(&router, "198.51.100.7", 443, Network::Tcp),
        Some("block".into())
    );
    assert_ne!(
        route_tag(&router, "198.51.101.7", 443, Network::Tcp),
        Some("block".into())
    );
}

#[test]
fn test_geoip_country_routes_loaded_ipv6_cidrs() {
    let assets = TempAssetDir::new("geoip-cidr-v6");
    assets.write(
        "geoip.dat",
        &fixtures::geo_ip_list(&[fixtures::geo_ip(
            "T6",
            &[fixtures::cidr(
                &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                32,
            )],
        )]),
    );
    let router = Router::from_config(&config_with_geo(
        vec![rule(None, Some(vec!["geoip:t6"]), "block")],
        &assets.0,
    ))
    .unwrap();

    assert_eq!(
        route_tag(&router, "2001:db8::1", 443, Network::Tcp),
        Some("block".into())
    );
    assert_ne!(
        route_tag(&router, "2001:db9::1", 443, Network::Tcp),
        Some("block".into())
    );
}

#[test]
fn test_geo_asset_problems_fail_loudly_with_context() {
    // Directory exists but contains no asset files.
    let empty = TempAssetDir::new("empty");
    let result = Router::from_config(&config_with_geo(
        vec![rule(Some(vec!["geosite:cn"]), None, "block")],
        &empty.0,
    ));
    let err = result.expect_err("missing geosite.dat must fail");
    assert!(
        err.to_string().contains("geosite:cn"),
        "error names the pattern: {err}"
    );

    // Asset present but the requested section is absent.
    let other = TempAssetDir::new("other-section");
    other.write(
        "geosite.dat",
        &fixtures::geo_site_list(&[fixtures::geo_site("XX", &[fixtures::domain(3, "x.test")])]),
    );
    let result = Router::from_config(&config_with_geo(
        vec![rule(Some(vec!["geosite:cn"]), None, "block")],
        &other.0,
    ));
    let err = result.expect_err("absent section must fail");
    assert!(
        err.to_string().contains("no section"),
        "error explains the miss: {err}"
    );
}

#[test]
fn test_geosite_attribute_and_geoip_negation_are_rejected() {
    // Both checks fire before any asset lookup, so no fixtures needed.
    let attr = Router::from_config(&config(vec![rule(
        Some(vec!["geosite:cn@ads"]),
        None,
        "block",
    )]));
    assert!(
        attr.is_err(),
        "geosite attribute filtering must fail loudly"
    );

    let negated = Router::from_config(&config(vec![rule(None, Some(vec!["geoip:!cn"]), "block")]));
    assert!(negated.is_err(), "geoip negation must fail loudly");
}

#[test]
fn test_explicit_geo_asset_dir_takes_precedence_over_env() {
    let cfg = config_with_geo(vec![], Path::new("assets-explicit"));
    assert_eq!(
        resolve_geo_asset_dir(&cfg),
        Some(PathBuf::from("assets-explicit"))
    );

    let cfg = config(vec![]);
    assert_eq!(
        resolve_geo_asset_dir(&cfg),
        std::env::var_os("XUN_LOCATION_ASSET")
            .or_else(|| std::env::var_os("XRAY_LOCATION_ASSET"))
            .map(PathBuf::from)
    );
}

#[test]
fn test_cidr_matching_uses_network_mask() {
    let router = Router::from_config(&config(vec![rule(
        None,
        Some(vec!["10.0.0.0/8", "192.0.2.0/24"]),
        "block",
    )]))
    .unwrap();

    assert_eq!(
        route_tag(&router, "10.1.2.3", 443, Network::Tcp),
        Some("block".into()),
        "10.0.0.0/8 must match any 10.x"
    );
    assert_eq!(
        route_tag(&router, "192.0.2.77", 443, Network::Tcp),
        Some("block".into())
    );
    assert_ne!(
        route_tag(&router, "192.0.3.1", 443, Network::Tcp),
        Some("block".into())
    );
    assert_ne!(
        route_tag(&router, "11.0.0.1", 443, Network::Tcp),
        Some("block".into())
    );
}

#[test]
fn test_plain_ip_pattern_matches_exactly() {
    let router =
        Router::from_config(&config(vec![rule(None, Some(vec!["8.8.8.8"]), "block")])).unwrap();

    assert_eq!(
        route_tag(&router, "8.8.8.8", 443, Network::Tcp),
        Some("block".into())
    );
    assert_ne!(
        route_tag(&router, "8.8.8.9", 443, Network::Tcp),
        Some("block".into())
    );
}

#[test]
fn test_invalid_cidr_fails_config() {
    let result = Router::from_config(&config(vec![rule(
        None,
        Some(vec!["10.0.0.0/33"]),
        "block",
    )]));
    assert!(result.is_err());
}

#[test]
fn test_port_dimension() {
    let mut blocked = rule(Some(vec!["keyword:anything"]), None, "block");
    blocked.port = Some("80,443,1000-2000".into());
    let router = Router::from_config(&config(vec![blocked])).unwrap();

    assert_eq!(
        route_tag(&router, "anything.example", 443, Network::Tcp),
        Some("block".into())
    );
    assert_eq!(
        route_tag(&router, "anything.example", 1500, Network::Tcp),
        Some("block".into())
    );
    assert_ne!(
        route_tag(&router, "anything.example", 8443, Network::Tcp),
        Some("block".into())
    );
}

#[test]
fn network_spec_accepts_the_list_forms() {
    // `network` parses as a list:
    // case-insensitive, comma separated, any order. Selecting both networks
    // leaves the dimension unconstrained.
    for (spec, tcp_hit, udp_hit) in [
        ("tcp", true, false),
        ("TCP", true, false),
        ("tcp,tcp", true, false),
        ("udp", false, true),
        ("tcp,udp", true, true),
        ("udp,tcp", true, true),
    ] {
        let mut spec_rule = rule(Some(vec!["keyword:anything"]), None, "net-block");
        spec_rule.network = Some(spec.into());
        let router = Router::from_config(&config(vec![spec_rule])).unwrap();
        assert_eq!(
            route_tag(&router, "anything.example", 443, Network::Tcp),
            tcp_hit.then(|| "net-block".into()),
            "{spec} / tcp"
        );
        assert_eq!(
            route_tag(&router, "anything.example", 443, Network::Udp),
            udp_hit.then(|| "net-block".into()),
            "{spec} / udp"
        );
    }

    // An unknown entry is a config error that names the entry.
    let mut bad = rule(Some(vec!["keyword:anything"]), None, "bad");
    bad.network = Some("tcp,icmp".into());
    let err = Router::from_config(&config(vec![bad])).unwrap_err();
    assert!(err.to_string().contains("icmp"), "{err}");
}

#[test]
fn test_inbound_tag_dimension() {
    let mut scoped = rule(Some(vec!["keyword:anything"]), None, "scoped");
    scoped.inbound_tag = Some(vec!["socks-in".into()]);
    let router = Router::from_config(&config(vec![scoped])).unwrap();

    let mut ctx = ctx("anything.example", 443, Network::Tcp);
    ctx.inbound_tag = "socks-in".into();
    assert_eq!(
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(router.route(&mut ctx)),
        Some(RuleTarget::Tag("scoped".into()))
    );

    ctx.inbound_tag = "other-in".into();
    assert_eq!(
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(router.route(&mut ctx)),
        None
    );
}

#[test]
fn test_rule_dimensions_are_anded() {
    // Domain matches but port does not: rule must not fire.
    let mut combo = rule(Some(vec!["keyword:anything"]), None, "block");
    combo.port = Some("9999".into());
    let router = Router::from_config(&config(vec![combo])).unwrap();

    assert_eq!(
        route_tag(&router, "anything.example", 443, Network::Tcp),
        None
    );
    assert_eq!(
        route_tag(&router, "anything.example", 9999, Network::Tcp),
        Some("block".into())
    );
}

#[test]
fn rule_dimension_table_is_the_single_order() {
    // One rule declaring every dimension: the explain view's declared list
    // and rendered summary both follow `RuleDimension::ALL`, so a dimension
    // is added to the table (plus one evaluation arm) rather than to several
    // parallel lists.
    let mut everything = rule(
        Some(vec!["full:blocked.test"]),
        Some(vec!["127.0.0.1"]),
        "block",
    );
    everything.protocol = Some(vec!["http".into()]);
    everything.port = Some("80".into());
    everything.source_port = Some("1000".into());
    everything.network = Some("tcp".into());
    everything.inbound_tag = Some(vec!["socks-in".into()]);

    let router = Router::from_config(&config(vec![everything])).unwrap();
    let compiled = &router.rules[0];

    let declared = declared_dimensions(compiled);
    let mut seen = std::collections::HashSet::new();
    assert!(
        declared.iter().all(|name| seen.insert(*name)),
        "a dimension must appear once in the declared list: {declared:?}"
    );

    let summary_names: Vec<&str> = compiled
        .summary
        .split_once(" -> ")
        .expect("summary must carry a target")
        .0
        .split(' ')
        .filter_map(|part| part.split_once('=').map(|(name, _)| name))
        .collect();
    assert_eq!(
        summary_names, declared,
        "summary order must follow the declared dimension order"
    );
}

#[test]
fn test_domain_strategy_spellings() {
    // Strategy spellings parse case-insensitively; rs keeps that and rejects
    // unknown spellings instead of silently falling back to AsIs
    // (registered divergence).
    for strategy in [
        "AsIs",
        "asis",
        "IPIfNonMatch",
        "ipIfNonMatch",
        "IPOnDemand",
        "ipOnDemand",
    ] {
        let mut cfg = config(vec![]);
        cfg.domain_strategy = Some(strategy.into());
        assert!(
            Router::from_config(&cfg).is_ok(),
            "strategy {strategy:?} must be accepted"
        );
    }

    let mut bad = config(vec![]);
    bad.domain_strategy = Some("IpIfNonMach".into());
    let err = Router::from_config(&bad).unwrap_err().to_string();
    assert!(err.contains("domainStrategy"), "{err}");
}

#[test]
fn test_unknown_rule_type_is_rejected() {
    let mut bad = rule(None, None, "block");
    bad.rule_type = Some("weird".into());
    assert!(Router::from_config(&config(vec![bad])).is_err());
}

#[test]
fn test_source_port_dimension() {
    let mut by_source = rule(Some(vec!["keyword:anything"]), None, "src");
    by_source.source_port = Some("10000-20000".into());
    let router = Router::from_config(&config(vec![by_source])).unwrap();

    let mut ctx = ctx("anything.example", 443, Network::Tcp);
    ctx.source = Some(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 15000));
    assert_eq!(
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(router.route(&mut ctx)),
        Some(RuleTarget::Tag("src".into()))
    );

    ctx.source = Some(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 80));
    assert_eq!(
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(router.route(&mut ctx)),
        None
    );
}

// Domain strategy: DNS-aware IP-rule evaluation and the
// protocol dimension, against a counting fake nameserver.

/// A fake UDP nameserver on an ephemeral port: counts every parsed query
/// per family (A / AAAA) and answers from the canned lists (an empty list
/// means an empty answer). Wire format mirrors the e2e fake in `dns_freedom_e2e.rs`:
/// RFC 1035 with pointer-name records.
async fn spawn_counting_dns(
    v4: &[Ipv4Addr],
    v6: &[Ipv6Addr],
) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    fn dns_query_parts(message: &[u8]) -> Option<(u16, std::ops::Range<usize>, bool)> {
        if message.len() < 17 {
            return None;
        }
        let id = u16::from_be_bytes([message[0], message[1]]);
        let mut offset = 12;
        loop {
            let label = *message.get(offset)?;
            offset += 1;
            if label == 0 {
                break;
            }
            offset += label as usize;
        }
        let end = offset + 4;
        if end > message.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([message[end - 4], message[end - 3]]);
        Some((id, 12..end, qtype == 1))
    }

    fn dns_header(id: u16, ancount: usize) -> Vec<u8> {
        let mut out = id.to_be_bytes().to_vec();
        out.extend_from_slice(&0x8000u16.to_be_bytes()); // response, rcode 0
        out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        out.extend_from_slice(&(ancount as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]); // nscount, arcount
        out
    }

    fn dns_answer(is_a: bool, rdata: &[u8], ttl: u32) -> Vec<u8> {
        let mut out = vec![0xC0, 0x0C]; // pointer to the question name
        out.extend_from_slice(&(if is_a { 1u16 } else { 28 }).to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // class IN
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    let socket = Arc::new(
        tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind fake dns"),
    );
    let addr = socket.local_addr().expect("fake dns local addr");
    let a_count = Arc::new(AtomicUsize::new(0));
    let aaaa_count = Arc::new(AtomicUsize::new(0));
    let (v4, v6) = (v4.to_vec(), v6.to_vec());
    let (task_a, task_aaaa) = (Arc::clone(&a_count), Arc::clone(&aaaa_count));
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let Some((id, question, is_a)) = dns_query_parts(&buf[..n]) else {
                continue;
            };
            let message = if is_a {
                task_a.fetch_add(1, Ordering::SeqCst);
                let mut m = dns_header(id, v4.len());
                m.extend_from_slice(&buf[question]);
                for ip in &v4 {
                    m.extend_from_slice(&dns_answer(true, &ip.octets(), 300));
                }
                m
            } else {
                task_aaaa.fetch_add(1, Ordering::SeqCst);
                let mut m = dns_header(id, v6.len());
                m.extend_from_slice(&buf[question]);
                for ip in &v6 {
                    m.extend_from_slice(&dns_answer(false, &ip.octets(), 300));
                }
                m
            };
            let _ = socket.send_to(&message, peer).await;
        }
    });
    (addr, a_count, aaaa_count)
}

/// A resolver against the fake server, caching off so every decision hits
/// the wire and the counts stay exact.
async fn dns_resolver(addr: SocketAddr) -> DnsResolver {
    let config: DnsConfig = serde_json::from_value(serde_json::json!({
        "servers": [format!("udp://{addr}")],
        "disableCache": true,
    }))
    .unwrap();
    DnsResolver::from_config(
        &config,
        &mut GeoAssets::default(),
        None,
        xray_tls::x509::TrustStore::new(),
    )
    .unwrap()
}

fn strategy_config(strategy: &str, rules: Vec<RoutingRule>) -> RoutingConfig {
    RoutingConfig {
        domain_strategy: Some(strategy.into()),
        balancers: Vec::new(),
        rules,
        geo_asset_dir: None,
    }
}

#[test]
fn rule_target_exclusivity_is_enforced() {
    // Both set: rejected instead of silently preferring one
    // (registered divergence).
    let mut both = rule(Some(vec!["keyword:x"]), None, "block");
    both.balancer_tag = Some("bal".into());
    let err = Router::from_config(&config(vec![both]))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("outboundTag") && err.contains("balancerTag"),
        "{err}"
    );

    // Neither set: rejected as well.
    let mut neither = rule(Some(vec!["keyword:x"]), None, "block");
    neither.outbound_tag = None;
    let err = Router::from_config(&config(vec![neither]))
        .unwrap_err()
        .to_string();
    assert!(err.contains("neither outboundTag nor balancerTag"), "{err}");
}

#[tokio::test]
async fn balancer_rule_routes_to_the_balancer_target() {
    let mut by_domain = rule(Some(vec!["full:x.test"]), None, "unused");
    by_domain.outbound_tag = None;
    by_domain.balancer_tag = Some("bal".into());
    let router = Router::from_config(&config(vec![by_domain])).unwrap();

    let mut hit = ctx("x.test", 443, Network::Tcp);
    assert_eq!(
        router.route(&mut hit).await,
        Some(RuleTarget::Balancer("bal".into()))
    );
    // No rule fires: the default stays a plain outbound tag (set or None).
    let mut miss = ctx("other.test", 443, Network::Tcp);
    assert_eq!(router.route(&mut miss).await, None);
    let mut router = router;
    router.set_default_outbound("direct");
    let mut fallback = ctx("other.test", 443, Network::Tcp);
    assert_eq!(
        router.route(&mut fallback).await,
        Some(RuleTarget::Tag("direct".into()))
    );
}

fn protocol_rule(protocols: &[&str], tag: &str) -> RoutingRule {
    let mut protocol = rule(None, None, tag);
    protocol.protocol = Some(protocols.iter().map(|p| p.to_string()).collect());
    protocol
}

#[tokio::test]
async fn ip_on_demand_resolves_once_per_decision() {
    let (addr, a_count, aaaa_count) = spawn_counting_dns(&[Ipv4Addr::new(10, 1, 2, 3)], &[]).await;
    let dns = Arc::new(dns_resolver(addr).await);
    // Two IP rules in one decision: the second reuses the cached answer.
    let router = Router::from_config(&strategy_config(
        "IPOnDemand",
        vec![
            rule(None, Some(vec!["10.0.0.0/8"]), "lan"),
            rule(None, Some(vec!["192.0.2.0/24"]), "lab"),
        ],
    ))
    .unwrap();

    let mut decision = ctx("resolve.test", 443, Network::Tcp);
    assert_eq!(
        router.route_with_dns(&mut decision, Some(&dns)).await,
        Some("lan".into())
    );
    // BOTH families: one A and one AAAA query, exactly once.
    assert_eq!(a_count.load(Ordering::SeqCst), 1);
    assert_eq!(aaaa_count.load(Ordering::SeqCst), 1);

    // A fresh context is a fresh decision: exactly one lookup more.
    let mut again = ctx("resolve.test", 443, Network::Tcp);
    assert_eq!(
        router.route_with_dns(&mut again, Some(&dns)).await,
        Some("lan".into())
    );
    assert_eq!(a_count.load(Ordering::SeqCst), 2);
    assert_eq!(aaaa_count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn ip_on_demand_without_dns_keeps_ip_rules_literal_only() {
    let router = Router::from_config(&strategy_config(
        "IPOnDemand",
        vec![rule(None, Some(vec!["10.0.0.0/8"]), "lan")],
    ))
    .unwrap();

    let mut decision = ctx("resolve.test", 443, Network::Tcp);
    assert_eq!(router.route_with_dns(&mut decision, None).await, None);
    // Literal targets still match without any resolver.
    let mut literal = ctx("10.1.2.3", 443, Network::Tcp);
    assert_eq!(
        router.route_with_dns(&mut literal, None).await,
        Some("lan".into())
    );
}

#[tokio::test]
async fn ip_if_non_match_resolves_only_after_full_miss() {
    let (addr, a_count, aaaa_count) = spawn_counting_dns(&[Ipv4Addr::new(10, 1, 2, 3)], &[]).await;
    let dns = Arc::new(dns_resolver(addr).await);

    // First pass hit on the domain dimension: no resolution at all.
    let hit_router = Router::from_config(&strategy_config(
        "IPIfNonMatch",
        vec![
            rule(Some(vec!["keyword:resolve"]), None, "web"),
            rule(None, Some(vec!["10.0.0.0/8"]), "lan"),
        ],
    ))
    .unwrap();
    let mut hit_ctx = ctx("resolve.test", 443, Network::Tcp);
    assert_eq!(
        hit_router.route_with_dns(&mut hit_ctx, Some(&dns)).await,
        Some("web".into())
    );
    assert_eq!(a_count.load(Ordering::SeqCst), 0);
    assert_eq!(aaaa_count.load(Ordering::SeqCst), 0);

    // First pass miss: resolve once, then the second pass hits the IP rule.
    let miss_router = Router::from_config(&strategy_config(
        "IPIfNonMatch",
        vec![
            rule(Some(vec!["full:other.test"]), None, "web"),
            rule(None, Some(vec!["10.0.0.0/8"]), "lan"),
        ],
    ))
    .unwrap();
    let mut miss_ctx = ctx("resolve.test", 443, Network::Tcp);
    assert_eq!(
        miss_router.route_with_dns(&mut miss_ctx, Some(&dns)).await,
        Some("lan".into())
    );
    assert_eq!(a_count.load(Ordering::SeqCst), 1);
    assert_eq!(aaaa_count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn failed_resolution_is_final_within_a_decision() {
    // Both canned lists empty: every query comes back with zero records.
    let (addr, a_count, aaaa_count) = spawn_counting_dns(&[], &[]).await;
    let dns = Arc::new(dns_resolver(addr).await);
    let mut router = Router::from_config(&strategy_config(
        "IPIfNonMatch",
        vec![
            rule(None, Some(vec!["10.0.0.0/8"]), "lan"),
            rule(None, Some(vec!["192.0.2.0/24"]), "lab"),
        ],
    ))
    .unwrap();
    router.set_default_outbound("direct");

    let mut decision = ctx("resolve.test", 443, Network::Tcp);
    assert_eq!(
        router.route_with_dns(&mut decision, Some(&dns)).await,
        Some("direct".into())
    );
    // Both IP rules saw the failed answer; neither retried the lookup.
    assert_eq!(a_count.load(Ordering::SeqCst), 1);
    assert_eq!(aaaa_count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn as_is_never_resolves_even_with_dns() {
    let (addr, a_count, _aaaa_count) = spawn_counting_dns(&[Ipv4Addr::new(10, 1, 2, 3)], &[]).await;
    let dns = Arc::new(dns_resolver(addr).await);
    let mut router = Router::from_config(&strategy_config(
        "AsIs",
        vec![rule(None, Some(vec!["10.0.0.0/8"]), "lan")],
    ))
    .unwrap();
    router.set_default_outbound("direct");

    let mut decision = ctx("resolve.test", 443, Network::Tcp);
    assert_eq!(
        router.route_with_dns(&mut decision, Some(&dns)).await,
        Some("direct".into())
    );
    assert_eq!(a_count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn protocol_dimension_matches_by_prefix_or_in_one_list() {
    let mut router = Router::from_config(&strategy_config(
        "AsIs",
        vec![
            protocol_rule(&["tls"], "tls-out"),
            protocol_rule(&["ht"], "web-out"),
            protocol_rule(&["tcp", "quic"], "multi-out"),
        ],
    ))
    .unwrap();
    router.set_default_outbound("direct");

    let mut tls_ctx = ctx("a.test", 443, Network::Tcp).with_sniffed_protocol(Some("tls"));
    assert_eq!(
        router.route(&mut tls_ctx).await,
        Some(RuleTarget::Tag("tls-out".into()))
    );

    // Prefix, not equality: "ht" fires for the http protocol.
    let mut http_ctx = ctx("a.test", 443, Network::Tcp).with_sniffed_protocol(Some("http"));
    assert_eq!(
        router.route(&mut http_ctx).await,
        Some(RuleTarget::Tag("web-out".into()))
    );

    // Any entry of the list hits (OR within the dimension).
    let mut quic_ctx = ctx("a.test", 443, Network::Tcp).with_sniffed_protocol(Some("quic"));
    assert_eq!(
        router.route(&mut quic_ctx).await,
        Some(RuleTarget::Tag("multi-out".into()))
    );

    // No sniff hit: the dimension never matches.
    let mut hitless_ctx = ctx("a.test", 443, Network::Tcp);
    assert_eq!(
        router.route(&mut hitless_ctx).await,
        Some(RuleTarget::Tag("direct".into()))
    );
}

#[tokio::test]
async fn protocol_dimension_ands_with_the_domain_dimension() {
    let mut domain_rule = rule(Some(vec!["keyword:resolve"]), None, "web");
    domain_rule.protocol = Some(vec!["tls".into()]);
    let mut router = Router::from_config(&strategy_config("AsIs", vec![domain_rule])).unwrap();
    router.set_default_outbound("direct");

    let mut tls_ctx = ctx("resolve.test", 443, Network::Tcp).with_sniffed_protocol(Some("tls"));
    assert_eq!(
        router.route(&mut tls_ctx).await,
        Some(RuleTarget::Tag("web".into()))
    );

    // Same domain without a matching protocol: the rule must not fire.
    let mut http_ctx = ctx("resolve.test", 443, Network::Tcp).with_sniffed_protocol(Some("http"));
    assert_eq!(
        router.route(&mut http_ctx).await,
        Some(RuleTarget::Tag("direct".into()))
    );
}
