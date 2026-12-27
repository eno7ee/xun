//! Real-world geo asset verification (manual checks against
//! real geo files).
//!
//! Unlike `geo_routing_e2e.rs` (runtime-generated minimal fixtures), these
//! tests run against the real v2ray-format databases deployments use. All
//! tests are `#[ignore]` manual runs; they need
//! `xray-core-bin/geo-assets/{geosite.dat,geoip.dat}` (override with
//! `GEO_ASSET_DIR`); the interop test additionally needs the xray-core
//! binary at `xray-core-bin/xray` (override with `XRAY_CORE_BIN`).
//!
//! - `census_real_geo_assets`: decode both files with the production
//!   decoder; report decode time, peak RSS, per-section/kind statistics,
//!   and a raw wire scan for the fields the decoder intentionally skips
//!   (geosite `attribute`, geoip `reverse_match`).
//! - `perf_route_decisions_real_geo`: rough cost of one route decision over
//!   real `geosite:cn`/`geosite:category-ads-all`/`geoip:cn` rule sets
//!   (report-only plus a soft pathology bound; not a perf gate).
//! - `real_geo_routing_matches_xray_core`: sample entries from the real
//!   sections by kind and probe both engines through SOCKS; every probe
//!   must reach the identical routing decision on both engines.
//!
//! Ports: echo 19210 (rs) / 19211 (core), SOCKS 10831 (rs) / 10832 (core).
//!
//! Unix-only: the peak-RSS probes read `/proc/self/status` and `getrusage`,
//! and the parity test drives the local xray-core build; the harness compiles
//! to nothing elsewhere.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::net;
use common::spawn::drained;
use common::xray_core_bin::xray_core_bin;

/// Like the common readiness poll, but with the geo-asset loading budget
/// instead of the default 15 s: decoding the census fixtures dominates
/// startup here.
fn wait_listening_for(addr: SocketAddr, what: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    panic!("{what} not listening on {addr} in time");
}

use regex::Regex;
use xray_proxy::config::{RoutingConfig, RoutingRule};
use xray_proxy::geodata::GeoDomainKind;
use xray_proxy::outbound::Destination;
use xray_proxy::router::{Network, Router, RoutingContext};

const GEOSITE_FILE: &str = "geosite.dat";
const GEOIP_FILE: &str = "geoip.dat";
const TAG_CN: &str = "cn";
const TAG_ADS: &str = "category-ads-all";
const TAG_ATTR: &str = "geolocation-cn"; // carries attribute entries (cn/ads-all have none)

const ECHO_RS_PORT: u16 = 19210;
const ECHO_CORE_PORT: u16 = 19211;
const RS_SOCKS_PORT: u16 = 10831;
const CORE_SOCKS_PORT: u16 = 10832;

const BLACKHOLE_READ_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const STARTUP_DEADLINE: Duration = Duration::from_secs(90);

/// Port used for probes that only exercise the routing decision (the
/// blackhole path never dials; a freedom misroute would dial `host:1`).
const PROBE_PORT: u16 = 1;

/// Synthesize a string that matches a v2fly-style regex entry, for probing
/// Regex-kind sections (sending the pattern text itself would match
/// nothing). Best-effort over the constructs the corpus uses (anchors,
/// escapes, classes, groups, alternation, quantifiers); callers must
/// validate the result against the original pattern before probing.
fn synth_regex_sample(pattern: &str) -> Option<String> {
    let body = pattern
        .strip_prefix('^')
        .unwrap_or(pattern)
        .strip_suffix('$')
        .unwrap_or(pattern);
    let mut out = String::new();
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next()? {
                '.' => out.push('.'),
                'd' => out.push('0'),
                'w' => out.push('a'),
                's' => out.push('-'),
                other => out.push(other),
            },
            '[' => {
                // Emit the last literal of the class: [0-9] -> '9',
                // [a-e0-9] -> '9', [a-z] -> 'z'.
                let mut last = 'a';
                for c2 in chars.by_ref() {
                    if c2 == ']' {
                        break;
                    }
                    if c2 != '-' && c2 != '^' {
                        last = c2;
                    }
                }
                out.push(last);
            }
            '(' => {
                // First alternative, recursing so nested groups resolve.
                let mut depth = 0usize;
                let mut alt = String::new();
                loop {
                    let c2 = chars.next()?;
                    match c2 {
                        '\\' => {
                            alt.push(c2);
                            alt.push(chars.next()?);
                        }
                        '(' => {
                            depth += 1;
                            alt.push(c2);
                        }
                        ')' if depth == 0 => break,
                        ')' => {
                            depth -= 1;
                            alt.push(c2);
                        }
                        '|' if depth == 0 => break,
                        other => alt.push(other),
                    }
                }
                out.push_str(&synth_regex_sample(&alt)?);
            }
            '+' | '{' => {
                // Repeat the previously emitted atom.
                let n = if c == '+' {
                    2
                } else {
                    let mut spec = String::new();
                    for c2 in chars.by_ref() {
                        if c2 == '}' {
                            break;
                        }
                        spec.push(c2);
                    }
                    spec.split(',')
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(1)
                };
                let last = out.pop()?;
                for _ in 0..n {
                    out.push(last);
                }
            }
            '*' | '?' => {
                out.pop()?;
            }
            '.' => out.push('x'),
            '^' | '$' => {}
            other => out.push(other),
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Regex-kind probe sample: synthesis validated against the original
/// pattern with the same regex engine xray-proxy uses, so a probe that
/// reaches the wire is a guaranteed pattern match.
fn synth_validated_regex_sample(pattern: &str) -> Option<String> {
    let sample = synth_regex_sample(pattern)?;
    let re = Regex::new(pattern).ok()?;
    re.is_match(&sample).then_some(sample)
}

// assets

fn asset_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("GEO_ASSET_DIR") {
        let dir = PathBuf::from(dir);
        return dir.join(GEOSITE_FILE).is_file().then_some(dir);
    }
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../xray-core-bin/geo-assets");
    dir.join(GEOSITE_FILE).is_file().then_some(dir)
}

fn read_asset(dir: &Path, name: &str) -> Vec<u8> {
    std::fs::read(dir.join(name))
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.join(name).display()))
}

fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|l| {
        l.strip_prefix("VmHWM:")
            .and_then(|v| v.split_whitespace().next()?.parse().ok())
    })
}

// minimal protobuf wire walker (raw scan for fields the decoder skips)

/// One parsed protobuf field: `Len` carries (field number, payload bytes),
/// `Varint` carries (field number, value).
#[derive(Debug)]
enum RawField<'a> {
    Len(u64, &'a [u8]),
    Varint(u64, u64),
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = *buf.get(*pos)?;
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

/// Parse `buf` as a sequence of protobuf fields; stops at the first
/// malformed byte (the scan only needs a best-effort walk of well-formed
/// producer output).
fn raw_fields(buf: &[u8]) -> Vec<RawField<'_>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let (field, wire) = (tag >> 3, tag & 0x7);
        match wire {
            0 => match read_varint(buf, &mut pos) {
                Some(v) => out.push(RawField::Varint(field, v)),
                None => break,
            },
            2 => {
                let Some(len) = read_varint(buf, &mut pos) else {
                    break;
                };
                let Some(end) = pos.checked_add(len as usize) else {
                    break;
                };
                if end > buf.len() {
                    break;
                }
                out.push(RawField::Len(field, &buf[pos..end]));
                pos = end;
            }
            _ => break, // fixed64/fixed32/group: absent from these messages
        }
    }
    out
}

/// geosite entries carrying `attribute` (Domain field 3), by section. The
/// production decoder skips attribute fields at the wire level, so this raw
/// scan is the only way to see how often the skipped-field path is
/// exercised by real data. Values are capped per section.
fn scan_geosite_attributes(bytes: &[u8]) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for top in raw_fields(bytes) {
        let RawField::Len(1, site) = top else {
            continue;
        };
        let mut cc = String::new();
        let mut attrs: Vec<String> = Vec::new();
        for f in raw_fields(site) {
            match f {
                RawField::Len(1, v) => cc = String::from_utf8_lossy(v).into_owned(),
                RawField::Len(2, domain) => {
                    let mut value = String::new();
                    let mut has_attr = false;
                    for df in raw_fields(domain) {
                        match df {
                            RawField::Len(2, v) => value = String::from_utf8_lossy(v).into_owned(),
                            RawField::Len(3, _) => has_attr = true,
                            _ => {}
                        }
                    }
                    if has_attr && !value.is_empty() && attrs.len() < 64 {
                        attrs.push(value);
                    }
                }
                _ => {}
            }
        }
        if !attrs.is_empty() {
            out.entry(cc).or_default().extend(attrs);
        }
    }
    out
}

/// geoip per-section CIDR counts (v4, v6) and the sections whose
/// `reverse_match` (GeoIP field 3, bool) is set.
fn scan_geoip_raw(bytes: &[u8]) -> (BTreeMap<String, (usize, usize)>, Vec<String>) {
    let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut reversed = Vec::new();
    for top in raw_fields(bytes) {
        let RawField::Len(1, geoip) = top else {
            continue;
        };
        let mut cc = String::new();
        let mut reverse = false;
        for f in raw_fields(geoip) {
            match f {
                RawField::Len(1, v) => cc = String::from_utf8_lossy(v).into_owned(),
                RawField::Len(2, cidr) => {
                    let is_v4 = raw_fields(cidr)
                        .iter()
                        .any(|cf| matches!(cf, RawField::Len(1, ip) if ip.len() == 4));
                    let e = counts.entry(cc.clone()).or_insert((0, 0));
                    if is_v4 {
                        e.0 += 1;
                    } else {
                        e.1 += 1;
                    }
                }
                RawField::Varint(3, v) => reverse = v != 0,
                _ => {}
            }
        }
        if reverse && !reversed.contains(&cc) {
            reversed.push(cc);
        }
    }
    (counts, reversed)
}

/// One strictly decoded geosite domain entry.
#[derive(Debug)]
struct OwnedDomain {
    kind: GeoDomainKind,
    value: String,
}

/// One strictly decoded geosite country section.
#[derive(Debug)]
struct OwnedSite {
    country_code: String,
    domains: Vec<OwnedDomain>,
}

/// One strictly decoded CIDR block.
#[derive(Debug)]
struct OwnedCidr {
    ip: Vec<u8>,
    prefix: u32,
}

/// One strictly decoded geoip country section.
#[derive(Debug)]
struct OwnedGeoIp {
    country_code: String,
    cidrs: Vec<OwnedCidr>,
}

fn owned_domain(bytes: &[u8]) -> Result<OwnedDomain, String> {
    let mut kind: Option<GeoDomainKind> = None;
    let mut value = String::new();
    for f in raw_fields(bytes) {
        match f {
            RawField::Varint(1, raw) => {
                kind = Some(match raw {
                    0 => GeoDomainKind::Plain,
                    1 => GeoDomainKind::Regex,
                    2 => GeoDomainKind::Domain,
                    3 => GeoDomainKind::Full,
                    other => return Err(format!("geosite domain type {other} out of range")),
                });
            }
            RawField::Len(2, v) => {
                value =
                    String::from_utf8(v.to_vec()).map_err(|_| "domain not UTF-8".to_string())?;
            }
            // attribute = 3 and unknown fields: skipped, like production.
            _ => {}
        }
    }
    let kind = kind.ok_or("geosite domain entry missing type".to_string())?;
    Ok(OwnedDomain { kind, value })
}

fn owned_site(bytes: &[u8]) -> Result<OwnedSite, String> {
    let mut country_code = String::new();
    let mut domains = Vec::new();
    for f in raw_fields(bytes) {
        match f {
            RawField::Len(1, v) => {
                country_code = String::from_utf8(v.to_vec())
                    .map_err(|_| "section code not UTF-8".to_string())?;
            }
            RawField::Len(2, v) => domains.push(owned_domain(v)?),
            _ => {}
        }
    }
    Ok(OwnedSite {
        country_code,
        domains,
    })
}

fn owned_cidr(bytes: &[u8]) -> Result<OwnedCidr, String> {
    let mut ip = Vec::new();
    let mut prefix = 0u32;
    for f in raw_fields(bytes) {
        match f {
            RawField::Len(1, v) => ip = v.to_vec(),
            RawField::Varint(2, v) => prefix = v as u32,
            _ => {}
        }
    }
    if !matches!(ip.len(), 4 | 16) {
        return Err(format!(
            "geoip CIDR address must be 4 or 16 bytes, got {}",
            ip.len()
        ));
    }
    Ok(OwnedCidr { ip, prefix })
}

fn owned_geo_ip(bytes: &[u8]) -> Result<OwnedGeoIp, String> {
    let mut country_code = String::new();
    let mut cidrs = Vec::new();
    for f in raw_fields(bytes) {
        match f {
            RawField::Len(1, v) => {
                country_code = String::from_utf8(v.to_vec())
                    .map_err(|_| "section code not UTF-8".to_string())?;
            }
            RawField::Len(2, v) => cidrs.push(owned_cidr(v)?),
            // reverse_match = 3: inverting a section would silently flip
            // routing decisions; refuse instead of ignoring the flag.
            RawField::Varint(3, v) if v != 0 => {
                return Err(format!(
                    "geoip entry {country_code:?} uses reverse_match, which is not supported"
                ));
            }
            _ => {}
        }
    }
    Ok(OwnedGeoIp {
        country_code,
        cidrs,
    })
}

fn owned_geo_site_list(bytes: &[u8]) -> Result<Vec<OwnedSite>, String> {
    let mut entries = Vec::new();
    for f in raw_fields(bytes) {
        if let RawField::Len(1, v) = f {
            entries.push(owned_site(v)?);
        }
    }
    Ok(entries)
}

fn owned_geo_ip_list(bytes: &[u8]) -> Result<Vec<OwnedGeoIp>, String> {
    let mut entries = Vec::new();
    for f in raw_fields(bytes) {
        if let RawField::Len(1, v) = f {
            entries.push(owned_geo_ip(v)?);
        }
    }
    Ok(entries)
}

// census

#[test]
#[ignore = "manual: requires real geo assets (xray-core-bin/geo-assets or GEO_ASSET_DIR)"]
fn census_real_geo_assets() {
    let Some(dir) = asset_dir() else {
        panic!("geo assets not found; download to xray-core-bin/geo-assets or set GEO_ASSET_DIR");
    };
    println!("asset dir: {}", dir.display());
    let site_bytes = read_asset(&dir, GEOSITE_FILE);
    let ip_bytes = read_asset(&dir, GEOIP_FILE);
    println!(
        "geosite.dat: {} bytes; geoip.dat: {} bytes",
        site_bytes.len(),
        ip_bytes.len()
    );

    let t = Instant::now();
    let sites =
        owned_geo_site_list(&site_bytes).unwrap_or_else(|e| panic!("decode geosite.dat: {e}"));
    println!(
        "decode geosite.dat: {:?} ({} sections)",
        t.elapsed(),
        sites.len()
    );
    let t = Instant::now();
    let ips = owned_geo_ip_list(&ip_bytes).unwrap_or_else(|e| panic!("decode geoip.dat: {e}"));
    println!(
        "decode geoip.dat: {:?} ({} sections)",
        t.elapsed(),
        ips.len()
    );
    if let Some(hwm) = peak_rss_kib() {
        println!("peak RSS after both decodes: {hwm} KiB");
    }

    let mut kind_totals: BTreeMap<String, usize> = BTreeMap::new();
    let mut ranked: Vec<(String, usize)> = sites
        .iter()
        .map(|s| {
            for d in &s.domains {
                *kind_totals.entry(format!("{:?}", d.kind)).or_default() += 1;
            }
            (s.country_code.clone(), s.domains.len())
        })
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    println!(
        "\ngeosite sections: {} (total entries {})",
        sites.len(),
        ranked.iter().map(|(_, n)| n).sum::<usize>()
    );
    println!("global kind totals: {kind_totals:?}");
    println!("top 10 sections by entries:");
    for (cc, n) in ranked.iter().take(10) {
        println!("  {cc}: {n}");
    }
    for tag in [TAG_CN, TAG_ADS] {
        match find_site_section(&sites, tag) {
            Some(s) => {
                let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
                for d in &s.domains {
                    *by_kind.entry(format!("{:?}", d.kind)).or_default() += 1;
                }
                println!(
                    "section {tag:?}: {} entries, by kind {by_kind:?}",
                    s.domains.len()
                );
            }
            None => println!("section {tag:?}: MISSING"),
        }
    }

    let attrs = scan_geosite_attributes(&site_bytes);
    let mut attr_ranked: Vec<(String, usize)> = attrs
        .iter()
        .map(|(cc, vs)| (cc.clone(), vs.len()))
        .collect();
    attr_ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    println!(
        "\ngeosite sections carrying attribute entries: {} (values capped at 64/section; cn has {:?}, ads-all has {:?})",
        attrs.len(),
        attrs
            .keys()
            .find(|k| k.eq_ignore_ascii_case(TAG_CN))
            .map(|k| attrs[k].len()),
        attrs
            .keys()
            .find(|k| k.eq_ignore_ascii_case(TAG_ADS))
            .map(|k| attrs[k].len()),
    );
    println!("top 10 attribute-carrying sections (capped counts): {attr_ranked:?}");

    let (ip_counts, reversed) = scan_geoip_raw(&ip_bytes);
    let cn_key = ip_counts
        .keys()
        .find(|k| k.eq_ignore_ascii_case(TAG_CN))
        .cloned();
    let (cn_v4, cn_v6) = cn_key
        .as_deref()
        .and_then(|k| ip_counts.get(k))
        .copied()
        .unwrap_or((0, 0));

    // Cross-check the production decoder's output against the raw scan and
    // against specific addresses the interop probes care about.
    let cn_decoded: Vec<&OwnedGeoIp> = ips
        .iter()
        .filter(|s| s.country_code.eq_ignore_ascii_case(TAG_CN))
        .collect();
    let (dec_v4, dec_v6) =
        cn_decoded
            .iter()
            .flat_map(|s| &s.cidrs)
            .fold((0usize, 0usize), |(a, b), c| {
                if c.ip.len() == 4 {
                    (a + 1, b)
                } else {
                    (a, b + 1)
                }
            });
    println!(
        "decoded CN geoip: {} entries, v4={dec_v4} v6={dec_v6} (raw scan: v4={cn_v4} v6={cn_v6})",
        cn_decoded.len()
    );
    let probe_addrs = [
        ("2401:bb20::", true),
        ("2001:250::", true),
        ("127.0.0.1", false),
        ("203.0.113.7", false),
    ];
    for (addr_text, _) in probe_addrs {
        let addr: IpAddr = addr_text.parse().expect("probe addr parses");
        let hit = cn_decoded
            .iter()
            .flat_map(|s| &s.cidrs)
            .any(|c| decoded_cidr_contains(c, addr));
        println!("decoded CN contains {addr_text}: {hit}");
    }
    println!(
        "\ngeoip sections: {}; cn CIDRs v4={cn_v4} v6={cn_v6}; total v4={} v6={}",
        ip_counts.len(),
        ip_counts.values().map(|c| c.0).sum::<usize>(),
        ip_counts.values().map(|c| c.1).sum::<usize>()
    );
    println!("geoip sections with reverse_match set: {reversed:?}");
}

fn find_site_section<'a>(sites: &'a [OwnedSite], tag: &str) -> Option<&'a OwnedSite> {
    sites
        .iter()
        .find(|s| s.country_code.eq_ignore_ascii_case(tag))
}

/// Independent prefix check over decoded CIDR data (mirrors the routing
/// semantics: address inside network/prefix).
fn decoded_cidr_contains(cidr: &OwnedCidr, addr: IpAddr) -> bool {
    match (cidr.ip.len(), addr) {
        (4, IpAddr::V4(a)) => {
            let base = u32::from_be_bytes([cidr.ip[0], cidr.ip[1], cidr.ip[2], cidr.ip[3]]);
            let net = u32::from(a);
            let host_bits = 32 - cidr.prefix.min(31);
            (base >> host_bits) == (net >> host_bits)
        }
        (16, IpAddr::V6(a)) => {
            let mut base = [0u8; 16];
            base.copy_from_slice(&cidr.ip);
            let base = u128::from_be_bytes(base);
            let net = u128::from(a);
            let host_bits = 128 - cidr.prefix.min(127);
            (base >> host_bits) == (net >> host_bits)
        }
        _ => false,
    }
}

fn merged_site_domains<'a>(sites: &'a [OwnedSite], tag: &str) -> Option<Vec<&'a OwnedSite>> {
    let found: Vec<&OwnedSite> = sites
        .iter()
        .filter(|s| s.country_code.eq_ignore_ascii_case(tag))
        .collect();
    (!found.is_empty()).then_some(found)
}

// sampling helpers

/// Deterministic stride sample of at most `want` items.
fn stride<T>(items: &[T], want: usize) -> Vec<&T> {
    if items.len() <= want {
        return items.iter().collect();
    }
    (0..want).map(|i| &items[i * items.len() / want]).collect()
}

fn cidr_probe_addresses(ip: &[u8], prefix: u32) -> Vec<IpAddr> {
    match ip.len() {
        4 => {
            let addr = u32::from_be_bytes([ip[0], ip[1], ip[2], ip[3]]);
            let host_bits = 32 - prefix.min(31);
            let network = (addr >> host_bits) << host_bits;
            let broadcast = network | ((1u32 << host_bits) - 1);
            let mid = network | ((broadcast - network) / 2);
            vec![
                IpAddr::V4(Ipv4Addr::from(network)),
                IpAddr::V4(Ipv4Addr::from(mid)),
                IpAddr::V4(Ipv4Addr::from(broadcast)),
            ]
        }
        16 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(ip);
            let addr = u128::from_be_bytes(bytes);
            let host_bits = 128 - prefix.min(127);
            let network = (addr >> host_bits) << host_bits;
            let broadcast = network | ((1u128 << host_bits) - 1);
            let mid = network | ((broadcast - network) / 2);
            vec![
                IpAddr::V6(Ipv6Addr::from(network)),
                IpAddr::V6(Ipv6Addr::from(mid)),
                IpAddr::V6(Ipv6Addr::from(broadcast)),
            ]
        }
        _ => Vec::new(),
    }
}

fn cn_geoip_cidrs(ips: &[OwnedGeoIp]) -> Vec<&OwnedCidr> {
    ips.iter()
        .filter(|s| s.country_code.eq_ignore_ascii_case(TAG_CN))
        .flat_map(|s| s.cidrs.iter())
        .collect()
}

// perf rough measure

fn perf_rules(sites: &[&str], countries: &[&str]) -> Vec<RoutingRule> {
    vec![
        RoutingRule {
            rule_type: Some("field".into()),
            domain: Some(sites.iter().map(|s| format!("geosite:{s}")).collect()),
            ip: None,
            protocol: None,
            port: None,
            source_port: None,
            network: None,
            inbound_tag: None,
            outbound_tag: Some("block".into()),
            balancer_tag: None,
        },
        RoutingRule {
            rule_type: Some("field".into()),
            domain: None,
            ip: Some(countries.iter().map(|s| format!("geoip:{s}")).collect()),
            protocol: None,
            port: None,
            source_port: None,
            network: None,
            inbound_tag: None,
            outbound_tag: Some("block".into()),
            balancer_tag: None,
        },
    ]
}

#[test]
#[ignore = "manual: requires real geo assets; report-only"]
fn perf_geo_section_loading() {
    let dir = asset_dir().expect("set GEO_ASSET_DIR to the real geo assets directory");
    let sites = [
        "google",
        "apple",
        "microsoft",
        "youtube",
        "netflix",
        "openai",
        "amazon",
        "github",
    ];
    let countries = ["jp", "de", "gb", "hk", "sg", "tw", "au", "fr"];
    for count in [1, sites.len()] {
        let config = RoutingConfig {
            domain_strategy: None,
            balancers: Vec::new(),
            rules: perf_rules(&sites[..count], &countries[..count]),
            geo_asset_dir: Some(dir.to_string_lossy().into_owned()),
        };
        drop(Router::from_config(&config).expect("warm up geo assets"));
        let mut samples = Vec::new();
        for _ in 0..11 {
            let start = Instant::now();
            let router = Router::from_config(&config).expect("compile geo rules");
            samples.push(start.elapsed());
            drop(router);
        }
        samples.sort_unstable();
        println!(
            "sections per file: {count}, median: {:?}, samples: {samples:?}",
            samples[samples.len() / 2]
        );
    }
}

#[tokio::test]
#[ignore = "manual: requires real geo assets; report-only"]
async fn perf_route_decisions_real_geo() {
    let Some(dir) = asset_dir() else {
        panic!("geo assets not found; download to xray-core-bin/geo-assets or set GEO_ASSET_DIR");
    };

    let peak_rss = || {
        // SAFETY: `rusage` is plain-old-data and `getrusage(RUSAGE_SELF)`
        // fills the out-parameter.
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: `usage` is a live, correctly sized out-parameter.
        let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
        assert_eq!(rc, 0, "getrusage failed");
        // ru_maxrss: bytes on macOS, KiB on Linux.
        if cfg!(target_os = "macos") {
            usage.ru_maxrss as u64
        } else {
            usage.ru_maxrss as u64 * 1024
        }
    };

    let rss_before = peak_rss();
    let t = Instant::now();
    let router = Router::from_config(&RoutingConfig {
        domain_strategy: Some("AsIs".into()),
        balancers: Vec::new(),
        rules: perf_rules(&[TAG_CN, TAG_ADS], &[TAG_CN]),
        geo_asset_dir: Some(dir.to_string_lossy().into_owned()),
    })
    .expect("build router with real geo rules");
    let build = t.elapsed();
    let rss_after = peak_rss();
    println!(
        "peak RSS across router build: hwm {} -> {} KiB (delta +{} KiB)",
        rss_before / 1024,
        rss_after / 1024,
        (rss_after - rss_before.min(rss_after)) / 1024
    );

    let site_bytes = read_asset(&dir, GEOSITE_FILE);
    let sites =
        owned_geo_site_list(&site_bytes).unwrap_or_else(|e| panic!("decode geosite.dat: {e}"));
    let cn = merged_site_domains(&sites, TAG_CN).expect("cn section present");
    let domains: Vec<String> = cn
        .iter()
        .flat_map(|s| s.domains.iter())
        .filter(|d| d.kind != GeoDomainKind::Regex)
        .map(|d| d.value.to_lowercase())
        .collect();
    let domains = stride(&domains, 100)
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();

    let ip_bytes = read_asset(&dir, GEOIP_FILE);
    let ips = owned_geo_ip_list(&ip_bytes).unwrap_or_else(|e| panic!("decode geoip.dat: {e}"));
    let mut ip_probes: Vec<IpAddr> = Vec::new();
    for cidr in stride(&cn_geoip_cidrs(&ips), 40) {
        ip_probes.extend(cidr_probe_addresses(&cidr.ip, cidr.prefix));
    }
    ip_probes.truncate(100);

    let ctx = |address: &str| {
        RoutingContext::new(
            "socks-in",
            Destination::from_host(address, PROBE_PORT),
            None,
            Network::Tcp,
        )
    };

    let rounds = 20;
    let t = Instant::now();
    for _ in 0..rounds {
        for d in &domains {
            let _ = router.route(&mut ctx(d)).await;
        }
    }
    let domain_elapsed = t.elapsed();
    let t = Instant::now();
    for _ in 0..rounds {
        for ip in &ip_probes {
            let _ = router.route(&mut ctx(&ip.to_string())).await;
        }
    }
    let ip_elapsed = t.elapsed();

    let baseline = Router::from_config(&RoutingConfig {
        domain_strategy: Some("AsIs".into()),
        balancers: Vec::new(),
        rules: Vec::new(),
        geo_asset_dir: None,
    })
    .expect("build baseline router");
    let t = Instant::now();
    for _ in 0..rounds {
        for d in &domains {
            let _ = baseline.route(&mut ctx(d)).await;
        }
    }
    let baseline_elapsed = t.elapsed();

    let ipif_router = Router::from_config(&RoutingConfig {
        domain_strategy: Some("IPIfNonMatch".into()),
        balancers: Vec::new(),
        rules: perf_rules(&[TAG_CN, TAG_ADS], &[TAG_CN]),
        geo_asset_dir: Some(dir.to_string_lossy().into_owned()),
    })
    .expect("build IPIfNonMatch router");
    let miss_domains: Vec<String> = (0..100)
        .map(|i| format!("miss{i}.second-pass.invalid"))
        .collect();
    let t = Instant::now();
    for _ in 0..rounds {
        for d in &miss_domains {
            let _ = ipif_router.route(&mut ctx(d)).await;
        }
    }
    let second_pass_elapsed = t.elapsed();

    let domain_us = domain_elapsed.as_secs_f64() * 1e6 / (domains.len() * rounds) as f64;
    let ip_us = ip_elapsed.as_secs_f64() * 1e6 / (ip_probes.len().max(1) * rounds) as f64;
    let baseline_us = baseline_elapsed.as_secs_f64() * 1e6 / (domains.len() * rounds) as f64;
    let second_pass_us =
        second_pass_elapsed.as_secs_f64() * 1e6 / (miss_domains.len() * rounds) as f64;
    println!("router build (decode+compile both rules): {build:?}");
    println!(
        "route() mean over real rules: domain {domain_us:.1} µs/decision ({} domains), ip {ip_us:.1} µs/decision ({} addrs), no-rule baseline {baseline_us:.1} µs/decision, ipifnonmatch second-pass miss {second_pass_us:.1} µs/decision ({} miss domains)",
        domains.len(),
        ip_probes.len(),
        miss_domains.len()
    );
    // Performance soft gates: the reverse-label trie and the interval index
    // replaced the linear scans; regression here means an index stopped
    // working.
    assert!(
        domain_us < 50.0,
        "route() domain decision {domain_us:.1} µs exceeds the domain soft gate (50 µs)"
    );
    assert!(
        ip_us < 50.0,
        "route() ip decision {ip_us:.1} µs exceeds the ip soft gate (50 µs)"
    );
    assert!(
        second_pass_us < 50.0,
        "route() second-pass decision {second_pass_us:.1} µs exceeds the soft gate (50 µs)"
    );
}

// rs vs xray-core interop over sampled real entries

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Blackholed,
    NotBlackholed,
}

fn server_config_json(socks_port: u16, asset_dir: Option<&Path>) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": true},
                "tag": "socks-in"
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "block"}
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "geoAssetDir": asset_dir.map(|d| d.to_string_lossy().into_owned()),
            "rules": [
                {"type": "field", "outboundTag": "block", "domain": [format!("geosite:{TAG_CN}"), format!("geosite:{TAG_ADS}"), format!("geosite:{TAG_ATTR}")]},
                {"type": "field", "outboundTag": "block", "ip": [format!("geoip:{TAG_CN}")]}
            ]
        }
    })
    .to_string()
}

fn temp_config(name: &str, content: String) -> String {
    common::config::temp_config("geo-real-cfg", name, &content)
}

/// SOCKS5 CONNECT to `host:port`; classifies the routing outcome.
/// Blackholed = success reply followed by an immediate zero-byte EOF;
/// anything else (REP failure, no reply, no EOF, relayed data) = the
/// freedom path was taken.
async fn probe(socks_addr: SocketAddr, host: &str, port: u16) -> (Outcome, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    let mut sock = match timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(socks_addr)).await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return (Outcome::NotBlackholed, format!("socks connect failed: {e}")),
        Err(_) => return (Outcome::NotBlackholed, "socks connect timed out".into()),
    };
    if let Err(e) = sock.write_all(&[0x05, 0x01, 0x00]).await {
        return (Outcome::NotBlackholed, format!("greeting write: {e}"));
    }
    let mut method = [0u8; 2];
    if let Err(e) = sock.read_exact(&mut method).await {
        return (Outcome::NotBlackholed, format!("method reply: {e}"));
    }

    let mut req = vec![0x05, 0x01, 0x00];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            req.push(0x03);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    if let Err(e) = sock.write_all(&req).await {
        return (
            Outcome::NotBlackholed,
            format!("connect request write: {e}"),
        );
    }
    let mut reply = [0u8; 10];
    match timeout(CONNECT_TIMEOUT, sock.read_exact(&mut reply)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            return (
                Outcome::NotBlackholed,
                format!("no connect reply ({e}); freedom dial failed"),
            );
        }
        Err(_) => {
            return (
                Outcome::NotBlackholed,
                "connect reply timed out; freedom dial unresolved".into(),
            );
        }
    }
    if reply[1] != 0x00 {
        return (
            Outcome::NotBlackholed,
            format!("REP {:#x}; freedom dial failed", reply[1]),
        );
    }

    // Success reply: blackhole must close with an immediate zero-byte EOF.
    let mut buf = [0u8; 64];
    match timeout(BLACKHOLE_READ_TIMEOUT, sock.read(&mut buf)).await {
        Ok(Ok(0)) => (Outcome::Blackholed, "immediate EOF".into()),
        Ok(Ok(n)) => (
            Outcome::NotBlackholed,
            format!("received {n} bytes (freedom relay)"),
        ),
        Ok(Err(e)) => (Outcome::NotBlackholed, format!("read error: {e}")),
        Err(_) => (
            Outcome::NotBlackholed,
            "no EOF within budget (freedom relay alive)".into(),
        ),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual: requires real geo assets and the xray-core binary"]
async fn real_geo_routing_matches_xray_core() {
    let Some(dir) = asset_dir() else {
        panic!("geo assets not found; download to xray-core-bin/geo-assets or set GEO_ASSET_DIR");
    };
    let site_bytes = read_asset(&dir, GEOSITE_FILE);
    let ip_bytes = read_asset(&dir, GEOIP_FILE);
    let sites =
        owned_geo_site_list(&site_bytes).unwrap_or_else(|e| panic!("decode geosite.dat: {e}"));
    let ips = owned_geo_ip_list(&ip_bytes).unwrap_or_else(|e| panic!("decode geoip.dat: {e}"));

    // build the probe set from the real sections
    // (host, port, expected); port 0 means "the engine's echo port" (used by
    // the deterministic non-match IP probe so both engines' dial succeed).
    let mut probes: Vec<(String, u16, Outcome)> = Vec::new();
    let mut probe_kinds: Vec<String> = Vec::new();

    for tag in [TAG_CN, TAG_ADS, TAG_ATTR] {
        let Some(entries) = merged_site_domains(&sites, tag) else {
            panic!("geosite section {tag:?} missing from the real asset");
        };
        let mut by_kind: BTreeMap<u8, Vec<&str>> = BTreeMap::new();
        for entry in &entries {
            for d in &entry.domains {
                let k = match d.kind {
                    GeoDomainKind::Plain => 0,
                    GeoDomainKind::Regex => 1,
                    GeoDomainKind::Domain => 2,
                    GeoDomainKind::Full => 3,
                };
                by_kind.entry(k).or_default().push(d.value.as_str());
            }
        }
        let kind_names = ["Plain", "Regex", "Domain", "Full"];
        for (k, name) in kind_names.iter().enumerate() {
            let empty: Vec<&str> = Vec::new();
            let list = by_kind.get(&(k as u8)).unwrap_or(&empty);
            if k == 1 {
                // Regex: probe a synthesized match, not the pattern text
                // (the pattern string itself matches nothing).
                for pattern in stride(list, 10) {
                    match synth_validated_regex_sample(pattern) {
                        Some(sample) => {
                            probes.push((sample, PROBE_PORT, Outcome::Blackholed));
                            probe_kinds.push(format!("{tag}/Regex-synth"));
                        }
                        None => println!(
                            "  [note] {tag} regex {pattern:?}: no synthesizable sample; skipped"
                        ),
                    }
                }
                continue;
            }
            for value in stride(list, 10) {
                probes.push((value.to_lowercase(), PROBE_PORT, Outcome::Blackholed));
                probe_kinds.push(format!("{tag}/{name}"));
            }
        }
        // Domain-kind subdomain inheritance.
        let domain_entries: Vec<&str> = entries
            .iter()
            .flat_map(|e| e.domains.iter())
            .filter(|d| d.kind == GeoDomainKind::Domain)
            .map(|d| d.value.as_str())
            .collect();
        for (i, value) in stride(&domain_entries, 5).into_iter().enumerate() {
            probes.push((
                format!("sub{i}.{}", value.to_lowercase()),
                PROBE_PORT,
                Outcome::Blackholed,
            ));
            probe_kinds.push(format!("{tag}/Domain-sub"));
        }
    }

    // Attribute-carrying entries: the decoder skips attributes, so these
    // probe the divergence surface against xray-core's attribute handling.
    let attrs = scan_geosite_attributes(&site_bytes);
    let attr_values: Vec<String> = attrs
        .iter()
        .filter(|(cc, _)| cc.eq_ignore_ascii_case(TAG_ATTR))
        .flat_map(|(_, vs)| vs.iter().take(10).cloned().collect::<Vec<_>>())
        .take(10)
        .collect();
    if attr_values.is_empty() {
        panic!(
            "section {TAG_ATTR:?} was expected to carry attribute entries; pick another section"
        );
    }
    for v in &attr_values {
        probes.push((v.to_lowercase(), PROBE_PORT, Outcome::Blackholed));
        probe_kinds.push("attr-carrying".into());
    }

    // geoip in-CIDR probes (network / middle / broadcast of sampled CIDRs).
    let cn_cidrs = cn_geoip_cidrs(&ips);
    let v4: Vec<_> = cn_cidrs
        .iter()
        .filter(|c| c.ip.len() == 4)
        .cloned()
        .collect();
    let v6: Vec<_> = cn_cidrs
        .iter()
        .filter(|c| c.ip.len() == 16)
        .cloned()
        .collect();
    for cidr in stride(&v4, 10).into_iter().chain(stride(&v6, 5)) {
        for addr in cidr_probe_addresses(&cidr.ip, cidr.prefix) {
            probes.push((addr.to_string(), PROBE_PORT, Outcome::Blackholed));
            probe_kinds.push("geoip-in-cidr".into());
        }
    }
    // Deterministic non-match probes. 127.0.0.1 hits the engine's echo
    // server (both engines' freedom dial succeeds and the echo answers);
    // TEST-NET-1 hangs on both (rs waits for its post-dial REP, core for
    // the EOF that never comes after its eager success reply).
    probes.push(("127.0.0.1".into(), 0, Outcome::NotBlackholed));
    probe_kinds.push("static-nonmatch-ip".into());
    probes.push(("203.0.113.7".into(), PROBE_PORT, Outcome::NotBlackholed));
    probe_kinds.push("static-nonmatch-testnet".into());

    println!("probe set: {} probes", probes.len());

    // run the identical suite against both engines
    net::tcp_echo_on(format!("127.0.0.1:{ECHO_RS_PORT}").parse().unwrap()).await;
    let _rs = drained({
        let mut c = Command::new(env!("CARGO_BIN_EXE_xun"));
        c.args([
            "-c",
            &temp_config("geo-real-rs", server_config_json(RS_SOCKS_PORT, Some(&dir))),
            "run",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        c
    });
    wait_listening_for(
        format!("127.0.0.1:{RS_SOCKS_PORT}").parse().unwrap(),
        "XUN SOCKS (real geo)",
        STARTUP_DEADLINE,
    );

    let (rs_outcomes, rs_latencies) = run_suite(
        format!("127.0.0.1:{RS_SOCKS_PORT}").parse().unwrap(),
        ECHO_RS_PORT,
        &probes,
        &probe_kinds,
    )
    .await;

    let core_bin = xray_core_bin();
    assert!(
        core_bin.exists(),
        "xray-core binary not found (xray-core-bin/xray or XRAY_CORE_BIN); comparison requires it"
    );
    net::tcp_echo_on(format!("127.0.0.1:{ECHO_CORE_PORT}").parse().unwrap()).await;
    let _core = drained({
        let mut c = Command::new(&core_bin);
        c.args([
            "run",
            "-c",
            &temp_config("geo-real-core", server_config_json(CORE_SOCKS_PORT, None)),
        ])
        .env("XRAY_LOCATION_ASSET", &dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        c
    });
    wait_listening_for(
        format!("127.0.0.1:{CORE_SOCKS_PORT}").parse().unwrap(),
        "xray-core SOCKS (real geo)",
        STARTUP_DEADLINE,
    );

    let (core_outcomes, core_latencies) = run_suite(
        format!("127.0.0.1:{CORE_SOCKS_PORT}").parse().unwrap(),
        ECHO_CORE_PORT,
        &probes,
        &probe_kinds,
    )
    .await;

    // assert: identical decisions on both engines, expected outcomes on rs
    let mut divergences = Vec::new();
    let mut unexpected = Vec::new();
    for (((host, _, expected), kind), (rs, core)) in probes
        .iter()
        .zip(&probe_kinds)
        .zip(rs_outcomes.iter().zip(&core_outcomes))
    {
        if rs.0 != core.0 {
            divergences.push(format!(
                "{kind} {host}: rs={:?} core={:?} (rs: {})",
                rs.0, core.0, rs.1
            ));
        }
        if rs.0 != *expected {
            unexpected.push(format!(
                "{kind} {host}: expected {expected:?}, rs={:?} ({})",
                rs.0, rs.1
            ));
        }
    }
    println!(
        "\nsummary: {} probes, rs/core divergences {}, unexpected-on-rs {}",
        probes.len(),
        divergences.len(),
        unexpected.len()
    );
    let (rs_p50, rs_p90) = latency_summary(&rs_latencies);
    let (core_p50, core_p90) = latency_summary(&core_latencies);
    println!(
        "connect latency (incl. route decision): rs p50 {:?} p90 {:?} | core p50 {:?} p90 {:?}",
        rs_p50, rs_p90, core_p50, core_p90
    );
    for d in divergences.iter().take(20) {
        println!("DIVERGENCE {d}");
    }
    for u in unexpected.iter().take(20) {
        println!("UNEXPECTED {u}");
    }
    assert!(
        divergences.is_empty(),
        "rs and xray-core disagree on {} real-geo probes",
        divergences.len()
    );
    assert!(
        unexpected.is_empty(),
        "rs deviates from the expected routing on {} probes",
        unexpected.len()
    );
}

async fn run_suite(
    socks: SocketAddr,
    echo_port: u16,
    probes: &[(String, u16, Outcome)],
    kinds: &[String],
) -> (Vec<(Outcome, String)>, Vec<Duration>) {
    let mut out = Vec::with_capacity(probes.len());
    let mut latencies = Vec::with_capacity(probes.len());
    for ((host, port, _), kind) in probes.iter().zip(kinds.iter()) {
        let port = if *port == 0 { echo_port } else { *port };
        let t = Instant::now();
        let (outcome, detail) = probe(socks, host, port).await;
        latencies.push(t.elapsed());
        if outcome == Outcome::NotBlackholed {
            println!("  [{kind}] {host}:{port} -> not blackholed ({detail})");
        }
        out.push((outcome, detail));
    }
    (out, latencies)
}

/// Median and p90 of a latency sample.
fn latency_summary(samples: &[Duration]) -> (Duration, Duration) {
    let mut sorted: Vec<Duration> = samples.to_vec();
    sorted.sort();
    let pick = |frac: f64| {
        let idx = (((sorted.len() as f64) * frac) as usize).min(sorted.len() - 1);
        sorted[idx]
    };
    (pick(0.5), pick(0.9))
}
