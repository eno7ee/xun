//! Minimal DNS module (the `dns` app).
//!
//! What exists: static hosts, one response cache (periodic expired-entry
//! cleanup with a peak-driven rebuild),
//! serial queries against
//! plain UDP/TCP nameservers with domain-priority sorting, the
//! `queryStrategy` family intersection, `"fakedns"` nameservers backed
//! by the FakeDNS engine (TTL 1, never cached),
//! and DoH nameservers (RFC 8484 POST wire over one
//! reused HTTP/2 connection, `https://` with the standard TLS client or
//! `h2c://` cleartext). Freedom's `domainStrategy` dials through this
//! module (see `crate::handler::direct`). What does not exist (by
//! decision, rejected loudly at compile time): DoQ/localhost nameservers,
//! hosts domain redirects, `UseSys` queryStrategy, per-server
//! `disableCache`, `clientIp`, `disableFallback` — the registered
//! divergences are collected in `docs/design/dns.md`.

mod wire;

pub(crate) use wire::{build_answer, parse_query};

use parking_lot::Mutex;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::client::SendRequest;
use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, warn};
use xray_tls::tls_client::{TlsClient, TlsClientConfig};
use xray_tls::x509::TrustStore;

use crate::config::{DnsConfig, HostValue, NameServerConfig};
use crate::error::{ErrorClass, ProxyError, ProxyResult, Stage};
use crate::fakedns::FakeDnsEngine;
use crate::matcher::{DomainMatcher, GeoAssets, compile_domain_matcher, lowercase_domain};

/// Per-lookup DNS budget: nameserver queries expire 8s after they are
/// issued.
pub(crate) const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(8);

/// TTL of static-host answers (`hosts`).
const HOSTS_TTL: u32 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DnsMiss {
    Empty,
    Failed,
}

fn host_priority(matcher: &DomainMatcher) -> (u8, std::cmp::Reverse<usize>) {
    use std::cmp::Reverse;
    match matcher {
        DomainMatcher::Full(_) => (0, Reverse(0)),
        DomainMatcher::Suffix(name) => (1, Reverse(name.len())),
        DomainMatcher::Keyword(word) => (2, Reverse(word.len())),
        DomainMatcher::Regex(_) => (3, Reverse(0)),
        DomainMatcher::GeoSite(_) => (4, Reverse(0)),
    }
}

/// TTL of FakeDNS answers.
const FAKE_TTL: u32 = 1;

/// Address families a query may return (no FakeDNS dimension).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Families {
    /// IPv4 (A records) wanted.
    pub(crate) v4: bool,
    /// IPv6 (AAAA records) wanted.
    pub(crate) v6: bool,
}

impl Families {
    /// Both families.
    pub(crate) const BOTH: Self = Self { v4: true, v6: true };
    /// IPv4 only.
    pub(crate) const IP4: Self = Self {
        v4: true,
        v6: false,
    };
    /// IPv6 only.
    pub(crate) const IP6: Self = Self {
        v4: false,
        v6: true,
    };

    /// No family requested.
    fn any(self) -> bool {
        self.v4 || self.v6
    }

    /// Whether an address of this IP belongs to a wanted family.
    fn accepts(self, ip: IpAddr) -> bool {
        (self.v4 && ip.is_ipv4()) || (self.v6 && ip.is_ipv6())
    }
}

/// Query family policy (`queryStrategy`): intersects with the
/// families requested by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QueryStrategy {
    /// Both families (`UseIP`).
    Both,
    /// A records only (`UseIPv4`).
    V4Only,
    /// AAAA records only (`UseIPv6`).
    V6Only,
}

impl QueryStrategy {
    /// Accept exactly the established spelling set.
    /// Unknown values (and the `UseSys` spellings)
    /// are rejected: silently defaulting them to `UseIP` is not an option,
    /// rs fails the
    /// config instead (registered divergence).
    fn parse(raw: &str) -> ProxyResult<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "useip" | "use_ip" | "use-ip" => Ok(Self::Both),
            "useip4" | "useipv4" | "use_ip4" | "use_ipv4" | "use_ip_v4" | "use-ip4"
            | "use-ipv4" | "use-ip-v4" => Ok(Self::V4Only),
            "useip6" | "useipv6" | "use_ip6" | "use_ipv6" | "use_ip_v6" | "use-ip6"
            | "use-ipv6" | "use-ip-v6" => Ok(Self::V6Only),
            other => Err(ProxyError::Config(format!(
                "dns.queryStrategy {other:?} is not supported (UseIP, UseIPv4, UseIPv6)"
            ))),
        }
    }

    /// The lenient defaulting for the FakeDNS pool auto-completion:
    /// unknown or empty spellings
    /// select `UseIP` instead of failing the config.
    pub(crate) fn parse_lenient(raw: Option<&str>) -> Self {
        raw.map(str::trim)
            .filter(|raw| !raw.is_empty())
            .and_then(|raw| Self::parse(raw).ok())
            .unwrap_or(Self::Both)
    }

    fn allows_v4(self) -> bool {
        self != Self::V6Only
    }

    fn allows_v6(self) -> bool {
        self != Self::V4Only
    }
}

/// A compiled nameserver: plain UDP/TCP, DoH over HTTP/2, or the FakeDNS
/// engine.
#[derive(Debug)]
enum NameServer {
    /// A UDP/TCP nameserver.
    Network {
        /// Where the server lives (IP literal or a name to system-resolve
        /// once).
        address: ServerAddress,
        /// UDP (default) or TCP transport.
        protocol: Protocol,
        /// Domain patterns routed to this server; an empty list means
        /// unfiltered.
        domains: Vec<DomainMatcher>,
        /// Excluded from the fallback sequence (`skipFallback`).
        skip_fallback: bool,
    },
    /// A DoH nameserver: RFC 8484 POST wire over
    /// one reused HTTP/2 connection.
    Doh {
        /// The parsed `https://` / `h2c://` endpoint.
        endpoint: DohEndpoint,
        /// The trust anchors the server certificate is verified against:
        /// the built-in Mozilla roots in production, a minted chain in
        /// tests.
        roots: TrustStore,
        /// Domain patterns routed to this server; an empty list means
        /// unfiltered.
        domains: Vec<DomainMatcher>,
        /// Excluded from the fallback sequence (`skipFallback`).
        skip_fallback: bool,
        /// The pooled HTTP/2 request handle; `None` reconnects.
        connection: DohSlot,
        /// Single-flight lock for the connect path: concurrent queries
        /// (and the two family halves of one query) serialize on one dial
        /// and the losers reuse the winner's pooled handle instead of
        /// dialing their own.
        connect_flight: tokio::sync::Mutex<()>,
    },
    /// The FakeDNS engine: allocates a pool address
    /// per domain, TTL 1, never cached.
    Fakedns {
        /// Domain patterns routed to this server; an empty list means
        /// unfiltered.
        domains: Vec<DomainMatcher>,
        /// Excluded from the fallback sequence (`skipFallback`).
        skip_fallback: bool,
    },
}

impl NameServer {
    /// Whether any pattern of this server matches the (lowercased) domain.
    fn matches_domain(&self, domain: &str) -> bool {
        let domains = match self {
            Self::Network { domains, .. }
            | Self::Doh { domains, .. }
            | Self::Fakedns { domains, .. } => domains,
        };
        domains.iter().any(|matcher| matcher.matches(domain))
    }

    /// Whether this server is excluded from the fallback sequence.
    fn skip_fallback(&self) -> bool {
        match self {
            Self::Network { skip_fallback, .. }
            | Self::Doh { skip_fallback, .. }
            | Self::Fakedns { skip_fallback, .. } => *skip_fallback,
        }
    }

    /// Whether answers from this server must stay out of the cache (an LRU
    /// eviction would otherwise leave a dead fake address cached).
    fn is_fakedns(&self) -> bool {
        matches!(self, Self::Fakedns { .. })
    }
}

/// Transport of a nameserver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    /// Plain UDP (default).
    Udp,
    /// Length-prefixed TCP.
    Tcp,
}

/// A nameserver endpoint: literal or a name resolved by the system once.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ServerAddress {
    /// Configured as an IP literal.
    Literal(SocketAddr),
    /// Configured as a name; resolved through the system resolver on first
    /// use and cached for the resolver's lifetime (registered
    /// simplification: no re-resolution).
    Domain { host: String, port: u16 },
}

impl ServerAddress {
    /// The socket address to talk to, resolving a domain-named server once.
    async fn resolve(&self, cache: &Mutex<HashMap<String, SocketAddr>>) -> ProxyResult<SocketAddr> {
        match self {
            Self::Literal(addr) => Ok(*addr),
            Self::Domain { host, port } => {
                let key = format!("{host}:{port}");
                if let Some(addr) = cache.lock().get(&key) {
                    return Ok(*addr);
                }
                let resolved = tokio::net::lookup_host((host.as_str(), *port))
                    .await
                    .map_err(|e| ProxyError::Connection(format!("nameserver {host}:{port}: {e}")))?
                    .next()
                    .ok_or_else(|| {
                        ProxyError::Connection(format!(
                            "nameserver {host}:{port} resolved to no addresses"
                        ))
                    })?;
                cache.lock().insert(key, resolved);
                Ok(resolved)
            }
        }
    }
}

impl std::fmt::Display for ServerAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Literal(addr) => write!(f, "{addr}"),
            Self::Domain { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

/// Cache-hygiene constants. The resolver keeps a single
/// shared cache, so one cleanup task covers it. The interval, the
/// empty-rebuild floor and the shrink thresholds are fixed values.
const CACHE_CLEANUP_INTERVAL: Duration = Duration::from_secs(300);
const CACHE_MIN_SIZE_FOR_EMPTY_REBUILD: usize = 512;
const CACHE_SHRINK_ABSOLUTE_THRESHOLD: usize = 10240;
const CACHE_SHRINK_RATIO_THRESHOLD: f64 = 0.65;

/// Upper bound on cached answers: the 64 MiB peak budget divided by a
/// conservative 1 KiB allocation per entry.
const CACHE_ENTRY_LIMIT: usize = 64 * 1024;

/// Post-sweep rebuild decision.
#[derive(Debug, PartialEq, Eq)]
enum CacheRebuild {
    /// Keep the current map as-is.
    None,
    /// Replace the map with an empty one (large peak, cache fully drained).
    Empty,
    /// Rebuild the map sized to the surviving entries.
    Sized,
}

/// Decide whether a sweep should rebuild the backing map to release bucket
/// capacity: an emptied cache rebuilds only from a large peak, a shrunken
/// cache only when the reduction from the peak is both absolute and
/// relative.
fn cache_rebuild_after_sweep(peak: usize, len_after: usize) -> CacheRebuild {
    if len_after == 0 {
        if peak >= CACHE_MIN_SIZE_FOR_EMPTY_REBUILD {
            return CacheRebuild::Empty;
        }
        return CacheRebuild::None;
    }
    let reduction = peak.saturating_sub(len_after);
    if reduction > CACHE_SHRINK_ABSOLUTE_THRESHOLD
        && reduction as f64 > peak as f64 * CACHE_SHRINK_RATIO_THRESHOLD
    {
        CacheRebuild::Sized
    } else {
        CacheRebuild::None
    }
}

/// One cached answer. The addresses are shared: a hit hands out an
/// [`Arc`] bump instead of copying the vector.
struct CacheEntry {
    ips: Arc<[IpAddr]>,
    valid_until: Instant,
}

/// The cached families of one domain: a hit hands out the first requested
/// family's entry through a borrowed lookup, so it costs one hash walk and
/// a refcount bump instead of a formatted key allocation.
type FamilySlot = Option<CacheEntry>;

/// One domain's cache row, indexed by the requested family mask
/// (`v4 << 1 | v6`). The map key owns the domain text once; lookups hash
/// the borrowed query name and never clone it.
#[derive(Default)]
struct CacheRow {
    slots: [FamilySlot; 4],
}

fn family_index(families: Families) -> usize {
    (usize::from(families.v4) << 1) | usize::from(families.v6)
}

/// The compiled DNS module: hosts, cache and nameservers behind one
/// resolver shared by every freedom outbound.
pub(crate) struct DnsResolver {
    servers: Vec<NameServer>,
    hosts: Vec<(DomainMatcher, Vec<IpAddr>)>,
    query_strategy: QueryStrategy,
    disable_cache: bool,
    cache: Mutex<HashMap<String, CacheRow>>,
    /// Peak cache size seen at cleanup time; the shrink decision compares
    /// the post-cleanup size against it.
    cache_peak: AtomicUsize,
    /// Guards the single cache-cleanup task (see [`Self::spawn_sweeper`]).
    sweeper_started: AtomicBool,
    /// System-resolution cache for domain-named nameservers.
    server_addrs: Mutex<HashMap<String, SocketAddr>>,
    /// The FakeDNS engine backing `"fakedns"` servers; compile-time
    /// validation keeps it `Some` whenever one is configured.
    fakedns: Option<Arc<FakeDnsEngine>>,
}

impl std::fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsResolver")
            .field("servers", &self.servers.len())
            .field("hosts", &self.hosts.len())
            .field("query_strategy", &self.query_strategy)
            .field("disable_cache", &self.disable_cache)
            .finish_non_exhaustive()
    }
}

impl DnsResolver {
    /// Compile the `dns` configuration: nameserver addresses are parsed
    /// (and IP literals fixed), hosts values must be IP literals, and the
    /// `queryStrategy` spelling must be one of the supported set. Invalid
    /// patterns fail here like routing rules do. A `"fakedns"` server
    /// requires the compiled engine. DoH servers verify their certificate
    /// against `doh_roots` (the built-in Mozilla roots in production; the
    /// extra parameter exists so tests can inject a minted chain).
    pub(crate) fn from_config(
        config: &DnsConfig,
        geo: &mut GeoAssets,
        fakedns: Option<Arc<FakeDnsEngine>>,
        doh_roots: TrustStore,
    ) -> ProxyResult<Self> {
        if config.servers.is_empty() && config.hosts.is_empty() {
            return Err(ProxyError::Config(
                "dns: no servers and no hosts configured".into(),
            ));
        }

        let mut servers = Vec::with_capacity(config.servers.len());
        for server in &config.servers {
            let compiled = compile_nameserver(server, geo, &doh_roots)?;
            if compiled.is_fakedns() && fakedns.is_none() {
                return Err(ProxyError::Config(
                    "dns: server \"fakedns\" requires a fakeDns configuration (top-level \"fakeDns\")"
                        .into(),
                ));
            }
            servers.push(compiled);
        }

        let mut entries: Vec<_> = config.hosts.iter().collect();
        entries.sort_unstable_by_key(|(pattern, _)| *pattern);
        let mut hosts = Vec::with_capacity(entries.len());
        for (pattern, value) in entries {
            let matcher = compile_domain_matcher(pattern, geo, "dns hosts", true)?;
            let values = match value {
                HostValue::Single(single) => std::slice::from_ref(single),
                HostValue::Multiple(multiple) => multiple.as_slice(),
            };
            let mut ips = Vec::with_capacity(values.len());
            for text in values {
                ips.push(text.parse::<IpAddr>().map_err(|_| {
                    ProxyError::Config(format!(
                        "dns.hosts {pattern:?}: value {text:?} is not an IP address \
                         (domain redirects are not supported)"
                    ))
                })?);
            }
            if ips.is_empty() {
                return Err(ProxyError::Config(format!(
                    "dns.hosts {pattern:?}: value list is empty"
                )));
            }
            hosts.push((matcher, ips));
        }
        hosts.sort_by_key(|(matcher, _)| host_priority(matcher));

        let query_strategy = match config.query_strategy.as_deref() {
            None | Some("") => QueryStrategy::Both,
            Some(raw) => QueryStrategy::parse(raw)?,
        };

        Ok(Self {
            servers,
            hosts,
            query_strategy,
            disable_cache: config.disable_cache,
            cache: Mutex::new(HashMap::new()),
            cache_peak: AtomicUsize::new(0),
            sweeper_started: AtomicBool::new(false),
            server_addrs: Mutex::new(HashMap::new()),
            fakedns,
        })
    }

    /// Query the preferred families first and, when nothing came back and
    /// the strategy carries a fallback family, re-query with the fallback
    /// families.
    pub(crate) async fn lookup_for_ip(
        &self,
        domain: &str,
        prefer: Families,
        fallback: Option<Families>,
    ) -> Arc<[IpAddr]> {
        let mut ips = self.query(domain, prefer).await;
        if ips.is_empty()
            && let Some(fallback) = fallback
        {
            ips = self.query(domain, fallback).await;
        }
        ips
    }

    /// Resolve a domain to addresses: hosts first, then a serial query
    /// over the priority-sorted servers. An
    /// empty result means "no address from this module".
    pub(crate) async fn query(&self, domain: &str, families: Families) -> Arc<[IpAddr]> {
        self.query_with_ttl(domain, families)
            .await
            .map(|(ips, _)| ips)
            .unwrap_or_default()
    }

    /// [`Self::query`] with the answer TTL: hosts carry the static TTL, a
    /// cache hit the remaining seconds, a server answer the records'
    /// minimum TTL. The DNS outbound hijack reports it in its answer
    /// records. Cache hits clone the shared [`Arc`] instead of the address
    /// vector.
    pub(crate) async fn query_with_ttl(
        &self,
        domain: &str,
        families: Families,
    ) -> Option<(Arc<[IpAddr]>, u32)> {
        self.lookup(domain, families).await.ok()
    }

    pub(crate) async fn lookup(
        &self,
        domain: &str,
        families: Families,
    ) -> Result<(Arc<[IpAddr]>, u32), DnsMiss> {
        // Already-lowercase ASCII domains (the overwhelming case) skip the
        // owned copy; the shared helper is exactly `to_lowercase` otherwise.
        let domain = lowercase_domain(domain.trim_end_matches('.'));
        if !families.any() {
            return Err(DnsMiss::Empty);
        }

        if let Some((ips, ttl)) = self.cache_get_ttl(&domain, families) {
            return Ok((ips, ttl));
        }

        let effective = self.effective_families(families).ok_or(DnsMiss::Empty)?;

        // Static hosts first: an entry with no address for
        // the requested families is a hard empty — servers are never
        // consulted for this query.
        if let Some((_, host_ips)) = self
            .hosts
            .iter()
            .find(|(matcher, _)| matcher.matches(&domain))
        {
            let filtered: Vec<IpAddr> = host_ips
                .iter()
                .copied()
                .filter(|ip| effective.accepts(*ip))
                .collect();
            if filtered.is_empty() {
                debug!("dns: hosts entry for {domain} has no address for the requested families");
                return Err(DnsMiss::Empty);
            }
            let ips = Arc::from(filtered);
            self.cache_put(&domain, families, Arc::clone(&ips), HOSTS_TTL);
            return Ok((ips, HOSTS_TTL));
        }

        // Serial query; the first non-empty answer wins.
        // FakeDNS answers stay out of the cache: their TTL-1 entries
        // would otherwise outlive the LRU slot and serve an address the
        // pool has already handed to another domain.
        let mut miss = DnsMiss::Empty;
        for server in self.sort_servers(&domain) {
            let Some((ips, ttl)) = self.query_server(server, &domain, effective).await else {
                miss = DnsMiss::Failed;
                continue;
            };
            if ips.is_empty() {
                continue;
            }
            let ips = Arc::from(ips);
            if !server.is_fakedns() {
                self.cache_put(&domain, families, Arc::clone(&ips), ttl);
            }
            return Ok((ips, ttl));
        }

        warn!(
            stage = %Stage::Dns,
            error_class = %ErrorClass::DnsFail,
            dest = %domain,
            "dns: no address for {domain} from any server"
        );
        Err(miss)
    }

    /// Intersect the requested families with `queryStrategy`; `None` when
    /// nothing survives (an empty family set is an empty response).
    fn effective_families(&self, requested: Families) -> Option<Families> {
        let effective = Families {
            v4: requested.v4 && self.query_strategy.allows_v4(),
            v6: requested.v6 && self.query_strategy.allows_v6(),
        };
        if effective.any() {
            Some(effective)
        } else {
            debug!("dns: queryStrategy {self:?} leaves no family for the requested {requested:?}");
            None
        }
    }

    /// Priority-sorted server sequence for one domain:
    /// matching servers in configuration order, then unfiltered servers
    /// without `skipFallback`, and — when that yields nothing — the first
    /// configured server.
    fn sort_servers(&self, domain: &str) -> Vec<&NameServer> {
        let mut used = vec![false; self.servers.len()];
        let mut sequence = Vec::with_capacity(self.servers.len());

        for (index, server) in self.servers.iter().enumerate() {
            if server.matches_domain(domain) {
                used[index] = true;
                sequence.push(server);
            }
        }
        for (index, server) in self.servers.iter().enumerate() {
            if !used[index] && !server.skip_fallback() {
                used[index] = true;
                sequence.push(server);
            }
        }
        if sequence.is_empty()
            && let Some(first) = self.servers.first()
        {
            debug!("dns: {domain} matched no server, falling back to the first one");
            sequence.push(first);
        }
        sequence
    }

    /// Ask one server for the wanted families and merge the answers; the
    /// TTL is the minimum over the returned records. `None` when the
    /// server gave no address (error, timeout or empty). The FakeDNS arm
    /// allocates per requested family; an empty allocation is an empty
    /// response and the serial query moves on.
    async fn query_server(
        &self,
        server: &NameServer,
        domain: &str,
        families: Families,
    ) -> Option<(Vec<IpAddr>, u32)> {
        if let NameServer::Fakedns { .. } = server {
            let engine = self.fakedns.as_ref()?;
            let ips = engine.get_fake_ip_for_domain(domain, families.v4, families.v6);
            return Some((ips, FAKE_TTL));
        }
        if let NameServer::Doh {
            endpoint,
            roots,
            connection,
            connect_flight,
            ..
        } = server
        {
            let addr = match endpoint.address.resolve(&self.server_addrs).await {
                Ok(addr) => addr,
                Err(e) => {
                    debug!("dns: nameserver {} unusable: {e}", endpoint.authority);
                    return None;
                }
            };
            // One connection for both family exchanges. The dial is
            // single-flight: concurrent
            // queries and the family halves serialize on one dial and the
            // losers reuse the winner's handle. This pre-dial is
            // load-bearing on the cold path: it absorbs the first failed
            // dial outside the halves, so both exchanges then share the
            // one retry instead of the first half giving up its answer
            // (pinned by
            // `doh_family_halves_retry_dial_once_after_a_failed_preconnect`).
            let _ = doh_ensure_connection(endpoint, roots, addr, connection, connect_flight).await;
            return Box::pin(join_families(families, |want_a| {
                exchange_doh(
                    endpoint,
                    connection,
                    connect_flight,
                    roots,
                    addr,
                    domain,
                    want_a,
                )
            }))
            .await;
        }
        let NameServer::Network {
            address, protocol, ..
        } = server
        else {
            unreachable!("fakedns arm handled above")
        };
        let addr = match address.resolve(&self.server_addrs).await {
            Ok(addr) => addr,
            Err(e) => {
                debug!("dns: nameserver {} unusable: {e}", address);
                return None;
            }
        };

        join_families(families, |want_a| exchange(*protocol, addr, domain, want_a)).await
    }

    fn cache_get_ttl(&self, domain: &str, families: Families) -> Option<(Arc<[IpAddr]>, u32)> {
        if self.disable_cache {
            return None;
        }
        let index = family_index(families);
        let mut cache = self.cache.lock();
        let row = cache.get_mut(domain)?;
        let now = Instant::now();
        let stale = match &row.slots[index] {
            None => false,
            Some(entry) if entry.valid_until > now => {
                // The stored TTL decays as the answer ages; a hit reports
                // the remaining seconds instead.
                let ttl = ((entry.valid_until - now).as_secs() as u32).max(1);
                let ips = Arc::clone(&entry.ips);
                return Some((ips, ttl));
            }
            Some(_) => true,
        };
        if stale {
            row.slots[index] = None;
        }
        if row.slots.iter().all(Option::is_none) {
            cache.remove(domain);
        }
        None
    }

    fn cache_put(&self, domain: &str, families: Families, ips: Arc<[IpAddr]>, ttl: u32) {
        if self.disable_cache || ttl == 0 {
            return;
        }
        let index = family_index(families);
        let mut cache = self.cache.lock();
        let entry = CacheEntry {
            ips,
            valid_until: Instant::now() + Duration::from_secs(ttl as u64),
        };
        if let Some(row) = cache.get_mut(domain) {
            row.slots[index] = Some(entry);
            return;
        }
        if cache.len() >= CACHE_ENTRY_LIMIT {
            cache.extract_if(|_, _| true).next();
        }
        let mut row = CacheRow::default();
        row.slots[index] = Some(entry);
        cache.insert(domain.to_owned(), row);
    }

    /// Remove expired entries, then evaluate a map rebuild against the peak
    /// size recorded at this pass. A rebuild is only weighed when something
    /// actually expired; the same gate keeps a quiet cache untouched.
    fn sweep_cache(&self, now: Instant) {
        let mut cache = self.cache.lock();
        if cache.is_empty() {
            return;
        }
        let len_before = cache.len();
        let peak = self.cache_peak.load(Ordering::Relaxed).max(len_before);
        self.cache_peak.store(peak, Ordering::Relaxed);

        cache.retain(|_, row| {
            for slot in row.slots.iter_mut() {
                if slot.as_ref().is_some_and(|entry| entry.valid_until <= now) {
                    *slot = None;
                }
            }
            row.slots.iter().any(|slot| slot.is_some())
        });
        let len_after = cache.len();
        if len_after == len_before {
            return;
        }
        match cache_rebuild_after_sweep(peak, len_after) {
            CacheRebuild::None => {}
            CacheRebuild::Empty => {
                // A large peak drained to zero: release the old buckets.
                *cache = HashMap::new();
                self.cache_peak.store(0, Ordering::Relaxed);
            }
            CacheRebuild::Sized => {
                // Rebuild by draining into a right-sized map under
                // one lock hold: the result stays bounded by the surviving entries.
                let mut rebuilt = HashMap::with_capacity(len_after + len_after / 10);
                rebuilt.extend(cache.drain());
                *cache = rebuilt;
                self.cache_peak.store(len_after, Ordering::Relaxed);
            }
        }
    }

    /// Spawn the periodic cache-cleanup task, at most once per resolver
    /// (the xudp expire-sweeper pattern). Skipped when caching is disabled
    /// or no nameserver could ever fill the cache. The task holds the
    /// resolver only weakly and exits once the last owner drops it — every
    /// server restart compiles a fresh resolver, and a strong handle here
    /// would leak one looping task per restart.
    pub(crate) fn spawn_sweeper(self: &Arc<Self>) {
        if self.disable_cache || self.servers.is_empty() {
            return;
        }
        if self.sweeper_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let resolver = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(CACHE_CLEANUP_INTERVAL).await;
                let Some(resolver) = resolver.upgrade() else {
                    return;
                };
                resolver.sweep_cache(Instant::now());
            }
        });
    }
}

/// Poll both wanted families concurrently and merge the answers; the TTL
/// is the minimum over the returned records. `None` means an exchange
/// failed without a usable address from the other family.
async fn join_families<F, Fut>(families: Families, exchange: F) -> Option<(Vec<IpAddr>, u32)>
where
    F: Fn(bool) -> Fut,
    Fut: Future<Output = Option<wire::Response>>,
{
    let (a, aaaa) = tokio::join!(
        async {
            if families.v4 {
                exchange(true).await
            } else {
                None
            }
        },
        async {
            if families.v6 {
                exchange(false).await
            } else {
                None
            }
        },
    );
    let failed = (families.v4 && a.is_none()) || (families.v6 && aaaa.is_none());
    let mut ips = Vec::new();
    let mut ttl = u32::MAX;
    for response in [a, aaaa].into_iter().flatten() {
        ips.extend(response.ips);
        ttl = ttl.min(response.ttl);
    }
    (!ips.is_empty() || !failed).then_some((ips, ttl))
}

/// Compile one `dns.servers` entry.
fn compile_nameserver(
    config: &NameServerConfig,
    geo: &mut GeoAssets,
    doh_roots: &TrustStore,
) -> ProxyResult<NameServer> {
    let (object, address) = match config {
        NameServerConfig::Address(address) => (None, address.as_str()),
        NameServerConfig::Object(object) => (Some(object), object.address.as_str()),
    };
    let target = parse_nameserver_address(address, object.and_then(|o| o.port))?;

    let mut domains = Vec::new();
    for pattern in object.map(|o| o.domains.as_slice()).unwrap_or(&[]) {
        domains.push(compile_domain_matcher(
            pattern,
            geo,
            "dns server domains",
            false,
        )?);
    }

    let skip_fallback = object.is_some_and(|o| o.skip_fallback);
    Ok(match target {
        NameserverTarget::Fakedns => NameServer::Fakedns {
            domains,
            skip_fallback,
        },
        NameserverTarget::Network(protocol, server_address) => NameServer::Network {
            address: server_address,
            protocol,
            domains,
            skip_fallback,
        },
        NameserverTarget::Doh(endpoint) => NameServer::Doh {
            endpoint,
            roots: doh_roots.clone(),
            domains,
            skip_fallback,
            connection: Mutex::new(None),
            connect_flight: tokio::sync::Mutex::const_new(()),
        },
    })
}

/// Where a parsed nameserver address points.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NameserverTarget {
    /// A UDP/TCP endpoint.
    Network(Protocol, ServerAddress),
    /// A DoH endpoint (an `https://` / `h2c://` URL).
    Doh(DohEndpoint),
    /// The FakeDNS engine (the `"fakedns"` nameserver spelling); any port
    /// is ignored.
    Fakedns,
}

/// A parsed DoH endpoint URL. The scheme decides
/// TLS (`https` yes, `h2c` no); the `+local` suffix is accepted but has no
/// effect — rs has no dispatcher-routed DNS, every upstream dials directly
/// (registered divergence).
#[derive(Clone, Debug, PartialEq, Eq)]
struct DohEndpoint {
    /// The host as configured: SNI and the certificate-verification name.
    host: String,
    /// The h2 `:authority`: the configured `host[:port]` verbatim (the
    /// port shows up exactly when the URL carried one).
    authority: String,
    /// The dial target with the resolved port (443 default).
    address: ServerAddress,
    /// The h2 `:path_and_query` (`/` when the URL carried no path).
    path: String,
    /// Whether the connection is TLS (`https`) or cleartext h2 (`h2c`).
    tls: bool,
}

/// Whether a nameserver address denotes the FakeDNS engine (the host
/// equals "fakedns", case-insensitively, after scheme
/// stripping; the port is ignored). Shared with the compile path's
/// auto-completion scan.
pub(crate) fn is_fakedns_address(address: &str) -> bool {
    nameserver_host(address).eq_ignore_ascii_case("fakedns")
}

/// The host part of a nameserver address: strips a `udp://` / `tcp://`
/// scheme and any `:port`. Loose by design — it only feeds the fakedns
/// detection; the strict parsing happens in [`parse_nameserver_address`].
fn nameserver_host(address: &str) -> &str {
    let rest = address
        .strip_prefix("udp://")
        .or_else(|| address.strip_prefix("tcp://"))
        .unwrap_or(address);
    if let Some(inner) = rest.strip_prefix('[')
        && let Some(close) = inner.find(']')
    {
        return &inner[..close];
    }
    match rest.rsplit_once(':') {
        Some((host, _)) if !host.is_empty() && !host.contains(':') => host,
        _ => rest,
    }
}

/// Parse a nameserver address: `udp://host[:port]`, `tcp://host[:port]`, a
/// bare `host[:port]` (UDP), a DoH URL `https://host[:port][/path]` or
/// `h2c://host[:port][/path]` (the `+local` suffix is accepted and
/// ignored), or the FakeDNS spelling `"fakedns"` (any transport prefix and
/// port are accepted and ignored). The
/// UDP/TCP port defaults to 53 (or the object's `port`), the DoH port to
/// 443. `localhost` and unknown schemes are rejected loudly.
fn parse_nameserver_address(
    address: &str,
    fallback_port: Option<u16>,
) -> ProxyResult<NameserverTarget> {
    if is_fakedns_address(address) {
        return Ok(NameserverTarget::Fakedns);
    }

    let target = match address.split_once("://") {
        Some(("udp", rest)) | Some(("tcp", rest)) => {
            let protocol = if address.starts_with("tcp://") {
                Protocol::Tcp
            } else {
                Protocol::Udp
            };
            let (host, port) = parse_host_and_port(rest, address, fallback_port.unwrap_or(53))?;
            NameserverTarget::Network(protocol, compile_server_address(&host, port, address)?)
        }
        Some((scheme, rest)) if scheme == "https" || scheme == "https+local" => {
            parse_doh_endpoint(rest, address, fallback_port, true)?
        }
        Some((scheme, rest)) if scheme == "h2c" || scheme == "h2c+local" => {
            parse_doh_endpoint(rest, address, fallback_port, false)?
        }
        Some((_scheme, _)) => {
            return Err(ProxyError::Config(format!(
                "dns servers: unsupported scheme in {address:?} (only udp://, tcp://, \
                 https:// and h2c:// are implemented)"
            )));
        }
        None => {
            let (host, port) = parse_host_and_port(address, address, fallback_port.unwrap_or(53))?;
            NameserverTarget::Network(Protocol::Udp, compile_server_address(&host, port, address)?)
        }
    };
    Ok(target)
}

/// Parse `host[:port]`; IPv6 literals must be bracketed. Returns the
/// unbracketed host and the resolved port.
fn parse_host_and_port(
    hostport: &str,
    address: &str,
    default_port: u16,
) -> ProxyResult<(String, u16)> {
    if let Some(inner) = hostport.strip_prefix('[') {
        let Some(close) = inner.find(']') else {
            return Err(ProxyError::Config(format!(
                "dns servers: unclosed IPv6 literal in {address:?}"
            )));
        };
        let host = &inner[..close];
        let after = &inner[close + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| {
                ProxyError::Config(format!("dns servers: invalid port in {address:?}"))
            })?,
            None if after.is_empty() => default_port,
            None => {
                return Err(ProxyError::Config(format!(
                    "dns servers: invalid text after the IPv6 literal in {address:?}"
                )));
            }
        };
        return Ok((host.to_string(), port));
    }
    match hostport.rsplit_once(':') {
        Some((host, port_text)) if !host.contains(':') => {
            let port = port_text.parse::<u16>().map_err(|_| {
                ProxyError::Config(format!("dns servers: invalid port in {address:?}"))
            })?;
            Ok((host.to_string(), port))
        }
        // Bare host, or a bare (unbracketed) IPv6 literal.
        _ if hostport.contains(':') => Err(ProxyError::Config(format!(
            "dns servers: bare IPv6 literal must be bracketed in {address:?}"
        ))),
        _ => Ok((hostport.to_string(), default_port)),
    }
}

/// The socket address behind a `host[:port]` pair: an IP literal is fixed
/// at parse time, a name is system-resolved on first use. `localhost` is
/// rejected like every unsupported nameserver spelling.
fn compile_server_address(host: &str, port: u16, address: &str) -> ProxyResult<ServerAddress> {
    if host.is_empty() {
        return Err(ProxyError::Config(format!(
            "dns servers: address {address:?} has no host"
        )));
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Err(ProxyError::Config(format!(
            "dns servers: localhost nameservers are not supported ({address:?})"
        )));
    }
    Ok(match host.parse::<IpAddr>() {
        Ok(ip) => ServerAddress::Literal(SocketAddr::new(ip, port)),
        Err(_) => ServerAddress::Domain {
            host: host.to_string(),
            port,
        },
    })
}

/// Parse a DoH URL body `host[:port][/path]`. The path stays as
/// configured (a bare `?query` gets the h2-required `/` prepended);
/// userinfo and fragments are rejected instead of silently dropped.
fn parse_doh_endpoint(
    rest: &str,
    address: &str,
    fallback_port: Option<u16>,
    tls: bool,
) -> ProxyResult<NameserverTarget> {
    if rest.is_empty() {
        return Err(ProxyError::Config(format!(
            "dns servers: address {address:?} has no host"
        )));
    }
    if rest.contains('@') {
        return Err(ProxyError::Config(format!(
            "dns servers: userinfo is not supported in {address:?}"
        )));
    }
    if rest.contains('#') {
        return Err(ProxyError::Config(format!(
            "dns servers: fragments are not supported in {address:?}"
        )));
    }
    let (hostport, path) = match rest.find(['/', '?']) {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    let (host, port) = parse_host_and_port(hostport, address, fallback_port.unwrap_or(443))?;
    let server_address = compile_server_address(&host, port, address)?;

    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    Ok(NameserverTarget::Doh(DohEndpoint {
        host,
        // The authority keeps the configured form; h2 sends it verbatim.
        authority: hostport.to_string(),
        address: server_address,
        path,
        tls,
    }))
}

/// One upstream exchange: send the query, await the answer within the
/// per-query budget. `None` for RCODE != 0, malformed replies and errors —
/// the serial query moves on to the next server either way.
/// The shared exchange scaffold (build query → bounded transport → parse),
/// expanded inline at each transport so the transport future can borrow the
/// caller's pooled handles without lifetime machinery. `$transport` takes
/// the query bytes; `$failed` is the transport-failure log payload;
/// `$malformed` maps the wire error to its log payload. `return None` on
/// failure returns from the enclosing exchange function, mirroring the
/// original inline bodies.
macro_rules! exchange_scaffold {
    ($domain:expr, $want_a:expr, $transport:expr, $failed:expr, $malformed:expr) => {{
        let (message, id) = match wire::build_query($domain, $want_a) {
            Ok(query) => query,
            Err(e) => {
                debug!("dns: cannot build query for {:?}: {e}", $domain);
                return None;
            }
        };

        let raw = match tokio::time::timeout(DNS_QUERY_TIMEOUT, $transport(&message)).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) | Err(_) => {
                debug!("{}", $failed);
                return None;
            }
        };
        match wire::parse_response(&raw, id, $want_a) {
            Ok(response) => response,
            Err(e) => {
                debug!("{}", $malformed(&e));
                None
            }
        }
    }};
}

/// One upstream exchange: send the query, await the answer within the
/// per-query budget. `None` for RCODE != 0, malformed replies and errors —
/// the serial query moves on to the next server either way.
async fn exchange(
    protocol: Protocol,
    addr: SocketAddr,
    domain: &str,
    want_a: bool,
) -> Option<wire::Response> {
    exchange_scaffold!(
        domain,
        want_a,
        |message| exchange_bytes(protocol, addr, message),
        format_args!("dns: {protocol:?} exchange with {addr} failed or timed out"),
        |e| format!("dns: malformed reply from {addr}: {e}")
    )
}

/// The transport half of one exchange: send the framed query, await the
/// raw reply. The caller's timeout bounds connect + I/O together.
async fn exchange_bytes(protocol: Protocol, addr: SocketAddr, message: &[u8]) -> Option<Vec<u8>> {
    match protocol {
        Protocol::Udp => {
            // Bind a matching-family ephemeral socket per query: one
            // datagram out, one datagram back.
            let local = if addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = tokio::net::UdpSocket::bind(local).await.ok()?;
            socket.connect(addr).await.ok()?;
            socket.send(message).await.ok()?;
            let mut buffer = vec![0u8; 4096];
            let read = socket.recv(&mut buffer).await.ok()?;
            Some(buffer[..read].to_vec())
        }
        Protocol::Tcp => {
            let mut stream = tokio::net::TcpStream::connect(addr).await.ok()?;
            let mut framed = Vec::with_capacity(message.len() + 2);
            framed.extend_from_slice(&(message.len() as u16).to_be_bytes());
            framed.extend_from_slice(message);
            stream.write_all(&framed).await.ok()?;
            let mut length = [0u8; 2];
            stream.read_exact(&mut length).await.ok()?;
            let mut buffer = vec![0u8; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut buffer).await.ok()?;
            Some(buffer)
        }
    }
}

/// DoH masquerade headers: the Chrome-flavoured set (browser
/// profile, "chrome" + the "fetch" variant; the
/// `Accept`/`Content-Type` pair is set before and survives). The
/// User-Agent pins one value — a registered
/// divergence.
const DOH_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) \
AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36";
const DOH_SEC_CH_UA: &str =
    "\"Chromium\";v=\"149\", \"Google Chrome\";v=\"149\", \"Not?Brand\";v=\"24\"";

/// The wanted X-Padding length scales by this factor
/// before the base62 fill (the h2 header huffman correction).
const H2_PAD_CORRECTION: f64 = 1.249_370_277_078_085_7;

/// The largest DoH body rs accepts. RFC 8484 answers can exceed the UDP
/// buffer, so the cap is generous; anything bigger is rejected.
const DOH_MAX_BODY: usize = 64 * 1024;

/// One DoH exchange: the RFC 8484 POST (`application/dns-message`) over
/// the pooled HTTP/2 connection. `None` on any transport, HTTP or
/// malformed-reply failure — the serial query moves on. The pooled handle
/// is dropped only when the failure is connection-level (see
/// `doh_exchange`); a per-exchange timeout or per-stream failure keeps it,
/// so the concurrent family half and other queries keep riding the
/// connection — evicting here would kill the connection they are still
/// using.
async fn exchange_doh(
    endpoint: &DohEndpoint,
    connection: &DohSlot,
    connect_flight: &tokio::sync::Mutex<()>,
    roots: &TrustStore,
    addr: SocketAddr,
    domain: &str,
    want_a: bool,
) -> Option<wire::Response> {
    exchange_scaffold!(
        domain,
        want_a,
        |message| doh_exchange(endpoint, connection, connect_flight, roots, addr, message),
        format_args!(
            "dns: doh exchange with {} failed or timed out",
            endpoint.authority
        ),
        |e| format!("dns: malformed doh reply from {}: {e}", endpoint.authority)
    )
}

/// The transport half of one DoH exchange: pooled handle or a fresh
/// single-flight connection, one POST, the full response body. The slot
/// evicts the pooled handle only on connection-level failures
/// (`ready()`/`send_request` — the h2 driver is unusable — and response
/// errors that are not a per-stream reset); per-exchange timeouts,
/// body-send errors, stream resets and HTTP-level statuses keep it. The
/// caller's timeout bounds dial, TLS and HTTP together.
async fn doh_exchange(
    endpoint: &DohEndpoint,
    connection: &DohSlot,
    connect_flight: &tokio::sync::Mutex<()>,
    roots: &TrustStore,
    addr: SocketAddr,
    message: &[u8],
) -> Option<Vec<u8>> {
    let request = match doh_request(endpoint, message) {
        Ok(request) => request,
        Err(e) => {
            debug!(
                "dns: cannot build the doh request for {}: {e}",
                endpoint.authority
            );
            return None;
        }
    };

    // Pooled handle or a fresh dial under the flight lock: concurrent
    // callers (the other family half, another query) wait out the dial
    // and reuse the winner's connection instead of opening their own.
    let current = doh_ensure_connection(endpoint, roots, addr, connection, connect_flight).await?;
    let evict_current = || {
        connection
            .lock()
            .take_if(|slot| Arc::ptr_eq(slot, &current));
    };

    // `ready()` proves the connection still answers before the request
    // goes out; a dead slot recovers through this probe.
    let mut handle = match current.as_ref().clone().ready().await {
        Ok(handle) => handle,
        Err(e) => {
            debug!(
                "dns: doh connection to {} unusable: {e}",
                endpoint.authority
            );
            // Connection-level: the h2 driver is gone.
            evict_current();
            return None;
        }
    };
    let (response, mut stream) = match handle.send_request(request.map(|_| ()), false) {
        Ok(pair) => pair,
        Err(e) => {
            debug!("dns: doh request to {} rejected: {e}", endpoint.authority);
            // Connection-level: h2 only rejects when the connection
            // cannot carry the request.
            evict_current();
            return None;
        }
    };
    if let Err(e) = stream.send_data(Bytes::copy_from_slice(message), true) {
        debug!("dns: doh body to {} failed: {e}", endpoint.authority);
        // Per-stream (the server may have reset just this request while
        // the connection stays healthy); the next exchange's `ready()`
        // probe recovers a truly dead connection.
        return None;
    }
    let response = match response.await {
        Ok(response) => response,
        Err(e) => {
            debug!("dns: doh response from {} failed: {e}", endpoint.authority);
            if e.is_reset() {
                // The server reset this stream; the connection may serve
                // other exchanges and stays pooled.
                return None;
            }
            // Not a stream reset: the connection itself failed (I/O,
            // GOAWAY, protocol error).
            evict_current();
            return None;
        }
    };
    if response.status() != http::StatusCode::OK {
        debug!(
            "dns: doh server {} returned status {}",
            endpoint.authority,
            response.status()
        );
        // Application-level answer over a working connection: evicting
        // here would force a needless reconnect per non-200.
        return None;
    }
    read_doh_body(response.into_body(), endpoint).await
}

/// Establish or reuse the pooled DoH connection under the connect flight
/// lock: the lock holder re-checks the slot, dials when it is still
/// empty (bounded by the per-query budget) and pools the fresh handle;
/// concurrent callers wait out the dial and clone the winner's handle. A
/// failed dial leaves the slot empty and the caller returns `None` (each
/// remaining exchange retries on its own).
async fn doh_ensure_connection(
    endpoint: &DohEndpoint,
    roots: &TrustStore,
    addr: SocketAddr,
    connection: &DohSlot,
    connect_flight: &tokio::sync::Mutex<()>,
) -> Option<Arc<SendRequest<Bytes>>> {
    let _flight = connect_flight.lock().await;
    let mut pooled = connection.lock().clone();
    if pooled.is_none() {
        let fresh = tokio::time::timeout(DNS_QUERY_TIMEOUT, doh_connect(endpoint, addr, roots))
            .await
            .ok()
            .flatten()?;
        let fresh = Arc::new(fresh);
        *connection.lock() = Some(Arc::clone(&fresh));
        pooled = Some(fresh);
    }
    pooled
}

type DohSlot = Mutex<Option<Arc<SendRequest<Bytes>>>>;

/// Shake out an HTTP/2 client connection over an established stream: the
/// driver task lives as long as any handle does.
async fn h2_handshake<S>(io: S) -> Option<SendRequest<Bytes>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (send_request, connection) = h2::client::Builder::new().handshake(io).await.ok()?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            debug!("dns: doh h2 connection driver ended: {e}");
        }
    });
    Some(send_request)
}

/// Dial the DoH endpoint and shake out an HTTP/2 client connection: TLS
/// (`https`) goes through the standard TLS client — the DoH trust anchors,
/// the configured host as SNI and verification name, ALPN `h2` — while
/// `h2c` speaks cleartext h2 with prior knowledge. The driver task lives
/// as long as any handle does.
async fn doh_connect(
    endpoint: &DohEndpoint,
    addr: SocketAddr,
    roots: &TrustStore,
) -> Option<SendRequest<Bytes>> {
    let tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
    if endpoint.tls {
        let config = TlsClientConfig::new(endpoint.host.clone())
            .with_trust_store(roots.clone())
            .with_alpn_protocols(["h2"]);
        let tls = TlsClient::new(tcp, config).connect().await.ok()?;
        return h2_handshake(tls).await;
    }
    h2_handshake(tcp).await
}

/// The RFC 8484 POST: `application/dns-message` body with the
/// masquerade header set and a random `X-Padding`. The pseudo-scheme stays
/// `https` even for `h2c` — the request URI is always built with the
/// `https` scheme.
fn doh_request(endpoint: &DohEndpoint, message: &[u8]) -> ProxyResult<http::Request<Bytes>> {
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(endpoint.authority.as_str())
        .path_and_query(endpoint.path.as_str())
        .build()
        .map_err(|e| ProxyError::Connection(format!("doh uri: {e}")))?;
    let padding = h2_base62_pad(rand::thread_rng().gen_range(100..1000));
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header("accept", "application/dns-message")
        .header("content-type", "application/dns-message")
        .header("user-agent", DOH_USER_AGENT)
        .header("sec-ch-ua", DOH_SEC_CH_UA)
        .header("sec-ch-ua-mobile", "?0")
        .header("sec-ch-ua-platform", "\"Windows\"")
        .header("dnt", "1")
        .header("accept-language", "en-US,en;q=0.9")
        .header("sec-fetch-mode", "cors")
        .header("sec-fetch-dest", "empty")
        .header("sec-fetch-site", "same-origin")
        .header("priority", "u=1, i")
        .header("cache-control", "no-cache")
        .header("pragma", "no-cache")
        .header("x-padding", padding)
        .body(Bytes::copy_from_slice(message))
        .map_err(|e| ProxyError::Connection(format!("doh request: {e}")))?;
    Ok(request)
}

/// Read one DoH response body to the end, capped at [`DOH_MAX_BODY`].
async fn read_doh_body(mut body: h2::RecvStream, endpoint: &DohEndpoint) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(e) => {
                debug!("dns: doh body from {} failed: {e}", endpoint.authority);
                return None;
            }
        };
        if out.len() + chunk.len() > DOH_MAX_BODY {
            debug!("dns: doh body from {} exceeds the cap", endpoint.authority);
            return None;
        }
        out.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    Some(out)
}

/// The wanted length scales by the h2 huffman
/// correction factor, then the string fills with random base62 digits.
fn h2_base62_pad(expected_len: usize) -> String {
    const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let actual_len = (expected_len as f64 * H2_PAD_CORRECTION) as usize;
    let mut rng = rand::thread_rng();
    (0..actual_len)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

#[cfg(test)]
mod tests;
