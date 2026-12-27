//! FakeDNS engine.
//!
//! One engine owns one or more pools; each pool couples a CIDR with an LRU
//! that maps domains to addresses allocated inside it. The DNS module hands
//! out fake addresses for queries answered by a `"fakedns"` nameserver, and
//! the sniffing gate / UDP relay reverse-look a pool destination back to its
//! domain, so routing and dialing see the domain a client resolved.
//!
//! Allocation: the base offset is the
//! current time in milliseconds modulo the host-bit space (taken only below
//! 64 host bits), then a linear probe walks forward past addresses that are
//! already mapped, wrapping to the network address at the pool's end.
//! Pool membership is pure CIDR membership and independent of the LRU; the
//! reverse lookup promotes LRU recency while the allocation probe peeks
//! without promoting.
//!

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::FakeDnsConfig;
use crate::error::{ProxyError, ProxyResult};

/// Default fake IPv4 pool.
pub(crate) const FAKE_IPV4_POOL: &str = "198.18.0.0/15";

/// Default fake IPv6 pool.
pub(crate) const FAKE_IPV6_POOL: &str = "2001:2::/48";

/// LRU size of each auto-completed pool when both families are served.
pub(crate) const FAKE_POOL_DEFAULT_BOTH: usize = 32768;

/// LRU size of an auto-completed single-family pool.
pub(crate) const FAKE_POOL_DEFAULT_SINGLE: usize = 65535;

/// Tombstone slab index for the LRU double-linked list.
const NIL: usize = usize::MAX;

/// The compiled FakeDNS engine: pools queried in configuration order.
#[derive(Debug, Default)]
pub(crate) struct FakeDnsEngine {
    pools: Vec<FakeDnsPool>,
}

impl FakeDnsEngine {
    /// Compile an explicit top-level `fakeDns` configuration.
    pub(crate) fn from_config(config: &FakeDnsConfig) -> ProxyResult<Self> {
        let pools = match config {
            FakeDnsConfig::Single(single) => vec![(single.ip_pool.as_str(), single.pool_size)],
            FakeDnsConfig::Multi(multi) => multi
                .iter()
                .map(|pool| (pool.ip_pool.as_str(), pool.pool_size))
                .collect(),
        };
        Self::build(pools)
    }

    /// Compile the default pool pair (`/15` + `/48` at 32768 for `UseIP`,
    /// the matching single pool at 65535 otherwise).
    pub(crate) fn from_pools<'a>(
        pools: impl IntoIterator<Item = (&'a str, i64)>,
    ) -> ProxyResult<Self> {
        Self::build(pools)
    }

    fn build<'a>(pools: impl IntoIterator<Item = (&'a str, i64)>) -> ProxyResult<Self> {
        let mut compiled = Vec::new();
        for (cidr, size) in pools {
            if size <= 0 {
                return Err(ProxyError::Config(format!(
                    "fakeDns: pool {cidr:?}: poolSize must be positive (core: \
                     \"invalid fakeDNS setting\")"
                )));
            }
            let (network, prefix, bits) = parse_cidr(cidr)?;
            // Host bits the LRU indexes into; an LRU that could fill the
            // whole pool would starve the allocation probe.
            let host_bits = (bits - prefix) as f64;
            if (size as f64).log2() >= host_bits {
                return Err(ProxyError::Config(format!(
                    "fakeDns: pool {cidr:?}: LRU size is bigger than subnet size"
                )));
            }
            let capacity = usize::try_from(size).map_err(|_| {
                ProxyError::Config(format!(
                    "fakeDns: pool {cidr:?}: poolSize exceeds the platform index range"
                ))
            })?;
            compiled.push(FakeDnsPool::new(network, prefix, bits, capacity));
        }
        Ok(Self { pools: compiled })
    }

    /// Whether `ip` falls into any pool's CIDR: pure prefix membership,
    /// independent of the LRU.
    pub(crate) fn is_ip_in_pool(&self, ip: IpAddr) -> bool {
        self.pools.iter().any(|pool| pool.contains(ip))
    }

    /// The fake addresses for `domain`, one per pool whose family was
    /// requested; a pool whose family does not match contributes nothing.
    pub(crate) fn get_fake_ip_for_domain(&self, domain: &str, v4: bool, v6: bool) -> Vec<IpAddr> {
        let mut ips = Vec::with_capacity(self.pools.len());
        for pool in &self.pools {
            if pool.serves(v4, v6) {
                ips.push(pool.allocate(domain, Self::now_offset(pool)));
            }
        }
        ips
    }

    /// Reverse-look a pool address back to its domain, promoting LRU recency
    /// on success.
    pub(crate) fn get_domain_from_fake_dns(&self, ip: IpAddr) -> Option<String> {
        self.pools.iter().find_map(|pool| pool.reverse_lookup(ip))
    }

    /// The allocation base offset for `pool`: milliseconds since the epoch,
    /// reduced modulo the host-bit space below 64 host bits.
    fn now_offset(pool: &FakeDnsPool) -> u128 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let host_bits = (pool.bits - pool.prefix) as u32;
        if host_bits < 64 {
            now % (1u128 << host_bits)
        } else {
            now
        }
    }
}

/// One pool: a CIDR plus the domain→address LRU served from it.
struct FakeDnsPool {
    /// Network address of the CIDR as an integer.
    network: u128,
    /// Prefix length in bits.
    prefix: u8,
    /// Address width in bits (32 for IPv4, 128 for IPv6); the family tag.
    bits: u8,
    lru: Mutex<Lru>,
}

impl std::fmt::Debug for FakeDnsPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}/{}/lru-{}",
            self.display_network(),
            self.prefix,
            self.lru.lock().expect("fakedns pool").capacity
        )
    }
}

impl FakeDnsPool {
    fn new(network: u128, prefix: u8, bits: u8, capacity: usize) -> Self {
        Self {
            network,
            prefix,
            bits,
            lru: Mutex::new(Lru::new(capacity)),
        }
    }

    /// Whether this pool serves the requested families: a v4 pool answers
    /// IPv4 requests only, a v6 pool IPv6 only.
    fn serves(&self, v4: bool, v6: bool) -> bool {
        (self.bits == 32 && v4) || (self.bits == 128 && v6)
    }

    /// CIDR membership: the family must match and the address must share
    /// the prefix.
    fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) if self.bits == 32 => self.contains_value(u32::from(ip) as u128),
            IpAddr::V6(ip) if self.bits == 128 => {
                self.contains_value(u128::from_be_bytes(ip.octets()))
            }
            _ => false,
        }
    }

    fn contains_value(&self, value: u128) -> bool {
        (value ^ self.network) >> (self.bits - self.prefix) == 0
    }

    /// Allocate (or return the existing) fake address for `domain`, probing
    /// from `offset`.
    fn allocate(&self, domain: &str, offset: u128) -> IpAddr {
        let mut lru = self.lru.lock().expect("fakedns pool");
        if let Some(ip) = lru.get(domain) {
            return ip;
        }
        let mut current = self.network + offset;
        loop {
            let ip = self.to_ip(current);
            // The probe must not refresh LRU recency, or steadily-probed
            // addresses would never be evicted.
            if !lru.by_ip.contains_key(&ip) {
                break;
            }
            current += 1;
            // Wrapped past the broadcast address: start over at the network
            // address.
            if !self.contains_value(current) {
                current = self.network;
            }
        }
        let ip = self.to_ip(current);
        lru.insert_new(domain.to_string(), ip);
        ip
    }

    /// Reverse lookup with recency promotion; `None` outside the CIDR or
    /// for an unmapped address.
    fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        if !self.contains(ip) {
            return None;
        }
        self.lru
            .lock()
            .expect("fakedns pool")
            .get_key_from_value(&ip)
    }

    fn to_ip(&self, value: u128) -> IpAddr {
        if self.bits == 32 {
            IpAddr::V4(Ipv4Addr::from(value as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(value.to_be_bytes()))
        }
    }

    fn display_network(&self) -> String {
        if self.bits == 32 {
            Ipv4Addr::from(self.network as u32).to_string()
        } else {
            Ipv6Addr::from(self.network.to_be_bytes()).to_string()
        }
    }
}

/// Parse a pool CIDR into `(network, prefix, bits)`.
fn parse_cidr(cidr: &str) -> ProxyResult<(u128, u8, u8)> {
    let Some((address, prefix_text)) = cidr.rsplit_once('/') else {
        return Err(ProxyError::Config(format!(
            "fakeDns: pool {cidr:?} is not a CIDR (expected \"ip/prefix\")"
        )));
    };
    let prefix = prefix_text
        .parse::<u8>()
        .map_err(|_| ProxyError::Config(format!("fakeDns: pool {cidr:?} has an invalid prefix")))?;
    let ip: IpAddr = address.parse().map_err(|_| {
        ProxyError::Config(format!("fakeDns: pool {cidr:?} has an invalid address"))
    })?;
    match ip {
        IpAddr::V4(ip) if prefix <= 32 => {
            let mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
            Ok(((u32::from(ip) & mask) as u128, prefix, 32))
        }
        IpAddr::V6(ip) if prefix <= 128 => {
            let mask = u128::MAX.checked_shl(128 - prefix as u32).unwrap_or(0);
            Ok((u128::from_be_bytes(ip.octets()) & mask, prefix, 128))
        }
        _ => Err(ProxyError::Config(format!(
            "fakeDns: pool {cidr:?} has an out-of-range prefix"
        ))),
    }
}

/// Slab-backed LRU over domain→address pairs with a reverse index.
/// Recency order: `head` is most recent, `tail` least; eviction removes
/// `tail` from both indexes.
struct Lru {
    capacity: usize,
    nodes: Vec<Node>,
    by_domain: HashMap<String, usize>,
    by_ip: HashMap<IpAddr, usize>,
    head: usize,
    tail: usize,
}

struct Node {
    domain: String,
    ip: IpAddr,
    prev: usize,
    next: usize,
}

impl Lru {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            head: NIL,
            tail: NIL,
            nodes: Vec::new(),
            by_domain: HashMap::new(),
            by_ip: HashMap::new(),
        }
    }

    /// Lookup by domain with recency promotion.
    fn get(&mut self, domain: &str) -> Option<IpAddr> {
        let slot = *self.by_domain.get(domain)?;
        self.promote(slot);
        Some(self.nodes[slot].ip)
    }

    /// Reverse lookup with recency promotion.
    fn get_key_from_value(&mut self, ip: &IpAddr) -> Option<String> {
        let slot = *self.by_ip.get(ip)?;
        self.promote(slot);
        Some(self.nodes[slot].domain.clone())
    }

    fn insert_new(&mut self, domain: String, ip: IpAddr) {
        let node = Node {
            domain: domain.clone(),
            ip,
            prev: NIL,
            next: NIL,
        };
        let slot = if self.nodes.len() == self.capacity {
            let slot = self.tail;
            self.detach(slot);
            let old = std::mem::replace(&mut self.nodes[slot], node);
            self.by_domain.remove(&old.domain);
            self.by_ip.remove(&old.ip);
            slot
        } else {
            self.nodes.push(node);
            self.nodes.len() - 1
        };
        self.push_front(slot);
        self.by_domain.insert(domain, slot);
        self.by_ip.insert(ip, slot);
    }

    fn promote(&mut self, slot: usize) {
        if self.head == slot {
            return;
        }
        self.detach(slot);
        self.push_front(slot);
    }

    fn push_front(&mut self, slot: usize) {
        self.nodes[slot].prev = NIL;
        self.nodes[slot].next = self.head;
        if self.head != NIL {
            self.nodes[self.head].prev = slot;
        }
        self.head = slot;
        if self.tail == NIL {
            self.tail = slot;
        }
    }

    fn detach(&mut self, slot: usize) {
        let (prev, next) = (self.nodes[slot].prev, self.nodes[slot].next);
        if prev != NIL {
            self.nodes[prev].next = next;
        } else {
            self.head = next;
        }
        if next != NIL {
            self.nodes[next].prev = prev;
        } else {
            self.tail = prev;
        }
        self.nodes[slot].prev = NIL;
        self.nodes[slot].next = NIL;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn engine<'a>(pools: impl IntoIterator<Item = (&'a str, i64)>) -> FakeDnsEngine {
        FakeDnsEngine::from_pools(pools).expect("valid pools")
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("valid ip")
    }

    #[test]
    fn allocation_starts_at_the_network_address_offset() {
        let pool = FakeDnsEngine::build([("198.18.0.0/15", 100)]).unwrap();
        let pool = &pool.pools[0];
        // Offset 0 maps the network address itself.
        let allocated = pool.allocate("a.example", 0);
        assert_eq!(allocated, ip("198.18.0.0"));
        // The same domain re-allocates its address (LRU hit ignores the
        // offset).
        let again = pool.allocate("a.example", 7);
        assert_eq!(again, ip("198.18.0.0"));
        // A different domain takes the address at its own offset.
        let b = pool.allocate("b.example", 1);
        assert_eq!(b, ip("198.18.0.1"));
    }

    #[test]
    fn probe_skips_mapped_addresses_and_wraps() {
        // Host space .0..3; the capacity bound (log2(size) < host bits)
        // allows 3 of the 4 addresses.
        let pool = FakeDnsEngine::build([("198.18.0.0/30", 3)]).unwrap();
        let pool = &pool.pools[0];
        let a = pool.allocate("a.example", 1);
        let b = pool.allocate("b.example", 1);
        let c = pool.allocate("c.example", 1);
        assert_eq!(a, ip("198.18.0.1"));
        assert_eq!(b, ip("198.18.0.2"));
        assert_eq!(c, ip("198.18.0.3"));
        // The probe walks past every mapped address, runs off the pool's end
        // and wraps to the network address.
        let d = pool.allocate("d.example", 1);
        assert_eq!(d, ip("198.18.0.0"));
    }

    #[test]
    fn probe_does_not_promote_probed_entries() {
        // Capacity 2: a, b, c fill the LRU (a evicted). If the allocation
        // probe promoted probed entries, b would gain a's recency and
        // c's insertion would evict b instead.
        let pool = FakeDnsEngine::build([("198.18.0.0/24", 2)]).unwrap();
        let pool = &pool.pools[0];
        let a = pool.allocate("a.example", 1);
        let b = pool.allocate("b.example", 2);
        let _c = pool.allocate("c.example", 1);
        assert_eq!(pool.reverse_lookup(a), None, "a was evicted");
        assert_eq!(pool.reverse_lookup(b), Some("b.example".into()));
    }

    #[test]
    fn reverse_lookup_promotes_recency() {
        let pool = FakeDnsEngine::build([("198.18.0.0/24", 3)]).unwrap();
        let pool = &pool.pools[0];
        let a = pool.allocate("a.example", 1);
        let b = pool.allocate("b.example", 2);
        let _c = pool.allocate("c.example", 3);
        // The promoting reverse lookup makes a the most recent entry, so the
        // next eviction takes b.
        assert_eq!(pool.reverse_lookup(a), Some("a.example".into()));
        let _d = pool.allocate("d.example", 4);
        assert_eq!(pool.reverse_lookup(a), Some("a.example".into()));
        assert_eq!(pool.reverse_lookup(b), None);
    }

    #[test]
    fn pool_membership_is_pure_cidr() {
        let engine = engine([("198.18.0.0/15", 8)]);
        assert!(engine.is_ip_in_pool(ip("198.18.0.0")));
        assert!(engine.is_ip_in_pool(ip("198.19.255.255")));
        assert!(engine.is_ip_in_pool(ip("198.18.123.45")));
        assert!(!engine.is_ip_in_pool(ip("198.17.255.255")));
        assert!(!engine.is_ip_in_pool(ip("198.20.0.0")));
        // Family mismatch is outside every pool.
        assert!(!engine.is_ip_in_pool(ip("2001:2::")));
    }

    #[test]
    fn family_filtering_matches_the_pool_side() {
        let engine = engine([(FAKE_IPV4_POOL, 8), (FAKE_IPV6_POOL, 8)]);
        let both = engine.get_fake_ip_for_domain("x.example", true, true);
        assert_eq!(both.len(), 2, "one address per pool");
        assert!(engine.is_ip_in_pool(both[0]));
        assert!(engine.is_ip_in_pool(both[1]));

        let v4 = engine.get_fake_ip_for_domain("x.example", true, false);
        assert_eq!(v4.len(), 1);
        let v6 = engine.get_fake_ip_for_domain("x.example", false, true);
        assert_eq!(v6.len(), 1);

        // A v4-only pool ignores IPv6 requests entirely.
        let single = FakeDnsEngine::build([(FAKE_IPV4_POOL, 8)]).unwrap();
        assert!(
            single
                .get_fake_ip_for_domain("x.example", false, true)
                .is_empty()
        );
    }

    #[test]
    fn full_pool_keeps_only_live_nodes_in_recency_order() {
        let engine = engine([("198.18.0.0/30", 2)]);
        let pool = &engine.pools[0];
        let a = pool.allocate("a.example", 0);
        let b = pool.allocate("b.example", 1);
        assert_eq!(pool.allocate("a.example", 3), a);
        let c = pool.allocate("c.example", 1);
        assert_eq!(c, ip("198.18.0.2"));
        assert_eq!(pool.reverse_lookup(b), None);
        assert_eq!(pool.reverse_lookup(a).as_deref(), Some("a.example"));
        let d = pool.allocate("d.example", 2);
        assert_eq!(d, ip("198.18.0.3"));
        assert_eq!(pool.reverse_lookup(c), None);

        let lru = pool.lru.lock().unwrap();
        assert_eq!(lru.nodes.len(), 2);
        assert_eq!(lru.by_domain.len(), 2);
        assert_eq!(lru.by_ip.len(), 2);
        for (slot, domain, addr) in [(lru.head, "d.example", d), (lru.tail, "a.example", a)] {
            assert_eq!(lru.by_domain[domain], slot);
            assert_eq!(lru.by_ip[&addr], slot);
            assert_eq!(lru.nodes[slot].domain, domain);
            assert_eq!(lru.nodes[slot].ip, addr);
        }
    }

    #[test]
    fn lru_eviction_removes_both_indexes() {
        let engine = engine([("198.18.0.0/24", 1)]);
        let a = engine.get_fake_ip_for_domain("a.example", true, false)[0];
        let b = engine.get_fake_ip_for_domain("b.example", true, false)[0];
        assert_eq!(engine.get_domain_from_fake_dns(a), None, "evicted");
        assert_eq!(engine.get_domain_from_fake_dns(b), Some("b.example".into()));
    }

    #[test]
    fn pool_capacity_must_fit_the_target_index_width() {
        for size in [i64::from(u32::MAX), i64::from(u32::MAX) + 1] {
            let built = FakeDnsEngine::build([("2001:db8::/48", size)]);
            match usize::try_from(size) {
                Ok(expected) => assert_eq!(
                    built.unwrap().pools[0].lru.lock().unwrap().capacity,
                    expected
                ),
                Err(_) => assert!(matches!(built, Err(ProxyError::Config(_)))),
            }
        }
    }

    #[test]
    fn build_rejects_bad_pool_configs() {
        // A zero or negative size is rejected.
        assert!(FakeDnsEngine::build([(FAKE_IPV4_POOL, 0)]).is_err());
        assert!(FakeDnsEngine::build([(FAKE_IPV4_POOL, -1)]).is_err());
        // LRU capacity must stay below the subnet size.
        let error =
            FakeDnsEngine::build([("198.18.0.0/24", 256)]).expect_err("full-subnet LRU rejected");
        assert!(
            error
                .to_string()
                .contains("LRU size is bigger than subnet size")
        );
        // Just under the bound passes (log2(255) < 8).
        assert!(FakeDnsEngine::build([("198.18.0.0/24", 255)]).is_ok());
        // Malformed CIDRs.
        assert!(FakeDnsEngine::build([("198.18.0.0", 8)]).is_err());
        assert!(FakeDnsEngine::build([("198.18.0.0/notaprefix", 8)]).is_err());
        assert!(FakeDnsEngine::build([("198.18.0.0/33", 8)]).is_err());
        assert!(FakeDnsEngine::build([("not-an-ip/24", 8)]).is_err());
    }

    #[test]
    fn multi_pool_reverse_lookup_finds_the_owning_pool() {
        let engine = engine([(FAKE_IPV4_POOL, 8), (FAKE_IPV6_POOL, 8)]);
        let v4 = engine.get_fake_ip_for_domain("v4.example", true, false)[0];
        let v6 = engine.get_fake_ip_for_domain("v6.example", false, true)[0];
        assert_eq!(
            engine.get_domain_from_fake_dns(v4),
            Some("v4.example".into())
        );
        assert_eq!(
            engine.get_domain_from_fake_dns(v6),
            Some("v6.example".into())
        );
    }

    #[test]
    fn ipv6_pool_allocates_inside_the_prefix() {
        let engine = engine([("2001:2::/48", 8)]);
        let allocated = engine.get_fake_ip_for_domain("x.example", false, true)[0];
        assert!(engine.is_ip_in_pool(allocated));
        assert_eq!(
            engine.get_domain_from_fake_dns(allocated),
            Some("x.example".into())
        );
    }

    #[test]
    fn pool_network_is_masked_to_its_prefix() {
        let (network, prefix, bits) = parse_cidr("198.18.0.5/24").expect("valid cidr");
        assert_eq!(network, u128::from(u32::from(Ipv4Addr::new(198, 18, 0, 0))));
        assert_eq!((prefix, bits), (24, 32));

        let (network, prefix, bits) = parse_cidr("2001:2::beef/48").expect("valid cidr");
        assert_eq!(
            network,
            u128::from(Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0))
        );
        assert_eq!((prefix, bits), (48, 128));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn parsed_ipv4_pool_network_is_aligned(host in any::<u32>(), prefix in 0u8..=32) {
            let text = format!("{}/{}", Ipv4Addr::from(host), prefix);
            let (network, parsed_prefix, bits) =
                parse_cidr(&text).expect("every in-range prefix parses");
            let mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
            prop_assert_eq!((parsed_prefix, bits), (prefix, 32));
            prop_assert_eq!(network, u128::from(host & mask));
        }

        #[test]
        fn parsed_ipv6_pool_network_is_aligned(host in any::<u128>(), prefix in 0u8..=128) {
            let text = format!("{}/{}", Ipv6Addr::from(host), prefix);
            let (network, parsed_prefix, bits) =
                parse_cidr(&text).expect("every in-range prefix parses");
            let mask = u128::MAX.checked_shl(128 - prefix as u32).unwrap_or(0);
            prop_assert_eq!((parsed_prefix, bits), (prefix, 128));
            prop_assert_eq!(network, host & mask);
        }

        #[test]
        fn unaligned_pool_allocations_stay_in_range_and_map_back(
            host in any::<u32>(),
            prefix in 29u8..=30,
        ) {
            let mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
            let rooms = 1usize << (32 - prefix as u32);
            let capacity = rooms - 1;
            let cidr = format!("{}/{}", Ipv4Addr::from(host), prefix);
            let engine = FakeDnsEngine::build([(cidr.as_str(), capacity as i64)])
                .expect("capacity below the host-bit space");

            let mut live: Vec<(String, IpAddr)> = Vec::new();
            for i in 0..=capacity {
                let domain = format!("d{i}.example");
                let allocated = engine.get_fake_ip_for_domain(&domain, true, false);
                prop_assert_eq!(allocated.len(), 1);
                let ip = allocated[0];
                prop_assert!(engine.is_ip_in_pool(ip), "{ip} outside {cidr}");
                let IpAddr::V4(v4) = ip else {
                    prop_assert!(false, "{ip} is not IPv4");
                    unreachable!()
                };
                prop_assert_eq!(u32::from(v4) & mask, host & mask);
                live.push((domain, ip));
                if live.len() > capacity {
                    live.remove(0);
                }
            }

            let mut seen: Vec<IpAddr> = Vec::new();
            for (domain, ip) in &live {
                prop_assert!(!seen.contains(ip), "two live domains share {ip}");
                seen.push(*ip);
                prop_assert_eq!(engine.get_domain_from_fake_dns(*ip), Some(domain.clone()));
            }
        }

        #[test]
        fn unaligned_v6_pool_allocations_stay_in_range_and_map_back(
            host in any::<u128>(),
            prefix in 126u8..=127,
        ) {
            let mask = u128::MAX.checked_shl(128 - prefix as u32).unwrap_or(0);
            let rooms = 1usize << (128 - prefix as u32);
            let capacity = rooms - 1;
            let cidr = format!("{}/{}", Ipv6Addr::from(host), prefix);
            let engine = FakeDnsEngine::build([(cidr.as_str(), capacity as i64)])
                .expect("capacity below the host-bit space");

            for i in 0..=capacity {
                let domain = format!("d{i}.example");
                let allocated = engine.get_fake_ip_for_domain(&domain, false, true);
                prop_assert_eq!(allocated.len(), 1);
                let ip = allocated[0];
                prop_assert!(engine.is_ip_in_pool(ip), "{ip} outside {cidr}");
                let IpAddr::V6(v6) = ip else {
                    prop_assert!(false, "{ip} is not IPv6");
                    unreachable!()
                };
                prop_assert_eq!(u128::from(v6) & mask, host & mask);
                prop_assert_eq!(engine.get_domain_from_fake_dns(ip), Some(domain));
            }
        }
    }
}
