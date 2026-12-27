//! DNS module schema: servers, hosts and the FakeDNS engine pools.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// FakeDNS engine configuration (top-level `"fakeDns"`): one pool
/// object or a list of them.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum FakeDnsConfig {
    /// `"fakeDns": { "ipPool": ..., "poolSize": ... }`
    Single(FakeDnsPoolConfig),
    /// `"fakeDns": [{ ... }, ...]`
    Multi(Vec<FakeDnsPoolConfig>),
}

/// One FakeDNS pool. Missing keys pass the parse with defaults and fail
/// the compile.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FakeDnsPoolConfig {
    /// Pool CIDR, e.g. `"198.18.0.0/15"`.
    #[serde(default, rename = "ipPool")]
    pub ip_pool: String,

    /// LRU capacity of the pool (JSON key `"poolSize"`). Must be positive
    /// and smaller than the pool's address space.
    #[serde(default, rename = "poolSize")]
    pub pool_size: i64,
}

/// DNS module configuration (`"dns"`); the minimal surface
/// covers UDP/TCP nameservers with domain filters, static hosts,
/// `queryStrategy` and the response cache.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// Nameservers in configuration order. Order decides the serial query
    /// sequence after domain-priority sorting.
    #[serde(default)]
    pub(crate) servers: Vec<NameServerConfig>,

    /// Static host mappings (`hosts`); keys match exactly by default.
    #[serde(default)]
    pub(crate) hosts: HashMap<String, HostValue>,

    /// Address families to query (`queryStrategy`): `UseIP` (the default),
    /// `UseIPv4` or `UseIPv6`. Unknown spellings are rejected instead of
    /// silently falling back to `UseIP` (registered divergence).
    #[serde(default, rename = "queryStrategy")]
    pub query_strategy: Option<String>,

    /// Disable the response cache (`disableCache`).
    #[serde(default, rename = "disableCache")]
    pub disable_cache: bool,
}

/// One `dns.servers` entry: a plain address string or a filtered object.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub(crate) enum NameServerConfig {
    /// `"udp://host:port"`, `"tcp://host:port"` or a bare `"host[:port]"`
    /// (UDP, port 53 by default).
    Address(String),
    /// Object form with domain filters and `skipFallback`.
    Object(NameServerObject),
}

/// Object form of a `dns.servers` entry.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NameServerObject {
    /// Nameserver address, same spellings as the string form.
    pub address: String,

    /// Port applied when the address carries none (default 53).
    #[serde(default)]
    pub port: Option<u16>,

    /// Domain patterns routed to this server (default: substring match).
    /// Matching servers are queried before unfiltered ones.
    #[serde(default)]
    pub domains: Vec<String>,

    /// Exclude this server from the fallback sequence when no pattern
    /// matched (`skipFallback`).
    #[serde(default, rename = "skipFallback")]
    pub skip_fallback: bool,
}

/// A `dns.hosts` value: a single IP string or a list of IPs. Domain values
/// (the redirect form) are rejected at compile time.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub(crate) enum HostValue {
    /// One address.
    Single(String),
    /// Several addresses (multi-value hosts).
    Multiple(Vec<String>),
}
