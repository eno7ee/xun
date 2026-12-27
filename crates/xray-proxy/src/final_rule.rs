//! Freedom outbound final rules (`finalRules` + default
//! block-private behavior).
//!
//! Before dialing, the freedom outbound evaluates the user's `finalRules`
//! in order, then the inbound-type default rule:
//! the first matching rule decides. `block` blackholes the connection —
//! uplink data is read and discarded, the downlink stays silent, and the
//! connection is held for a randomized delay before EOF — a scanner cannot
//! distinguish a blocked target from a slow one.

use crate::config::{DelayRange, FinalRuleConfig};
use crate::error::{ProxyError, ProxyResult};
use crate::matcher::{GeoAssets, IpIndex, IpNet, compile_ip_patterns, net4};
use crate::router::{Network, PortRange};

use std::net::IpAddr;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::Duration;

use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

/// What to do with a matching connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleAction {
    /// Dial normally.
    Allow,
    /// Blackhole: swallow uplink, silent downlink, delayed close.
    Block,
}

/// A compiled final rule. Dimensions are ANDed; an absent dimension
/// matches everything.
#[derive(Debug)]
pub(crate) struct FinalRule {
    action: RuleAction,
    tcp: bool,
    udp: bool,
    ports: Vec<PortRange>,
    /// `None` matches every address; `Some` matches IP addresses in the
    /// set — a not-yet-resolved domain address never matches (only IP
    /// addresses are tested).
    ips: Option<IpIndex>,
    /// Blackhole window in seconds for `block`; `None` = default window.
    block_delay: Option<DelayRange>,
}

impl FinalRule {
    fn matches_all(action: RuleAction) -> Self {
        Self {
            action,
            tcp: true,
            udp: true,
            ports: Vec::new(),
            ips: None,
            block_delay: None,
        }
    }

    /// Whether the rule selects `network`/`ip`/`port`. `ip` is the
    /// destination (or resolved) address; `None` means a domain address.
    pub(crate) fn apply(&self, network: Network, ip: Option<IpAddr>, port: u16) -> bool {
        let network_selected = match network {
            Network::Tcp => self.tcp,
            Network::Udp => self.udp,
        };
        if !network_selected {
            return false;
        }
        if !self.ports.is_empty() && !self.ports.iter().any(|r| r.contains(port)) {
            return false;
        }
        match &self.ips {
            None => true,
            Some(index) => ip.is_some_and(|ip| index.contains(ip)),
        }
    }

    /// Whether this rule blocks a matching connection.
    pub(crate) fn is_block(&self) -> bool {
        self.action == RuleAction::Block
    }

    /// Randomized blackhole duration (`blockDelay`: a uniform
    /// pick from the range, defaulting to 30–90 seconds).
    pub(crate) fn sample_block_delay(&self) -> Duration {
        let (min, max) = self
            .block_delay
            .map(DelayRange::ordered)
            .unwrap_or((30, 90));
        let secs = if min >= max {
            min
        } else {
            rand::thread_rng().gen_range(min..=max)
        };
        Duration::from_secs(secs)
    }
}

/// The default private-IP block set (`GetPrivateIPMatcher`):
/// deliberately broader than the routing
/// `geoip:private` set — it also covers the unspecified range, TEST-NETs,
/// the 6to4 relay anycast, the benchmark range, multicast and reserved
/// space, so probes of internal or special-purpose targets are blocked too.
const DEFAULT_PRIVATE_V4: [IpNet; 14] = [
    net4(std::net::Ipv4Addr::UNSPECIFIED, 8), // 0.0.0.0/8
    net4(std::net::Ipv4Addr::new(10, 0, 0, 0), 8),
    net4(std::net::Ipv4Addr::new(100, 64, 0, 0), 10),
    net4(std::net::Ipv4Addr::LOCALHOST, 8), // 127.0.0.0/8
    net4(std::net::Ipv4Addr::new(169, 254, 0, 0), 16),
    net4(std::net::Ipv4Addr::new(172, 16, 0, 0), 12),
    net4(std::net::Ipv4Addr::new(192, 0, 0, 0), 24),
    net4(std::net::Ipv4Addr::new(192, 0, 2, 0), 24),
    net4(std::net::Ipv4Addr::new(192, 88, 99, 0), 24),
    net4(std::net::Ipv4Addr::new(192, 168, 0, 0), 16),
    net4(std::net::Ipv4Addr::new(198, 18, 0, 0), 15),
    net4(std::net::Ipv4Addr::new(198, 51, 100, 0), 24),
    net4(std::net::Ipv4Addr::new(203, 0, 113, 0), 24),
    net4(std::net::Ipv4Addr::new(224, 0, 0, 0), 3), // multicast + reserved
];
const DEFAULT_PRIVATE_V6: [IpNet; 4] = [
    // ::/127 (unspecified + loopback)
    IpNet::V6 {
        addr: 0,
        prefix: 127,
    },
    IpNet::V6 {
        addr: 0xfc00_u128 << 112,
        prefix: 7,
    }, // fc00::/7
    IpNet::V6 {
        addr: 0xfe80_u128 << 112,
        prefix: 10,
    }, // fe80::/10
    IpNet::V6 {
        addr: 0xff00_u128 << 112,
        prefix: 8,
    }, // ff00::/8
];

fn block_all() -> &'static FinalRule {
    static RULE: OnceLock<FinalRule> = OnceLock::new();
    RULE.get_or_init(|| FinalRule::matches_all(RuleAction::Block))
}

fn block_private() -> &'static FinalRule {
    static RULE: OnceLock<FinalRule> = OnceLock::new();
    RULE.get_or_init(|| {
        let mut index = IpIndex::default();
        for net in DEFAULT_PRIVATE_V4.iter().chain(DEFAULT_PRIVATE_V6.iter()) {
            index.insert(*net);
        }
        FinalRule {
            action: RuleAction::Block,
            tcp: true,
            udp: true,
            ports: Vec::new(),
            ips: Some(index.finish()),
            block_delay: None,
        }
    })
}

/// The inbound-type default rule:
/// public-facing proxy protocols get the private-range protection, the
/// reverse-VLESS inbound blocks everything, local-facing inbound types
/// (socks/http and unknown) get no default rule.
pub(crate) fn default_rule(protocol: &str) -> Option<&'static FinalRule> {
    match protocol {
        "vless-reverse" => Some(block_all()),
        "vless" | "vmess" | "trojan" | "hysteria" | "wireguard" => Some(block_private()),
        other if other.starts_with("shadowsocks") => Some(block_private()),
        _ => None,
    }
}

/// Compile user `finalRules` from configuration. Fails loudly on unknown
/// actions/networks and invalid port/IP patterns; `geoip:<cc>` sections
/// load from the geo asset directory like routing rules.
pub(crate) fn compile_rules(
    configs: &[FinalRuleConfig],
    geo: &mut GeoAssets,
) -> ProxyResult<Vec<FinalRule>> {
    configs
        .iter()
        .map(|config| compile_rule(config, geo))
        .collect()
}

fn compile_rule(config: &FinalRuleConfig, geo: &mut GeoAssets) -> ProxyResult<FinalRule> {
    let action = match config.action.to_lowercase().as_str() {
        "allow" => RuleAction::Allow,
        "block" => RuleAction::Block,
        other => {
            return Err(ProxyError::Config(format!(
                "freedom finalRule: unknown action {other:?} (allow or block)"
            )));
        }
    };

    let (mut tcp, mut udp) = (false, false);
    // An empty network list selects every network, same as an absent one.
    if let Some(spec) = config.network.as_ref().filter(|spec| !spec.0.is_empty()) {
        for entry in &spec.0 {
            match Network::parse(entry) {
                Some(Network::Tcp) => tcp = true,
                Some(Network::Udp) => udp = true,
                None => {
                    return Err(ProxyError::Config(format!(
                        "freedom finalRule: unsupported network {entry:?} (tcp, udp)"
                    )));
                }
            }
        }
    } else {
        tcp = true;
        udp = true;
    }

    let ports = match &config.port {
        Some(spec) => crate::router::parse_port_list(spec)?,
        None => Vec::new(),
    };

    let ips = match &config.ip {
        None => None,
        Some(patterns) => {
            let index = compile_ip_patterns(patterns, geo, "freedom finalRule")?;
            (!index.is_empty()).then(|| index.finish())
        }
    };

    Ok(FinalRule {
        action,
        tcp,
        udp,
        ports,
        ips,
        block_delay: config.block_delay,
    })
}

/// The stream handed back for a blocked TCP destination: writes are
/// swallowed, reads stay pending until the sampled delay elapses and then
/// yield EOF (the connection is held for the delay while the uplink
/// is discarded).
pub(crate) struct FreedomBlockedStream {
    eof_at: Pin<Box<Sleep>>,
}

impl FreedomBlockedStream {
    pub(crate) fn new(delay: Duration) -> Self {
        Self {
            eof_at: Box::pin(tokio::time::sleep(delay)),
        }
    }
}

impl AsyncRead for FreedomBlockedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.eof_at.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for FreedomBlockedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn v4(addr: &str) -> Option<IpAddr> {
        Some(addr.parse::<IpAddr>().unwrap())
    }

    fn v6(addr: &str) -> Option<IpAddr> {
        Some(addr.parse::<IpAddr>().unwrap())
    }

    #[test]
    fn default_block_private_matches_internal_targets() {
        let rule = default_rule("vless").unwrap();
        assert!(rule.is_block());
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "172.16.5.4",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "192.0.2.1",
            "198.18.0.1",
            "203.0.113.9",
            "224.0.0.1",
        ] {
            assert!(
                rule.apply(Network::Tcp, v4(ip), 80),
                "default rule must block {ip}"
            );
        }
        for ip in ["::1", "fe80::1", "fc00::1", "ff02::1", "::"] {
            assert!(
                rule.apply(Network::Tcp, v6(ip), 80),
                "default rule must block {ip}"
            );
        }
    }

    #[test]
    fn default_block_private_passes_public_targets() {
        let rule = default_rule("vless").unwrap();
        for ip in ["8.8.8.8", "1.1.1.1", "104.16.132.229", "2606:4700::1111"] {
            assert!(
                !rule.apply(Network::Tcp, Some(ip.parse().unwrap()), 443),
                "default rule must not block {ip}"
            );
        }
        // Domain targets are only judged after resolution (never directly).
        assert!(!rule.apply(Network::Tcp, None, 443));
    }

    #[test]
    fn default_rule_follows_inbound_protocol_mapping() {
        for protocol in ["vless", "vmess", "trojan", "hysteria", "wireguard"] {
            assert!(default_rule(protocol).is_some(), "{protocol} is protected");
        }
        assert!(default_rule("shadowsocks").is_some());
        assert!(default_rule("shadowsocks2022").is_some());
        assert!(
            default_rule("vless-reverse")
                .unwrap()
                .apply(Network::Tcp, v4("8.8.8.8"), 443),
            "vless-reverse blocks everything"
        );
        for protocol in ["socks", "http", "dokodemo-door", ""] {
            assert!(default_rule(protocol).is_none(), "{protocol} is exempt");
        }
    }

    #[test]
    fn rule_dimensions_are_anded() {
        let rule = compile_rule(
            &serde_json::from_value(serde_json::json!({
                "action": "block",
                "network": "tcp",
                "port": "80,443",
                "ip": ["10.0.0.0/8"]
            }))
            .unwrap(),
            &mut GeoAssets::default(),
        )
        .unwrap();
        assert!(rule.apply(Network::Tcp, v4("10.1.1.1"), 80));
        assert!(
            !rule.apply(Network::Udp, v4("10.1.1.1"), 80),
            "network gate"
        );
        assert!(!rule.apply(Network::Tcp, v4("10.1.1.1"), 8080), "port gate");
        assert!(!rule.apply(Network::Tcp, v4("8.8.8.8"), 80), "ip gate");
        assert!(
            !rule.apply(Network::Tcp, None, 80),
            "ip rule skips domain addresses"
        );
    }

    #[test]
    fn compile_rule_accepts_core_config_shapes() {
        let rule = compile_rule(
            &serde_json::from_value(serde_json::json!({
                "action": "Allow",
                "network": ["tcp", "udp"],
                "blockDelay": "5-10"
            }))
            .unwrap(),
            &mut GeoAssets::default(),
        )
        .unwrap();
        assert!(!rule.is_block());
        for _ in 0..20 {
            let secs = rule.sample_block_delay().as_secs();
            assert!(
                (5..=10).contains(&secs),
                "delay {secs}s outside blockDelay range"
            );
        }
    }

    #[test]
    fn compile_rule_rejects_unknown_action_and_network() {
        let geo = &mut GeoAssets::default();
        let bad_action = compile_rule(
            &serde_json::from_value(serde_json::json!({"action": "drop"})).unwrap(),
            geo,
        )
        .unwrap_err();
        assert!(bad_action.to_string().contains("unknown action"));
        let bad_network = compile_rule(
            &serde_json::from_value(serde_json::json!({"action": "block", "network": "icmp"}))
                .unwrap(),
            geo,
        )
        .unwrap_err();
        assert!(bad_network.to_string().contains("unsupported network"));
    }

    #[test]
    fn compile_rule_treats_empty_network_list_as_all_networks() {
        // An empty networks list selects all networks, same as an absent
        // one.
        let rule = compile_rule(
            &serde_json::from_value(serde_json::json!({"action": "block", "network": []})).unwrap(),
            &mut GeoAssets::default(),
        )
        .expect("an empty network list compiles like an absent one");
        assert!(rule.is_block());
        assert!(
            rule.apply(Network::Tcp, v4("8.8.8.8"), 443),
            "empty network list matches tcp"
        );
        assert!(
            rule.apply(Network::Udp, v4("8.8.8.8"), 443),
            "empty network list matches udp"
        );
    }

    #[test]
    fn block_delay_samples_within_range_and_exchanges_bounds() {
        let rule = compile_rule(
            &serde_json::from_value(serde_json::json!({"action": "block", "blockDelay": "2-3"}))
                .unwrap(),
            &mut GeoAssets::default(),
        )
        .unwrap();
        for _ in 0..50 {
            let d = rule.sample_block_delay();
            assert!(d == Duration::from_secs(2) || d == Duration::from_secs(3));
        }
        // Single value: min == max, nothing to exchange.
        let swapped = compile_rule(
            &serde_json::from_value(serde_json::json!({"action": "block", "blockDelay": 7}))
                .unwrap(),
            &mut GeoAssets::default(),
        )
        .unwrap();
        assert_eq!(swapped.sample_block_delay(), Duration::from_secs(7));

        // Inverted range "9-2" is swapped by DelayRange::ordered() at
        // sampling time (ordered-range swap), not at parse time.
        let inverted = compile_rule(
            &serde_json::from_value(serde_json::json!({"action": "block", "blockDelay": "9-2"}))
                .unwrap(),
            &mut GeoAssets::default(),
        )
        .unwrap();
        for _ in 0..50 {
            let secs = inverted.sample_block_delay().as_secs();
            assert!((2..=9).contains(&secs), "delay {secs}s outside 2..=9");
        }
    }

    #[test]
    fn first_matching_rule_wins_over_default() {
        // Caller-visible behavior exercised via dispatcher e2e; here just
        // confirm an allow-all rule shadows the private default.
        let allow = compile_rule(
            &serde_json::from_value(
                serde_json::json!({"action": "allow", "ip": ["geoip:private"]}),
            )
            .unwrap(),
            &mut GeoAssets::default(),
        )
        .unwrap();
        let default = default_rule("vless").unwrap();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(allow.apply(Network::Tcp, Some(ip), 80));
        assert!(default.apply(Network::Tcp, Some(ip), 80));
        assert!(!allow.is_block());
        assert!(default.is_block());
    }

    #[tokio::test]
    async fn blocked_stream_swallows_writes_and_yields_eof_after_delay() {
        let mut stream = FreedomBlockedStream::new(Duration::from_millis(50));
        use tokio::io::AsyncWriteExt;

        stream.write_all(b"payload").await.unwrap();
        stream.flush().await.unwrap();

        let mut buf = [0u8; 16];
        let started = std::time::Instant::now();
        let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
            .await
            .unwrap();
        assert_eq!(n, 0, "delayed EOF");
        assert!(started.elapsed() >= Duration::from_millis(45));
    }
}
