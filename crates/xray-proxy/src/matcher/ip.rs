//! IP-side route matchers: the CIDR network type, the longest-prefix index
//! and the `geoip:`/CIDR pattern compiler shared with the freedom final
//! rules.

use super::geo::GeoAssets;
use crate::error::{ProxyError, ProxyResult};
use crate::geodata;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// CIDR network without external crates.
#[derive(Clone, Copy, Debug)]
pub(crate) enum IpNet {
    V4 { addr: u32, prefix: u8 },
    V6 { addr: u128, prefix: u8 },
}

impl IpNet {
    pub(crate) fn parse(spec: &str) -> Result<Self, String> {
        let (addr_part, prefix) = match spec.split_once('/') {
            Some((addr, prefix)) => {
                let prefix: u8 = prefix
                    .parse()
                    .map_err(|_| format!("invalid prefix length in {spec:?}"))?;
                (addr, prefix)
            }
            // A bare IP is an exact match.
            None => (spec, 0),
        };

        match addr_part.parse::<Ipv4Addr>() {
            Ok(v4) => {
                let prefix = if prefix == 0 && !spec.contains('/') {
                    32
                } else {
                    prefix
                };
                if prefix > 32 {
                    return Err(format!("IPv4 prefix length {prefix} out of range"));
                }
                Ok(Self::V4 {
                    addr: u32::from(v4),
                    prefix,
                })
            }
            Err(_) => {
                let v6: Ipv6Addr = addr_part
                    .parse()
                    .map_err(|_| format!("{addr_part:?} is neither an IPv4 nor IPv6 address"))?;
                let prefix = if prefix == 0 && !spec.contains('/') {
                    128
                } else {
                    prefix
                };
                if prefix > 128 {
                    return Err(format!("IPv6 prefix length {prefix} out of range"));
                }
                Ok(Self::V6 {
                    addr: u128::from(v6),
                    prefix,
                })
            }
        }
    }
}

/// Sorted disjoint interval table for a compiled rule's IP dimension:
/// every pattern's CIDRs are merged into v4/v6 interval arrays,
/// and a lookup is one partition point plus an inclusive-end check —
/// O(log n) regardless of section size, no per-pattern linear scan.
/// A rule
/// spanning several `geoip:` sections (or `geoip:private` + section) is one
/// lookup here.
#[derive(Debug, Default)]
pub(crate) struct IpIndex {
    /// `(start, end)` inclusive, sorted and disjoint after [`IpIndex::finish`].
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpIndex {
    pub(crate) fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub(crate) fn insert(&mut self, net: IpNet) {
        match net {
            IpNet::V4 { addr, prefix } => {
                let mask = prefix_mask_u32(prefix);
                self.v4.push((addr & mask, addr | !mask));
            }
            IpNet::V6 { addr, prefix } => {
                let mask = prefix_mask_u128(prefix);
                self.v6.push((addr & mask, addr | !mask));
            }
        }
    }

    /// Merge overlapping and adjacent intervals in place before lookup.
    pub(crate) fn finish(mut self) -> Self {
        fn merge<T: Copy + Ord>(ranges: &mut Vec<(T, T)>, successor: impl Fn(T) -> T) {
            ranges.sort_unstable_by_key(|&(start, _)| start);
            ranges.dedup_by(|next, previous| {
                if next.0 <= successor(previous.1) {
                    previous.1 = previous.1.max(next.1);
                    true
                } else {
                    false
                }
            });
            ranges.shrink_to_fit();
        }
        merge(&mut self.v4, |end| end.saturating_add(1));
        merge(&mut self.v6, |end| end.saturating_add(1));
        self
    }

    /// Membership test: intervals are disjoint, so the only candidate is the
    /// last one whose start does not exceed the address.
    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let addr = u32::from(v4);
                let count = self.v4.partition_point(|&(start, _)| start <= addr);
                count > 0 && self.v4[count - 1].1 >= addr
            }
            IpAddr::V6(v6) => {
                let addr = u128::from(v6);
                let count = self.v6.partition_point(|&(start, _)| start <= addr);
                count > 0 && self.v6[count - 1].1 >= addr
            }
        }
    }
}

fn prefix_mask_u32(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

fn prefix_mask_u128(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix as u32)
    }
}

/// Database-free `geoip:private` set: RFC 1918, loopback, link-local (v4 +
/// v6), CGNAT (100.64/10), IPv6 unique-local and `::1`. Inserted into a
/// rule's [`IpIndex`] like any other CIDR pattern.
const PRIVATE_V4: [IpNet; 6] = [
    net4(Ipv4Addr::new(10, 0, 0, 0), 8),
    net4(Ipv4Addr::new(172, 16, 0, 0), 12),
    net4(Ipv4Addr::new(192, 168, 0, 0), 16),
    net4(Ipv4Addr::new(127, 0, 0, 0), 8),
    net4(Ipv4Addr::new(169, 254, 0, 0), 16),
    net4(Ipv4Addr::new(100, 64, 0, 0), 10),
];
const PRIVATE_V6: [IpNet; 3] = [
    IpNet::V6 {
        addr: 1,
        prefix: 128,
    }, // ::1/128
    IpNet::V6 {
        addr: 0xfe80_u128 << 112,
        prefix: 10,
    }, // fe80::/10
    IpNet::V6 {
        addr: 0xfc00_u128 << 112,
        prefix: 7,
    }, // fc00::/7
];

/// Construct an IPv4 [`IpNet`] in a const context; shared with the freedom
/// final-rule module for its default private set.
pub(crate) const fn net4(addr: Ipv4Addr, prefix: u8) -> IpNet {
    let [a, b, c, d] = addr.octets();
    IpNet::V4 {
        addr: ((a as u32) << 24) | ((b as u32) << 16) | ((c as u32) << 8) | (d as u32),
        prefix,
    }
}
/// Compile `geoip:`/CIDR patterns into one interval table; shared by the
/// routing rules and the freedom final rules so both accept the same
/// syntax and the same `geoip:private` set. `what` names the caller in
/// error messages ("routing", "freedom finalRule").
pub(crate) fn compile_ip_patterns(
    patterns: &[String],
    geo: &mut GeoAssets,
    what: &str,
) -> ProxyResult<IpIndex> {
    let mut ip_index = IpIndex::default();
    for pattern in patterns {
        let lowered = pattern.to_lowercase();
        if let Some(arg) = lowered.strip_prefix("geoip:") {
            if arg == "private" {
                for net in PRIVATE_V4.iter().chain(PRIVATE_V6.iter()) {
                    ip_index.insert(*net);
                }
            } else if let Some(negated) = arg.strip_prefix('!') {
                return Err(ProxyError::Config(format!(
                    "geoip negation (geoip:!{negated}) is not supported"
                )));
            } else {
                for net in geo.country(arg)?.iter() {
                    ip_index.insert(*net);
                }
            }
        } else {
            ip_index.insert(IpNet::parse(&lowered).map_err(|e| {
                ProxyError::Config(format!("invalid {what} IP pattern {lowered:?}: {e}"))
            })?);
        };
    }
    Ok(ip_index)
}

/// Convert a borrowed decoded geoip CIDR to the router's network type.
pub(crate) fn ipnet_from_geo_cidr_ref(cidr: &geodata::GeoCidrRef<'_>) -> ProxyResult<IpNet> {
    let checked_prefix = |max: u8| -> ProxyResult<u8> {
        u8::try_from(cidr.prefix)
            .ok()
            .filter(|&prefix| prefix <= max)
            .ok_or_else(|| {
                ProxyError::Config(format!(
                    "geo database: CIDR prefix {} out of range for /{max}",
                    cidr.prefix
                ))
            })
    };
    match cidr.ip.len() {
        4 => {
            let addr = u32::from_be_bytes(cidr.ip[..4].try_into().expect("4 bytes"));
            Ok(IpNet::V4 {
                addr,
                prefix: checked_prefix(32)?,
            })
        }
        16 => {
            let addr = u128::from_be_bytes(cidr.ip[..16].try_into().expect("16 bytes"));
            Ok(IpNet::V6 {
                addr,
                prefix: checked_prefix(128)?,
            })
        }
        other => Err(ProxyError::Config(format!(
            "geo database: CIDR address must be 4 or 16 bytes, got {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_preserves_gaps_nested_intervals_and_address_space_ends() {
        let index = IpIndex {
            v4: vec![(4, 7), (1, 1), (0, 3), (9, 9), (u32::MAX, u32::MAX)],
            v6: vec![(0, u128::MAX), (u128::MAX, u128::MAX)],
        }
        .finish();
        assert_eq!(index.v4, [(0, 7), (9, 9), (u32::MAX, u32::MAX)]);
        assert_eq!(index.v6, [(0, u128::MAX)]);
    }
}
