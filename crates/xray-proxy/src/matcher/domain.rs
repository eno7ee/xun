//! Domain-side route matchers: the matcher kinds, the geosite index and
//! the domain trie behind `domain:`/`geosite:` rules.

use super::lowercase_domain;
use crate::error::{ProxyError, ProxyResult};
use crate::geodata::{GeoDomainEntryRef, GeoDomainKind};
use regex::Regex;
use std::borrow::Cow;
use std::ops::Range;
use std::sync::Arc;

/// One domain pattern (`full:`, `domain:`, `keyword:`, `regexp:`, `geosite:`,
/// or a plain keyword). Domains are matched case-insensitively; callers pass
/// lowercase.
#[derive(Clone, Debug)]
pub(crate) enum DomainMatcher {
    /// Exact equality (`full:`).
    Full(String),
    /// The name itself or any subdomain (`domain:`); stores the dotted form
    /// (`.example.com`) so matching needs no per-probe allocation.
    Suffix(String),
    /// Substring (`keyword:` or a plain pattern).
    Keyword(String),
    /// Regular expression (`regexp:`).
    Regex(Regex),
    /// A loaded geosite section (`geosite:<tag>`): any entry matches.
    GeoSite(Arc<GeoSiteIndex>),
}

impl DomainMatcher {
    /// Build a `Suffix` matcher, precomputing the dotted form.
    pub(crate) fn suffix(name: &str) -> Self {
        Self::Suffix(format!(".{name}"))
    }

    pub(crate) fn matches(&self, address: &str) -> bool {
        match self {
            Self::Full(exact) => address == exact,
            // `dotted` starts with '.', so `ends_with` can only succeed at a
            // label boundary; the equality arm covers the exact-name case.
            Self::Suffix(dotted) => address == &dotted[1..] || address.ends_with(dotted.as_str()),
            Self::Keyword(keyword) => address.contains(keyword),
            Self::Regex(re) => re.is_match(address),
            Self::GeoSite(index) => index.matches(address),
        }
    }
}

/// Precomputed match index for one geosite section.
///
/// Domain/Full entries — the bulk of real corpora (98.4% / 1.5% of
/// entries by kind in the real-asset census, `census_real_geo_assets`) —
/// go into a reverse-label trie; Keyword
/// and Regex stay linear (0 and 372 entries respectively on that corpus;
/// revisit the thresholds against a fuller corpus).
#[derive(Debug)]
pub(crate) struct GeoSiteIndex {
    trie: DomainTrie,
    keywords: Vec<String>,
    regexes: Vec<Regex>,
}

impl GeoSiteIndex {
    pub(super) fn build(domains: Vec<GeoDomainEntryRef<'_>>) -> ProxyResult<Self> {
        let mut paths = Vec::with_capacity(domains.len());
        let mut keywords = Vec::new();
        let mut regexes = Vec::new();
        for entry in domains {
            match entry.kind {
                GeoDomainKind::Plain => keywords.push(entry.value.to_lowercase()),
                GeoDomainKind::Regex => {
                    let value = entry.value.to_lowercase();
                    regexes.push(Regex::new(&value).map_err(|e| {
                        ProxyError::Config(format!("invalid geosite regexp {value:?}: {e}"))
                    })?);
                }
                GeoDomainKind::Domain => paths.push(DomainPath::new(entry.value, SUFFIX_FLAG)),
                GeoDomainKind::Full => paths.push(DomainPath::new(entry.value, FULL_FLAG)),
            }
        }
        Ok(Self {
            trie: DomainTrie::build(&mut paths)?,
            keywords,
            regexes,
        })
    }

    pub(crate) fn matches(&self, address: &str) -> bool {
        self.trie.matches(address)
            || self.keywords.iter().any(|k| address.contains(k))
            || self.regexes.iter().any(|re| re.is_match(address))
    }
}

/// Reverse-label trie over domain suffix and exact names.
///
/// A name `a.b.cn` is inserted along the label path `cn → b → a`; a host
/// matches a suffix entry when any node on its reversed-label path carries
/// the suffix flag, and an exact entry when the path ends on a node carrying
/// the full flag. Walking label-by-label keeps suffix semantics exactly on
/// label boundaries (no `example.cn` vs `xexample.cn` false positives).
///
/// Siblings occupy one contiguous range sorted by label bytes.
#[derive(Debug)]
struct DomainTrie {
    label_bytes: Box<[u8]>,
    nodes: Box<[TrieNode]>,
}

const SUFFIX_FLAG: u8 = 1;
const FULL_FLAG: u8 = 2;

/// Build cursor over one normalized name, from the last label to the first.
struct DomainPath<'a> {
    name: Cow<'a, str>,
    label: Range<usize>,
    flag: u8,
}

impl<'a> DomainPath<'a> {
    fn new(name: &'a str, flag: u8) -> Self {
        let name = lowercase_domain(name);
        Self {
            label: Self::last_label(&name),
            name,
            flag,
        }
    }

    fn label(&self) -> &str {
        &self.name[self.label.clone()]
    }

    fn last_label(name: &str) -> Range<usize> {
        name.rfind('.').map_or(0, |i| i + 1)..name.len()
    }

    fn advance(&mut self) -> bool {
        let Some(end) = self.label.start.checked_sub(1) else {
            return false;
        };
        self.label = Self::last_label(&self.name[..end]);
        true
    }
}

#[derive(Debug, Default)]
struct TrieNode {
    label: Range<u32>,
    children: Range<u32>,
    flags: u8,
}

impl DomainTrie {
    /// Group one label at a time. Only unfinished paths enter the work list;
    /// its disjoint slices reuse the original array even for deep names.
    fn build(paths: &mut [DomainPath<'_>]) -> ProxyResult<Self> {
        let offset = |n: usize| {
            u32::try_from(n).map_err(|_| ProxyError::Config("geosite index too large".into()))
        };
        let mut label_bytes = Vec::with_capacity(paths.len());
        let mut nodes = Vec::with_capacity(paths.len() + 1);
        nodes.push(TrieNode::default());
        let mut pending = vec![(0, paths)];
        while let Some((parent, paths)) = pending.pop() {
            paths.sort_unstable_by(|a, b| a.label().cmp(b.label()));
            let first = offset(nodes.len())?;
            for group in paths.chunk_by_mut(|a, b| a.label() == b.label()) {
                let start = offset(label_bytes.len())?;
                label_bytes.extend_from_slice(group[0].label().as_bytes());
                let mut flags = 0;
                let mut remaining = 0;
                for i in 0..group.len() {
                    if group[i].advance() {
                        group.swap(i, remaining);
                        remaining += 1;
                    } else {
                        flags |= group[i].flag;
                    }
                }
                if remaining != 0 && flags & SUFFIX_FLAG == 0 {
                    pending.push((nodes.len(), &mut group[..remaining]));
                }
                nodes.push(TrieNode {
                    label: start..offset(label_bytes.len())?,
                    children: 0..0,
                    flags,
                });
            }
            nodes[parent].children = first..offset(nodes.len())?;
        }
        Ok(Self {
            label_bytes: label_bytes.into_boxed_slice(),
            nodes: nodes.into_boxed_slice(),
        })
    }

    fn child(&self, node: &TrieNode, label: &str) -> Option<&TrieNode> {
        let label = label.as_bytes();
        let label_at = |child: &TrieNode| {
            &self.label_bytes[child.label.start as usize..child.label.end as usize]
        };
        let children = &self.nodes[node.children.start as usize..node.children.end as usize];
        if children.len() < 8 {
            return children.iter().find(|child| label_at(child) == label);
        }
        let index = children
            .binary_search_by(|child| label_at(child).cmp(label))
            .ok()?;
        Some(&children[index])
    }

    fn matches(&self, address: &str) -> bool {
        let mut node = &self.nodes[0];
        for label in address.rsplit('.') {
            let Some(child) = self.child(node, label) else {
                return false;
            };
            node = child;
            if node.flags & SUFFIX_FLAG != 0 {
                return true;
            }
        }
        node.flags & FULL_FLAG != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geodata::GeoDomainKind::{Domain, Full};
    use crate::test_alloc::allocations_during;

    #[test]
    fn geosite_matches_linear_rules_across_shared_suffixes_and_label_boundaries() {
        let entries = [
            (Full, "test"),
            (Full, "a.test"),
            (Full, "deep.a.test"),
            (Domain, "b.a.test"),
            (Full, "c.test"),
            (Domain, "C.test"),
            (Full, "child.c.test"),
            (Domain, "İ.TEST"),
            (Full, "d.test"),
            (Full, "e.test"),
            (Domain, "f.test"),
            (Full, "g.test"),
            (Full, "h.test"),
            (Full, "h.test"),
            (Domain, ".test"),
            (Full, "a..test"),
            (Full, ""),
            (Domain, "a."),
        ];
        let rules: Vec<_> = entries
            .iter()
            .map(|&(kind, value)| (kind, value.to_lowercase()))
            .collect();
        let labels = [
            "", "a", "b", "c", "d", "e", "f", "g", "h", "i\u{307}", "deep", "test", "xtest", "xc",
        ];
        for shift in 0..entries.len() {
            let mut domains = entries.map(|(kind, value)| GeoDomainEntryRef { kind, value });
            domains.rotate_left(shift);
            let index = GeoSiteIndex::build(domains.into()).unwrap();
            let check = |host: &str| {
                let expected = rules.iter().any(|(kind, name)| {
                    host == name
                        || (*kind == Domain
                            && host.strip_suffix(name).is_some_and(|s| s.ends_with('.')))
                });
                assert_eq!(index.matches(host), expected, "{host:?}, shift={shift}");
            };
            for a in labels {
                check(a);
                for b in labels {
                    check(&format!("{a}.{b}"));
                    for c in labels {
                        check(&format!("{a}.{b}.{c}"));
                    }
                }
            }
        }
    }

    #[test]
    fn deep_paths_preserve_empty_labels_and_stop_at_covering_suffix() {
        let name = format!("host.{}test", ".".repeat(16_384));
        let exact = || GeoDomainEntryRef {
            kind: Full,
            value: &name,
        };
        let index = GeoSiteIndex::build(vec![exact()]).unwrap();
        assert!(index.matches(&name));
        assert!(!index.matches(&name[1..]));
        let covered = GeoSiteIndex::build(vec![
            exact(),
            GeoDomainEntryRef {
                kind: Domain,
                value: "test",
            },
        ])
        .unwrap();
        assert!(covered.matches(&name));
        assert_eq!(covered.trie.nodes.len(), 2);
    }

    #[test]
    fn geosite_build_does_not_allocate_per_name_or_parent() {
        let names: Vec<_> = (0..4096).map(|i| format!("host.{i}.test")).collect();
        let domains = names
            .iter()
            .map(|value| GeoDomainEntryRef { kind: Full, value })
            .collect();
        let (index, allocations) = allocations_during(|| GeoSiteIndex::build(domains).unwrap());
        assert!(allocations < 32, "{allocations} allocations");
        let ((), allocations) = allocations_during(|| {
            for name in &names {
                assert!(index.matches(name));
            }
            assert!(!index.matches("other.42.test"));
        });
        assert_eq!(allocations, 0);
    }
}
