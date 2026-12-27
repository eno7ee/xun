//! Pattern matchers and their geo assets.
//!
//! Domain patterns (`full:` / `domain:` / `keyword:` / `regexp:` /
//! `geosite:`), IP patterns (`geoip:` / CIDR) and the asset cache they
//! decode through are shared by the routing engine, the DNS module and the
//! freedom final rules. They live here rather than under any one consumer so
//! the consumers depend on the matchers, not on each other.

mod domain;
mod geo;
mod ip;

pub(crate) use domain::DomainMatcher;
pub(crate) use geo::{GeoAssets, resolve_geo_asset_dir};
pub(crate) use ip::{IpIndex, IpNet, compile_ip_patterns, net4};

use crate::error::{ProxyError, ProxyResult};

use regex::Regex;

/// Lowercase a domain for matching, borrowing when already lowercase.
///
/// Wire-domain names are ASCII (IDN travels as punycode), so the common
/// case is already-lower ASCII and returns `Cow::Borrowed` with no
/// allocation; anything else takes the original `str::to_lowercase` path
/// unchanged (including non-ASCII input, which keeps its Unicode
/// semantics rather than the ASCII-only shortcut).
pub(crate) fn lowercase_domain(domain: &str) -> std::borrow::Cow<'_, str> {
    if domain.is_ascii() && !domain.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Borrowed(domain)
    } else {
        std::borrow::Cow::Owned(domain.to_lowercase())
    }
}

/// Compile one domain pattern into a matcher, shared by routing rules and
/// the DNS module. A bare pattern means a substring for routing and an exact
/// name for static hosts (`default_full`). `geosite:` sections load through
/// `geo`; attribute filtering (`tag@attr`) is rejected.
pub(crate) fn compile_domain_matcher(
    pattern: &str,
    geo: &mut GeoAssets,
    context: &str,
    default_full: bool,
) -> ProxyResult<DomainMatcher> {
    let lowered = pattern.to_lowercase();
    if let Some(re) = lowered.strip_prefix("regexp:") {
        let compiled = Regex::new(re)
            .map_err(|e| ProxyError::Config(format!("invalid {context} regexp {re:?}: {e}")))?;
        return Ok(DomainMatcher::Regex(compiled));
    }
    if let Some(exact) = lowered.strip_prefix("full:") {
        return Ok(DomainMatcher::Full(exact.to_string()));
    }
    if let Some(suffix) = lowered.strip_prefix("domain:") {
        return Ok(DomainMatcher::suffix(suffix));
    }
    if let Some(keyword) = lowered.strip_prefix("keyword:") {
        return Ok(DomainMatcher::Keyword(keyword.to_string()));
    }
    if let Some(tag) = lowered.strip_prefix("geosite:") {
        if tag.contains('@') {
            return Err(ProxyError::Config(format!(
                "geosite attribute filtering ({pattern:?}) is not supported"
            )));
        }
        return Ok(DomainMatcher::GeoSite(geo.site(tag)?));
    }
    if default_full {
        Ok(DomainMatcher::Full(lowered))
    } else {
        Ok(DomainMatcher::Keyword(lowered))
    }
}
