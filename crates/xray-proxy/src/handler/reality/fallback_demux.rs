//! Post-authentication fallback demux — the VLESS inbound `fallbacks` table.
//!
//! The table and its SNI/ALPN/path semantics are a VLESS-inbound concept
//! (GLOSSARY.md: `fallbacks`); this module owns matching, PROXY-protocol header
//! emission and dial/relay execution. Wire semantics follow the VLESS
//! inbound fallback contract byte for byte; design notes in
//! `docs/design/fallback-demux.md`. REALITY-domain fallback (pre-auth mirror
//! to a single `dest`, with `LimitFallback` throttling) stays in
//! `xray-reality::fallback`.

use bytes::Bytes;
use std::collections::HashMap;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tracing::info;

use crate::error::ProxyError;
use xray_reality::fallback::{
    DEFAULT_CONNECT_TIMEOUT, FallbackStats, copy_bidirectional, dial_with_timeout,
};

/// PROXY protocol v2 signature preceding every v2 header.
const PROXY_V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// One configured fallback route (`settings.fallbacks[]`), the VLESS
/// inbound fallback entry.
#[derive(Debug, Clone, Default)]
pub(crate) struct FallbackEntry {
    /// SNI match key (an empty string matches any server name).
    pub name: String,
    /// ALPN match key (an empty string matches any ALPN).
    pub alpn: String,
    /// Exact request-path match key (an empty string matches any path).
    pub path: String,
    /// Dial target in `host:port` form.
    pub dest: String,
    /// PROXY protocol version prefixed before the first bytes written to
    /// `dest` (0 means none, 1 is the text v1 prefix, 2 is the binary
    /// v2 prefix).
    pub xver: u8,
}

/// Match table for post-authentication fallback traffic.
///
/// Entries are indexed by name (SNI) → ALPN → path with
/// wildcard inheritance: a `""` key at any level acts as the default for
/// every concrete key at that level (see [`FallbackRouter::new`]).
#[derive(Debug, Clone, Default)]
pub(crate) struct FallbackRouter {
    entries: Vec<FallbackEntry>,
    map: HashMap<String, HashMap<String, HashMap<String, usize>>>,
}

impl FallbackRouter {
    /// Build a router from the configured entries.
    ///
    /// Fallback map construction: after indexing every entry, three
    /// passes propagate `""` keys downward —
    /// 1. every specific name gains (possibly empty) buckets for the default
    ///    name's ALPNs,
    /// 2. within each name, specific ALPN buckets inherit the paths of that
    ///    name's `""` ALPN bucket,
    /// 3. every specific name inherits the default name's matching ALPN
    ///    buckets.
    ///
    /// Concrete entries always win: passes run in this order and later
    /// passes fill absent slots only. Note that a bucket reached through a
    /// concrete key without a default slot disconnects the connection —
    /// matching the reference error `failed to find the default "..."
    /// config` there instead of falling through to another level.
    pub fn new(entries: Vec<FallbackEntry>) -> Self {
        let mut map: HashMap<String, HashMap<String, HashMap<String, usize>>> = HashMap::new();
        for (idx, entry) in entries.iter().enumerate() {
            map.entry(entry.name.clone())
                .or_default()
                .entry(entry.alpn.clone())
                .or_default()
                .insert(entry.path.clone(), idx);
        }

        // Pass 1: the default name's ALPN keys exist under every specific name.
        if let Some(default_name) = map.get("") {
            let default_alpns: Vec<String> = default_name.keys().cloned().collect();
            for (name, apfb) in map.iter_mut() {
                if name.is_empty() {
                    continue;
                }
                for alpn in &default_alpns {
                    apfb.entry(alpn.clone()).or_default();
                }
            }
        }

        // Pass 2: within each name, concrete ALPNs inherit the ""-ALPN paths.
        for apfb in map.values_mut() {
            let default_paths: Vec<(String, usize)> = apfb
                .get("")
                .map(|pfb| pfb.iter().map(|(p, i)| (p.clone(), *i)).collect())
                .unwrap_or_default();
            if default_paths.is_empty() {
                continue;
            }
            for (alpn, pfb) in apfb.iter_mut() {
                if alpn.is_empty() {
                    continue;
                }
                for (path, idx) in &default_paths {
                    pfb.entry(path.clone()).or_insert(*idx);
                }
            }
        }

        // Pass 3: specific names inherit the default name's ALPN buckets.
        let default_tree: Vec<(String, Vec<(String, usize)>)> = map
            .get("")
            .map(|d| {
                d.iter()
                    .map(|(alpn, pfb)| {
                        (
                            alpn.clone(),
                            pfb.iter().map(|(p, i)| (p.clone(), *i)).collect(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        for (name, apfb) in map.iter_mut() {
            if name.is_empty() {
                continue;
            }
            for (alpn, default_paths) in &default_tree {
                let pfb = apfb.entry(alpn.clone()).or_default();
                for (path, idx) in default_paths {
                    pfb.entry(path.clone()).or_insert(*idx);
                }
            }
        }

        Self { entries, map }
    }

    /// Route one decrypted first block.
    ///
    /// `server_name` and `alpn` are matched case-insensitively (lowercased
    /// first). The path is extracted from `first` only when
    /// the matched ALPN bucket actually distinguishes paths. Returns `None`
    /// when any level lacks both a concrete and a default entry; the
    /// connection is disconnected in that case.
    pub fn route(&self, server_name: &str, alpn: &str, first: &[u8]) -> Option<&FallbackEntry> {
        let name = server_name.to_lowercase();
        let alpn = alpn.to_lowercase();

        // Name level: exact hit, else the longest contained non-empty key,
        // else "". The substring search is gated on the table shape
        // (skipped when the table is only the default entry), and starts
        // from "" so a longer-than-key SNI never matches itself.
        let mut name_key: &str = &name;
        let substring_search = (self.map.len() > 1 || !self.map.contains_key(""))
            && !name.is_empty()
            && !self.map.contains_key(&name);
        if substring_search {
            name_key = "";
            for key in self.map.keys() {
                if !key.is_empty() && name.contains(key.as_str()) && key.len() > name_key.len() {
                    name_key = key;
                }
            }
        }
        let apfb = self.map.get(name_key).or_else(|| self.map.get(""))?;

        // ALPN level: exact hit, else "".
        let alpn_key = if apfb.contains_key(&alpn) { &alpn } else { "" };
        let pfb = apfb.get(alpn_key)?;

        // Path level: extracted from the request line only when this bucket
        // distinguishes paths; a miss falls back to the bucket default.
        let mut path = "";
        if (pfb.len() > 1 || !pfb.contains_key(""))
            && let Some(candidate) = extract_request_path(first)
            && pfb.contains_key(candidate)
        {
            path = candidate;
        }
        pfb.get(path).map(|&idx| &self.entries[idx])
    }

    /// Route one connection to its fallback destination: connect, prefix
    /// the configured PROXY protocol header, replay `first`, then relay
    /// bidirectionally until either side closes.
    ///
    /// Returns `Ok(None)` when no route matches — the caller closes the
    /// connection quietly (a disconnect is the no-route outcome).
    pub async fn relay<S>(
        &self,
        mut transport: S,
        local_addr: Option<SocketAddr>,
        peer_addr: SocketAddr,
        server_name: &str,
        alpn: &str,
        first: Bytes,
    ) -> crate::error::ProxyResult<Option<FallbackStats>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let entry = match self.route(server_name, alpn, &first) {
            Some(entry) => entry,
            None => return Ok(None),
        };
        info!(
            "fallback route: sni={:?} alpn={:?} dest={} xver={}",
            server_name, alpn, entry.dest, entry.xver
        );

        let mut dest = dial_with_timeout(&entry.dest, DEFAULT_CONNECT_TIMEOUT)
            .await
            .map_err(|e| ProxyError::Connection(e.to_string()))?;
        if entry.xver > 0 {
            let header = proxy_header(entry.xver, local_addr, Some(peer_addr));
            dest.write_all(&header).await.map_err(|e| {
                ProxyError::Connection(format!(
                    "failed to write PROXY header to {}: {}",
                    entry.dest, e
                ))
            })?;
        }
        dest.write_all(&first).await.map_err(|e| {
            ProxyError::Connection(format!(
                "failed to replay first bytes to {}: {}",
                entry.dest, e
            ))
        })?;

        copy_bidirectional(&mut transport, &mut dest)
            .await
            .map(Some)
            .map_err(|e| ProxyError::Connection(e.to_string()))
    }
}

/// Extract the HTTP request path from the first decrypted block:
/// - blocks shorter than 18 bytes and h2c prefaces (`*` at byte 4) yield
///   no path;
/// - a `/` preceded by a space is searched at bytes 4..=8;
/// - the path runs from there to the first `?` or space within the next
///   64 bytes;
/// - a `\r`/`\n` (or the end of the block) before either means no path.
pub(crate) fn extract_request_path(first: &[u8]) -> Option<&str> {
    if first.len() < 18 || first[4] == b'*' {
        return None;
    }
    for i in 4..=8usize {
        if first[i] == b'/' && first[i - 1] == b' ' {
            let search = first.len().min(64);
            let mut j = i + 1;
            while j < search {
                match first[j] {
                    b'\r' | b'\n' => return None,
                    b'?' | b' ' => return std::str::from_utf8(&first[i..j]).ok(),
                    _ => j += 1,
                }
            }
            return None;
        }
    }
    None
}

/// Build the PROXY protocol header prefixed before the fallback traffic.
///
/// `xver` 1 emits the text v1 line, `xver` 2 the binary v2 header
/// (AF_INET/AF_INET6 + STREAM, byte-identical). When either
/// address is unavailable — or the two ends disagree on the address family,
/// which would otherwise emit a malformed header — the standard UNKNOWN
/// form is sent instead.
pub(crate) fn proxy_header(
    xver: u8,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
) -> Vec<u8> {
    let mut out = Vec::new();
    match (xver, local, peer) {
        (1, Some(local), Some(peer)) if local.is_ipv4() == peer.is_ipv4() => {
            let family = if peer.is_ipv4() { "TCP4" } else { "TCP6" };
            out.extend_from_slice(
                format!(
                    "PROXY {family} {} {} {} {}\r\n",
                    peer.ip(),
                    local.ip(),
                    peer.port(),
                    local.port()
                )
                .as_bytes(),
            );
        }
        (2, Some(local), Some(peer)) if local.is_ipv4() == peer.is_ipv4() => {
            out.extend_from_slice(&PROXY_V2_SIG);
            match (peer.ip(), local.ip()) {
                (std::net::IpAddr::V4(p), std::net::IpAddr::V4(l)) => {
                    out.extend_from_slice(&[0x21, 0x11, 0x00, 0x0C]);
                    out.extend_from_slice(&p.octets());
                    out.extend_from_slice(&l.octets());
                }
                (std::net::IpAddr::V6(p), std::net::IpAddr::V6(l)) => {
                    out.extend_from_slice(&[0x21, 0x21, 0x00, 0x24]);
                    out.extend_from_slice(&p.octets());
                    out.extend_from_slice(&l.octets());
                }
                _ => unreachable!("address families checked equal"),
            }
            out.extend_from_slice(&peer.port().to_be_bytes());
            out.extend_from_slice(&local.port().to_be_bytes());
        }
        _ => {
            if xver == 1 {
                out.extend_from_slice(b"PROXY UNKNOWN\r\n");
            } else if xver == 2 {
                out.extend_from_slice(&PROXY_V2_SIG);
                out.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
            }
        }
    }
    out
}
