//! Minimal v2ray geo database (`.dat`) reader.
//!
//! Decodes the protobuf wire-format subset used by the geo database
//! messages: `GeoSiteList`/`GeoSite`/`Domain`
//! and `GeoIPList`/`GeoIP`/`CIDR`. Production decodes only the requested
//! country section (the section decoders); the full-list walk lives in the
//! `xray-bin` asset census test, which cross-checks the wire understanding
//! independently. Wire primitives come from the shared
//! `crate::stats::stats_proto` cursor; only varint and length-delimited fields
//! occur, unknown fields (geosite `attribute`, future additions) are skipped
//! per the wire rules. Decoding happens once at startup; the data plane
//! only sees the converted matchers.

use std::collections::HashMap;
use std::ops::Range;

use crate::error::{ProxyError, ProxyResult};
use crate::stats::stats_proto::{DecodeError, Reader, WIRE_LEN, WIRE_VARINT};

/// Map a structural wire failure onto the geodata error shape.
fn geo_err(e: DecodeError) -> ProxyError {
    ProxyError::Config(format!("geo database: {}", e.0))
}

/// Domain match kind of a geosite entry (`config.proto` `Domain.Type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeoDomainKind {
    /// Substring match (`Plain`).
    Plain,
    /// Regular-expression match (`Regex`).
    Regex,
    /// Root-domain match: equal or a subdomain (`Domain`).
    Domain,
    /// Exact match (`Full`).
    Full,
}

/// One borrowed geosite domain entry: `value` slices the payload passed to
/// the decoder, so it lives only as long as that buffer.
#[derive(Debug)]
pub(crate) struct GeoDomainEntryRef<'a> {
    /// Which of the four domain types this entry uses.
    pub kind: GeoDomainKind,
    /// Match value as stored in the database (typically lowercase).
    pub value: &'a str,
}

/// One borrowed CIDR block: `ip` slices the payload passed to the decoder.
#[derive(Debug)]
pub(crate) struct GeoCidrRef<'a> {
    /// Address bytes, 4 (IPv4) or 16 (IPv6).
    pub ip: &'a [u8],
    /// Number of leading one bits of the mask.
    pub prefix: u32,
}

/// A geo database indexed through the last fully scanned top-level field.
/// The first section for each case-sensitive code wins. Only requested
/// sections have their nested entries decoded and validated.
pub(crate) struct GeoFile {
    bytes: Vec<u8>,
    cursor: usize,
    sections: HashMap<String, Section>,
}

#[derive(Clone)]
struct Section {
    range: Range<usize>,
    count: usize,
    reverse_match: bool,
}

impl GeoFile {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            cursor: 0,
            sections: HashMap::new(),
        }
    }

    /// Borrow the domains of a geosite section, or return `None` if absent.
    pub(crate) fn domains(
        &mut self,
        code: &str,
    ) -> ProxyResult<Option<Vec<GeoDomainEntryRef<'_>>>> {
        let Some(section) = self.section(code)? else {
            return Ok(None);
        };
        decode_section_values(&self.bytes[section.range], section.count, decode_domain_ref)
            .map(Some)
    }

    /// Borrow the CIDRs of a geoip section, rejecting reverse matches only
    /// for the requested code.
    pub(crate) fn cidrs(&mut self, code: &str) -> ProxyResult<Option<Vec<GeoCidrRef<'_>>>> {
        let Some(section) = self.section(code)? else {
            return Ok(None);
        };
        if section.reverse_match {
            return Err(config_err(format!(
                "geoip entry {code:?} uses reverse_match, which is not supported"
            )));
        }
        decode_section_values(&self.bytes[section.range], section.count, decode_cidr_ref).map(Some)
    }

    fn section(&mut self, code: &str) -> ProxyResult<Option<Section>> {
        if !self.sections.contains_key(code) {
            self.index_until(code).map_err(geo_err)?;
        }
        Ok(self.sections.get(code).cloned())
    }

    fn index_until(&mut self, code: &str) -> Result<(), DecodeError> {
        let base = self.cursor;
        let mut reader = Reader::new(&self.bytes[base..]);
        while !reader.at_end() {
            let (field, wire) = reader.tag()?;
            let indexed = if field == 1 && wire == WIRE_LEN {
                let entry = reader.bytes()?;
                scan_section(entry, base + reader.position())?
            } else {
                reader.skip(wire)?;
                None
            };
            self.cursor = base + reader.position();
            if let Some((name, section)) = indexed {
                self.sections.entry(name.to_owned()).or_insert(section);
                if name == code {
                    break;
                }
            }
        }
        Ok(())
    }
}

fn scan_section(bytes: &[u8], end: usize) -> Result<Option<(&str, Section)>, DecodeError> {
    let mut name = None;
    let mut section = Section {
        range: end - bytes.len()..end,
        count: 0,
        reverse_match: false,
    };
    let mut reader = Reader::new(bytes);
    while !reader.at_end() {
        match reader.tag()? {
            (1, WIRE_LEN) => name = Some(reader.str()?),
            (2, WIRE_LEN) => {
                reader.bytes()?;
                section.count += 1;
            }
            (3, WIRE_VARINT) => section.reverse_match |= reader.uvarint()? != 0,
            (_, wire) => reader.skip(wire)?,
        }
    }
    Ok(name.map(|name| (name, section)))
}

fn decode_section_values<'a, T>(
    bytes: &'a [u8],
    count: usize,
    decode: impl Fn(&'a [u8]) -> ProxyResult<T>,
) -> ProxyResult<Vec<T>> {
    let mut values = Vec::with_capacity(count);
    let mut reader = Reader::new(bytes);
    while !reader.at_end() {
        let (field, wire) = reader.tag().map_err(geo_err)?;
        if field == 2 && wire == WIRE_LEN {
            values.push(decode(reader.bytes().map_err(geo_err)?)?);
        } else {
            reader.skip(wire).map_err(geo_err)?;
        }
    }
    Ok(values)
}

/// Match-kind of a geosite domain entry from its wire discriminant.
fn parse_domain_kind(raw: u64) -> ProxyResult<GeoDomainKind> {
    Ok(match raw {
        0 => GeoDomainKind::Plain,
        1 => GeoDomainKind::Regex,
        2 => GeoDomainKind::Domain,
        3 => GeoDomainKind::Full,
        other => {
            return Err(config_err(format!(
                "geosite domain type {other} out of range"
            )));
        }
    })
}

fn decode_domain_ref<'a>(bytes: &'a [u8]) -> ProxyResult<GeoDomainEntryRef<'a>> {
    let mut kind: Option<GeoDomainKind> = None;
    let mut value: Option<&'a str> = None;
    let mut reader = Reader::new(bytes);
    while !reader.at_end() {
        let (field, wire) = reader.tag().map_err(geo_err)?;
        match (field, wire) {
            (1, WIRE_VARINT) => kind = Some(parse_domain_kind(reader.uvarint().map_err(geo_err)?)?),
            (2, WIRE_LEN) => value = Some(reader.str().map_err(geo_err)?),
            _ => reader.skip(wire).map_err(geo_err)?,
        }
    }
    let kind = kind.ok_or_else(|| config_err("geosite domain entry missing type".to_string()))?;
    Ok(GeoDomainEntryRef {
        kind,
        value: value.unwrap_or(""),
    })
}

fn decode_cidr_ref(bytes: &[u8]) -> ProxyResult<GeoCidrRef<'_>> {
    let mut ip: Option<&[u8]> = None;
    let mut prefix: Option<u32> = None;
    let mut reader = Reader::new(bytes);
    while !reader.at_end() {
        let (field, wire) = reader.tag().map_err(geo_err)?;
        match (field, wire) {
            (1, WIRE_LEN) => ip = Some(reader.bytes().map_err(geo_err)?),
            (2, WIRE_VARINT) => prefix = Some(reader.uvarint().map_err(geo_err)? as u32),
            _ => reader.skip(wire).map_err(geo_err)?,
        }
    }
    let ip = ip.unwrap_or(&[]);
    if !matches!(ip.len(), 4 | 16) {
        return Err(config_err(format!(
            "geoip CIDR address must be 4 or 16 bytes, got {}",
            ip.len()
        )));
    }
    Ok(GeoCidrRef {
        ip,
        prefix: prefix.unwrap_or(0),
    })
}

fn config_err(message: String) -> ProxyError {
    ProxyError::Config(format!("geo database: {message}"))
}

/// Minimal protobuf encoder for test fixtures, shared with the router's
/// geo tests and kept next to the decoder it mirrors so the byte layout
/// stays in sync.
#[cfg(test)]
pub(crate) mod fixtures {
    use crate::stats::stats_proto::{WIRE_LEN, WIRE_VARINT};

    pub(crate) fn varint(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
        out
    }

    pub(crate) fn tag(field: u64, wire: u64) -> Vec<u8> {
        varint((field << 3) | wire)
    }

    pub(crate) fn len_delimited(field: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = tag(field, WIRE_LEN);
        out.extend(varint(payload.len() as u64));
        out.extend_from_slice(payload);
        out
    }

    pub(crate) fn domain(kind: u64, value: &str) -> Vec<u8> {
        let mut out = tag(1, WIRE_VARINT);
        out.extend(varint(kind));
        out.extend(len_delimited(2, value.as_bytes()));
        out
    }

    pub(crate) fn geo_site(cc: &str, domains: &[Vec<u8>]) -> Vec<u8> {
        let mut out = len_delimited(1, cc.as_bytes());
        for d in domains {
            out.extend(len_delimited(2, d));
        }
        out
    }

    /// Whole `geosite.dat` payload from country sections.
    pub(crate) fn geo_site_list(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in entries {
            out.extend(len_delimited(1, entry));
        }
        out
    }

    pub(crate) fn cidr(ip: &[u8], prefix: u64) -> Vec<u8> {
        let mut out = len_delimited(1, ip);
        out.extend(tag(2, WIRE_VARINT));
        out.extend(varint(prefix));
        out
    }

    pub(crate) fn geo_ip(cc: &str, cidrs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = len_delimited(1, cc.as_bytes());
        for c in cidrs {
            out.extend(len_delimited(2, c));
        }
        out
    }

    /// Whole `geoip.dat` payload from country sections.
    pub(crate) fn geo_ip_list(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in entries {
            out.extend(len_delimited(1, entry));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    #[test]
    fn section_index_reuses_skipped_sites_without_rewinding_or_scanning_past_a_hit() {
        let mut first = geo_site("OLD", &[domain(3, "a.test")]);
        first.extend(len_delimited(1, b"A"));
        let mut bytes = geo_site_list(&[first, geo_site("B", &[])]);
        let after_b = bytes.len();
        bytes.extend(geo_site_list(&[geo_site("C", &[])]));
        let end = bytes.len();
        let mut file = GeoFile::new(bytes);

        assert!(file.domains("B").unwrap().is_some());
        assert_eq!(file.cursor, after_b);
        assert_eq!(file.domains("A").unwrap().unwrap()[0].value, "a.test");
        assert_eq!(file.cursor, after_b);
        assert!(file.domains("OLD").unwrap().is_none());
        assert_eq!(file.cursor, end);
        assert!(file.domains("MISSING").unwrap().is_none());
        assert!(file.domains("C").unwrap().is_some());
        assert_eq!(file.cursor, end);
    }

    #[test]
    fn skipped_geoip_section_rejects_any_nonzero_reverse_match_when_requested() {
        let mut reversed = geo_ip("A", &[]);
        for value in [2, 0] {
            reversed.extend(tag(3, WIRE_VARINT));
            reversed.extend(varint(value));
        }
        let mut file = GeoFile::new(geo_ip_list(&[reversed, geo_ip("B", &[])]));
        assert!(file.cidrs("B").unwrap().is_some());
        let err = file.cidrs("A").unwrap_err();
        assert!(err.to_string().contains("reverse_match"));
    }

    #[test]
    fn decodes_all_domain_kinds_and_sections() {
        let mut bytes = len_delimited(
            1,
            &geo_site(
                "CN",
                &[
                    domain(0, "baidu"),
                    domain(1, r"^ads?\.cn$"),
                    domain(2, "example.cn"),
                    domain(3, "www.example.cn"),
                ],
            ),
        );
        bytes.extend(len_delimited(1, &geo_site("XX", &[domain(3, "x.test")])));

        let mut file = GeoFile::new(bytes);
        let domains = file.domains("CN").expect("decode").expect("section found");
        assert_eq!(domains.len(), 4);
        assert_eq!(domains[0].kind, GeoDomainKind::Plain);
        assert_eq!(domains[0].value, "baidu");
        assert_eq!(domains[1].kind, GeoDomainKind::Regex);
        assert_eq!(domains[2].kind, GeoDomainKind::Domain);
        assert_eq!(domains[3].kind, GeoDomainKind::Full);
        let domains = file.domains("XX").expect("decode").expect("section found");
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].value, "x.test");
    }

    #[test]
    fn skips_unknown_fields_and_attributes() {
        let mut domain = domain(0, "baidu");
        let attr = len_delimited(1, b"ext");
        domain.extend(len_delimited(3, &attr));
        let mut bytes = len_delimited(1, &geo_site("CN", &[domain]));
        bytes.extend(tag(9, WIRE_VARINT));
        bytes.extend(varint(7));

        let mut file = GeoFile::new(bytes);
        let domains = file.domains("CN").expect("decode").expect("section found");
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].value, "baidu");
        assert!(file.domains("XX").unwrap().is_none());
    }

    #[test]
    fn decodes_v4_and_v6_cidrs() {
        let bytes = len_delimited(
            1,
            &geo_ip(
                "CN",
                &[
                    cidr(&[1, 2, 3, 0], 24),
                    cidr(&[0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 32),
                ],
            ),
        );
        let mut file = GeoFile::new(bytes);
        let cidrs = file.cidrs("CN").expect("decode").expect("section found");
        assert_eq!(cidrs.len(), 2);
        assert_eq!(cidrs[0].ip, &[1, 2, 3, 0]);
        assert_eq!(cidrs[0].prefix, 24);
        assert_eq!(cidrs[1].ip.len(), 16);
        assert_eq!(cidrs[1].prefix, 32);
    }

    #[test]
    fn section_decoder_returns_only_requested_site() {
        let mut bytes = len_delimited(1, &geo_site("XX", &[domain(3, "x.test")]));
        bytes.extend(len_delimited(
            1,
            &geo_site(
                "CN",
                &[domain(2, "example.cn"), domain(3, "www.example.cn")],
            ),
        ));

        let mut file = GeoFile::new(bytes);
        let domains = file.domains("CN").expect("decode").expect("section found");
        assert_eq!(domains.len(), 2);
        assert_eq!(domains[0].kind, GeoDomainKind::Domain);
        assert_eq!(domains[0].value, "example.cn");
        assert_eq!(domains[1].kind, GeoDomainKind::Full);
        assert_eq!(domains[1].value, "www.example.cn");
        assert!(file.domains("US").expect("decode").is_none());
        assert!(file.domains("cn").expect("decode").is_none());
    }

    #[test]
    fn section_decoder_enforces_reverse_match_on_matched_section() {
        let mut entry = geo_ip("CN", &[cidr(&[1, 2, 3, 0], 24)]);
        entry.extend(tag(3, WIRE_VARINT));
        entry.extend(varint(1));
        let mut bytes = len_delimited(1, &geo_ip("XX", &[cidr(&[9, 9, 9, 0], 24)]));
        bytes.extend(len_delimited(1, &entry));

        let mut file = GeoFile::new(bytes);
        let cidrs = file.cidrs("XX").expect("decode").expect("section found");
        assert_eq!(cidrs.len(), 1);
        assert_eq!(cidrs[0].ip, &[9, 9, 9, 0]);
        assert_eq!(cidrs[0].prefix, 24);
        let err = file.cidrs("CN").expect_err("reverse_match refuses");
        assert!(err.to_string().contains("reverse_match"));
        assert!(file.cidrs("US").expect("decode").is_none());
    }

    #[test]
    fn rejects_reverse_match_and_truncated_input() {
        let mut geo_ip_bytes = geo_ip("CN", &[cidr(&[1, 2, 3, 0], 24)]);
        geo_ip_bytes.extend(tag(3, WIRE_VARINT));
        geo_ip_bytes.extend(varint(1));
        let bytes = len_delimited(1, &geo_ip_bytes);
        let err = GeoFile::new(bytes)
            .cidrs("CN")
            .expect_err("reverse_match must fail");
        assert!(err.to_string().contains("reverse_match"));

        assert!(
            GeoFile::new(vec![0x0a, 0x10, 0x00]).domains("CN").is_err(),
            "truncated"
        );
        assert!(
            GeoFile::new(vec![0xff]).cidrs("CN").is_err(),
            "bare tag byte"
        );
    }

    #[test]
    fn rejects_bad_cidr_length_and_domain_type() {
        let bytes = len_delimited(1, &geo_ip("CN", &[cidr(&[1, 2, 3], 24)]));
        assert!(GeoFile::new(bytes).cidrs("CN").is_err());

        let mut bad_domain = tag(1, WIRE_VARINT);
        bad_domain.extend(varint(9));
        let bytes = len_delimited(1, &geo_site("CN", &[bad_domain]));
        assert!(GeoFile::new(bytes).domains("CN").is_err());
    }
}
