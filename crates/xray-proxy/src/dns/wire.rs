//! Minimal RFC 1035 DNS message codec: A / AAAA queries over UDP and
//! length-prefixed TCP. Only what the resolver needs — one question,
//! answer-section parsing with compression pointers, and nothing else
//! (no EDNS, no TSIG, no zone transfers).

use std::net::IpAddr;

use crate::error::{ProxyError, ProxyResult};

/// Query type A (IPv4).
const TYPE_A: u16 = 1;
/// Query type AAAA (IPv6).
const TYPE_AAAA: u16 = 28;
/// Internet class.
const CLASS_IN: u16 = 1;
/// Response flag in the header flags field.
const FLAG_QR: u16 = 0x8000;
/// Recursion-desired flag.
const FLAG_RD: u16 = 0x0100;
/// Recursion-available flag.
const FLAG_RA: u16 = 0x0080;
/// Authoritative-answer flag.
const FLAG_AA: u16 = 0x0040;
/// Header flags of every answer this module builds: `Response`,
/// `RecursionDesired`,
/// `RecursionAvailable`, `Authoritative`.
const ANSWER_FLAGS: u16 = FLAG_QR | FLAG_RD | FLAG_RA | FLAG_AA;
/// RCODE mask.
const RCODE_MASK: u16 = 0x000F;
/// RCODE NOERROR.
const RCODE_NOERROR: u16 = 0;
/// Compression pointer marker in a name label byte.
const POINTER_MARKER: u8 = 0xC0;

/// A build error (the codec only fails on malformed input).
#[derive(Debug)]
pub(crate) struct WireError(pub(crate) String);

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Build a query message for one address family. Returns the raw bytes and
/// the random 16-bit transaction ID.
pub(crate) fn build_query(domain: &str, want_a: bool) -> ProxyResult<(Vec<u8>, u16)> {
    let id: u16 = rand::random();
    let mut out = Vec::with_capacity(17 + domain.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(FLAG_RD).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    let qtype = if want_a { TYPE_A } else { TYPE_AAAA };
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ProxyError::Config(format!(
                "invalid DNS query label in {domain:?}"
            )));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0); // root label
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok((out, id))
}

/// A parsed upstream response: answer addresses (in wire order) and the
/// minimum TTL among them.
#[derive(Debug)]
pub(crate) struct Response {
    pub(crate) ips: Vec<IpAddr>,
    pub(crate) ttl: u32,
}

/// Parse a response message. `id` must match the query; the question name
/// is echoed back via compression pointers, so only the answer section is
/// walked. NXDOMAIN and other nonzero RCODEs return `None` (the caller
/// falls through to the next server in the serial query).
pub(crate) fn parse_response(
    message: &[u8],
    id: u16,
    want_a: bool,
) -> Result<Option<Response>, WireError> {
    if message.len() < 12 {
        return Err(WireError("truncated DNS header".into()));
    }
    if u16::from_be_bytes([message[0], message[1]]) != id {
        return Err(WireError("transaction id mismatch".into()));
    }
    let flags = u16::from_be_bytes([message[2], message[3]]);
    if flags & FLAG_QR == 0 {
        return Err(WireError("not a response".into()));
    }
    let rcode = flags & RCODE_MASK;
    if rcode != RCODE_NOERROR {
        return Ok(None);
    }
    let answers = u16::from_be_bytes([message[6], message[7]]);

    // Skip the question section: each label byte is either a length prefix
    // (values 1..=63) or a compression pointer (0xC0), terminated by 0.
    let mut at = 12;
    for _ in 0..u16::from_be_bytes([message[4], message[5]]) {
        loop {
            let Some(&len) = message.get(at) else {
                return Err(WireError("truncated question".into()));
            };
            at += 1;
            if len == 0 {
                break;
            }
            if len & POINTER_MARKER == POINTER_MARKER {
                at += 1; // pointer carries one more byte
                break;
            }
            at += len as usize;
        }
        at += 4; // QTYPE + QCLASS
    }

    let mut ips = Vec::new();
    let mut ttl = u32::MAX;
    for _ in 0..answers {
        // Skip the answer name (labels or a pointer).
        loop {
            let Some(&len) = message.get(at) else {
                return Err(WireError("truncated answer name".into()));
            };
            at += 1;
            if len == 0 {
                break;
            }
            if len & POINTER_MARKER == POINTER_MARKER {
                at += 1;
                break;
            }
            at += len as usize;
        }
        let rtype = read_u16(message, &mut at)?;
        let _rclass = read_u16(message, &mut at)?;
        let record_ttl = read_u32(message, &mut at)?;
        let rdlength = read_u16(message, &mut at)? as usize;
        let rdata = message
            .get(at..at + rdlength)
            .ok_or_else(|| WireError("truncated rdata".into()))?;
        at += rdlength;

        let matches = (rtype == TYPE_A && want_a && rdlength == 4)
            || (rtype == TYPE_AAAA && !want_a && rdlength == 16);
        if matches {
            // `matches` pins the length, so the copy cannot truncate.
            let ip = if want_a {
                let mut octets = [0u8; 4];
                octets.copy_from_slice(rdata);
                IpAddr::from(octets)
            } else {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                IpAddr::from(octets)
            };
            ips.push(ip);
            ttl = ttl.min(record_ttl);
        }
    }
    Ok(Some(Response { ips, ttl }))
}

/// A parsed client query: transaction id, question type and the lowercased
/// question name without a trailing dot (header plus the
/// first question; the rest of the message is never inspected).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedQuery {
    pub(crate) id: u16,
    pub(crate) qtype: u16,
    pub(crate) domain: String,
}

/// Parse the header and the first question of a client query. Malformed
/// input, a compression pointer inside the first question name (well-formed
/// queries carry it uncompressed) or the root name yield `None` — the
/// caller drops the message and keeps the connection alive.
pub(crate) fn parse_query(message: &[u8]) -> Option<ParsedQuery> {
    if message.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([message[0], message[1]]);
    let mut domain = String::with_capacity((message.len() - 12).min(255));
    let mut at = 12;
    loop {
        let &len = message.get(at)?;
        at += 1;
        if len == 0 {
            break;
        }
        if len & POINTER_MARKER == POINTER_MARKER {
            return None;
        }
        let label = message.get(at..at + len as usize)?;
        let label = std::str::from_utf8(label).ok()?;
        if !domain.is_empty() {
            domain.push('.');
        }
        domain.push_str(label);
        at += len as usize;
    }
    // QTYPE + QCLASS of the first question.
    let tail = message.get(at..at + 4)?;
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    if domain.is_empty() {
        return None;
    }
    if domain.is_ascii() {
        domain.make_ascii_lowercase();
    } else {
        domain = domain.to_lowercase();
    }
    Some(ParsedQuery { id, qtype, domain })
}

/// Build a hijack or reject answer: header flags `Response|RD|RA|AA` with `rcode` in
/// the low bits, the question echoed, and one A/AAAA record per address of
/// the matching family (an empty `ips` list means a reject). The record
/// TTL comes from
/// the resolver (hosts TTL, cache remainder or the upstream minimum).
pub(crate) fn build_answer(
    id: u16,
    qtype: u16,
    domain: &str,
    rcode: u16,
    ips: &[IpAddr],
    ttl: u32,
) -> ProxyResult<Vec<u8>> {
    let mut out = Vec::with_capacity(17 + domain.len() + 28 * ips.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&((ANSWER_FLAGS | (rcode & RCODE_MASK)).to_be_bytes()));
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT, patched below
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    encode_name(&mut out, domain)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());

    let mut answers = 0u16;
    for ip in ips {
        let (rtype, rdata): (u16, &[u8]) = match ip {
            IpAddr::V4(ip) => (TYPE_A, &ip.octets()),
            IpAddr::V6(ip) => (TYPE_AAAA, &ip.octets()),
        };
        // Name pointer to the question name at offset 12.
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        answers += 1;
    }
    out[6..8].copy_from_slice(&answers.to_be_bytes());
    Ok(out)
}

/// Append a wire-format name (uncompressed; no compression in the answers
/// this module builds — registered divergence, parity is behavioral).
fn encode_name(out: &mut Vec<u8>, domain: &str) -> ProxyResult<()> {
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ProxyError::Config(format!(
                "invalid DNS answer label in {domain:?}"
            )));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0); // root label
    Ok(())
}

fn read_u16(message: &[u8], at: &mut usize) -> Result<u16, WireError> {
    let bytes = message
        .get(*at..*at + 2)
        .ok_or_else(|| WireError("truncated field".into()))?;
    *at += 2;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(message: &[u8], at: &mut usize) -> Result<u32, WireError> {
    let bytes = message
        .get(*at..*at + 4)
        .ok_or_else(|| WireError("truncated field".into()))?;
    *at += 4;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod testutil;
