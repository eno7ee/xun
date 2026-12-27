//! Canned DNS message builders shared by the wire and resolver tests
//! (`#[cfg(test)]` only): minimal RFC 1035 messages with one question and
//! pointer-compressed answer names.

/// Question name offset in the messages built here (12-byte header).
pub(crate) const NAME_AT: u16 = 12;

/// Header with QR set and the given transaction id / RCODE / section counts.
pub(crate) fn header(id: u16, rcode: u16, qdcount: u16, ancount: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(0x8000 | rcode).to_be_bytes());
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&(ancount as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
    out
}

/// Wire form of a question name (`www.example.com` → labels + root).
pub(crate) fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        if label.is_empty() {
            continue; // tolerate trailing dots
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// Question section (type A or AAAA, class IN).
pub(crate) fn question(name: &str, want_a: bool) -> Vec<u8> {
    let mut out = encode_name(name);
    out.extend_from_slice(&(if want_a { 1u16 } else { 28 }).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

/// A record with a compression pointer as the answer name.
pub(crate) fn answer_a(ip: [u8; 4], ttl: u32) -> Vec<u8> {
    answer(NAME_AT, 1, ttl, &ip)
}

/// AAAA record with a compression pointer as the answer name.
pub(crate) fn answer_aaaa(ip: [u8; 16], ttl: u32) -> Vec<u8> {
    answer(NAME_AT, 28, ttl, &ip)
}

/// CNAME record with a compression pointer as the answer name.
pub(crate) fn answer_cname(target: &str, ttl: u32) -> Vec<u8> {
    let mut rdata = encode_name(target);
    rdata.pop(); // RDLENGTH covers the embedded name without the terminator
    answer(NAME_AT, 5, ttl, &rdata)
}

/// One answer record: `name` (raw, may be a pointer), type, TTL and rdata.
pub(crate) fn answer(name_at: u16, rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut out = name_pointer(name_at);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // class IN
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

/// Compression pointer to the given message offset.
pub(crate) fn name_pointer(at: u16) -> Vec<u8> {
    vec![0xC0 | (at >> 8) as u8, (at & 0xFF) as u8]
}

/// A complete NOERROR response with one question and the given answers.
pub(crate) fn response(id: u16, rcode: u16, answers: &[Vec<u8>]) -> Vec<u8> {
    let mut out = header(id, rcode, 1, answers.len());
    out.extend_from_slice(&question("www.example.com", true));
    for a in answers {
        out.extend_from_slice(a);
    }
    out
}

/// Parse a query into `(transaction id, qname, is A query)`. Test-only
/// reverse of [`super::build_query`]; `None` for anything it cannot read.
pub(crate) fn parse_query(message: &[u8]) -> Option<(u16, String, bool)> {
    if message.len() < 17 {
        return None;
    }
    let id = u16::from_be_bytes([message[0], message[1]]);
    let mut labels = Vec::new();
    let mut at = 12;
    loop {
        let len = *message.get(at)?;
        at += 1;
        if len == 0 {
            break;
        }
        labels.push(String::from_utf8_lossy(message.get(at..at + len as usize)?).into_owned());
        at += len as usize;
    }
    let qtype = u16::from_be_bytes([*message.get(at)?, *message.get(at + 1)?]);
    Some((id, labels.join("."), qtype == 1))
}
