//! Canned DNS wire fixtures shared by the `xray-bin` integration tests:
//! minimal RFC 1035 queries and pointer-compressed canned answers.

#![allow(dead_code)]

/// Question name offset in the messages built here (12-byte header).
const NAME_AT: u16 = 12;

/// One query: RD header, QDCOUNT 1, the encoded name and the question
/// type/class.
pub fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(17 + name.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

/// A complete NOERROR-family response with one question and the given
/// answers.
pub fn build_message(id: u16, rcode: u16, name: &str, is_a: bool, records: &[Vec<u8>]) -> Vec<u8> {
    let mut message = header(id, rcode, 1, records.len());
    message.extend_from_slice(&question(name, is_a));
    for record in records {
        message.extend_from_slice(record);
    }
    message
}

/// Reverse of [`query`]: `(transaction id, qname, qtype)`. The qtype comes
/// from the question section, not from the message end, because queries may
/// carry an EDNS0 additional record. `None` for anything it cannot read.
pub fn parse_query(message: &[u8]) -> Option<(u16, String, u16)> {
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
        let end = at + len as usize;
        labels.push(String::from_utf8_lossy(message.get(at..end)?).into_owned());
        at = end;
    }
    let qtype = u16::from_be_bytes([*message.get(at)?, *message.get(at + 1)?]);
    Some((id, labels.join("."), qtype))
}

/// Header with QR set and the given transaction id, RCODE and section
/// counts.
fn header(id: u16, rcode: u16, qdcount: u16, ancount: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(0x8000 | rcode).to_be_bytes());
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&(ancount as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// Question section (type A or AAAA, class IN).
fn question(name: &str, is_a: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&(if is_a { 1u16 } else { 28 }).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

/// A record with a compression pointer as the answer name.
pub fn answer_a(ip: [u8; 4], ttl: u32) -> Vec<u8> {
    answer(NAME_AT, 1, ttl, &ip)
}

/// AAAA record with a compression pointer as the answer name.
pub fn answer_aaaa(ip: [u8; 16], ttl: u32) -> Vec<u8> {
    answer(NAME_AT, 28, ttl, &ip)
}

/// One answer record: pointer name, type, class IN, TTL and rdata.
fn answer(name_at: u16, rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut out = vec![0xC0 | (name_at >> 8) as u8, (name_at & 0xFF) as u8];
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}
