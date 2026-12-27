//! Wire codec tests: canned message round-trips, compression pointers,
//! RCODE handling and truncation.

use super::testutil::{
    NAME_AT, answer, answer_a, answer_aaaa, answer_cname, parse_query, response,
};
use super::*;
use proptest::prelude::*;
use std::net::{Ipv4Addr, Ipv6Addr};

#[test]
fn parsed_question_preserves_whole_name_case_mapping_and_label_boundaries() {
    for name in ["WWW.TeSt.EXAMPLE.Com", "ΟΣ.İ.Test", "ÉCOLE.Δ"] {
        let (mut message, id) = build_query(name, true).unwrap();
        let end = message.len();
        message.extend_from_slice(&[0xff; 1024]);
        let query = super::parse_query(&message).unwrap();
        assert_eq!(query.id, id);
        assert_eq!(query.domain, name.to_lowercase());
        for len in 0..end {
            assert!(super::parse_query(&message[..len]).is_none());
        }
    }
    let mut message = vec![0; 12];
    message.extend_from_slice(&[1, 0xc3, 1, 0xa9, 0, 0, 1, 0, 1]);
    assert!(super::parse_query(&message).is_none());
}

#[test]
fn query_encodes_labels_types_and_id() {
    let (message, id) = build_query("www.example.com", true).unwrap();
    assert_eq!(id, u16::from_be_bytes([message[0], message[1]]));
    assert_eq!(u16::from_be_bytes([message[2], message[3]]), FLAG_RD);
    assert_eq!(u16::from_be_bytes([message[4], message[5]]), 1); // QDCOUNT
    assert_eq!(
        &message[12..28],
        &[
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm'
        ]
    );
    assert_eq!(message[28], 0); // root label
    assert_eq!(u16::from_be_bytes([message[29], message[30]]), TYPE_A);
    assert_eq!(u16::from_be_bytes([message[31], message[32]]), CLASS_IN);

    assert_eq!(
        parse_query(&message),
        Some((id, "www.example.com".into(), true))
    );

    let (message, id) = build_query("www.example.com", false).unwrap();
    assert_eq!(u16::from_be_bytes([message[29], message[30]]), TYPE_AAAA);
    assert_eq!(
        parse_query(&message),
        Some((id, "www.example.com".into(), false))
    );

    // A single label (no dot) is a valid name.
    build_query("localhost", true).unwrap();
}

#[test]
fn query_rejects_empty_and_oversized_labels() {
    // Trailing dot produces an empty label.
    assert!(build_query("example.com.", true).is_err());
    assert!(build_query("a..b", true).is_err());
    let long = "a".repeat(64);
    assert!(build_query(&long, true).is_err());
    // 63 characters is the label limit.
    build_query(&"a".repeat(63), true).unwrap();
}

#[test]
fn response_roundtrip_a_and_aaaa() {
    let message = response(0x1234, 0, &[answer_a([192, 0, 2, 1], 300)]);
    let parsed = parse_response(&message, 0x1234, true).unwrap().unwrap();
    assert_eq!(parsed.ips, vec![IpAddr::from([192, 0, 2, 1])]);
    assert_eq!(parsed.ttl, 300);

    let message = response(0x1234, 0, &[answer_aaaa(Ipv6Addr::LOCALHOST.octets(), 60)]);
    let parsed = parse_response(&message, 0x1234, false).unwrap().unwrap();
    assert_eq!(parsed.ips, vec![IpAddr::from(Ipv6Addr::LOCALHOST)]);
    assert_eq!(parsed.ttl, 60);
}

#[test]
fn response_family_mismatch_yields_no_addresses() {
    // An A-only answer parsed as an AAAA query collects nothing but is not
    // an error: the caller decides, and an empty answer means it moves on
    // to the next server.
    let message = response(7, 0, &[answer_a([192, 0, 2, 1], 300)]);
    let parsed = parse_response(&message, 7, false).unwrap().unwrap();
    assert!(parsed.ips.is_empty());
}

#[test]
fn nxdomain_returns_none_not_error() {
    // Any nonzero RCODE maps to "no answer from this server".
    assert!(
        parse_response(&response(7, 3, &[answer_a([192, 0, 2, 1], 300)]), 7, true)
            .unwrap()
            .is_none()
    );
}

#[test]
fn transaction_id_mismatch_is_an_error() {
    let message = response(7, 0, &[]);
    assert!(parse_response(&message, 8, true).is_err());
}

#[test]
fn query_flag_absent_is_an_error() {
    let mut message = response(7, 0, &[]);
    message[2] = 0; // clear QR
    assert!(parse_response(&message, 7, true).is_err());
}

#[test]
fn truncated_header_is_an_error() {
    assert!(parse_response(&response(7, 0, &[])[..11], 7, true).is_err());
}

#[test]
fn unmatched_record_types_are_skipped() {
    // CNAME first (the usual rewrite chain), A after: only the A record is
    // collected and only matched records count toward the minimum TTL.
    let message = response(
        7,
        0,
        &[
            answer_cname("www.example.com", 3600),
            answer_a([192, 0, 2, 1], 300),
        ],
    );
    let parsed = parse_response(&message, 7, true).unwrap().unwrap();
    assert_eq!(parsed.ips, vec![IpAddr::from([192, 0, 2, 1])]);
    assert_eq!(parsed.ttl, 300);
}

#[test]
fn multiple_answers_take_the_minimum_ttl() {
    let message = response(
        7,
        0,
        &[
            answer_a([192, 0, 2, 1], 300),
            answer_a([192, 0, 2, 2], 30),
            answer_a([192, 0, 2, 3], 120),
        ],
    );
    let parsed = parse_response(&message, 7, true).unwrap().unwrap();
    assert_eq!(parsed.ips.len(), 3);
    assert_eq!(parsed.ttl, 30);
}

#[test]
fn zero_answers_yields_an_empty_response() {
    let parsed = parse_response(&response(7, 0, &[]), 7, true)
        .unwrap()
        .unwrap();
    assert!(parsed.ips.is_empty());
    assert_eq!(parsed.ttl, u32::MAX); // sentinel: nothing to cache
}

#[test]
fn truncated_rdata_is_an_error() {
    let mut message = response(7, 0, &[answer_a([192, 0, 2, 1], 300)]);
    message.truncate(message.len() - 2);
    assert!(parse_response(&message, 7, true).is_err());
}

#[test]
fn truncated_answer_name_is_an_error() {
    let mut message = response(7, 0, &[answer_a([192, 0, 2, 1], 300)]);
    // Cut between the question and the answer name: the first answer-name
    // byte is missing entirely.
    let answers_at = 12 + 17 + 4; // header + question + root label + qtype/qclass
    message.truncate(answers_at);
    assert!(parse_response(&message, 7, true).is_err());
}

#[test]
fn answer_name_in_full_labels_is_skipped() {
    // An uncompressed answer name (labels, not a pointer) is walked past.
    let mut message = response(7, 0, &[]);
    message.truncate(12 + 17 + 4); // header + question only
    message[6..8].copy_from_slice(&1u16.to_be_bytes()); // one answer
    let rdata = [192, 0, 2, 1];
    message.extend_from_slice(&super::testutil::encode_name("www.example.com"));
    message.extend_from_slice(&1u16.to_be_bytes()); // A
    message.extend_from_slice(&1u16.to_be_bytes()); // IN
    message.extend_from_slice(&300u32.to_be_bytes());
    message.extend_from_slice(&4u16.to_be_bytes());
    message.extend_from_slice(&rdata);
    let parsed = parse_response(&message, 7, true).unwrap().unwrap();
    assert_eq!(parsed.ips, vec![IpAddr::from(Ipv4Addr::new(192, 0, 2, 1))]);
}

#[test]
fn aaaa_rdata_length_is_enforced() {
    // AAAA-typed record with a 4-byte rdata: the type/length pair must both
    // match before the record is collected.
    let message = response(7, 0, &[answer(NAME_AT, 28, 60, &[192, 0, 2, 1])]);
    let parsed = parse_response(&message, 7, false).unwrap().unwrap();
    assert!(parsed.ips.is_empty());
}

// --- the outbound-side query parse and answer build ---

#[test]
fn outbound_parse_query_reads_header_and_first_question() {
    let (message, id) = build_query("www.Example.COM", true).unwrap();
    let parsed = super::parse_query(&message).unwrap();
    assert_eq!(parsed.id, id);
    assert_eq!(parsed.qtype, TYPE_A);
    // The name is lowercased and carries no trailing dot, ready for the
    // rule matchers.
    assert_eq!(parsed.domain, "www.example.com");

    let (message, _) = build_query("v6.example", false).unwrap();
    let parsed = super::parse_query(&message).unwrap();
    assert_eq!(parsed.qtype, TYPE_AAAA);
    assert_eq!(parsed.domain, "v6.example");
}

#[test]
fn outbound_parse_query_rejects_malformed_and_root() {
    assert!(super::parse_query(&[]).is_none());
    assert!(super::parse_query(&[0u8; 11]).is_none()); // header only
    // A compression pointer inside the first question name: not a
    // well-formed query.
    let mut pointer_name = vec![0u8; 12];
    pointer_name.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
    assert!(super::parse_query(&pointer_name).is_none());
    // Root name (zero labels): nothing to match.
    let mut root = vec![0u8; 12];
    root.extend_from_slice(&[0, 0, 1, 0, 1]);
    assert!(super::parse_query(&root).is_none());
    // Truncated qtype/class.
    let mut truncated = build_query("a.test", true).unwrap().0;
    truncated.truncate(truncated.len() - 2);
    assert!(super::parse_query(&truncated).is_none());
}

#[test]
fn outbound_build_answer_hijack_layout() {
    let ips = [IpAddr::from(Ipv4Addr::new(192, 0, 2, 1))];
    let message = super::build_answer(0x1234, TYPE_A, "hi.test", 0, &ips, 42).unwrap();

    assert_eq!(u16::from_be_bytes([message[0], message[1]]), 0x1234);
    // Response | RD | RA | AA, RCODE 0 (0x8000 | 0x0100 | 0x0080 | 0x0040).
    assert_eq!(u16::from_be_bytes([message[2], message[3]]), 0x81C0);
    assert_eq!(u16::from_be_bytes([message[4], message[5]]), 1); // QDCOUNT
    assert_eq!(u16::from_be_bytes([message[6], message[7]]), 1); // ANCOUNT

    // The question is echoed uncompressed; the answer name is a pointer
    // to offset 12.
    let answers_at = 12 + 9 + 4; // header + name("hi.test") + qtype/qclass
    assert_eq!(
        &message[12..21],
        &[2, b'h', b'i', 4, b't', b'e', b's', b't', 0]
    );
    assert_eq!(&message[answers_at..answers_at + 2], &[0xC0, 0x0C]);
    assert_eq!(
        u16::from_be_bytes(message[answers_at + 2..answers_at + 4].try_into().unwrap()),
        TYPE_A
    );

    // parse_response consumes it back (want_a matches the record).
    let parsed = parse_response(&message, 0x1234, true).unwrap().unwrap();
    assert_eq!(parsed.ips, ips);
    assert_eq!(parsed.ttl, 42);
}

#[test]
fn outbound_build_answer_reject_and_family_filter() {
    // A reject: no records, the rule rcode in the low bits.
    let message = super::build_answer(9, 255, "any.test", 5, &[], 0).unwrap();
    assert_eq!(
        u16::from_be_bytes([message[2], message[3]]) & super::RCODE_MASK,
        5
    );
    assert_eq!(u16::from_be_bytes([message[6], message[7]]), 0);
    // The question qtype is echoed regardless of the rcode.
    let parsed = parse_response(&message, 9, true);
    // RCODE 5 short-circuits to None (no answers); the parse itself is
    // the check that the message is well-formed.
    assert!(matches!(parsed, Ok(None)));

    // A family mismatch is filtered out: A query, IPv6-only answer set.
    let v6 = [IpAddr::from(Ipv6Addr::LOCALHOST)];
    let message = super::build_answer(3, TYPE_A, "mix.test", 0, &v6, 10).unwrap();
    let parsed = parse_response(&message, 3, true).unwrap().unwrap();
    assert!(parsed.ips.is_empty());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn wire_parsers_never_panic_on_arbitrary_bytes(
        data in prop::collection::vec(any::<u8>(), 0..2048),
    ) {
        let _ = super::parse_query(&data);
        let _ = parse_response(&data, 0x1234, true);
        let _ = parse_response(&data, 0x1234, false);
    }

    #[test]
    fn query_build_parse_roundtrip(
        labels in prop::collection::vec("[a-z0-9]{1,63}", 1..5),
        want_a in any::<bool>(),
    ) {
        let domain = labels.join(".");
        let (message, id) = build_query(&domain, want_a).unwrap();
        let parsed = super::parse_query(&message).expect("a built query must parse");
        prop_assert_eq!(parsed.id, id);
        prop_assert_eq!(parsed.domain, domain);
        prop_assert_eq!(parsed.qtype, if want_a { TYPE_A } else { TYPE_AAAA });
    }

    #[test]
    fn response_answers_preserve_order_and_minimum_ttl(
        records in prop::collection::vec((any::<[u8; 4]>(), any::<u32>()), 0..8),
    ) {
        let answers: Vec<_> = records
            .iter()
            .map(|(octets, ttl)| answer_a(*octets, *ttl))
            .collect();
        let message = response(0x1234, 0, &answers);
        let parsed = parse_response(&message, 0x1234, true).unwrap().unwrap();
        let expected: Vec<IpAddr> = records
            .iter()
            .map(|(octets, _)| IpAddr::from(*octets))
            .collect();
        prop_assert_eq!(parsed.ips, expected);
        prop_assert_eq!(
            parsed.ttl,
            records.iter().map(|(_, ttl)| *ttl).min().unwrap_or(u32::MAX)
        );
    }
}
