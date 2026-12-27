#![no_main]
//! Fuzz the TLS front door: record framing + `ClientHello` parsing.
//!
//! This is the pre-authentication surface every scanner hits: the REALITY
//! server reads client bytes, frames them into TLS records, and parses the
//! handshake. The safety contract under test is the one stated on
//! `ClientHello::parse`: remote-controlled input must yield a parse result
//! — never a panic. The fuzz profile keeps the default panic unwind so
//! libFuzzer catches panics as crashes (`panic = "abort"` in the release
//! profile of the main workspace does not apply to this harness crate).

use libfuzzer_sys::fuzz_target;
use xray_tls::handshake::ClientHello;
use xray_tls::record::{ContentType, RECORD_HEADER_SIZE};
use xray_tls::sniff::complete_record_len;

/// Handshake message type byte for ClientHello (RFC 8446 §4).
const HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;

/// Upper bound on records walked per input so a stream of non-Hello records
/// keeps the harness itself linear and fast.
const MAX_RECORDS_PER_INPUT: usize = 16;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    for _ in 0..MAX_RECORDS_PER_INPUT {
        // `complete_record_len` returns None while the declared record body
        // is still short — truncation is an expected outcome, not a crash.
        let Some(total) = complete_record_len(rest) else {
            return;
        };
        let (record, tail) = rest.split_at(total);
        let payload = &record[RECORD_HEADER_SIZE..];
        if record[0] == ContentType::Handshake.to_byte()
            && payload.first() == Some(&HANDSHAKE_TYPE_CLIENT_HELLO)
        {
            // `ClientHello::parse` consumes the handshake header itself and
            // confines all field reads to the declared body length, so both
            // truncated and lying-length inputs must error, not panic.
            let _ = ClientHello::parse(&mut &payload[..]);
            return;
        }
        rest = tail;
    }
});
