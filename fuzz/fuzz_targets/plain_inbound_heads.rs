#![no_main]
//! Fuzz the plain-inbound pre-auth header parsers.
//!
//! Two unauthenticated surfaces share one target, selected by the first
//! input byte:
//!
//! - HTTP/1.1 request head (`parse_http_head`): consumed by the HTTP proxy
//!   inbound and by the WebSocket / HTTPUpgrade upgrade handshakes alike;
//! - SOCKS5 request destination (`parse_socks5_destination` via
//!   `socks5_request_needed_len`): greeting framing is two fixed bytes, so
//!   the request parser is the whole attack surface.
//!
//! Contract: attacker-shaped bytes produce a parse result or a clean
//! protocol error — never a panic, never an unbounded hang.

use libfuzzer_sys::fuzz_target;
use xray_proxy::handler::socks::{parse_socks5_destination, socks5_request_needed_len};
use xray_transport::http_head::{MAX_HANDSHAKE_HEAD, parse_http_head};

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector {
        0..=127 => {
            // Ok(None) means "head still incomplete" — a valid outcome for a
            // truncated input, not a failure to exercise.
            if let Ok(Some(head)) = parse_http_head(rest, MAX_HANDSHAKE_HEAD) {
                let _ = head.method();
                let _ = head.target();
                // Round-trip every parsed header through the case-insensitive
                // lookup and token match so attacker-shaped header names and
                // values hit the same code the handlers use.
                for (name, value) in head.headers() {
                    let _ = (head.get(name), head.contains_token(name, value));
                }
                let _ = head.get("host");
                let _ = head.get("Host");
                let _ = head.get("proxy-authorization");
                let _ = head.contains_token("connection", "upgrade");
            }
        }
        _ => {
            // Both calls validate the declared length before indexing; any
            // ATYP / truncation combination must come back as a protocol
            // error.
            let _ = socks5_request_needed_len(rest);
            let _ = parse_socks5_destination(rest);
        }
    }
});
