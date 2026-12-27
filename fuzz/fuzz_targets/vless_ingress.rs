#![no_main]
//! Fuzz the VLESS request/response ingress parsers.
//!
//! Although VLESS requests are normally read after REALITY authentication,
//! the proxy also acts as a client toward upstream servers, so a hostile or
//! compromised peer is a realistic source of post-auth bytes. The safety
//! contract under test is the one stated on the parsers: remote-controlled
//! input must yield a parse result — never a panic.

use libfuzzer_sys::fuzz_target;
use xray_vless::addons::VlessAddons;
use xray_vless::protocol::{VlessRequest, VlessResponse};

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    if let Ok(request) = VlessRequest::parse(&mut rest) {
        // Addons bytes are declared by the peer via an attacker-controlled
        // length field, so they get their own parse pass.
        let _ = VlessAddons::parse(&request.addon);
    }
    let _ = VlessResponse::parse(&mut rest);
});
