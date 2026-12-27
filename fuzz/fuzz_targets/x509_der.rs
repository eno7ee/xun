#![no_main]
//! Fuzz X.509 DER certificate parsing.
//!
//! Peers present certificates whose DER is fully attacker-controlled, and
//! `Certificate::from_der` is the entry point for both server and client
//! paths. SAN and extension parsing is lazy: the accessors below are what
//! actually walk the hostile extension data, so the harness must call them
//! after a successful parse. The contract under test: arbitrary DER yields
//! a parse result — never a panic.

use libfuzzer_sys::fuzz_target;
use xray_tls::x509::Certificate;

fuzz_target!(|data: &[u8]| {
    let Ok(cert) = Certificate::from_der(data) else {
        return;
    };
    let _ = cert.dns_names();
    let _ = cert.ip_addresses();
    let _ = cert.is_ca();
    let _ = cert.basic_constraints();
    let _ = cert.key_usage_bits();
    let _ = cert.extended_key_usages();
    let _ = cert.may_sign_certificates();
    let _ = cert.has_unhandled_critical_extension();
});
