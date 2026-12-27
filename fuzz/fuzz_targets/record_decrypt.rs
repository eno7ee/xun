#![no_main]
//! Fuzz TLS 1.3 record decryption with attacker-chosen ciphertext.
//!
//! On the wire an attacker without the traffic keys controls the full
//! ciphertext and the record header; decryption failure is the main path.
//! The harness fixes the session keys and derives the 5-byte record header
//! from the fuzz input's selector byte, so each input exercises one of the
//! supported AEAD suites against arbitrary ciphertext. The contract under
//! test: hostile ciphertext yields a clean error or a decrypted record —
//! never a panic. No real handshake is run (T2 decision).

use libfuzzer_sys::fuzz_target;
use xray_crypto::aead::AeadAlgorithm;
use xray_tls::crypto_record::RecordDecryptor;
use xray_tls::tls13_key_schedule::{IV_SIZE, TrafficKeys};

/// Fixed test-only key material; nothing here guards real traffic.
const TEST_KEY_BYTE: u8 = 0x42;
const TEST_IV_BYTE: u8 = 0x24;

fuzz_target!(|data: &[u8]| {
    let Some(&selector) = data.first() else {
        return;
    };
    let (algorithm, key_len) = if selector & 1 == 0 {
        (AeadAlgorithm::Aes128Gcm, 16)
    } else {
        (AeadAlgorithm::ChaCha20Poly1305, 32)
    };
    let keys = TrafficKeys::new(vec![TEST_KEY_BYTE; key_len], [TEST_IV_BYTE; IV_SIZE]);
    let Ok(mut decryptor) = RecordDecryptor::new(&keys, algorithm) else {
        return;
    };

    let ciphertext = &data[1..];
    let record_header = [
        selector.wrapping_add(0x16),
        0x03,
        0x03,
        (ciphertext.len() >> 8) as u8,
        ciphertext.len() as u8,
    ];
    let _ = decryptor.decrypt(ciphertext, &record_header);
});
