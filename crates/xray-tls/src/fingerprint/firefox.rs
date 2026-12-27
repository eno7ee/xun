//! Firefox browser TLS fingerprint.
//!
//! This module provides TLS fingerprint configurations for Firefox browsers.
//! The fingerprints are based on real Firefox browser TLS ClientHello messages.

use super::{BrowserFingerprint, Fingerprint, SignatureScheme};
use crate::extensions::NamedGroup;

/// Firefox fingerprint implementation.
#[derive(Clone, Debug)]
pub struct FirefoxFingerprint {
    fingerprint: Fingerprint,
}

impl FirefoxFingerprint {
    /// Firefox 148 fingerprint.
    ///
    /// Firefox uses no GREASE, and the extension order is deterministic. The
    /// parrot offers a P-256 key share; it is skipped here because no P-256
    /// share can be generated (documented deviation, see the golden comparison
    /// test).
    pub fn firefox_148() -> Self {
        Self {
            fingerprint: Fingerprint {
                name: "Firefox 148".to_string(),
                cipher_suites: vec![
                    // TLS 1.3 cipher suites
                    0x1301, // TLS_AES_128_GCM_SHA256
                    0x1303, // TLS_CHACHA20_POLY1305_SHA256
                    0x1302, // TLS_AES_256_GCM_SHA384
                    // TLS 1.2 cipher suites
                    0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                    0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                    0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                    0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                    0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                    0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                    0xc00a, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
                    0xc009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
                    0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
                    0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
                    0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
                    0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
                    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
                    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
                ],
                compression_methods: vec![0x00],
                extension_order: vec![
                    0x0000, // server_name
                    0x0017, // extended_master_secret
                    0xff01, // renegotiation_info
                    0x000a, // supported_groups
                    0x000b, // ec_point_formats
                    0x0010, // alpn
                    0x0005, // status_request
                    0x0022, // delegated_credentials (fake)
                    0x0012, // signed_certificate_timestamp
                    0x0033, // key_share
                    0x002b, // supported_versions
                    0x000d, // signature_algorithms
                    0x001c, // record_size_limit
                    0x001b, // compress_certificate
                    0xfe0d, // GREASE encrypted_client_hello
                ],
                supported_groups: vec![
                    NamedGroup::X25519_MLKEM768.0,
                    NamedGroup::X25519.0,
                    NamedGroup::SECP256R1.0,
                    NamedGroup::SECP384R1.0,
                    NamedGroup::SECP521R1.0,
                    0x0100, // ffdhe2048
                    0x0101, // ffdhe3072
                ],
                signature_algorithms: vec![
                    SignatureScheme::ECDSA_SECP256R1_SHA256.0,
                    SignatureScheme::ECDSA_SECP384R1_SHA384.0,
                    SignatureScheme::ECDSA_SECP521R1_SHA512.0,
                    SignatureScheme::RSA_PSS_RSAE_SHA256.0,
                    SignatureScheme::RSA_PSS_RSAE_SHA384.0,
                    SignatureScheme::RSA_PSS_RSAE_SHA512.0,
                    SignatureScheme::RSA_PKCS1_SHA256.0,
                    SignatureScheme::RSA_PKCS1_SHA384.0,
                    SignatureScheme::RSA_PKCS1_SHA512.0,
                    0x0203, // ECDSAWithSHA1
                    0x0201, // PKCS1WithSHA1
                ],
                ec_point_formats: vec![0x00], // uncompressed
                alpn_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
                supported_versions: vec![0x0304, 0x0303], // TLS 1.3, TLS 1.2
                use_grease: false,                        // Firefox doesn't use GREASE
                psk_key_exchange_modes: vec![],           // parrot sends no PSK modes
                cert_compression_algos: vec![
                    0x0001, // zlib
                    0x0002, // brotli
                    0x0003, // zstd
                ],
                record_size_limit: Some(0x4001),
                delegated_credentials: Some(vec![
                    SignatureScheme::ECDSA_SECP256R1_SHA256.0,
                    SignatureScheme::ECDSA_SECP384R1_SHA384.0,
                    SignatureScheme::ECDSA_SECP521R1_SHA512.0,
                    0x0203, // ECDSAWithSHA1
                ]),
                key_shares: vec![
                    NamedGroup::X25519_MLKEM768.0,
                    NamedGroup::X25519.0,
                    // The parrot also offers P-256; skipped (unsupported).
                ],
                application_settings: None,
                ech_grease: Some(super::EchGrease {
                    // HKDF-SHA256 with AES-128-GCM or ChaCha20-Poly1305
                    cipher_suites: vec![(0x0001, 0x0001), (0x0001, 0x0003)],
                    candidate_payload_lens: vec![223], // +16: 239
                }),
                grease_ext_bodies: Vec::new(),
            },
        }
    }

    /// Firefox 120 fingerprint.
    pub fn firefox_120() -> Self {
        Self {
            fingerprint: Fingerprint {
                name: "Firefox 120".to_string(),
                cipher_suites: vec![
                    // TLS 1.3 cipher suites
                    0x1301, // TLS_AES_128_GCM_SHA256
                    0x1303, // TLS_CHACHA20_POLY1305_SHA256
                    0x1302, // TLS_AES_256_GCM_SHA384
                    // TLS 1.2 cipher suites
                    0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                    0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                    0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                    0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                    0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                    0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                    0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
                    0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
                    0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
                    0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
                    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
                    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
                ],
                compression_methods: vec![0x00],
                extension_order: vec![
                    0x0000, // server_name
                    0x0017, // extended_master_secret
                    0xff01, // renegotiation_info
                    0x000a, // supported_groups
                    0x000b, // ec_point_formats
                    0x0023, // session_ticket
                    0x0010, // alpn
                    0x0005, // status_request
                    0x000d, // signature_algorithms
                    0x002b, // supported_versions
                    0x002d, // psk_key_exchange_modes
                    0x0033, // key_share
                    0x001c, // record_size_limit
                    0x0015, // padding
                ],
                supported_groups: vec![
                    NamedGroup::X25519.0,
                    NamedGroup::SECP256R1.0,
                    NamedGroup::SECP384R1.0,
                    NamedGroup::SECP521R1.0,
                ],
                signature_algorithms: vec![
                    SignatureScheme::ECDSA_SECP256R1_SHA256.0,
                    SignatureScheme::ECDSA_SECP384R1_SHA384.0,
                    SignatureScheme::ECDSA_SECP521R1_SHA512.0,
                    SignatureScheme::RSA_PSS_RSAE_SHA256.0,
                    SignatureScheme::RSA_PSS_RSAE_SHA384.0,
                    SignatureScheme::RSA_PSS_RSAE_SHA512.0,
                    SignatureScheme::RSA_PKCS1_SHA256.0,
                    SignatureScheme::RSA_PKCS1_SHA384.0,
                    SignatureScheme::RSA_PKCS1_SHA512.0,
                ],
                ec_point_formats: vec![0x00], // uncompressed
                alpn_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
                supported_versions: vec![0x0304, 0x0303], // TLS 1.3, TLS 1.2
                use_grease: false,                        // Firefox doesn't use GREASE
                psk_key_exchange_modes: vec![0x01],       // psk_dhe_ke
                cert_compression_algos: Vec::new(),
                record_size_limit: Some(16385),
                delegated_credentials: None,
                key_shares: Vec::new(),
                application_settings: None,
                ech_grease: None,
                grease_ext_bodies: Vec::new(),
            },
        }
    }

    /// Latest Firefox fingerprint (alias for firefox_148).
    pub fn latest() -> Self {
        Self::firefox_148()
    }
}

impl BrowserFingerprint for FirefoxFingerprint {
    fn fingerprint(&self) -> &Fingerprint {
        &self.fingerprint
    }
}

impl Default for FirefoxFingerprint {
    fn default() -> Self {
        Self::latest()
    }
}
