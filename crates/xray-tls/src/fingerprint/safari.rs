//! Safari browser TLS fingerprint.
//!
//! This module provides TLS fingerprint configurations for Safari browsers.
//! The fingerprints are based on real Safari browser TLS ClientHello messages.

use super::{BrowserFingerprint, Fingerprint, SignatureScheme};
use crate::extensions::NamedGroup;

/// Safari fingerprint implementation.
#[derive(Clone, Debug)]
pub struct SafariFingerprint {
    fingerprint: Fingerprint,
}

impl SafariFingerprint {
    /// Safari 26.3 fingerprint.
    ///
    /// The parrot's signature-algorithm list literally contains
    /// `PSSWithSHA384` twice and `PKCS1WithSHA1` at the end; both are kept
    /// verbatim for fidelity. GREASE brackets the extension list, and the
    /// second slot is padded with one zero byte unconditionally (`[0, 1]`,
    /// same as Chrome). The 3DES cipher suites (one of them a synthetic
    /// value) are preserved as advertised-only leftovers.
    pub fn safari_26_3() -> Self {
        Self {
            fingerprint: Fingerprint {
                name: "Safari 26.3".to_string(),
                cipher_suites: vec![
                    // TLS 1.3 cipher suites (Safari prefers AES-256 first)
                    0x1302, // TLS_AES_256_GCM_SHA384
                    0x1303, // TLS_CHACHA20_POLY1305_SHA256
                    0x1301, // TLS_AES_128_GCM_SHA256
                    // TLS 1.2 cipher suites
                    0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                    0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                    0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                    0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                    0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                    0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                    0xc00a, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
                    0xc009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
                    0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
                    0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
                    0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
                    0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
                    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
                    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
                    0xc008, // synthetic TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA
                    0xc012, // TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
                    0x000a, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
                ],
                compression_methods: vec![0x00],
                extension_order: vec![
                    0x0a0a, // GREASE (leading, empty body)
                    0x0000, // server_name
                    0x0017, // extended_master_secret
                    0xff01, // renegotiation_info
                    0x000a, // supported_groups
                    0x000b, // ec_point_formats
                    0x0010, // alpn
                    0x0005, // status_request
                    0x000d, // signature_algorithms
                    0x0012, // signed_certificate_timestamp
                    0x0033, // key_share
                    0x002d, // psk_key_exchange_modes
                    0x002b, // supported_versions
                    0x001b, // compress_certificate
                    0x0a0a, // GREASE (trailing, one zero byte)
                ],
                supported_groups: vec![
                    NamedGroup::X25519_MLKEM768.0,
                    NamedGroup::X25519.0,
                    NamedGroup::SECP256R1.0,
                    NamedGroup::SECP384R1.0,
                    NamedGroup::SECP521R1.0,
                ],
                signature_algorithms: vec![
                    SignatureScheme::ECDSA_SECP256R1_SHA256.0,
                    SignatureScheme::RSA_PSS_RSAE_SHA256.0,
                    SignatureScheme::RSA_PKCS1_SHA256.0,
                    SignatureScheme::ECDSA_SECP384R1_SHA384.0,
                    SignatureScheme::RSA_PSS_RSAE_SHA384.0,
                    SignatureScheme::RSA_PSS_RSAE_SHA384.0, // duplicated in the parrot
                    SignatureScheme::RSA_PKCS1_SHA384.0,
                    SignatureScheme::RSA_PSS_RSAE_SHA512.0,
                    SignatureScheme::RSA_PKCS1_SHA512.0,
                    0x0201, // PKCS1WithSHA1
                ],
                ec_point_formats: vec![0x00], // uncompressed
                alpn_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
                supported_versions: vec![0x0304, 0x0303], // TLS 1.3, TLS 1.2
                use_grease: true,
                psk_key_exchange_modes: vec![0x01],   // psk_dhe_ke
                cert_compression_algos: vec![0x0001], // zlib
                record_size_limit: None,
                delegated_credentials: None,
                key_shares: vec![NamedGroup::X25519_MLKEM768.0, NamedGroup::X25519.0],
                application_settings: None,
                ech_grease: None,
                grease_ext_bodies: vec![0, 1],
            },
        }
    }

    /// Latest Safari fingerprint (alias for safari_26_3).
    pub fn latest() -> Self {
        Self::safari_26_3()
    }
}

impl BrowserFingerprint for SafariFingerprint {
    fn fingerprint(&self) -> &Fingerprint {
        &self.fingerprint
    }
}

impl Default for SafariFingerprint {
    fn default() -> Self {
        Self::latest()
    }
}
