//! Chrome browser TLS fingerprint.
//!
//! This module provides TLS fingerprint configurations for Chrome/Chromium browsers.
//! The fingerprints are based on real Chrome browser TLS ClientHello messages.

use super::{BrowserFingerprint, EchGrease, Fingerprint, SignatureScheme};
use crate::extensions::NamedGroup;

/// Cipher suites offered by the Chrome 100/110/120 presets, in their wire
/// order.
const LEGACY_CIPHER_SUITES: &[u16] = &[
    0x1301, // TLS_AES_128_GCM_SHA256
    0x1302, // TLS_AES_256_GCM_SHA384
    0x1303, // TLS_CHACHA20_POLY1305_SHA256
    0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
    0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
];

/// Cipher suites offered by the Chrome 133 preset, in their wire order.
const MODERN_CIPHER_SUITES: &[u16] = &[
    0x1301, // TLS_AES_128_GCM_SHA256
    0x1302, // TLS_AES_256_GCM_SHA384
    0x1303, // TLS_CHACHA20_POLY1305_SHA256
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
];

/// Signature algorithms shared by every Chrome preset here.
const SIGNATURE_ALGORITHMS: &[u16] = &[
    SignatureScheme::ECDSA_SECP256R1_SHA256.0,
    SignatureScheme::RSA_PSS_RSAE_SHA256.0,
    SignatureScheme::RSA_PKCS1_SHA256.0,
    SignatureScheme::ECDSA_SECP384R1_SHA384.0,
    SignatureScheme::RSA_PSS_RSAE_SHA384.0,
    SignatureScheme::RSA_PKCS1_SHA384.0,
    SignatureScheme::RSA_PSS_RSAE_SHA512.0,
    SignatureScheme::RSA_PKCS1_SHA512.0,
];

/// Extension order of the Chrome 120 and 110 presets.
const LEGACY_EXTENSION_ORDER: &[u16] = &[
    0x0000, // server_name
    0x0017, // extended_master_secret
    0xff01, // renegotiation_info
    0x000a, // supported_groups
    0x000b, // ec_point_formats
    0x0023, // session_ticket
    0x0010, // alpn
    0x0005, // status_request
    0x000d, // signature_algorithms
    0x0012, // signed_certificate_timestamp
    0x002b, // supported_versions
    0x002d, // psk_key_exchange_modes
    0x0033, // key_share
    0x001b, // compress_certificate
    0x0015, // padding
];

/// Extension order of the Chrome 100 preset: no compress_certificate.
const LEGACY_EXTENSION_ORDER_WITHOUT_COMPRESSION: &[u16] = &[
    0x0000, // server_name
    0x0017, // extended_master_secret
    0xff01, // renegotiation_info
    0x000a, // supported_groups
    0x000b, // ec_point_formats
    0x0023, // session_ticket
    0x0010, // alpn
    0x0005, // status_request
    0x000d, // signature_algorithms
    0x0012, // signed_certificate_timestamp
    0x002b, // supported_versions
    0x002d, // psk_key_exchange_modes
    0x0033, // key_share
    0x0015, // padding
];

/// Extension order of the Chrome 133 preset, with its fixed GREASE slots.
const MODERN_EXTENSION_ORDER: &[u16] = &[
    0x0a0a, // GREASE (leading, empty body)
    0x0000, // server_name
    0x0017, // extended_master_secret
    0xff01, // renegotiation_info
    0x000a, // supported_groups
    0x000b, // ec_point_formats
    0x0023, // session_ticket
    0x0010, // alpn
    0x0005, // status_request
    0x000d, // signature_algorithms
    0x0012, // signed_certificate_timestamp
    0x0033, // key_share
    0x002d, // psk_key_exchange_modes
    0x002b, // supported_versions
    0x001b, // compress_certificate
    0x44cd, // application settings (new format)
    0xfe0d, // GREASE encrypted_client_hello
    0x0a0a, // GREASE (trailing, one zero byte)
];

/// Chrome fingerprint implementation.
#[derive(Clone, Debug)]
pub struct ChromeFingerprint {
    fingerprint: Fingerprint,
}

impl ChromeFingerprint {
    /// Chrome 133 fingerprint.
    ///
    /// Real Chrome shuffles the non-GREASE extension order per handshake; the
    /// builder shuffles this preset's canonical order while keeping the
    /// leading/trailing GREASE slots fixed.
    /// The X25519MLKEM768 key share is only emitted when the caller provides
    /// an encapsulation key (REALITY `postQuantum`). Without one the group is
    /// dropped from `supported_groups` too, because a server that prefers it
    /// would answer HelloRetryRequest (see `build_supported_groups`).
    pub fn chrome_133() -> Self {
        Self {
            fingerprint: Fingerprint {
                cipher_suites: MODERN_CIPHER_SUITES.to_vec(),
                extension_order: MODERN_EXTENSION_ORDER.to_vec(),
                supported_groups: vec![
                    NamedGroup::X25519_MLKEM768.0,
                    NamedGroup::X25519.0,
                    NamedGroup::SECP256R1.0,
                    NamedGroup::SECP384R1.0,
                ],
                key_shares: vec![NamedGroup::X25519_MLKEM768.0, NamedGroup::X25519.0],
                application_settings: Some(vec!["h2".to_string()]),
                ech_grease: Some(EchGrease {
                    // HKDF-SHA256 + AES-128-GCM
                    cipher_suites: vec![(0x0001, 0x0001)],
                    candidate_payload_lens: vec![128, 160, 192, 224],
                }),
                grease_ext_bodies: vec![0, 1],
                ..Self::common("Chrome 133")
            },
        }
    }

    /// Chrome 120 fingerprint.
    pub fn chrome_120() -> Self {
        Self::legacy("Chrome 120", LEGACY_EXTENSION_ORDER, vec![0x0002])
    }

    /// Chrome 110 fingerprint.
    pub fn chrome_110() -> Self {
        Self::legacy("Chrome 110", LEGACY_EXTENSION_ORDER, vec![0x0002])
    }

    /// Chrome 100 fingerprint.
    pub fn chrome_100() -> Self {
        Self::legacy(
            "Chrome 100",
            LEGACY_EXTENSION_ORDER_WITHOUT_COMPRESSION,
            Vec::new(),
        )
    }

    /// Latest Chrome fingerprint (alias for chrome_133).
    pub fn latest() -> Self {
        Self::chrome_133()
    }

    /// Fields shared by every Chrome preset, with the preset name. Callers
    /// override `cipher_suites` and `extension_order`; the pre-133 presets
    /// also override `cert_compression_algos`.
    fn common(name: &str) -> Fingerprint {
        Fingerprint {
            name: name.to_string(),
            cipher_suites: Vec::new(),
            compression_methods: vec![0x00],
            extension_order: Vec::new(),
            supported_groups: vec![
                NamedGroup::X25519.0,
                NamedGroup::SECP256R1.0,
                NamedGroup::SECP384R1.0,
            ],
            signature_algorithms: SIGNATURE_ALGORITHMS.to_vec(),
            ec_point_formats: vec![0x00],
            alpn_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
            supported_versions: vec![0x0304, 0x0303],
            use_grease: true,
            psk_key_exchange_modes: vec![0x01],
            cert_compression_algos: vec![0x0002],
            record_size_limit: None,
            delegated_credentials: None,
            key_shares: Vec::new(),
            application_settings: None,
            ech_grease: None,
            grease_ext_bodies: Vec::new(),
        }
    }

    /// A Chrome preset from the pre-133 line: legacy cipher suites, the
    /// given extension order and cert-compression algorithm list.
    fn legacy(name: &str, extension_order: &[u16], cert_compression_algos: Vec<u16>) -> Self {
        Self {
            fingerprint: Fingerprint {
                cipher_suites: LEGACY_CIPHER_SUITES.to_vec(),
                extension_order: extension_order.to_vec(),
                cert_compression_algos,
                ..Self::common(name)
            },
        }
    }
}

impl BrowserFingerprint for ChromeFingerprint {
    fn fingerprint(&self) -> &Fingerprint {
        &self.fingerprint
    }
}

impl Default for ChromeFingerprint {
    fn default() -> Self {
        Self::latest()
    }
}
