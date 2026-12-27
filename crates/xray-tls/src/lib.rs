//! # xray-tls
//!
//! TLS 1.3 implementation for XUN.
//!
//! This crate provides low-level TLS protocol handling:
//! - ClientHello parsing
//! - ServerHello building
//! - Extension parsing and building
//! - Record layer handling
//! - The TLS 1.3 handshake state machines (client and server)
//! - A standard TLS 1.3 client with certificate chain and host name
//!   verification (`tls_client`)
//! - A standard TLS 1.3 server with RSA, ECDSA and Ed25519 certificate
//!   keys (`tls_server`)
//! - X.509 certificate parsing and path validation (`x509`)

#![warn(missing_docs)]
#![warn(rust_2018_idioms)]

pub mod builder;
pub mod crypto_record;
pub mod extensions;
pub mod fingerprint;
pub mod handshake;
pub mod hybrid;
pub mod record;
pub mod sniff;
pub mod tls13_client;
pub(crate) mod tls13_common;
pub mod tls13_handshake;
pub mod tls13_key_schedule;
pub mod tls13_server;
pub mod tls_client;
pub mod tls_server;
pub mod x509;

mod error;
#[cfg(test)]
#[path = "../../test-support/test_alloc.rs"]
mod test_alloc;

pub use error::{TlsError, TlsResult};

use crate::handshake::HandshakeType;
use xray_crypto::aead::AeadAlgorithm;

/// TLS protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsVersion {
    /// Major version.
    pub major: u8,
    /// Minor version.
    pub minor: u8,
}

impl TlsVersion {
    /// TLS 1.2
    pub const TLS_1_2: Self = Self { major: 3, minor: 3 };
    /// TLS 1.3
    pub const TLS_1_3: Self = Self { major: 3, minor: 4 };

    /// Create from bytes.
    pub fn from_bytes(major: u8, minor: u8) -> Self {
        Self { major, minor }
    }

    /// Convert to bytes.
    pub fn to_bytes(&self) -> [u8; 2] {
        [self.major, self.minor]
    }
}

/// TLS cipher suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CipherSuite(pub u16);

impl CipherSuite {
    /// TLS_AES_128_GCM_SHA256
    pub const TLS_AES_128_GCM_SHA256: Self = Self(0x1301);
    /// TLS_AES_256_GCM_SHA384
    pub const TLS_AES_256_GCM_SHA384: Self = Self(0x1302);
    /// TLS_CHACHA20_POLY1305_SHA256
    pub const TLS_CHACHA20_POLY1305_SHA256: Self = Self(0x1303);

    /// The AEAD this suite prescribes, or `None` for suites this stack does
    /// not implement (e.g. TLS 1.2 suites advertised for fingerprinting).
    pub fn algorithm(self) -> Option<AeadAlgorithm> {
        match self {
            Self::TLS_AES_128_GCM_SHA256 => Some(AeadAlgorithm::Aes128Gcm),
            Self::TLS_AES_256_GCM_SHA384 => Some(AeadAlgorithm::Aes256Gcm),
            Self::TLS_CHACHA20_POLY1305_SHA256 => Some(AeadAlgorithm::ChaCha20Poly1305),
            _ => None,
        }
    }

    /// Whether this stack implements the suite's transcript and key-schedule
    /// hash (`SHA-256`).
    ///
    /// `TLS_AES_256_GCM_SHA384` prescribes SHA-384, which this stack does not
    /// implement; it appears in fingerprint offers only and must never be
    /// negotiated (see `docs/01a-protocol-details.md` §11.9).
    pub fn is_sha256_transcript(self) -> bool {
        self != Self::TLS_AES_256_GCM_SHA384
    }

    /// The suite implementing `algorithm`.
    pub fn for_algorithm(algorithm: AeadAlgorithm) -> Self {
        match algorithm {
            AeadAlgorithm::Aes128Gcm => Self::TLS_AES_128_GCM_SHA256,
            AeadAlgorithm::Aes256Gcm => Self::TLS_AES_256_GCM_SHA384,
            AeadAlgorithm::ChaCha20Poly1305 => Self::TLS_CHACHA20_POLY1305_SHA256,
        }
    }
}

/// The required order of messages in a non-PSK TLS 1.3 server flight.
///
/// The sequence is fixed: EncryptedExtensions, Certificate,
/// CertificateVerify, Finished (RFC 8446 §4.4). `C` carries the data a
/// client extracts from Certificate for authenticating CertificateVerify:
/// a standard TLS client stores the verified leaf key, a REALITY client the
/// leaf certificate bytes. No state accepts CertificateVerify without a
/// preceding Certificate; callers wrap the phase in `Option` and use `None`
/// once Finished has been verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerFlightPhase<C> {
    /// EncryptedExtensions is expected next.
    EncryptedExtensions,
    /// Certificate is expected next.
    Certificate,
    /// CertificateVerify is expected next, carrying the data extracted from
    /// the Certificate message.
    CertificateVerify(C),
    /// Finished is expected next.
    Finished,
}

impl<C> ServerFlightPhase<C> {
    /// The handshake message type expected next.
    pub fn expected_message(&self) -> HandshakeType {
        match self {
            Self::EncryptedExtensions => HandshakeType::EncryptedExtensions,
            Self::Certificate => HandshakeType::Certificate,
            Self::CertificateVerify(_) => HandshakeType::CertificateVerify,
            Self::Finished => HandshakeType::Finished,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ServerFlightPhase;
    use crate::handshake::HandshakeType;

    #[test]
    fn server_flight_phase_expected_messages_follow_the_flight_order() {
        assert_eq!(
            ServerFlightPhase::<()>::EncryptedExtensions.expected_message(),
            HandshakeType::EncryptedExtensions
        );
        assert_eq!(
            ServerFlightPhase::<()>::Certificate.expected_message(),
            HandshakeType::Certificate
        );
        assert_eq!(
            ServerFlightPhase::<()>::CertificateVerify(()).expected_message(),
            HandshakeType::CertificateVerify
        );
        assert_eq!(
            ServerFlightPhase::<()>::Finished.expected_message(),
            HandshakeType::Finished
        );
    }
}
