//! REALITY protocol error types.

use thiserror::Error;

/// REALITY protocol error.
#[derive(Debug, Error)]
pub enum RealityError {
    /// Authentication failed.
    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),

    /// Invalid session ID.
    #[error("invalid session ID")]
    InvalidSessionId,

    /// Session expired.
    #[error("session expired: timestamp diff {diff:?} exceeds limit {limit:?}")]
    SessionExpired {
        /// Absolute time difference.
        diff: std::time::Duration,
        /// Maximum allowed difference.
        limit: std::time::Duration,
    },

    /// Invalid short ID.
    #[error("invalid short ID")]
    InvalidShortId,

    /// Client version outside the configured [minClientVer, maxClientVer] range.
    ///
    /// The caller is expected to fall back to the target server.
    #[error("client version {client} outside allowed range [min={min:?}, max={max:?}]")]
    ClientVersionOutOfRange {
        /// Client-reported version.
        client: String,
        /// Minimum allowed version, if configured.
        min: Option<String>,
        /// Maximum allowed version, if configured.
        max: Option<String>,
    },

    /// Server name mismatch.
    #[error("server name mismatch: expected one of {expected:?}, got {actual}")]
    ServerNameMismatch {
        /// Expected server names.
        expected: Vec<String>,
        /// Actual server name.
        actual: String,
    },

    /// Certificate verification failed.
    #[error("certificate verification failed: {0}")]
    CertificateVerificationFailed(String),

    /// Fallback operation failed.
    #[error("fallback failed: {0}")]
    FallbackFailed(String),

    /// Handshake failed.
    #[error("handshake failed: {0}")]
    HandshakeFailed(String),

    /// Invalid public key.
    #[error("invalid public key")]
    InvalidPublicKey,

    /// Invalid private key.
    #[error("invalid private key")]
    InvalidPrivateKey,

    /// Crypto error.
    #[error("crypto error: {0}")]
    Crypto(#[from] xray_crypto::CryptoError),

    /// TLS error.
    #[error("TLS error: {0}")]
    Tls(#[from] xray_tls::TlsError),

    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Configuration error.
    #[error("config error: {0}")]
    Config(String),
}

/// Result type for REALITY operations.
pub type RealityResult<T> = std::result::Result<T, RealityError>;
