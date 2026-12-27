//! TLS error types.

use thiserror::Error;

/// TLS protocol error.
#[derive(Debug, Error)]
pub enum TlsError {
    /// Invalid TLS record.
    #[error("invalid TLS record: {0}")]
    InvalidRecord(String),

    /// Record sequence number exhausted; the connection must be terminated.
    ///
    /// Per RFC 8446 §5.5 the connection MUST be terminated before a nonce
    /// can be reused under the same traffic key.
    #[error("record sequence number exhausted; closing connection")]
    SequenceNumberExhausted,

    /// Invalid handshake message.
    #[error("invalid handshake message: {0}")]
    InvalidHandshake(String),

    /// Buffer too short.
    #[error("buffer too short: need {needed}, have {available}")]
    BufferTooShort {
        /// Bytes needed.
        needed: usize,
        /// Bytes available.
        available: usize,
    },

    /// Invalid content type.
    #[error("invalid content type: {0}")]
    InvalidContentType(u8),

    /// Invalid handshake type.
    #[error("invalid handshake type: {0}")]
    InvalidHandshakeType(u8),

    /// Cryptographic error.
    #[error("crypto error: {0}")]
    CryptoError(String),

    /// Decryption failed.
    #[error("decryption failed")]
    DecryptionFailed,

    /// Certificate validation failed.
    #[error("certificate error: {0}")]
    CertificateError(String),

    /// The handshake did not complete in time.
    #[error("the TLS handshake timed out")]
    Timeout,

    /// I/O error on the underlying stream.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Result type for TLS operations.
pub type TlsResult<T> = std::result::Result<T, TlsError>;
