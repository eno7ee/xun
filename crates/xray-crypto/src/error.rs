//! Cryptographic error types.

use thiserror::Error;

/// Cryptographic operation error.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Invalid key length.
    #[error("invalid key length: expected {expected}, got {actual}")]
    InvalidKeyLength {
        /// Expected length.
        expected: usize,
        /// Actual length.
        actual: usize,
    },

    /// Invalid key length when multiple lengths are valid.
    #[error("invalid key length: expected one of {expected:?}, got {actual}")]
    InvalidKeyLengthOptions {
        /// Expected valid lengths.
        expected: &'static [usize],
        /// Actual length.
        actual: usize,
    },

    /// Invalid public key.
    #[error("invalid public key")]
    InvalidPublicKey,

    /// Key derivation failed.
    #[error("key derivation failed: {0}")]
    KeyDerivationFailed(String),

    /// Encryption failed.
    #[error("encryption failed: {0}")]
    EncryptionFailed(String),

    /// Decryption failed.
    #[error("decryption failed: {0}")]
    DecryptionFailed(String),

    /// Invalid nonce length.
    #[error("invalid nonce length: expected {expected}, got {actual}")]
    InvalidNonceLength {
        /// Expected length.
        expected: usize,
        /// Actual length.
        actual: usize,
    },

    /// Ephemeral secret already consumed.
    #[error("ephemeral secret already consumed")]
    SecretConsumed,

    /// Peer public key is non-contributory: the exchange would yield an
    /// all-zero shared secret (low-order point).
    #[error("low-order point: peer public key is not contributory")]
    LowOrderPoint,

    /// Signature verification failed.
    #[error("signature verification failed")]
    SignatureVerificationFailed,

    /// Invalid signature.
    #[error("invalid signature")]
    InvalidSignature,

    /// Signing operation failed.
    #[error("signing failed: {0}")]
    SigningFailed(String),
}

/// Result type for cryptographic operations.
pub type CryptoResult<T> = std::result::Result<T, CryptoError>;
