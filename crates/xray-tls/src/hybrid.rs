//! X25519MLKEM768 hybrid key exchange (NamedGroup 0x11ec).
//!
//! Wire layout per draft-ietf-tls-ecdhe-mlkem:
//!
//! - client share (1216 B) = ML-KEM-768 encapsulation key (1184 B) || X25519 public key (32 B)
//! - server share (1120 B) = ML-KEM-768 ciphertext (1088 B) || X25519 public key (32 B)
//! - shared secret (64 B)  = ML-KEM shared secret (32 B) || X25519 shared secret (32 B)
//!
//! The combiner is plain concatenation (draft §3.1.3); the TLS 1.3 key
//! schedule's own HKDF-Extract consumes the 64-byte value. Note this group's
//! shared secret is 64 bytes, unlike the classic 32-byte groups.

use crate::error::TlsError;

/// ML-KEM-768 encapsulation key size in bytes.
pub const MLKEM768_ENCAPS_KEY_SIZE: usize = 1184;

/// ML-KEM-768 ciphertext size in bytes.
pub const MLKEM768_CIPHERTEXT_SIZE: usize = 1088;

/// X25519 public key / shared secret size in bytes (single source:
/// `xray-crypto`).
pub const X25519_PK_SIZE: usize = xray_crypto::ecdh::X25519PublicKey::SIZE;

/// X25519MLKEM768 client key share length in bytes.
pub const X25519_MLKEM768_CLIENT_SHARE_LEN: usize = MLKEM768_ENCAPS_KEY_SIZE + X25519_PK_SIZE;

/// X25519MLKEM768 server key share length in bytes.
pub const X25519_MLKEM768_SERVER_SHARE_LEN: usize = MLKEM768_CIPHERTEXT_SIZE + X25519_PK_SIZE;

/// X25519MLKEM768 shared secret length in bytes.
pub const X25519_MLKEM768_SHARED_SECRET_LEN: usize = 64;

/// Parsed client key share for the X25519MLKEM768 group.
#[derive(Clone, Copy, Debug)]
pub struct ClientHybridShare {
    /// ML-KEM-768 encapsulation key (first 1184 bytes).
    pub encaps_key: [u8; MLKEM768_ENCAPS_KEY_SIZE],
    /// X25519 public key (last 32 bytes).
    pub x25519_public: [u8; X25519_PK_SIZE],
}

impl ClientHybridShare {
    /// Parse a client key share of exactly [`X25519_MLKEM768_CLIENT_SHARE_LEN`] bytes.
    pub fn parse(slice: &[u8]) -> Result<Self, TlsError> {
        if slice.len() != X25519_MLKEM768_CLIENT_SHARE_LEN {
            return Err(TlsError::InvalidHandshake(format!(
                "invalid X25519MLKEM768 client key share length: {}",
                slice.len()
            )));
        }
        let mut share = Self {
            encaps_key: [0u8; MLKEM768_ENCAPS_KEY_SIZE],
            x25519_public: [0u8; X25519_PK_SIZE],
        };
        share
            .encaps_key
            .copy_from_slice(&slice[..MLKEM768_ENCAPS_KEY_SIZE]);
        share
            .x25519_public
            .copy_from_slice(&slice[MLKEM768_ENCAPS_KEY_SIZE..]);
        Ok(share)
    }

    /// Serialize into the wire-form client key share.
    pub fn to_bytes(&self) -> [u8; X25519_MLKEM768_CLIENT_SHARE_LEN] {
        let mut out = [0u8; X25519_MLKEM768_CLIENT_SHARE_LEN];
        out[..MLKEM768_ENCAPS_KEY_SIZE].copy_from_slice(&self.encaps_key);
        out[MLKEM768_ENCAPS_KEY_SIZE..].copy_from_slice(&self.x25519_public);
        out
    }
}

/// Parse a server key share of exactly [`X25519_MLKEM768_SERVER_SHARE_LEN`] bytes.
///
/// Returns `(ML-KEM-768 ciphertext, X25519 public key)`.
pub fn parse_server_share(
    slice: &[u8],
) -> Result<([u8; MLKEM768_CIPHERTEXT_SIZE], [u8; X25519_PK_SIZE]), TlsError> {
    if slice.len() != X25519_MLKEM768_SERVER_SHARE_LEN {
        return Err(TlsError::InvalidHandshake(format!(
            "invalid X25519MLKEM768 server key share length: {}",
            slice.len()
        )));
    }
    let mut ciphertext = [0u8; MLKEM768_CIPHERTEXT_SIZE];
    let mut x25519_public = [0u8; X25519_PK_SIZE];
    ciphertext.copy_from_slice(&slice[..MLKEM768_CIPHERTEXT_SIZE]);
    x25519_public.copy_from_slice(&slice[MLKEM768_CIPHERTEXT_SIZE..]);
    Ok((ciphertext, x25519_public))
}

/// Serialize a server key share: ML-KEM-768 ciphertext || X25519 public key.
pub fn build_server_share(
    ciphertext: &[u8; MLKEM768_CIPHERTEXT_SIZE],
    x25519_public: &[u8; X25519_PK_SIZE],
) -> [u8; X25519_MLKEM768_SERVER_SHARE_LEN] {
    let mut out = [0u8; X25519_MLKEM768_SERVER_SHARE_LEN];
    out[..MLKEM768_CIPHERTEXT_SIZE].copy_from_slice(ciphertext);
    out[MLKEM768_CIPHERTEXT_SIZE..].copy_from_slice(x25519_public);
    out
}

/// Combine the ML-KEM and X25519 shared secrets.
///
/// Plain concatenation (ML-KEM first) per draft-ietf-tls-ecdhe-mlkem §3.1.3;
/// the result is the 64-byte IKM for the TLS 1.3 key schedule.
pub fn hybrid_shared_secret(
    mlkem_shared: &[u8; 32],
    x25519_shared: &[u8; 32],
) -> [u8; X25519_MLKEM768_SHARED_SECRET_LEN] {
    let mut out = [0u8; X25519_MLKEM768_SHARED_SECRET_LEN];
    out[..32].copy_from_slice(mlkem_shared);
    out[32..].copy_from_slice(x25519_shared);
    out
}
