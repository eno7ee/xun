//! AEAD (Authenticated Encryption with Associated Data) ciphers.
//!
//! Supports AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305.

use crate::error::{CryptoError, CryptoResult};
use aes_gcm::aead::{AeadInOut, Nonce as AeadNonce};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use std::sync::OnceLock;
use zeroize::Zeroize;

/// Nonce size for AES-GCM and ChaCha20-Poly1305 (12 bytes).
pub const NONCE_SIZE: usize = 12;

/// Authentication tag size (16 bytes).
pub const TAG_SIZE: usize = 16;

/// AEAD nonce (12 bytes).
#[derive(Clone)]
pub struct Nonce([u8; NONCE_SIZE]);

impl Nonce {
    /// Create from raw bytes.
    pub fn from_bytes(bytes: [u8; NONCE_SIZE]) -> Self {
        Self(bytes)
    }

    /// Try to create from slice.
    pub fn try_from_slice(slice: &[u8]) -> CryptoResult<Self> {
        if slice.len() != NONCE_SIZE {
            return Err(CryptoError::InvalidNonceLength {
                expected: NONCE_SIZE,
                actual: slice.len(),
            });
        }
        let mut bytes = [0u8; NONCE_SIZE];
        bytes.copy_from_slice(slice);
        Ok(Self(bytes))
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8; NONCE_SIZE] {
        &self.0
    }
}

/// The nonce in a backend cipher's own array type.
fn backend_nonce<C: AeadInOut>(nonce: &Nonce) -> &AeadNonce<C> {
    <&AeadNonce<C>>::try_from(&nonce.0[..]).expect("nonce length is fixed")
}

/// AEAD key wrapper.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct AeadKey(Vec<u8>);

impl AeadKey {
    /// Create a 128-bit key (16 bytes).
    pub fn new_128(bytes: [u8; 16]) -> Self {
        Self(bytes.to_vec())
    }

    /// Create a 256-bit key (32 bytes).
    pub fn new_256(bytes: [u8; 32]) -> Self {
        Self(bytes.to_vec())
    }

    /// Try to create from slice.
    ///
    /// # Errors
    ///
    /// Returns `CryptoError::InvalidKeyLengthOptions` if the slice length
    /// is not 16 (AES-128) or 32 (AES-256/ChaCha20) bytes.
    pub fn try_from_slice(slice: &[u8]) -> CryptoResult<Self> {
        match slice.len() {
            16 | 32 => Ok(Self(slice.to_vec())),
            len => Err(CryptoError::InvalidKeyLengthOptions {
                expected: &[16, 32],
                actual: len,
            }),
        }
    }

    /// Get key length.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Check if key is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// AEAD cipher algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadAlgorithm {
    /// AES-128-GCM.
    Aes128Gcm,
    /// AES-256-GCM.
    Aes256Gcm,
    /// ChaCha20-Poly1305.
    ChaCha20Poly1305,
}

impl AeadAlgorithm {
    /// AEAD key size in bytes (TLS 1.3 traffic-key length for this suite).
    pub fn key_size(&self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// Algorithm this CPU handles fastest: AES-GCM when hardware accelerated
    /// (AES-NI + PCLMULQDQ on x86_64, crypto extensions on aarch64),
    /// otherwise ChaCha20-Poly1305, whose software implementation stays fast
    /// without AES support.
    pub fn preferred_for_cpu() -> Self {
        if aes_gcm_hardware_accelerated() {
            Self::Aes128Gcm
        } else {
            Self::ChaCha20Poly1305
        }
    }
}

/// Whether AES-GCM runs on this CPU's hardware acceleration.
///
/// The probe result is cached; false on unsupported architectures.
pub fn aes_gcm_hardware_accelerated() -> bool {
    static PROBE: OnceLock<bool> = OnceLock::new();
    *PROBE.get_or_init(detect_aes_hardware)
}

fn detect_aes_hardware() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        // The `ssse3`/`sse4.1` checks are conservative extras: every CPU
        // shipping AES-NI also has them.
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("ssse3")
            && std::arch::is_x86_feature_detected!("sse4.1")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// AEAD cipher instance.
pub enum AeadCipher {
    /// AES-128-GCM cipher.
    Aes128Gcm(Box<Aes128Gcm>),
    /// AES-256-GCM cipher.
    Aes256Gcm(Box<Aes256Gcm>),
    /// ChaCha20-Poly1305 cipher.
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
}

macro_rules! dispatch_cipher {
    ($this:expr, $cipher:ident, $operation:ident, ($($arg:expr),* $(,)?)) => {
        match $this {
            Self::Aes128Gcm($cipher) => $operation(
                $cipher.as_ref(),
                $($arg,)*
                "AES-128-GCM",
            ),
            Self::Aes256Gcm($cipher) => $operation(
                $cipher.as_ref(),
                $($arg,)*
                "AES-256-GCM",
            ),
            Self::ChaCha20Poly1305($cipher) => $operation(
                $cipher.as_ref(),
                $($arg,)*
                "ChaCha20-Poly1305",
            ),
        }
    };
}

impl AeadCipher {
    /// Create a new AEAD cipher with the given algorithm and key.
    ///
    /// The key length is checked once against [`AeadAlgorithm::key_size`];
    /// the per-suite constructors below can then only fail on that same
    /// length mismatch, so the residual `map_err` just carries the same
    /// error for the `Result` type.
    pub fn new(algorithm: AeadAlgorithm, key: &AeadKey) -> CryptoResult<Self> {
        let expected = algorithm.key_size();
        let invalid_length = || CryptoError::InvalidKeyLength {
            expected,
            actual: key.len(),
        };
        if key.len() != expected {
            return Err(invalid_length());
        }
        Ok(match algorithm {
            AeadAlgorithm::Aes128Gcm => Self::Aes128Gcm(Box::new(
                Aes128Gcm::new_from_slice(key.as_bytes()).map_err(|_| invalid_length())?,
            )),
            AeadAlgorithm::Aes256Gcm => Self::Aes256Gcm(Box::new(
                Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| invalid_length())?,
            )),
            AeadAlgorithm::ChaCha20Poly1305 => Self::ChaCha20Poly1305(Box::new(
                ChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| invalid_length())?,
            )),
        })
    }

    /// Encrypt `plaintext`, returning ciphertext followed by the tag.
    ///
    /// Allocating convenience for handshake-sized messages; bulk record
    /// paths use [`AeadCipher::encrypt_detached`] into caller-owned storage.
    pub fn encrypt(&self, nonce: &Nonce, plaintext: &[u8], aad: &[u8]) -> CryptoResult<Vec<u8>> {
        let mut out = plaintext.to_vec();
        let mut tag = [0u8; TAG_SIZE];
        self.encrypt_detached(nonce, &mut out, aad, &mut tag)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Decrypt `ciphertext` (ciphertext followed by the tag).
    ///
    /// Allocating convenience for handshake-sized messages; bulk record
    /// paths use [`AeadCipher::decrypt_detached`] into caller-owned storage.
    pub fn decrypt(&self, nonce: &Nonce, ciphertext: &[u8], aad: &[u8]) -> CryptoResult<Vec<u8>> {
        let (body, tag) = ciphertext
            .split_at_checked(ciphertext.len().saturating_sub(TAG_SIZE))
            .ok_or_else(|| {
                CryptoError::DecryptionFailed("ciphertext shorter than the tag".into())
            })?;
        let tag: &[u8; TAG_SIZE] = tag
            .try_into()
            .map_err(|_| CryptoError::DecryptionFailed("malformed tag".into()))?;
        let mut out = body.to_vec();
        self.decrypt_detached(nonce, &mut out, aad, tag)?;
        Ok(out)
    }

    /// Encrypt `buffer` (plaintext) in place and write the authentication tag
    /// to `tag_out`, keeping ciphertext and tag separate.
    ///
    /// The caller owns its output storage (e.g. the TLS record layer writing
    /// into a reusable `BytesMut`): no intermediate allocation, exactly one
    /// payload copy performed by the caller. On failure `buffer` content is
    /// unspecified.
    pub fn encrypt_detached(
        &self,
        nonce: &Nonce,
        buffer: &mut [u8],
        aad: &[u8],
        tag_out: &mut [u8; TAG_SIZE],
    ) -> CryptoResult<()> {
        dispatch_cipher!(
            self,
            cipher,
            encrypt_detached_with,
            (nonce, aad, buffer, tag_out)
        )
    }

    /// Decrypt `buffer` (ciphertext without tag) in place, verifying `tag`.
    ///
    /// Counterpart of [`AeadCipher::encrypt_detached`]: on success `buffer`
    /// holds the plaintext; on failure the content is unspecified and the
    /// caller must discard the region.
    pub fn decrypt_detached(
        &self,
        nonce: &Nonce,
        buffer: &mut [u8],
        aad: &[u8],
        tag: &[u8; TAG_SIZE],
    ) -> CryptoResult<()> {
        dispatch_cipher!(
            self,
            cipher,
            decrypt_detached_with,
            (nonce, aad, buffer, tag)
        )
    }
}

/// Backend [`InOutBuf`] view of a mutable slice.
fn in_out(buffer: &mut [u8]) -> aes_gcm::aead::inout::InOutBuf<'_, '_, u8> {
    (&mut *buffer).into()
}

/// Encrypt a slice in place, writing the detached tag via any of the backends.
fn encrypt_detached_with<C: AeadInOut>(
    cipher: &C,
    nonce: &Nonce,
    aad: &[u8],
    buffer: &mut [u8],
    tag_out: &mut [u8; TAG_SIZE],
    name: &'static str,
) -> CryptoResult<()> {
    let tag = cipher
        .encrypt_inout_detached(backend_nonce::<C>(nonce), aad, in_out(buffer))
        .map_err(|_| CryptoError::EncryptionFailed(name.into()))?;
    tag_out.copy_from_slice(tag.as_slice());
    Ok(())
}

/// Decrypt a slice in place, verifying the detached tag via any of the backends.
fn decrypt_detached_with<C: AeadInOut>(
    cipher: &C,
    nonce: &Nonce,
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_SIZE],
    name: &'static str,
) -> CryptoResult<()> {
    let tag = aes_gcm::aead::Tag::<C>::try_from(&tag[..]).expect("tag length is fixed");
    cipher
        .decrypt_inout_detached(backend_nonce::<C>(nonce), aad, in_out(buffer), &tag)
        .map_err(|_| CryptoError::DecryptionFailed(name.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_in_place_roundtrip() {
        let key = AeadKey::try_from_slice(&[0x11u8; 32]).unwrap();
        let cipher = AeadCipher::new(AeadAlgorithm::ChaCha20Poly1305, &key).unwrap();
        let nonce = Nonce::from_bytes([0x22u8; 12]);

        let mut buffer = b"payload".to_vec();
        let mut tag = [0u8; TAG_SIZE];
        cipher
            .encrypt_detached(&nonce, &mut buffer, b"header", &mut tag)
            .unwrap();
        assert_eq!(buffer.len(), 7);

        cipher
            .decrypt_detached(&nonce, &mut buffer, b"header", &tag)
            .unwrap();
        assert_eq!(buffer, b"payload");
    }

    #[test]
    fn test_key_size_per_algorithm() {
        for (algorithm, size) in [
            (AeadAlgorithm::Aes128Gcm, 16),
            (AeadAlgorithm::Aes256Gcm, 32),
            (AeadAlgorithm::ChaCha20Poly1305, 32),
        ] {
            assert_eq!(algorithm.key_size(), size);
            // The declared size must be usable by the cipher itself.
            let key = AeadKey::try_from_slice(&vec![0x11u8; size]).unwrap();
            let cipher = AeadCipher::new(algorithm, &key).unwrap();
            let nonce = Nonce::from_bytes([0x22u8; 12]);
            let mut buffer = b"payload".to_vec();
            let mut tag = [0u8; TAG_SIZE];
            cipher
                .encrypt_detached(&nonce, &mut buffer, b"aad", &mut tag)
                .unwrap();
            cipher
                .decrypt_detached(&nonce, &mut buffer, b"aad", &tag)
                .unwrap();
            assert_eq!(buffer, b"payload");
        }
    }

    #[test]
    fn test_aes_256_gcm_roundtrip() {
        let key = AeadKey::new_256([0u8; 32]);
        let cipher = AeadCipher::new(AeadAlgorithm::Aes256Gcm, &key).unwrap();
        let nonce = Nonce::from_bytes([0u8; 12]);
        let plaintext = b"Hello, World!";
        let mut buffer = plaintext.to_vec();
        let mut tag = [0u8; TAG_SIZE];
        cipher
            .encrypt_detached(&nonce, &mut buffer, b"", &mut tag)
            .unwrap();
        cipher
            .decrypt_detached(&nonce, &mut buffer, b"", &tag)
            .unwrap();
        assert_eq!(buffer, plaintext);
    }

    #[test]
    fn test_chacha20_poly1305_roundtrip() {
        let key = AeadKey::new_256([0u8; 32]);
        let cipher = AeadCipher::new(AeadAlgorithm::ChaCha20Poly1305, &key).unwrap();
        let nonce = Nonce::from_bytes([0u8; 12]);
        let plaintext = b"Hello, World!";
        let mut buffer = plaintext.to_vec();
        let mut tag = [0u8; TAG_SIZE];
        cipher
            .encrypt_detached(&nonce, &mut buffer, b"additional data", &mut tag)
            .unwrap();
        cipher
            .decrypt_detached(&nonce, &mut buffer, b"additional data", &tag)
            .unwrap();
        assert_eq!(buffer, plaintext);
    }

    #[test]
    fn test_wrong_aad_fails() {
        let key = AeadKey::new_256([0u8; 32]);
        let cipher = AeadCipher::new(AeadAlgorithm::Aes256Gcm, &key).unwrap();
        let nonce = Nonce::from_bytes([0u8; 12]);
        let mut buffer = b"Hello, World!".to_vec();
        let mut tag = [0u8; TAG_SIZE];
        cipher
            .encrypt_detached(&nonce, &mut buffer, b"correct", &mut tag)
            .unwrap();
        assert!(
            cipher
                .decrypt_detached(&nonce, &mut buffer, b"wrong", &tag)
                .is_err()
        );
    }
}
