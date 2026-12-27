//! Ed25519 digital signatures.

use crate::error::{CryptoError, CryptoResult};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use zeroize::Zeroize;

/// Ed25519 signature size (64 bytes).
pub const SIGNATURE_SIZE: usize = 64;

/// Ed25519 public key size (32 bytes).
pub const PUBLIC_KEY_SIZE: usize = 32;

/// Ed25519 secret key size (32 bytes).
pub const SECRET_KEY_SIZE: usize = 32;

/// Ed25519 signature.
#[derive(Clone)]
pub struct Ed25519Signature(Signature);

impl Ed25519Signature {
    /// Create from raw bytes.
    pub fn from_bytes(bytes: [u8; SIGNATURE_SIZE]) -> CryptoResult<Self> {
        let sig = Signature::from_bytes(&bytes);
        Ok(Self(sig))
    }

    /// Try to create from slice.
    pub fn try_from_slice(slice: &[u8]) -> CryptoResult<Self> {
        if slice.len() != SIGNATURE_SIZE {
            return Err(CryptoError::InvalidKeyLength {
                expected: SIGNATURE_SIZE,
                actual: slice.len(),
            });
        }
        let mut bytes = [0u8; SIGNATURE_SIZE];
        bytes.copy_from_slice(slice);
        Self::from_bytes(bytes)
    }

    /// Get raw bytes.
    pub fn to_bytes(&self) -> [u8; SIGNATURE_SIZE] {
        self.0.to_bytes()
    }
}

impl std::fmt::Debug for Ed25519Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Ed25519Signature({:?})", hex::encode(self.to_bytes()))
    }
}

/// Ed25519 public key.
#[derive(Clone)]
pub struct Ed25519PublicKey(VerifyingKey);

impl Ed25519PublicKey {
    /// Create from raw bytes.
    pub fn from_bytes(bytes: [u8; PUBLIC_KEY_SIZE]) -> CryptoResult<Self> {
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
        Ok(Self(key))
    }

    /// Try to create from slice.
    pub fn try_from_slice(slice: &[u8]) -> CryptoResult<Self> {
        if slice.len() != PUBLIC_KEY_SIZE {
            return Err(CryptoError::InvalidKeyLength {
                expected: PUBLIC_KEY_SIZE,
                actual: slice.len(),
            });
        }
        let mut bytes = [0u8; PUBLIC_KEY_SIZE];
        bytes.copy_from_slice(slice);
        Self::from_bytes(bytes)
    }

    /// Get raw bytes.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.0.to_bytes()
    }

    /// Verify a signature.
    pub fn verify(&self, message: &[u8], signature: &Ed25519Signature) -> CryptoResult<()> {
        self.0
            .verify(message, &signature.0)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }
}

impl std::fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Ed25519PublicKey({:?})", hex::encode(self.to_bytes()))
    }
}

/// Ed25519 keypair for signing.
pub struct Ed25519Keypair {
    signing_key: SigningKey,
}

impl Ed25519Keypair {
    /// Generate a new random keypair.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut rand::thread_rng());
        Self { signing_key }
    }

    /// Create from secret key bytes.
    pub fn from_bytes(bytes: [u8; SECRET_KEY_SIZE]) -> Self {
        let signing_key = SigningKey::from_bytes(&bytes);
        Self { signing_key }
    }

    /// Try to create from slice.
    pub fn try_from_slice(slice: &[u8]) -> CryptoResult<Self> {
        if slice.len() != SECRET_KEY_SIZE {
            return Err(CryptoError::InvalidKeyLength {
                expected: SECRET_KEY_SIZE,
                actual: slice.len(),
            });
        }
        let mut bytes = [0u8; SECRET_KEY_SIZE];
        bytes.copy_from_slice(slice);
        Ok(Self::from_bytes(bytes))
    }

    /// Get the public key.
    pub fn public_key(&self) -> Ed25519PublicKey {
        Ed25519PublicKey(self.signing_key.verifying_key())
    }

    /// Sign a message.
    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        let sig = self.signing_key.sign(message);
        Ed25519Signature(sig)
    }
}

impl Clone for Ed25519Keypair {
    fn clone(&self) -> Self {
        Self::from_bytes(self.signing_key.to_bytes())
    }
}

impl std::fmt::Debug for Ed25519Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Ed25519Keypair([redacted])")
    }
}

impl Drop for Ed25519Keypair {
    fn drop(&mut self) {
        let mut bytes = self.signing_key.to_bytes();
        bytes.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sign_verify() {
        let keypair = Ed25519Keypair::generate();
        let message = b"hello world";

        let signature = keypair.sign(message);
        let public_key = keypair.public_key();

        assert!(public_key.verify(message, &signature).is_ok());
    }

    #[test]
    fn test_verify_wrong_message() {
        let keypair = Ed25519Keypair::generate();
        let message = b"hello world";

        let signature = keypair.sign(message);
        let public_key = keypair.public_key();

        let result = public_key.verify(b"wrong message", &signature);
        assert!(result.is_err());
    }

    #[test]
    fn test_public_key_roundtrip() {
        let keypair = Ed25519Keypair::generate();
        let public_key = keypair.public_key();

        let bytes = public_key.to_bytes();
        let restored = Ed25519PublicKey::from_bytes(bytes).unwrap();

        assert_eq!(public_key.to_bytes(), restored.to_bytes());
    }
}
