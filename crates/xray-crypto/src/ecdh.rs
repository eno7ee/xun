//! X25519 Elliptic Curve Diffie-Hellman key exchange.

use crate::error::{CryptoError, CryptoResult};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

/// X25519 public key (32 bytes).
#[derive(Clone)]
pub struct X25519PublicKey(PublicKey);

impl X25519PublicKey {
    /// Public key size in bytes.
    pub const SIZE: usize = 32;

    /// Create from raw bytes.
    pub fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self(PublicKey::from(bytes))
    }

    /// Try to create from slice.
    pub fn try_from_slice(slice: &[u8]) -> CryptoResult<Self> {
        if slice.len() != Self::SIZE {
            return Err(CryptoError::InvalidKeyLength {
                expected: Self::SIZE,
                actual: slice.len(),
            });
        }
        let mut bytes = [0u8; Self::SIZE];
        bytes.copy_from_slice(slice);
        Ok(Self::from_bytes(bytes))
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8; Self::SIZE] {
        self.0.as_bytes()
    }

    /// Convert to raw bytes.
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        *self.0.as_bytes()
    }
}

impl std::fmt::Debug for X25519PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "X25519PublicKey({:?})", hex::encode(self.as_bytes()))
    }
}

/// Shared secret from X25519 key exchange (32 bytes).
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct SharedSecret([u8; 32]);

impl SharedSecret {
    /// Shared secret size in bytes.
    pub const SIZE: usize = 32;

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8; Self::SIZE] {
        &self.0
    }
}

/// Reject non-contributory peer keys.
///
/// x25519-dalek does not inspect the shared secret, so a low-order point
/// (e.g. 32 zero bytes as the peer key) would silently produce an all-zero
/// shared secret. Without this check an attacker can derive the REALITY
/// AuthKey without knowing the server private key.
fn check_contributory(shared: &x25519_dalek::SharedSecret) -> CryptoResult<()> {
    if shared.was_contributory() {
        Ok(())
    } else {
        Err(CryptoError::LowOrderPoint)
    }
}

impl std::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SharedSecret([redacted])")
    }
}

/// Ephemeral X25519 secret key.
///
/// The consuming [`diffie_hellman`](Self::diffie_hellman) performs a single
/// key agreement and destroys the secret; the borrow-based
/// [`diffie_hellman_ref`](Self::diffie_hellman_ref) supports protocols that
/// need several key agreements from one ephemeral key (e.g. REALITY clients
/// agree once with the server's static key and once with its ephemeral key).
pub struct EphemeralSecret(Option<StaticSecret>);

impl EphemeralSecret {
    /// Generate a new random ephemeral secret.
    pub fn random() -> Self {
        let secret = StaticSecret::random_from_rng(rand::thread_rng());
        Self(Some(secret))
    }

    /// Get the corresponding public key.
    ///
    /// # Errors
    ///
    /// Returns `CryptoError::SecretConsumed` if the secret has already been
    /// consumed by a call to [`diffie_hellman`](Self::diffie_hellman).
    pub fn public_key(&self) -> CryptoResult<X25519PublicKey> {
        let secret = self.0.as_ref().ok_or(CryptoError::SecretConsumed)?;
        Ok(X25519PublicKey(PublicKey::from(secret)))
    }

    /// Perform Diffie-Hellman key exchange (consumes the secret).
    ///
    /// After calling this method, the secret is consumed and cannot be used again.
    ///
    /// # Errors
    ///
    /// Returns `CryptoError::SecretConsumed` if the secret has already been
    /// consumed by a previous call to this method, and
    /// `CryptoError::LowOrderPoint` if the peer public key is
    /// non-contributory.
    pub fn diffie_hellman(mut self, peer_public: &X25519PublicKey) -> CryptoResult<SharedSecret> {
        let secret = self.0.take().ok_or(CryptoError::SecretConsumed)?;
        let shared = secret.diffie_hellman(&peer_public.0);
        check_contributory(&shared)?;
        Ok(SharedSecret(*shared.as_bytes()))
    }

    /// Perform Diffie-Hellman key exchange without consuming the secret.
    ///
    /// REALITY clients need two key agreements from one ephemeral key: one
    /// with the server's static public key (AuthKey derivation) and one with
    /// the server's per-connection ephemeral public key from ServerHello
    /// (TLS 1.3 key schedule). This method supports that flow; the secret
    /// remains available and is zeroized when the value is dropped.
    ///
    /// # Errors
    ///
    /// Returns `CryptoError::SecretConsumed` if the secret has already been
    /// consumed by a previous call to [`diffie_hellman`](Self::diffie_hellman),
    /// and `CryptoError::LowOrderPoint` if the peer public key is
    /// non-contributory.
    pub fn diffie_hellman_ref(&self, peer_public: &X25519PublicKey) -> CryptoResult<SharedSecret> {
        let secret = self.0.as_ref().ok_or(CryptoError::SecretConsumed)?;
        let shared = secret.diffie_hellman(&peer_public.0);
        check_contributory(&shared)?;
        Ok(SharedSecret(*shared.as_bytes()))
    }
}

impl Drop for EphemeralSecret {
    fn drop(&mut self) {
        if let Some(secret) = self.0.take() {
            let mut bytes = secret.to_bytes();
            bytes.zeroize();
        }
    }
}

impl std::fmt::Debug for EphemeralSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EphemeralSecret([redacted])")
    }
}

/// Static X25519 secret key (reusable).
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct X25519StaticSecret([u8; 32]);

impl X25519StaticSecret {
    /// Secret key size in bytes.
    pub const SIZE: usize = 32;

    /// Generate a new random static secret.
    ///
    /// The scalar is clamped at generation time (per RFC 7748) so emitted key
    /// bytes are the canonical form and identical keys derive from
    /// re-importing the emitted value.
    pub fn random() -> Self {
        use rand::RngCore;
        let mut bytes = [0u8; Self::SIZE];
        rand::thread_rng().fill_bytes(&mut bytes);
        bytes[0] &= 248;
        bytes[31] &= 127;
        bytes[31] |= 64;
        Self(bytes)
    }

    /// Create from an externally supplied scalar, clamping it first.
    ///
    /// Import path for keys generated elsewhere: clamping at import makes the
    /// stored scalar the canonical form, so the emitted key bytes re-import to
    /// the same key.
    pub fn from_imported(mut bytes: [u8; Self::SIZE]) -> Self {
        bytes[0] &= 248;
        bytes[31] &= 127;
        bytes[31] |= 64;
        Self(bytes)
    }

    /// Create from raw bytes.
    pub fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self(bytes)
    }

    /// Try to create from slice.
    pub fn try_from_slice(slice: &[u8]) -> CryptoResult<Self> {
        if slice.len() != Self::SIZE {
            return Err(CryptoError::InvalidKeyLength {
                expected: Self::SIZE,
                actual: slice.len(),
            });
        }
        let mut bytes = [0u8; Self::SIZE];
        bytes.copy_from_slice(slice);
        Ok(Self::from_bytes(bytes))
    }

    /// Get the corresponding public key.
    pub fn public_key(&self) -> X25519PublicKey {
        let secret = StaticSecret::from(self.0);
        X25519PublicKey(PublicKey::from(&secret))
    }

    /// Perform Diffie-Hellman key exchange.
    ///
    /// # Errors
    ///
    /// Returns `CryptoError::LowOrderPoint` when the peer public key is
    /// non-contributory (the exchange would yield an all-zero shared
    /// secret).
    pub fn diffie_hellman(&self, peer_public: &X25519PublicKey) -> CryptoResult<SharedSecret> {
        let secret = StaticSecret::from(self.0);
        let shared = secret.diffie_hellman(&peer_public.0);
        check_contributory(&shared)?;
        Ok(SharedSecret(*shared.as_bytes()))
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8; Self::SIZE] {
        &self.0
    }
}

impl std::fmt::Debug for X25519StaticSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "X25519StaticSecret([redacted])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ephemeral_key_exchange() {
        let alice_secret = EphemeralSecret::random();
        let alice_public = alice_secret.public_key().unwrap();

        let bob_secret = EphemeralSecret::random();
        let bob_public = bob_secret.public_key().unwrap();

        let alice_shared = alice_secret.diffie_hellman(&bob_public).unwrap();
        let bob_shared = bob_secret.diffie_hellman(&alice_public).unwrap();

        assert_eq!(alice_shared.as_bytes(), bob_shared.as_bytes());
    }

    #[test]
    fn test_static_key_exchange() {
        let alice_secret = X25519StaticSecret::random();
        let alice_public = alice_secret.public_key();

        let bob_secret = X25519StaticSecret::random();
        let bob_public = bob_secret.public_key();

        let alice_shared = alice_secret.diffie_hellman(&bob_public).unwrap();
        let bob_shared = bob_secret.diffie_hellman(&alice_public).unwrap();

        assert_eq!(alice_shared.as_bytes(), bob_shared.as_bytes());
    }

    #[test]
    fn test_diffie_hellman_ref_does_not_consume() {
        let alice_secret = EphemeralSecret::random();
        let alice_public = alice_secret.public_key().unwrap();

        let bob_secret = EphemeralSecret::random();
        let bob_public = bob_secret.public_key().unwrap();

        // Two key agreements from the same ephemeral secret (REALITY client flow).
        let shared1 = alice_secret.diffie_hellman_ref(&bob_public).unwrap();
        let shared2 = alice_secret.diffie_hellman_ref(&bob_public).unwrap();
        assert_eq!(shared1.as_bytes(), shared2.as_bytes());

        let bob_shared = bob_secret.diffie_hellman(&alice_public).unwrap();
        assert_eq!(shared1.as_bytes(), bob_shared.as_bytes());

        // The non-consuming method leaves the secret usable by the consuming one.
        let carol_public = EphemeralSecret::random().public_key().unwrap();
        assert!(alice_secret.diffie_hellman(&carol_public).is_ok());
    }

    #[test]
    fn test_public_key_roundtrip() {
        let secret = X25519StaticSecret::random();
        let public = secret.public_key();
        let bytes = public.to_bytes();
        let restored = X25519PublicKey::from_bytes(bytes);

        assert_eq!(public.as_bytes(), restored.as_bytes());
    }

    #[test]
    fn from_imported_clamps_like_xray() {
        let imported = X25519StaticSecret::from_imported([0xFF; 32]);
        assert_eq!(imported.as_bytes()[0], 0xF8);
        assert_eq!(imported.as_bytes()[31], 0x7F);
        // Re-importing the emitted scalar is a fixed point.
        let again = X25519StaticSecret::from_imported(*imported.as_bytes());
        assert_eq!(again.as_bytes(), imported.as_bytes());
    }

    /// Regression test: an all-zero peer key (low-order point) must be
    /// rejected instead of yielding an all-zero shared secret that an
    /// attacker could turn into a valid REALITY AuthKey.
    #[test]
    fn low_order_peer_public_key_is_rejected() {
        let zero_public = X25519PublicKey::from_bytes([0u8; 32]);

        let static_secret = X25519StaticSecret::random();
        assert!(matches!(
            static_secret.diffie_hellman(&zero_public),
            Err(CryptoError::LowOrderPoint)
        ));

        let ephemeral = EphemeralSecret::random();
        assert!(matches!(
            ephemeral.diffie_hellman_ref(&zero_public),
            Err(CryptoError::LowOrderPoint)
        ));

        let ephemeral = EphemeralSecret::random();
        assert!(matches!(
            ephemeral.diffie_hellman(&zero_public),
            Err(CryptoError::LowOrderPoint)
        ));
    }
}
