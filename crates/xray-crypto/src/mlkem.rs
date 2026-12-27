//! ML-KEM-768 (FIPS 203) key encapsulation.
//!
//! Thin wrapper around the RustCrypto `ml-kem` crate (pure Rust) used by the
//! X25519MLKEM768 hybrid key exchange in the TLS layer.
//!
//! Wire formats (encapsulation key 1184 B, ciphertext 1088 B) are the FIPS 203
//! standard encodings, so byte-level interop is unaffected by the underlying
//! implementation. The public wrapper API intentionally keeps the expanded
//! decapsulation-key representation (2400 B); decapsulation keys here are
//! ephemeral (one per handshake) and never cross a process boundary, so the
//! 64-byte seed preferred by `ml-kem` is only used internally. The underlying
//! `DecapsulationKey` zeroizes on drop; buffers we own are zeroized after
//! copying out.

use ml_kem::{
    MlKem768,
    array::Array,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, KeySizeUser},
    ml_kem_768::{DecapsulationKey, EncapsulationKey},
};
// The expanded decapsulation-key form is deprecated in favor of 64-byte seeds;
// the wrapper keeps it as its public representation (see the `parse` docs).
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding;
use zeroize::Zeroize;

use crate::error::{CryptoError, CryptoResult};

/// ML-KEM-768 public encapsulation key (1184 bytes).
#[derive(Clone)]
pub struct Mlkem768EncapsKey([u8; Self::SIZE]);

/// ML-KEM-768 secret decapsulation key (2400 bytes), zeroized on drop.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct Mlkem768DecapsKey([u8; Self::SIZE]);

/// ML-KEM-768 ciphertext (1088 bytes).
#[derive(Clone)]
pub struct Mlkem768Ciphertext([u8; Self::SIZE]);

/// ML-KEM-768 shared secret (32 bytes), zeroized on drop.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct MlkemSharedSecret([u8; Self::SIZE]);

/// Serialized form of an ML-KEM-768 encapsulation key (`ml-kem` `Key` alias).
type EncapsKeyBytes = Array<u8, <EncapsulationKey as KeySizeUser>::KeySize>;

/// Serialized form of an ML-KEM-768 ciphertext (`ml-kem` `Ciphertext` alias).
type Mlkem768CiphertextBytes = Array<u8, <MlKem768 as Kem>::CiphertextSize>;

impl Mlkem768EncapsKey {
    /// Encapsulation key size in bytes.
    pub const SIZE: usize = 1184;

    /// Create from raw bytes.
    pub fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self(bytes)
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8; Self::SIZE] {
        &self.0
    }

    /// Parse into the `ml-kem` encapsulation key type.
    fn parse(&self) -> CryptoResult<EncapsulationKey> {
        let bytes: &EncapsKeyBytes = (&self.0).into();
        EncapsulationKey::new(bytes).map_err(|_| CryptoError::InvalidPublicKey)
    }
}

impl Mlkem768DecapsKey {
    /// Decapsulation key size in bytes.
    pub const SIZE: usize = 2400;

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8; Self::SIZE] {
        &self.0
    }

    /// Parse into the `ml-kem` decapsulation key type.
    ///
    /// The expanded form is deprecated in favor of the 64-byte seed; it is
    /// kept here only as the wrapper's public representation. Parsing validates
    /// the key (`ml-kem` rejects malformed expanded keys).
    #[allow(deprecated)]
    fn parse(&self) -> CryptoResult<DecapsulationKey> {
        let bytes: &Array<u8, <DecapsulationKey as ExpandedKeyEncoding>::EncodedSize> =
            (&self.0).into();
        DecapsulationKey::from_expanded_bytes(bytes).map_err(|_| {
            CryptoError::KeyDerivationFailed(
                "invalid expanded ML-KEM-768 decapsulation key".to_string(),
            )
        })
    }
}

impl Mlkem768Ciphertext {
    /// Ciphertext size in bytes.
    pub const SIZE: usize = 1088;

    /// Create from raw bytes.
    pub fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self(bytes)
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8; Self::SIZE] {
        &self.0
    }
}

impl MlkemSharedSecret {
    /// Shared secret size in bytes.
    pub const SIZE: usize = 32;

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8; Self::SIZE] {
        &self.0
    }
}

/// ML-KEM-768 keypair: encapsulation (public) and decapsulation (secret) keys.
pub struct Mlkem768Keypair {
    /// Public encapsulation key.
    pub encaps_key: Mlkem768EncapsKey,
    /// Secret decapsulation key.
    pub decaps_key: Mlkem768DecapsKey,
}

/// Generate a fresh ML-KEM-768 keypair.
///
/// Uses the system RNG via the `ml-kem` `getrandom` support; an RNG failure
/// aborts the process rather than producing weak key material.
#[allow(deprecated)]
pub fn mlkem768_keypair() -> Mlkem768Keypair {
    let (dk, ek) = MlKem768::generate_keypair();

    let mut encaps_key = [0u8; Mlkem768EncapsKey::SIZE];
    let mut ek_bytes = ek.to_bytes();
    encaps_key.copy_from_slice(ek_bytes.as_slice());
    ek_bytes.as_mut_slice().zeroize();

    let mut dk_bytes = dk.to_expanded_bytes();
    let mut decaps_key = [0u8; Mlkem768DecapsKey::SIZE];
    decaps_key.copy_from_slice(dk_bytes.as_slice());
    dk_bytes.as_mut_slice().zeroize();

    Mlkem768Keypair {
        encaps_key: Mlkem768EncapsKey(encaps_key),
        decaps_key: Mlkem768DecapsKey(decaps_key),
    }
}

/// Encapsulate against a peer's encapsulation key.
///
/// Returns the shared secret and the ciphertext to send back. Decapsulation
/// of the ciphertext with the matching decapsulation key yields the same
/// shared secret.
pub fn mlkem768_encapsulate(
    encaps_key: &Mlkem768EncapsKey,
) -> CryptoResult<(MlkemSharedSecret, Mlkem768Ciphertext)> {
    let ek = encaps_key.parse()?;
    let (ct, ss) = ek.encapsulate();

    let mut secret = [0u8; MlkemSharedSecret::SIZE];
    secret.copy_from_slice(ss.as_slice());
    let mut ciphertext = [0u8; Mlkem768Ciphertext::SIZE];
    ciphertext.copy_from_slice(ct.as_slice());

    Ok((MlkemSharedSecret(secret), Mlkem768Ciphertext(ciphertext)))
}

/// Decapsulate a ciphertext with the secret decapsulation key.
///
/// Per FIPS 203 the FO transform makes decapsulation deterministic: a
/// tampered ciphertext yields a pseudorandom (wrong) shared secret instead
/// of an error.
pub fn mlkem768_decapsulate(
    ciphertext: &Mlkem768Ciphertext,
    decaps_key: &Mlkem768DecapsKey,
) -> CryptoResult<MlkemSharedSecret> {
    let dk = decaps_key.parse()?;
    let ct: &Mlkem768CiphertextBytes = (&ciphertext.0).into();
    let ss = dk.decapsulate(ct);

    let mut secret = [0u8; MlkemSharedSecret::SIZE];
    secret.copy_from_slice(ss.as_slice());
    Ok(MlkemSharedSecret(secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mlkem768_roundtrip() {
        let keypair = mlkem768_keypair();
        let (ss1, ct) = mlkem768_encapsulate(&keypair.encaps_key).unwrap();
        let ss2 = mlkem768_decapsulate(&ct, &keypair.decaps_key).unwrap();
        assert_eq!(ss1.as_bytes(), ss2.as_bytes());
    }

    #[test]
    fn test_mlkem768_sizes() {
        assert_eq!(Mlkem768EncapsKey::SIZE, 1184);
        assert_eq!(Mlkem768DecapsKey::SIZE, 2400);
        assert_eq!(Mlkem768Ciphertext::SIZE, 1088);
        assert_eq!(MlkemSharedSecret::SIZE, 32);
        let keypair = mlkem768_keypair();
        let (ss, ct) = mlkem768_encapsulate(&keypair.encaps_key).unwrap();
        assert_eq!(ct.as_bytes().len(), 1088);
        assert_eq!(ss.as_bytes().len(), 32);
    }

    #[test]
    fn test_mlkem768_tampered_ciphertext_differs() {
        // FIPS 203 implicit rejection: a modified ciphertext must not
        // produce the original shared secret.
        let keypair = mlkem768_keypair();
        let (ss1, mut ct) = mlkem768_encapsulate(&keypair.encaps_key).unwrap();
        ct.0[0] ^= 0x01;
        let ss2 = mlkem768_decapsulate(&ct, &keypair.decaps_key).unwrap();
        assert_ne!(ss1.as_bytes(), ss2.as_bytes());
    }

    #[test]
    fn test_mlkem768_unique_per_encapsulation() {
        let keypair = mlkem768_keypair();
        let (ss1, _) = mlkem768_encapsulate(&keypair.encaps_key).unwrap();
        let (ss2, _) = mlkem768_encapsulate(&keypair.encaps_key).unwrap();
        assert_ne!(ss1.as_bytes(), ss2.as_bytes());
    }

    #[test]
    fn test_mlkem768_invalid_public_key_error_classification() {
        let key = Mlkem768EncapsKey::from_bytes([0xFF; Mlkem768EncapsKey::SIZE]);
        assert!(matches!(
            mlkem768_encapsulate(&key),
            Err(CryptoError::InvalidPublicKey)
        ));
    }

    #[test]
    fn test_mlkem768_all_zero_ciphertext_implicit_rejection() {
        // The wrapper parses wire bytes into ml-kem key types. The
        // fixed-size `from_bytes` signature makes a short ciphertext
        // unrepresentable, so parse-time rejection is enforced by the type
        // system; what needs a test is the decapsulation behavior.
        let keypair = mlkem768_keypair();
        let all_zero = Mlkem768Ciphertext::from_bytes([0u8; Mlkem768Ciphertext::SIZE]);
        // An all-zero ciphertext parses, but the FO transform must
        // yield a pseudorandom secret that differs from any real
        // encapsulation output for this key.
        let (ss1, _) = mlkem768_encapsulate(&keypair.encaps_key).unwrap();
        let ss_zero = mlkem768_decapsulate(&all_zero, &keypair.decaps_key).unwrap();
        assert_ne!(ss1.as_bytes(), ss_zero.as_bytes());
        assert_ne!(ss_zero.as_bytes(), &[0u8; 32]);
    }

    /// Seed-derived key generation must be deterministic, and the expanded
    /// representation must roundtrip through `from_expanded_bytes` without
    /// altering the encapsulation key or decapsulation behavior.
    #[test]
    #[allow(deprecated)]
    fn test_mlkem768_seed_and_expanded_glue() {
        use ml_kem::{Seed, array::Array};

        // Test-only fixed seed; never used for real key material.
        let seed: Seed = Array::try_from(&(0u8..64).collect::<Vec<u8>>()[..]).unwrap();

        let dk1 = DecapsulationKey::from_seed(seed);
        let dk2 = DecapsulationKey::from_seed(seed);
        let ek1 = KeyExport::to_bytes(dk1.encapsulation_key());
        let ek2 = KeyExport::to_bytes(dk2.encapsulation_key());
        assert_eq!(ek1.as_slice(), ek2.as_slice());

        let expanded = dk1.to_expanded_bytes();
        assert_eq!(expanded.len(), Mlkem768DecapsKey::SIZE);
        let dk3 = DecapsulationKey::from_expanded_bytes(&expanded).unwrap();
        let ek3 = KeyExport::to_bytes(dk3.encapsulation_key());
        assert_eq!(ek3.as_slice(), ek1.as_slice());

        let (ct, ss) = dk3.encapsulation_key().encapsulate();
        assert_eq!(dk3.decapsulate(&ct).as_slice(), ss.as_slice());
    }
}
