//! HKDF (HMAC-based Key Derivation Function) implementation.

use crate::error::{CryptoError, CryptoResult};
use hkdf::Hkdf;
use sha2::{Sha256, Sha384};
use zeroize::Zeroize;

macro_rules! define_hkdf {
    ($name:ident, $digest:ty, $prk_len:expr, $doc:literal) => {
        #[doc = $doc]
        pub struct $name {
            hkdf: Hkdf<$digest>,
        }

        impl $name {
            /// Create a new HKDF instance with the given salt and input key material.
            pub fn new(salt: Option<&[u8]>, ikm: &[u8]) -> Self {
                let hkdf = Hkdf::<$digest>::new(salt, ikm);
                Self { hkdf }
            }

            /// Create an HKDF instance directly from a pseudorandom key (PRK).
            ///
            /// Use this when the input is already a PRK (as in the TLS 1.3 key
            /// schedule, RFC 8446 §7.1): RFC 5869 Expand then uses it as the
            /// HMAC key without a preceding Extract. The PRK must be exactly
            /// HashLen bytes, as required by RFC 5869 §2.2 for the TLS 1.3
            /// use case.
            pub fn from_prk(prk: &[u8]) -> CryptoResult<Self> {
                if prk.len() != $prk_len {
                    return Err(CryptoError::KeyDerivationFailed(format!(
                        "invalid PRK length: expected {} bytes",
                        $prk_len
                    )));
                }
                let hkdf = Hkdf::<$digest>::from_prk(prk)
                    .map_err(|_| CryptoError::KeyDerivationFailed("invalid PRK".into()))?;
                Ok(Self { hkdf })
            }

            /// RFC 5869 HKDF-Extract: derive the pseudorandom key from a salt
            /// and IKM.
            pub fn extract(salt: Option<&[u8]>, ikm: &[u8]) -> DerivedKey {
                let (prk, _) = Hkdf::<$digest>::extract(salt, ikm);
                DerivedKey(prk.to_vec())
            }

            /// Expand the key material to the desired length.
            pub fn expand(&self, info: &[u8], length: usize) -> CryptoResult<DerivedKey> {
                let mut okm = vec![0u8; length];
                self.hkdf
                    .expand(info, &mut okm)
                    .map_err(|_| CryptoError::KeyDerivationFailed("HKDF expand failed".into()))?;
                Ok(DerivedKey(okm))
            }

            /// Expand to a fixed-size array.
            pub fn expand_fixed<const N: usize>(&self, info: &[u8]) -> CryptoResult<[u8; N]> {
                let mut okm = [0u8; N];
                self.hkdf
                    .expand(info, &mut okm)
                    .map_err(|_| CryptoError::KeyDerivationFailed("HKDF expand failed".into()))?;
                Ok(okm)
            }
        }
    };
}

define_hkdf!(
    HkdfSha384,
    Sha384,
    48,
    "HKDF-SHA384 key derivation (TLS_AES_256_GCM_SHA384 key schedule)."
);
define_hkdf!(HkdfSha256, Sha256, 32, "HKDF-SHA256 key derivation.");

/// Derived key material.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct DerivedKey(Vec<u8>);

impl DerivedKey {
    /// Get the raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Get the length.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Check if empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DerivedKey([redacted, {} bytes])", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5869 Appendix A.1 test case 1 (SHA-256).
    #[test]
    fn test_hkdf_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];

        let prk = HkdfSha256::extract(Some(&salt), &ikm);
        assert_eq!(
            prk.as_bytes(),
            &[
                0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf, 0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b,
                0xba, 0x63, 0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31, 0x22, 0xec, 0x84, 0x4a,
                0xd7, 0xc2, 0xb3, 0xe5,
            ][..]
        );

        let hkdf = HkdfSha256::from_prk(prk.as_bytes()).unwrap();
        let okm = hkdf.expand(&info, 42).unwrap();
        let expected = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
        ];
        assert_eq!(okm.as_bytes(), &expected[..]);

        let convenient = HkdfSha256::new(Some(&salt), &ikm)
            .expand(&info, 42)
            .unwrap();
        assert_eq!(convenient.as_bytes(), &expected[..]);
    }

    #[test]
    fn test_hkdf_from_prk_rejects_wrong_length() {
        assert!(HkdfSha256::from_prk(&[0u8; 31]).is_err());
        assert!(HkdfSha256::from_prk(&[0u8; 32]).is_ok());
        assert!(HkdfSha256::from_prk(&[0u8; 33]).is_err());
        assert!(HkdfSha384::from_prk(&[0u8; 47]).is_err());
        assert!(HkdfSha384::from_prk(&[0u8; 48]).is_ok());
    }
}
