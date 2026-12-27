//! HMAC (Hash-based Message Authentication Code) implementation.

use crate::error::{CryptoError, CryptoResult};
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384, Sha512};
use zeroize::Zeroize;

/// HMAC-SHA512 tag size (64 bytes).
pub const HMAC_SHA512_SIZE: usize = 64;

macro_rules! define_hmac {
    ($name:ident, $digest:ty, $doc:literal) => {
        #[doc = $doc]
        pub struct $name {
            mac: Hmac<$digest>,
        }

        impl $name {
            /// Create a new HMAC instance with the given key.
            pub fn new(key: &[u8]) -> Self {
                let mac =
                    Hmac::<$digest>::new_from_slice(key).expect("HMAC can take key of any size");
                Self { mac }
            }

            /// Update the MAC with data.
            pub fn update(&mut self, data: &[u8]) {
                self.mac.update(data);
            }

            /// Finalize and return the MAC tag.
            pub fn finalize(self) -> HmacTag {
                let result = self.mac.finalize();
                HmacTag(result.into_bytes().to_vec())
            }

            /// Compute MAC in one shot.
            pub fn compute(key: &[u8], data: &[u8]) -> HmacTag {
                let mut mac = Self::new(key);
                mac.update(data);
                mac.finalize()
            }

            /// Verify a MAC tag in constant time.
            ///
            /// A mismatching length is rejected before the comparison; that
            /// is safe here because the tag length is not secret.
            pub fn verify(key: &[u8], data: &[u8], tag: &[u8]) -> CryptoResult<()> {
                let mut mac =
                    Hmac::<$digest>::new_from_slice(key).expect("HMAC can take key of any size");
                mac.update(data);
                mac.verify_slice(tag)
                    .map_err(|_| CryptoError::SignatureVerificationFailed)
            }
        }
    };
}

define_hmac!(HmacSha256, Sha256, "HMAC-SHA256 implementation.");
define_hmac!(
    HmacSha384,
    Sha384,
    "HMAC-SHA384 implementation (TLS_AES_256_GCM_SHA384 key schedule)."
);
define_hmac!(HmacSha512, Sha512, "HMAC-SHA512 implementation.");

/// HMAC tag (variable length).
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct HmacTag(Vec<u8>);

impl HmacTag {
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

impl std::fmt::Debug for HmacTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HmacTag([redacted, {} bytes])", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hmac_sha512_verify() {
        let key = b"secret key";
        let data = b"hello world";

        let tag = HmacSha512::compute(key, data);
        assert!(HmacSha512::verify(key, data, tag.as_bytes()).is_ok());
    }

    #[test]
    fn test_hmac_verify_rejects_tampered_tag() {
        let key = b"secret key";
        let data = b"hello world";

        let tag = HmacSha256::compute(key, data);
        let mut tampered = tag.as_bytes().to_vec();
        tampered[0] ^= 0x01;
        assert!(HmacSha256::verify(key, data, &tampered).is_err());

        let tag512 = HmacSha512::compute(key, data);
        let len = tag512.as_bytes().len();
        let mut tampered512 = tag512.as_bytes().to_vec();
        tampered512[len - 1] ^= 0x80;
        assert!(HmacSha512::verify(key, data, &tampered512).is_err());
    }

    #[test]
    fn test_hmac_verify_rejects_wrong_length_tag() {
        let key = b"secret key";
        let data = b"hello world";

        assert!(HmacSha256::verify(key, data, &[0u8; 16]).is_err());
        assert!(HmacSha512::verify(key, data, &[0u8; 32]).is_err());
        assert!(HmacSha512::verify(key, data, &[0u8; 63]).is_err());
    }

    #[test]
    fn test_hmac_incremental() {
        let key = b"secret key";

        let tag1 = HmacSha256::compute(key, b"hello world");

        let mut mac = HmacSha256::new(key);
        mac.update(b"hello ");
        mac.update(b"world");
        let tag2 = mac.finalize();

        assert_eq!(tag1.as_bytes(), tag2.as_bytes());
    }
}
