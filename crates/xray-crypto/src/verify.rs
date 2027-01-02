//! Public-key signature verification primitives.
//!
//! Covers the algorithms a standard TLS client needs to validate a
//! certificate chain and a TLS 1.3 `CertificateVerify`:
//! RSA PKCS#1 v1.5, RSA PSS, and ECDSA over P-256 / P-384.
//!
//! Key material enters as raw DER (PKCS#1 `RSAPublicKey`) or SEC1 point
//! bytes; X.509 semantics (algorithm OIDs, chain building) live in
//! `xray-tls`, so this module stays free of them.

use der::Decode;
use ecdsa::der::Signature as EcdsaSignature;
use ecdsa::signature::Verifier;
use p256::NistP256;
use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use p384::NistP384;
use p384::ecdsa::VerifyingKey as P384VerifyingKey;
use rsa::PublicKey as RsaPublicKey;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs1v15::VerifyingKey as Pkcs1v15VerifyingKey;
use rsa::pss::VerifyingKey as PssVerifyingKey;
use rsa::sha2::{Sha256, Sha384, Sha512};
use rsa::signature::Verifier as _;

use crate::error::{CryptoError, CryptoResult};

/// Digest algorithm paired with a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestAlgorithm {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

/// RSA public key used for signature verification.
#[derive(Clone, Debug)]
pub struct RsaVerifyingKey {
    key: RsaPublicKey,
}

impl RsaVerifyingKey {
    /// Parse from a DER-encoded PKCS#1 `RSAPublicKey` (RFC 8017 §A.1.1).
    pub fn from_pkcs1_der(der: &[u8]) -> CryptoResult<Self> {
        let key = RsaPublicKey::from_pkcs1_der(der).map_err(|_| CryptoError::InvalidPublicKey)?;
        Ok(Self { key })
    }

    /// Verify a PKCS#1 v1.5 signature over `message` (RFC 8017 §8.2).
    pub fn verify_pkcs1v15(
        &self,
        digest: DigestAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> CryptoResult<()> {
        let sig = rsa::pkcs1v15::Signature::try_from(signature)
            .map_err(|_| CryptoError::InvalidSignature)?;
        match digest {
            DigestAlgorithm::Sha256 => {
                Pkcs1v15VerifyingKey::<Sha256>::new(self.key.clone()).verify(message, &sig)
            }
            DigestAlgorithm::Sha384 => {
                Pkcs1v15VerifyingKey::<Sha384>::new(self.key.clone()).verify(message, &sig)
            }
            DigestAlgorithm::Sha512 => {
                Pkcs1v15VerifyingKey::<Sha512>::new(self.key.clone()).verify(message, &sig)
            }
        }
        .map_err(|_| CryptoError::SignatureVerificationFailed)
    }

    /// Verify a PSS signature over `message` (RFC 8017 §8.1).
    ///
    /// `salt_len` is the exact salt length the signer used; TLS 1.3 fixes it
    /// to the digest length for `rsa_pss_rsae_*` schemes.
    pub fn verify_pss(
        &self,
        digest: DigestAlgorithm,
        message: &[u8],
        signature: &[u8],
        salt_len: usize,
    ) -> CryptoResult<()> {
        let sig =
            rsa::pss::Signature::try_from(signature).map_err(|_| CryptoError::InvalidSignature)?;
        match digest {
            DigestAlgorithm::Sha256 => {
                PssVerifyingKey::<Sha256>::new_with_salt_len(self.key.clone(), salt_len)
                    .verify(message, &sig)
            }
            DigestAlgorithm::Sha384 => {
                PssVerifyingKey::<Sha384>::new_with_salt_len(self.key.clone(), salt_len)
                    .verify(message, &sig)
            }
            DigestAlgorithm::Sha512 => {
                PssVerifyingKey::<Sha512>::new_with_salt_len(self.key.clone(), salt_len)
                    .verify(message, &sig)
            }
        }
        .map_err(|_| CryptoError::SignatureVerificationFailed)
    }
}

/// The curve an ECDSA key belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcdsaCurve {
    /// NIST P-256.
    P256,
    /// NIST P-384.
    P384,
}

/// ECDSA public key used for signature verification.
#[derive(Clone, Debug)]
pub enum EcdsaVerifyingKey {
    /// NIST P-256 (SHA-256 signatures).
    P256(P256VerifyingKey),
    /// NIST P-384 (SHA-384 signatures).
    P384(P384VerifyingKey),
}

impl EcdsaVerifyingKey {
    /// The curve of the key.
    ///
    /// TLS fixes the digest of an ECDSA signature by the curve, so a caller
    /// that must match a signature scheme against a key needs to know which
    /// curve the key uses.
    pub fn curve(&self) -> EcdsaCurve {
        match self {
            Self::P256(_) => EcdsaCurve::P256,
            Self::P384(_) => EcdsaCurve::P384,
        }
    }

    /// Parse a P-256 public key from SEC1 point bytes (RFC 5480 §2.2).
    pub fn from_sec1_bytes_p256(bytes: &[u8]) -> CryptoResult<Self> {
        let key =
            P256VerifyingKey::from_sec1_bytes(bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
        Ok(Self::P256(key))
    }

    /// Parse a P-384 public key from SEC1 point bytes (RFC 5480 §2.2).
    pub fn from_sec1_bytes_p384(bytes: &[u8]) -> CryptoResult<Self> {
        let key =
            P384VerifyingKey::from_sec1_bytes(bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
        Ok(Self::P384(key))
    }

    /// Verify a DER-encoded ECDSA signature (RFC 5480 §2.2 `ECDSA-Sig-Value`)
    /// over `message`.
    ///
    /// The digest is fixed by the curve: SHA-256 for P-256, SHA-384 for P-384.
    pub fn verify(&self, message: &[u8], signature_der: &[u8]) -> CryptoResult<()> {
        match self {
            Self::P256(key) => {
                let sig = EcdsaSignature::<NistP256>::from_der(signature_der)
                    .map_err(|_| CryptoError::InvalidSignature)?;
                key.verify(message, &sig)
                    .map_err(|_| CryptoError::SignatureVerificationFailed)
            }
            Self::P384(key) => {
                let sig = EcdsaSignature::<NistP384>::from_der(signature_der)
                    .map_err(|_| CryptoError::InvalidSignature)?;
                key.verify(message, &sig)
                    .map_err(|_| CryptoError::SignatureVerificationFailed)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex::decode;

    /// Build a DER `ECDSA-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`)
    /// from raw big-endian `r` and `s`.
    fn der_sig(r: &[u8], s: &[u8]) -> Vec<u8> {
        fn integer(value: &[u8]) -> Vec<u8> {
            let mut body = value.to_vec();
            // DER INTEGERs are signed: a leading zero keeps the value positive.
            if body.first().is_some_and(|b| b & 0x80 != 0) {
                body.insert(0, 0x00);
            }
            let mut out = vec![0x02, body.len() as u8];
            out.extend_from_slice(&body);
            out
        }
        let mut body = integer(r);
        body.extend_from_slice(&integer(s));
        let mut out = vec![0x30, body.len() as u8];
        out.extend_from_slice(&body);
        out
    }

    /// Build a SEC1 uncompressed point (`0x04 || X || Y`).
    fn sec1_point(x: &str, y: &str) -> Vec<u8> {
        let mut out = vec![0x04];
        out.extend_from_slice(&decode(x).unwrap());
        out.extend_from_slice(&decode(y).unwrap());
        out
    }

    // RFC 6979 A.2.5: NIST P-256, SHA-256, message "sample".
    const RFC6979_P256_X: &str = "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6";
    const RFC6979_P256_Y: &str = "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";
    const RFC6979_P256_R: &str = "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716";
    const RFC6979_P256_S: &str = "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8";

    // RFC 6979 A.2.6: NIST P-384, SHA-384, message "sample".
    const RFC6979_P384_X: &str = "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64\
                                 DEF8F0EA9055866064A254515480BC13";
    const RFC6979_P384_Y: &str = "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1\
                                 288B231C3AE0D4FE7344FD2533264720";
    const RFC6979_P384_R: &str = "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C\
                                 81A648152E44ACF96E36DD1E80FABE46";
    const RFC6979_P384_S: &str = "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F\
                                 A329C145786E679E7B82C71A38628AC8";

    // RSA-2048 key, PKCS#1 v1.5 and PSS (SHA-256) signatures over
    // "xray-rs M21 RSA golden vector". Generated with RustCrypto `rsa` 0.9
    // and pinned here as a regression vector; the independent RSA check
    // against a real CA certificate lives in `xray-tls`'s x509 tests.
    const RSA_PUB_PKCS1: &str = "3082010a0282010100c6c187b59299b3b2369e6598eceb2b4526d4a97a8b98\
        5c799b73142981996d295a0ef8cf926c24ac55374e1da90baa12b8d74825c343b1f92cba01db0a0cda6c29\
        f751374ba6642ed53ad306dff44e3f9db1a6a4331f02a6c0183770bef9787dd65fcaeb4ccd61f13d5575f\
        154823af628069819eaddaf2462ea2b8952324ea0bf10857b1d15879a2217980bc91a74ef4d03cbbb9261a6\
        bcc17d24e50c181d55624eec914904ca5cfb4b10d6241747a272b70afe4b80d6856dfd38d18aafb2a13be4b\
        415fe77229451030a38707e7e6eec9b028778b23894cfff612a61f4bfb072a52ea8f91ec0a3bd08d9297e99db\
        71d14231e0ce73954fcb9982741abca6a90203010001";
    const RSA_PKCS1_SIG: &str = "3e795a98f510f6b098f4127b117e8dcf15aea86dcca773a8e57c1bc9ee6471357\
        bca6f22416718dff8e156106b628b4219101525aa974905f288c923333571cbb130479c7d749084a13efbf1c0\
        aa6a9f76fce0a1b132acd3b60991f1f8b46f8feea004a3c47f45903f6c9a0562a479f9ccace06df75078d8b\
        1c7391f6b8adb3c42b7df2546eaa99307b2308ecd841869a1ece95d9d2704c15d2388a25db9b12d1f2ed82\
        bbc018ab32b1d5c811618ac6145b24cd1ab1f2a1f81844343d2e71c883380310e6ca9b2d8ecc18d5b5a1cd2b\
        8860e4faf8edf3204258be97308e857df117803dde24af9181d8fa92b47b7574249a1f349eece8f7ff81097d0\
        bc7410fb";
    const RSA_PSS_SIG: &str = "b8568e6a389b2f7960d1969269132db4684c683b27e6f0291d7c68327f962f3007\
        60a585c65ec447487d24c2c4f2075e893e1fc0044a74505252a24265247fdb6651835e3011c9bdc71b2f628\
        1ce78bc9e3441c363f5726c47ee5d68e8fb845343161d1df1a5ba8250e4fe524cfb6b3eb8f66b1655c82118\
        929373b809f18f724a1dd6eecb2a5d292bf0739d7bb01445733058a79cd96a0cf17f35991c3d91cb90bc2f86\
        7b64b9b359255b9d0ab946fb01e028974c536374578a70d4d67ad57300924e325a44a9b29540c65153b41168\
        a630dc0298e516fd707af13e89ac8ce3f926e8e124adc474f67f93aa4b3a9dfb4783e0d9fcd364ad6864963f\
        ee5e4f33";
    const RSA_MESSAGE: &[u8] = b"xray-rs M21 RSA golden vector";

    /// The long hex constants above are wrapped for readability; strip the
    /// continuation whitespace before decoding.
    fn unhex(text: &str) -> Vec<u8> {
        let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        decode(&cleaned).unwrap()
    }

    #[test]
    fn ecdsa_p256_verifies_rfc6979_vector() {
        let key =
            EcdsaVerifyingKey::from_sec1_bytes_p256(&sec1_point(RFC6979_P256_X, RFC6979_P256_Y))
                .unwrap();
        let sig = der_sig(&unhex(RFC6979_P256_R), &unhex(RFC6979_P256_S));

        key.verify(b"sample", &sig)
            .expect("RFC 6979 A.2.5 vector must verify");
        assert!(key.verify(b"sampleX", &sig).is_err());
    }

    #[test]
    fn ecdsa_p384_verifies_rfc6979_vector() {
        let key =
            EcdsaVerifyingKey::from_sec1_bytes_p384(&sec1_point(RFC6979_P384_X, RFC6979_P384_Y))
                .unwrap();
        let sig = der_sig(&unhex(RFC6979_P384_R), &unhex(RFC6979_P384_S));

        key.verify(b"sample", &sig)
            .expect("RFC 6979 A.2.6 vector must verify");
        assert!(key.verify(b"sampleX", &sig).is_err());
    }

    #[test]
    fn ecdsa_rejects_malformed_signature() {
        let key =
            EcdsaVerifyingKey::from_sec1_bytes_p256(&sec1_point(RFC6979_P256_X, RFC6979_P256_Y))
                .unwrap();
        assert!(key.verify(b"sample", &[0x00, 0x01, 0x02]).is_err());
    }

    #[test]
    fn rsa_pkcs1v15_verifies_pinned_vector() {
        let key = RsaVerifyingKey::from_pkcs1_der(&unhex(RSA_PUB_PKCS1)).unwrap();
        let sig = unhex(RSA_PKCS1_SIG);

        key.verify_pkcs1v15(DigestAlgorithm::Sha256, RSA_MESSAGE, &sig)
            .expect("pinned PKCS#1 v1.5 vector must verify");
        assert!(
            key.verify_pkcs1v15(DigestAlgorithm::Sha256, b"other message", &sig)
                .is_err()
        );
        assert!(
            key.verify_pkcs1v15(DigestAlgorithm::Sha384, RSA_MESSAGE, &sig)
                .is_err(),
            "a SHA-256 signature must not verify under SHA-384"
        );
    }

    #[test]
    fn rsa_pss_verifies_pinned_vector() {
        let key = RsaVerifyingKey::from_pkcs1_der(&unhex(RSA_PUB_PKCS1)).unwrap();
        let sig = unhex(RSA_PSS_SIG);

        key.verify_pss(DigestAlgorithm::Sha256, RSA_MESSAGE, &sig, 32)
            .expect("pinned PSS vector must verify");
        assert!(
            key.verify_pss(DigestAlgorithm::Sha256, b"other message", &sig, 32)
                .is_err()
        );
        assert!(
            key.verify_pss(DigestAlgorithm::Sha256, RSA_MESSAGE, &sig, 16)
                .is_err(),
            "the salt length is part of the signature parameters"
        );
    }

    #[test]
    fn rsa_rejects_malformed_signature() {
        let key = RsaVerifyingKey::from_pkcs1_der(&unhex(RSA_PUB_PKCS1)).unwrap();
        assert!(
            key.verify_pkcs1v15(DigestAlgorithm::Sha256, RSA_MESSAGE, &[0x00; 8])
                .is_err()
        );
    }
}
