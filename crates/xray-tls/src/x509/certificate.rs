//! X.509 certificate model.
//!
//! Wraps `x509-cert`'s parsed view and keeps the raw DER bytes of the
//! fields the verification path needs to see byte-for-byte: the TBS
//! certificate (the signed part), the issuer name and the subject name
//! (those are compared as raw bytes, so a re-encoding would be wrong).

use std::net::IpAddr;
use std::time::SystemTime;

use const_oid::ObjectIdentifier;
use const_oid::db::rfc5280::{
    ID_CE_BASIC_CONSTRAINTS, ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE, ID_CE_SUBJECT_ALT_NAME,
};
use der::Decode;
use x509_cert::Certificate as ParsedCertificate;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage};
use x509_cert::name::Name;
use xray_crypto::sign::{Ed25519PublicKey, Ed25519Signature};
use xray_crypto::verify::{DigestAlgorithm, EcdsaVerifyingKey, RsaVerifyingKey};

use crate::error::{TlsError, TlsResult};

use super::name_constraints::NameConstraints;
use super::tlv::{children, read_tlv};

/// `sha256WithRSAEncryption` (RFC 4055 §2.1).
pub(crate) const OID_SHA256_WITH_RSA: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
/// `sha384WithRSAEncryption` (RFC 4055 §2.1).
pub(crate) const OID_SHA384_WITH_RSA: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
/// `sha512WithRSAEncryption` (RFC 4055 §2.1).
pub(crate) const OID_SHA512_WITH_RSA: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
/// `ecdsa-with-SHA256` (RFC 5758 §3.2).
pub(crate) const OID_ECDSA_WITH_SHA256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
/// `ecdsa-with-SHA384` (RFC 5758 §3.2).
pub(crate) const OID_ECDSA_WITH_SHA384: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
/// `ecdsa-with-SHA512` (RFC 5758 §3.2).
pub(crate) const OID_ECDSA_WITH_SHA512: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");
/// `rsaEncryption` (RFC 3279 §2.3.1) — the SPKI algorithm of RSA keys.
pub(crate) const OID_RSA_ENCRYPTION: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
/// `id-ecPublicKey` (RFC 5480 §2.1.1) — the SPKI algorithm of EC keys.
pub(crate) const OID_EC_PUBLIC_KEY: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// `id-Ed25519` (RFC 8410 §3.1) — the SPKI algorithm of Ed25519 keys, and
/// the signature algorithm of Ed25519 certificates (RFC 8410 §3).
pub(crate) const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// `prime256v1` (RFC 5480 §2.1.1.1).
pub(crate) const OID_PRIME256V1: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
/// `secp384r1` (RFC 5480 §2.1.1.2).
pub(crate) const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
/// `id-kp-serverAuth` (RFC 5280 §4.2.1.12).
pub(crate) const OID_EKU_SERVER_AUTH: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
/// `anyExtendedKeyUsage` (RFC 5280 §4.2.1.12).
pub(crate) const OID_EKU_ANY: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37.0");
/// `id-ce-nameConstraints` (RFC 5280 §4.2.1.10).
pub(crate) const OID_NAME_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.30");

/// Extensions understood well enough to skip when they are critical.
///
/// An unknown critical extension makes the certificate unusable, so it is
/// rejected rather than ignored.
fn is_known_critical_extension(oid: &ObjectIdentifier) -> bool {
    const KNOWN: &[ObjectIdentifier] = &[
        // id-ce-subjectKeyIdentifier
        ObjectIdentifier::new_unwrap("2.5.29.14"),
        ID_CE_KEY_USAGE,
        ID_CE_EXT_KEY_USAGE,
        // id-ce-authorityKeyIdentifier
        ObjectIdentifier::new_unwrap("2.5.29.35"),
        ID_CE_SUBJECT_ALT_NAME,
        OID_NAME_CONSTRAINTS,
        // id-ce-cRLDistributionPoints
        ObjectIdentifier::new_unwrap("2.5.29.31"),
        // id-ce-certificatePolicies
        ObjectIdentifier::new_unwrap("2.5.29.32"),
        // id-ce-policyConstraints
        ObjectIdentifier::new_unwrap("2.5.29.36"),
        ID_CE_BASIC_CONSTRAINTS,
        // id-ce-inhibitAnyPolicy
        ObjectIdentifier::new_unwrap("2.5.29.54"),
        // id-pe-authorityInfoAccess
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1"),
        // id-pe-subjectInfoAccess
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.11"),
    ];
    KNOWN.contains(oid)
}

/// Signature algorithm of a certificate, restricted to what this crate can
/// verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// RSA PKCS#1 v1.5 with the given digest.
    RsaPkcs1v15(DigestAlgorithm),
    /// ECDSA with the given digest.
    Ecdsa(DigestAlgorithm),
    /// Ed25519 (RFC 8410).
    Ed25519,
}

impl SignatureAlgorithm {
    /// Map an algorithm identifier to a supported signature algorithm.
    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        match *oid {
            OID_SHA256_WITH_RSA => Some(Self::RsaPkcs1v15(DigestAlgorithm::Sha256)),
            OID_SHA384_WITH_RSA => Some(Self::RsaPkcs1v15(DigestAlgorithm::Sha384)),
            OID_SHA512_WITH_RSA => Some(Self::RsaPkcs1v15(DigestAlgorithm::Sha512)),
            OID_ECDSA_WITH_SHA256 => Some(Self::Ecdsa(DigestAlgorithm::Sha256)),
            OID_ECDSA_WITH_SHA384 => Some(Self::Ecdsa(DigestAlgorithm::Sha384)),
            OID_ECDSA_WITH_SHA512 => Some(Self::Ecdsa(DigestAlgorithm::Sha512)),
            OID_ED25519 => Some(Self::Ed25519),
            _ => None,
        }
    }
}

/// Public key of a certificate's subject.
#[derive(Clone, Debug)]
pub enum SubjectPublicKey {
    /// RSA key.
    Rsa(RsaVerifyingKey),
    /// ECDSA key over P-256 or P-384.
    Ecdsa(EcdsaVerifyingKey),
    /// Ed25519 key.
    Ed25519(Ed25519PublicKey),
}

impl SubjectPublicKey {
    /// Parse a DER-encoded `SubjectPublicKeyInfo`.
    pub fn from_spki_der(spki_der: &[u8]) -> TlsResult<Self> {
        use der::asn1::Any;
        use der::asn1::BitString;
        use spki::SubjectPublicKeyInfo;

        let spki = SubjectPublicKeyInfo::<Any, BitString>::from_der(spki_der).map_err(|e| {
            TlsError::CertificateError(format!("invalid subjectPublicKeyInfo: {e}"))
        })?;

        match spki.algorithm.oid {
            OID_RSA_ENCRYPTION => {
                let key = RsaVerifyingKey::from_pkcs1_der(spki.subject_public_key.raw_bytes())
                    .map_err(|e| {
                        TlsError::CertificateError(format!("invalid RSA public key: {e}"))
                    })?;
                Ok(Self::Rsa(key))
            }
            OID_EC_PUBLIC_KEY => {
                let parameters = spki.algorithm.parameters.as_ref().ok_or_else(|| {
                    TlsError::CertificateError("EC public key without curve parameters".into())
                })?;
                let curve = parameters
                    .decode_as::<ObjectIdentifier>()
                    .map_err(|e| TlsError::CertificateError(format!("invalid EC curve: {e}")))?;
                let point = spki.subject_public_key.raw_bytes();
                let key = match curve {
                    OID_PRIME256V1 => EcdsaVerifyingKey::from_sec1_bytes_p256(point),
                    OID_SECP384R1 => EcdsaVerifyingKey::from_sec1_bytes_p384(point),
                    other => {
                        return Err(TlsError::CertificateError(format!(
                            "unsupported EC curve {other}"
                        )));
                    }
                }
                .map_err(|e| TlsError::CertificateError(format!("invalid EC public key: {e}")))?;
                Ok(Self::Ecdsa(key))
            }
            OID_ED25519 => {
                let bytes = spki.subject_public_key.raw_bytes();
                let key = Ed25519PublicKey::try_from_slice(bytes)
                    .map_err(|e| TlsError::CertificateError(format!("invalid Ed25519 key: {e}")))?;
                Ok(Self::Ed25519(key))
            }
            other => Err(TlsError::CertificateError(format!(
                "unsupported public key algorithm {other}"
            ))),
        }
    }

    /// Verify a signature made by this key.
    pub fn verify_signature(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> TlsResult<()> {
        match (self, algorithm) {
            (Self::Rsa(key), SignatureAlgorithm::RsaPkcs1v15(digest)) => key
                .verify_pkcs1v15(digest, message, signature)
                .map_err(|_| TlsError::CertificateError("certificate signature mismatch".into())),
            (Self::Ecdsa(key), SignatureAlgorithm::Ecdsa(_)) => key
                .verify(message, signature)
                .map_err(|_| TlsError::CertificateError("certificate signature mismatch".into())),
            (Self::Ed25519(key), SignatureAlgorithm::Ed25519) => {
                let signature = Ed25519Signature::try_from_slice(signature).map_err(|e| {
                    TlsError::CertificateError(format!("invalid Ed25519 signature: {e}"))
                })?;
                key.verify(message, &signature).map_err(|_| {
                    TlsError::CertificateError("certificate signature mismatch".into())
                })
            }
            _ => Err(TlsError::CertificateError(
                "signature algorithm does not match the issuer public key".into(),
            )),
        }
    }
}

/// An X.509 certificate.
#[derive(Clone, Debug)]
pub struct Certificate {
    der: Vec<u8>,
    tbs_der: Vec<u8>,
    issuer_der: Vec<u8>,
    subject_der: Vec<u8>,
    /// The `subjectPublicKeyInfo` element exactly as the issuer encoded it.
    spki_der: Vec<u8>,
    /// Parsed public key, decoded on first use and kept for the rest of the
    /// certificate's life. Path building asks for it once per candidate
    /// signature check and once per chain-membership test, so re-decoding
    /// (an RSA big-int import or an ECDSA point decompression) per call was
    /// the largest repeated cost of `Certificate` on the verify path.
    public_key: std::sync::OnceLock<SubjectPublicKey>,
    parsed: ParsedCertificate,
    name_constraints: Option<NameConstraints>,
}

impl Certificate {
    /// Parse a DER-encoded certificate.
    pub fn from_der(der: &[u8]) -> TlsResult<Self> {
        let parsed = ParsedCertificate::from_der(der)
            .map_err(|e| TlsError::CertificateError(format!("invalid certificate: {e}")))?;

        let outer = read_tlv(der)
            .map_err(|_| TlsError::CertificateError("certificate is not valid DER".into()))?;
        if outer.tag != 0x30 {
            return Err(TlsError::CertificateError(
                "certificate is not a SEQUENCE".into(),
            ));
        }
        let parts = children(outer.content)
            .map_err(|_| TlsError::CertificateError("malformed certificate".into()))?;
        let tbs = parts
            .first()
            .ok_or_else(|| TlsError::CertificateError("empty certificate".into()))?;
        if tbs.tag != 0x30 {
            return Err(TlsError::CertificateError(
                "certificate does not start with a TBSCertificate".into(),
            ));
        }

        // TBSCertificate fields (RFC 5280 §4.1): the version is optional and
        // comes first, then serialNumber, signature, issuer, validity,
        // subject and subjectPublicKeyInfo.
        let fields = children(tbs.content)
            .map_err(|_| TlsError::CertificateError("malformed TBSCertificate".into()))?;
        let mut index = 0;
        if fields.first().map(|f| f.tag) == Some(0xa0) {
            index = 1;
        }
        let issuer = fields.get(index + 2).ok_or_else(|| {
            TlsError::CertificateError("TBSCertificate has no issuer name".into())
        })?;
        let subject = fields.get(index + 4).ok_or_else(|| {
            TlsError::CertificateError("TBSCertificate has no subject name".into())
        })?;
        let spki = fields.get(index + 5).ok_or_else(|| {
            TlsError::CertificateError("TBSCertificate has no subject public key".into())
        })?;

        Ok(Self {
            der: der.to_vec(),
            tbs_der: tbs.full.to_vec(),
            issuer_der: issuer.full.to_vec(),
            subject_der: subject.full.to_vec(),
            spki_der: spki.full.to_vec(),
            public_key: std::sync::OnceLock::new(),
            name_constraints: parse_name_constraints(&parsed)?,
            parsed,
        })
    }

    /// The complete DER encoding.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// Decode a certificate from a PEM block.
    ///
    /// The original DER bytes are kept, so the signed part of the
    /// certificate stays byte-for-byte what the issuer signed.
    pub fn from_pem(pem: &str) -> TlsResult<Self> {
        let mut blocks = Self::der_blocks(pem)?;
        if blocks.len() != 1 {
            return Err(TlsError::CertificateError(format!(
                "expected a single PEM certificate, found {}",
                blocks.len()
            )));
        }
        Self::from_der(&blocks.remove(0))
    }

    /// Decode every certificate of a PEM bundle.
    ///
    /// The original DER bytes are kept, so the signed part of each
    /// certificate stays byte-for-byte what the issuer signed.
    pub fn bundle_from_pem(pem: &str) -> TlsResult<Vec<Self>> {
        Self::der_blocks(pem)?
            .iter()
            .map(|der| Self::from_der(der))
            .collect()
    }

    /// Extract the raw DER bytes of every block of a PEM bundle.
    ///
    /// The blocks are rebuilt from the header and the content instead of
    /// re-encoding the parsed certificate: a re-encoding is not guaranteed
    /// to be byte-identical to the original, and the signature covers the
    /// original bytes.
    fn der_blocks(pem: &str) -> TlsResult<Vec<Vec<u8>>> {
        use der::Decode;
        use der::Reader;

        let bodies = certificate_bodies(pem);
        if bodies.is_empty() {
            return Err(TlsError::CertificateError(
                "the input holds no CERTIFICATE block".into(),
            ));
        }

        let mut blocks = Vec::with_capacity(bodies.len());
        for body in bodies {
            // The block is re-wrapped at the width the DER PEM reader
            // expects, so a bundle that was written with another line width
            // is still readable.
            let mut document = String::from("-----BEGIN CERTIFICATE-----\n");
            for chunk in body.as_bytes().chunks(64) {
                document.push_str(std::str::from_utf8(chunk).map_err(|_| {
                    TlsError::CertificateError("the PEM block is not valid base64".into())
                })?);
                document.push('\n');
            }
            document.push_str("-----END CERTIFICATE-----\n");

            let mut reader = der::PemReader::new(document.as_bytes())
                .map_err(|e| TlsError::CertificateError(format!("invalid PEM certificate: {e}")))?;
            let header = der::Header::decode(&mut reader)
                .map_err(|e| TlsError::CertificateError(format!("invalid PEM certificate: {e}")))?;
            if header.tag != der::Tag::Sequence {
                return Err(TlsError::CertificateError(
                    "a PEM certificate is not a SEQUENCE".into(),
                ));
            }
            let content = reader
                .read_vec(header.length)
                .map_err(|e| TlsError::CertificateError(format!("invalid PEM certificate: {e}")))?;
            blocks.push(super::tlv::der_sequence(&content));
        }
        Ok(blocks)
    }

    /// The raw TBSCertificate bytes — the part the issuer signed.
    pub fn tbs_der(&self) -> &[u8] {
        &self.tbs_der
    }

    /// The raw issuer name encoding.
    pub fn issuer_der(&self) -> &[u8] {
        &self.issuer_der
    }

    /// The raw subject name encoding.
    pub fn subject_der(&self) -> &[u8] {
        &self.subject_der
    }

    /// The subject name.
    pub fn subject(&self) -> &Name {
        &self.parsed.tbs_certificate.subject
    }

    /// The issuer name.
    pub fn issuer(&self) -> &Name {
        &self.parsed.tbs_certificate.issuer
    }

    /// Start of the validity period.
    pub fn not_before(&self) -> SystemTime {
        self.parsed
            .tbs_certificate
            .validity
            .not_before
            .to_system_time()
    }

    /// End of the validity period.
    pub fn not_after(&self) -> SystemTime {
        self.parsed
            .tbs_certificate
            .validity
            .not_after
            .to_system_time()
    }

    /// The certificate's signature algorithm.
    pub fn signature_algorithm(&self) -> TlsResult<SignatureAlgorithm> {
        SignatureAlgorithm::from_oid(&self.parsed.signature_algorithm.oid).ok_or_else(|| {
            TlsError::CertificateError(format!(
                "unsupported certificate signature algorithm {}",
                self.parsed.signature_algorithm.oid
            ))
        })
    }

    /// The certificate's public key.
    pub fn public_key(&self) -> TlsResult<SubjectPublicKey> {
        if let Some(key) = self.public_key.get() {
            return Ok(key.clone());
        }
        let key = SubjectPublicKey::from_spki_der(&self.spki_der)?;
        Ok(self.public_key.get_or_init(|| key).clone())
    }

    /// The raw `subjectPublicKeyInfo` encoding, as the issuer wrote it.
    pub(crate) fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    /// Verify that this certificate was signed by `issuer`.
    pub fn verify_signed_by(&self, issuer: &SubjectPublicKey) -> TlsResult<()> {
        let algorithm = self.signature_algorithm()?;
        issuer.verify_signature(algorithm, &self.tbs_der, self.parsed.signature.raw_bytes())
    }

    /// The `basicConstraints` extension, if present.
    pub fn basic_constraints(&self) -> Option<BasicConstraints> {
        let value = self.extension(ID_CE_BASIC_CONSTRAINTS)?;
        let bytes = value.extn_value.as_bytes();
        BasicConstraints::from_der(bytes).ok()
    }

    /// Whether the certificate asserts `cA` in `basicConstraints`.
    pub fn is_ca(&self) -> bool {
        self.basic_constraints().is_some_and(|bc| bc.ca)
    }

    /// Whether the certificate carries a `basicConstraints` extension at all.
    pub fn basic_constraints_valid(&self) -> bool {
        self.extension(ID_CE_BASIC_CONSTRAINTS).is_some()
    }

    /// The `pathLenConstraint` of `basicConstraints`.
    pub fn path_len_constraint(&self) -> Option<u32> {
        self.basic_constraints()
            .and_then(|bc| bc.path_len_constraint)
            .map(u32::from)
    }

    /// Whether the certificate may sign other certificates.
    ///
    /// A version 3 certificate without `basicConstraints` may not sign, and
    /// neither may one whose `cA` is false. `keyUsage` must allow
    /// `keyCertSign` when the extension is present.
    pub fn may_sign_certificates(&self) -> bool {
        let is_v3 = self.parsed.tbs_certificate.version == x509_cert::Version::V3;
        let basic_valid = self.basic_constraints_valid();
        let is_ca = self.is_ca();
        let ca_ok = if is_v3 {
            basic_valid && is_ca
        } else {
            !basic_valid || is_ca
        };
        if !ca_ok {
            return false;
        }
        match self.key_usage_bits() {
            Some(bits) => bits & KEY_USAGE_CERT_SIGN != 0,
            None => true,
        }
    }

    /// The `keyUsage` extension bits, if present.
    ///
    /// `x509-cert` 0.2 does not decode `keyUsage`, so the BIT STRING is
    /// read directly.
    pub fn key_usage_bits(&self) -> Option<u32> {
        let value = self.extension(ID_CE_KEY_USAGE)?;
        let tlv = read_tlv(value.extn_value.as_bytes()).ok()?;
        if tlv.tag != 0x03 {
            return None;
        }
        let (unused_bits, bytes) = tlv.content.split_first()?;
        // Bits beyond the declared length are padding and must be zero.
        // The bit numbering of RFC 5280 is used: `digitalSignature` is bit 0,
        // the most significant bit of the first octet.
        let mut bits = 0u32;
        for (index, byte) in bytes.iter().enumerate() {
            for bit in 0..8 {
                let position = index * 8 + bit;
                if position >= 32 {
                    break;
                }
                if byte & (0x80 >> bit) != 0 {
                    bits |= 1 << position;
                }
            }
        }
        let _ = unused_bits;
        Some(bits)
    }

    /// The `extendedKeyUsage` extension, if present.
    pub fn extended_key_usages(&self) -> Option<Vec<ObjectIdentifier>> {
        let value = self.extension(ID_CE_EXT_KEY_USAGE)?;
        let bytes = value.extn_value.as_bytes();
        let eku = ExtendedKeyUsage::from_der(bytes).ok()?;
        Some(eku.0)
    }

    /// The `dNSName` entries of the `subjectAltName` extension.
    pub fn dns_names(&self) -> Vec<String> {
        self.subject_alt_names()
            .into_iter()
            .filter_map(|name| match name {
                SubjectAltName::Dns(value) => Some(value),
                _ => None,
            })
            .collect()
    }

    /// The `iPAddress` entries of the `subjectAltName` extension.
    pub fn ip_addresses(&self) -> Vec<IpAddr> {
        self.subject_alt_names()
            .into_iter()
            .filter_map(|name| match name {
                SubjectAltName::Ip(value) => Some(value),
                _ => None,
            })
            .collect()
    }

    /// Whether the certificate carries a critical extension this crate does
    /// not understand.
    ///
    /// A critical `nameConstraints` extension that uses a name form this
    /// crate does not enforce counts as unhandled: the CA boundary would
    /// otherwise be silently ignored.
    pub fn has_unhandled_critical_extension(&self) -> bool {
        let unsupported_name_constraints = self
            .name_constraints
            .as_ref()
            .is_some_and(|constraints| constraints.has_unsupported_name_form)
            && self
                .extension(OID_NAME_CONSTRAINTS)
                .is_some_and(|extension| extension.critical);
        unsupported_name_constraints
            || self
                .extensions()
                .iter()
                .any(|ext| ext.critical && !is_known_critical_extension(&ext.extn_id))
    }

    /// The parsed `nameConstraints` extension, if present.
    pub(crate) fn name_constraints(&self) -> Option<&NameConstraints> {
        self.name_constraints.as_ref()
    }

    /// Whether the certificate carries a `subjectAltName` extension.
    pub(crate) fn has_subject_alt_name(&self) -> bool {
        self.extension(ID_CE_SUBJECT_ALT_NAME).is_some()
    }

    /// All extensions of the certificate.
    fn extensions(&self) -> &[x509_cert::ext::Extension] {
        match &self.parsed.tbs_certificate.extensions {
            Some(extensions) => extensions.as_slice(),
            None => &[],
        }
    }

    /// Look up an extension by OID.
    fn extension(&self, oid: ObjectIdentifier) -> Option<&x509_cert::ext::Extension> {
        self.extensions().iter().find(|ext| ext.extn_id == oid)
    }

    /// Parse the `subjectAltName` extension.
    ///
    /// Only `dNSName` and `iPAddress` are interpreted: the hostname check looks
    /// at exactly those two, and the other `GeneralName` choices do not take
    /// part in it.
    fn subject_alt_names(&self) -> Vec<SubjectAltName> {
        let Some(value) = self.extension(ID_CE_SUBJECT_ALT_NAME) else {
            return Vec::new();
        };
        let Ok(sequence) = read_tlv(value.extn_value.as_bytes()) else {
            return Vec::new();
        };
        if sequence.tag != 0x30 {
            return Vec::new();
        }
        let Ok(entries) = children(sequence.content) else {
            return Vec::new();
        };
        entries
            .into_iter()
            .filter_map(|entry| match entry.tag {
                // dNSName [2] IA5String
                0x82 => std::str::from_utf8(entry.content)
                    .ok()
                    .map(|text| SubjectAltName::Dns(text.to_string())),
                // iPAddress [7] OCTET STRING
                0x87 => match entry.content.len() {
                    4 => {
                        let octets: [u8; 4] = entry.content.try_into().ok()?;
                        Some(SubjectAltName::Ip(IpAddr::from(octets)))
                    }
                    16 => {
                        let octets: [u8; 16] = entry.content.try_into().ok()?;
                        Some(SubjectAltName::Ip(IpAddr::from(octets)))
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect()
    }
}

/// `keyCertSign` bit of the `keyUsage` extension.
const KEY_USAGE_CERT_SIGN: u32 = 1 << 5;

/// Parse the `nameConstraints` extension of a certificate.
///
/// The extension value is the complete `NameConstraints` SEQUENCE, so the
/// header is stripped before the contents are parsed. A malformed extension
/// rejects the certificate.
fn parse_name_constraints(parsed: &ParsedCertificate) -> TlsResult<Option<NameConstraints>> {
    let Some(extensions) = &parsed.tbs_certificate.extensions else {
        return Ok(None);
    };
    let Some(extension) = extensions
        .iter()
        .find(|ext| ext.extn_id == OID_NAME_CONSTRAINTS)
    else {
        return Ok(None);
    };
    let value = extension.extn_value.as_bytes();
    let malformed = || TlsError::CertificateError("invalid name constraints extension".into());
    let sequence = read_tlv(value).map_err(|_| malformed())?;
    if sequence.tag != 0x30 || sequence.full.len() != value.len() {
        return Err(malformed());
    }
    NameConstraints::parse(sequence.content).map(Some)
}

/// The base64 body of every `CERTIFICATE` block of a PEM bundle.
///
/// Blocks with another label and blocks that carry RFC 1421 headers are
/// skipped.
fn certificate_bodies(pem: &str) -> Vec<String> {
    let mut bodies = Vec::new();
    let mut current: Option<Vec<&str>> = None;
    let mut has_headers = false;

    for line in pem.lines() {
        let line = line.trim();
        match current.as_mut() {
            Some(lines) => {
                if line.starts_with("-----END ") {
                    if !has_headers {
                        bodies.push(lines.concat());
                    }
                    current = None;
                    has_headers = false;
                } else if has_headers {
                    // The headers of a skipped block.
                } else if line.contains(':') {
                    // A base64 line never holds a colon: this is a header.
                    has_headers = true;
                    lines.clear();
                } else {
                    lines.push(line);
                }
            }
            None => {
                if line.starts_with("-----BEGIN CERTIFICATE-----") {
                    current = Some(Vec::new());
                }
            }
        }
    }

    bodies
}

/// The `subjectAltName` entries this crate interprets.
enum SubjectAltName {
    Dns(String),
    Ip(IpAddr),
}
