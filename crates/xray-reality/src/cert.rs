//! Temporary X.509 certificate generation for the REALITY protocol.
//!
//! The REALITY server authenticates itself with a short-lived, self-signed
//! X.509 certificate whose Ed25519 public key carries the proof of ownership
//! of the AuthKey: the last 64 bytes of the DER encoding (the position of the
//! Ed25519 signature, which has the same length) are overwritten with
//! `HMAC-SHA512(auth_key, ed25519_public_key)`. A client that holds the
//! AuthKey can recompute the HMAC and thereby authenticate the server
//! without any certificate authority.
//!
//! The generated DER follows RFC 5280 / RFC 8410:
//!
//! ```text
//! Certificate ::= SEQUENCE {
//!     tbsCertificate     SEQUENCE {
//!         version         [0] EXPLICIT INTEGER 2  (v3),
//!         serialNumber    INTEGER 0               (empty big.Int),
//!         signature       AlgorithmIdentifier     (id-Ed25519, no parameters),
//!         issuer          Name                    (CN = server name),
//!         validity        SEQUENCE { UTCTime, UTCTime },
//!         subject         Name                    (CN = server name),
//!         subjectPublicKeyInfo SEQUENCE {
//!             algorithm   AlgorithmIdentifier     (id-Ed25519),
//!             subjectPublicKey BIT STRING         (0x00 || 32-byte pubkey)
//!         },
//!         extensions      [3] EXPLICIT            (optional, ML-DSA-65 only:
//!             SEQUENCE { SEQUENCE { OID 0.0, OCTET STRING (3309-byte
//!             ML-DSA-65 signature over the reused-HMAC message) } })
//!     },
//!     signatureAlgorithm AlgorithmIdentifier     (id-Ed25519),
//!     signatureValue     BIT STRING              (0x00 || 64-byte HMAC tail)
//! }
//! ```

use chrono::{DateTime, Utc};
use xray_crypto::hmac::{HMAC_SHA512_SIZE, HmacSha512};
use xray_crypto::mldsa::{MLDSA65_SIGNATURE_SIZE, Mldsa65Signature};
use xray_crypto::sign::{Ed25519Keypair, PUBLIC_KEY_SIZE};

use crate::auth::AuthKey;
use crate::error::{RealityError, RealityResult};

/// DER tag for SEQUENCE.
const TAG_SEQUENCE: u8 = 0x30;
/// DER tag for SET.
const TAG_SET: u8 = 0x31;
/// DER tag for INTEGER.
const TAG_INTEGER: u8 = 0x02;
/// DER tag for BIT STRING.
const TAG_BIT_STRING: u8 = 0x03;
/// DER tag for OID.
const TAG_OID: u8 = 0x06;
/// DER tag for UTCTime.
const TAG_UTC_TIME: u8 = 0x17;
/// DER tag for context-specific constructed 0 (certificate version).
const TAG_VERSION_EXPLICIT: u8 = 0xa0;
/// DER tag for context-specific constructed 3 (TBSCertificate extensions).
const TAG_EXTENSIONS: u8 = 0xa3;
/// DER tag for OCTET STRING.
const TAG_OCTET_STRING: u8 = 0x04;
/// DER tag for BOOLEAN.
const TAG_BOOLEAN: u8 = 0x01;
/// DER tag for PrintableString.
const TAG_PRINTABLE_STRING: u8 = 0x13;
/// DER tag for UTF8String.
const TAG_UTF8_STRING: u8 = 0x0c;

/// id-Ed25519 OID (1.3.101.112), RFC 8410.
const ED25519_OID: &[u8] = &[0x2b, 0x65, 0x70];
/// OID 2.5.4.3 (id-at-commonName).
const COMMON_NAME_OID: &[u8] = &[0x55, 0x04, 0x03];
/// OID 0.0, the extension carrying the ML-DSA-65 signature
/// (xtls/reality's `asn1.ObjectIdentifier{0, 0}`).
const MLDSA65_EXT_OID: &[u8] = &[0x00];

/// Ed25519 signature size in bytes (also the HMAC tail size).
const SIGNATURE_SIZE: usize = 64;

/// Default certificate validity: one hour before and after issuance, so the
/// certificate tolerates moderate clock skew between client and server.
const VALIDITY_WINDOW_SECS: i64 = 3600;

/// A parsed REALITY temporary certificate.
#[derive(Debug, Clone)]
pub struct ParsedTempCertificate {
    /// Ed25519 public key from the SubjectPublicKeyInfo.
    pub ed25519_public_key: [u8; PUBLIC_KEY_SIZE],
    /// The 64-byte value occupying the signature position (the HMAC tail).
    pub signature: [u8; SIGNATURE_SIZE],
    /// ML-DSA-65 signature from Extensions\[0\].Value, when the certificate
    /// carries the post-quantum extension.
    pub mldsa65_signature: Option<[u8; MLDSA65_SIGNATURE_SIZE]>,
}

/// Build a REALITY temporary certificate as X.509 DER.
///
/// `ed25519_keypair` provides the certificate public key; the caller keeps
/// the keypair to sign the TLS 1.3 CertificateVerify. The certificate is
/// valid from one hour before `now` to one hour after it. The last 64 bytes
/// of the returned DER carry `HMAC-SHA512(auth_key, ed25519_public_key)`.
pub fn build_temp_certificate(
    auth_key: &AuthKey,
    ed25519_keypair: &Ed25519Keypair,
    server_name: &str,
    now: DateTime<Utc>,
) -> Vec<u8> {
    build_temp_certificate_inner(auth_key, ed25519_keypair, server_name, now, None)
}

/// Build a REALITY temporary certificate that additionally carries the
/// ML-DSA-65 post-quantum signature extension.
///
/// The signature occupies Extensions\[0\].Value (3309 bytes, OID 0.0, non-
/// critical), matching xtls/reality's template. It is computed by the caller
/// over `HMAC-SHA512(auth_key, ed25519_pub || ClientHello.raw ||
/// ServerHello.raw)` per connection (docs/01a-protocol-details.md §2.3), so
/// it must be ready before this builder runs. Everything else, including the
/// trailing 64-byte HMAC tail, is identical to [`build_temp_certificate`].
pub fn build_temp_certificate_with_mldsa(
    auth_key: &AuthKey,
    ed25519_keypair: &Ed25519Keypair,
    server_name: &str,
    now: DateTime<Utc>,
    mldsa65_signature: &Mldsa65Signature,
) -> Vec<u8> {
    build_temp_certificate_inner(
        auth_key,
        ed25519_keypair,
        server_name,
        now,
        Some(mldsa65_signature),
    )
}

fn build_temp_certificate_inner(
    auth_key: &AuthKey,
    ed25519_keypair: &Ed25519Keypair,
    server_name: &str,
    now: DateTime<Utc>,
    mldsa65_signature: Option<&Mldsa65Signature>,
) -> Vec<u8> {
    let public_key = ed25519_keypair.public_key().to_bytes();

    // Issuer and subject share one encoding; it is appended twice below.
    let name = encode_name(Some(server_name));

    // Every nested length is known before any byte is written (fixed-size
    // fields plus `server_name`), so the whole certificate goes into a
    // single exactly-sized buffer instead of ~15 small assembly Vecs that
    // were extended and concatenated per level.
    let ext = mldsa65_signature.map(|_| {
        let entry_content =
            der_tlv_len(MLDSA65_EXT_OID.len()) + der_tlv_len(MLDSA65_SIGNATURE_SIZE);
        let entry_seq = der_tlv_len(entry_content);
        let extensions = der_tlv_len(entry_seq);
        // [3] EXPLICIT wraps the Extensions SEQUENCE; its own header is
        // part of the tbs content length.
        let explicit = der_tlv_len(extensions);
        (explicit, extensions, entry_seq, entry_content)
    });
    let validity_content_len = der_tlv_len(UTC_TIME_LEN) * 2;
    let spki_content_len = ED25519_ALG_ID.len() + der_tlv_len(1 + PUBLIC_KEY_SIZE);
    let tbs_content_len = der_tlv_len(INTEGER_TWO.len())
        + der_tlv_len(1)
        + ED25519_ALG_ID.len()
        + name.len()
        + der_tlv_len(validity_content_len)
        + name.len()
        + der_tlv_len(spki_content_len)
        + ext
            .as_ref()
            .map(|(explicit, _, _, _)| *explicit)
            .unwrap_or(0);
    let sig_bits_content_len = 1 + SIGNATURE_SIZE;
    let cert_content_len =
        der_tlv_len(tbs_content_len) + ED25519_ALG_ID.len() + der_tlv_len(sig_bits_content_len);

    let mut buf = Vec::with_capacity(der_tlv_len(cert_content_len));

    // outer Certificate
    buf.push(TAG_SEQUENCE);
    der_length(cert_content_len, &mut buf);

    // TBSCertificate
    buf.push(TAG_SEQUENCE);
    der_length(tbs_content_len, &mut buf);

    // version [0] EXPLICIT INTEGER 2 (v3)
    buf.push(TAG_VERSION_EXPLICIT);
    der_length(INTEGER_TWO.len(), &mut buf);
    buf.extend_from_slice(&INTEGER_TWO);

    // serialNumber INTEGER 0 (an empty big.Int encodes as 02 01 00)
    der_tlv(TAG_INTEGER, &[0x00], &mut buf);

    // signature AlgorithmIdentifier (id-Ed25519, parameters absent per RFC 8410)
    buf.extend_from_slice(&ED25519_ALG_ID);

    // issuer: CN = server name
    buf.extend_from_slice(&name);

    // validity: notBefore/notAfter as UTCTime
    let not_before = (now - chrono::Duration::seconds(VALIDITY_WINDOW_SECS))
        .format("%y%m%d%H%M%SZ")
        .to_string();
    let not_after = (now + chrono::Duration::seconds(VALIDITY_WINDOW_SECS))
        .format("%y%m%d%H%M%SZ")
        .to_string();
    buf.push(TAG_SEQUENCE);
    der_length(validity_content_len, &mut buf);
    der_tlv(TAG_UTC_TIME, not_before.as_bytes(), &mut buf);
    der_tlv(TAG_UTC_TIME, not_after.as_bytes(), &mut buf);

    // subject: same as issuer
    buf.extend_from_slice(&name);

    // subjectPublicKeyInfo
    buf.push(TAG_SEQUENCE);
    der_length(spki_content_len, &mut buf);
    buf.extend_from_slice(&ED25519_ALG_ID);
    buf.push(TAG_BIT_STRING);
    der_length(1 + PUBLIC_KEY_SIZE, &mut buf);
    buf.push(0x00); // no unused bits
    buf.extend_from_slice(&public_key);

    // Optional extensions: the ML-DSA-65 signature lives in
    // Extensions[0].Value (OID 0.0, critical omitted per DEFAULT FALSE).
    // Layout is [3] EXPLICIT -> Extensions SEQUENCE -> Extension SEQUENCE
    // -> { OID, OCTET STRING }: the [3] content is walked as a list of
    // Extension SEQUENCEs, and a missing entry wrapper is rejected as a
    // malformed extension.
    if let (Some(signature), Some((_, extensions_len, entry_seq_len, entry_content_len))) =
        (mldsa65_signature, ext)
    {
        buf.push(TAG_EXTENSIONS);
        der_length(extensions_len, &mut buf);
        buf.push(TAG_SEQUENCE);
        der_length(entry_seq_len, &mut buf);
        buf.push(TAG_SEQUENCE);
        der_length(entry_content_len, &mut buf);
        der_tlv(TAG_OID, MLDSA65_EXT_OID, &mut buf);
        der_tlv(TAG_OCTET_STRING, signature.as_bytes(), &mut buf);
    }

    // signatureAlgorithm
    buf.extend_from_slice(&ED25519_ALG_ID);

    // signatureValue BIT STRING: placeholder bytes; the last 64 bytes of
    // the finished DER are overwritten with the HMAC tail below.
    buf.push(TAG_BIT_STRING);
    der_length(sig_bits_content_len, &mut buf);
    buf.push(0x00); // no unused bits
    buf.extend_from_slice(&[0u8; SIGNATURE_SIZE]);

    sign_temp_certificate(auth_key, &public_key, &mut buf);
    buf
}

/// Overwrite the last 64 bytes of the certificate DER (the signature
/// position) with `HMAC-SHA512(auth_key, ed25519_public_key)`.
pub fn sign_temp_certificate(auth_key: &AuthKey, ed25519_public_key: &[u8; 32], cert: &mut [u8]) {
    let tag = HmacSha512::compute(auth_key.as_bytes(), ed25519_public_key);
    let len = cert.len();
    cert[len - HMAC_SHA512_SIZE..].copy_from_slice(tag.as_bytes());
}

/// Parse a REALITY temporary certificate and extract the Ed25519 public key
/// and the HMAC tail from the signature position.
///
/// This is a minimal, bounds-checked DER walk covering exactly the structure
/// produced by [`build_temp_certificate`]; it is not a general X.509 parser.
pub fn parse_temp_certificate(der: &[u8]) -> RealityResult<ParsedTempCertificate> {
    let mut cert = DerReader::new(der);
    let cert_content = cert.expect_tlv(TAG_SEQUENCE, "certificate")?;

    let mut outer = DerReader::new(cert_content);
    let _tbs = outer.expect_tlv(TAG_SEQUENCE, "tbsCertificate")?;
    let _sig_alg = outer.expect_tlv(TAG_SEQUENCE, "signatureAlgorithm")?;
    let sig_bits = outer.expect_tlv(TAG_BIT_STRING, "signatureValue")?;

    if sig_bits.len() != 1 + SIGNATURE_SIZE || sig_bits[0] != 0x00 {
        return Err(malformed("signature BIT STRING must hold exactly 64 bytes"));
    }
    let mut signature = [0u8; SIGNATURE_SIZE];
    signature.copy_from_slice(&sig_bits[1..]);

    // Walk tbsCertificate for the SubjectPublicKeyInfo.
    let mut tbs = DerReader::new(_tbs);
    // optional version [0] EXPLICIT
    if tbs.peek_tag() == Some(TAG_VERSION_EXPLICIT) {
        tbs.expect_tlv(TAG_VERSION_EXPLICIT, "version")?;
    }
    tbs.expect_tlv(TAG_INTEGER, "serialNumber")?;
    tbs.expect_tlv(TAG_SEQUENCE, "signature")?;
    tbs.expect_tlv(TAG_SEQUENCE, "issuer")?;
    tbs.expect_tlv(TAG_SEQUENCE, "validity")?;
    tbs.expect_tlv(TAG_SEQUENCE, "subject")?;
    let spki = tbs.expect_tlv(TAG_SEQUENCE, "subjectPublicKeyInfo")?;

    let mut spki_reader = DerReader::new(spki);
    let alg_id = spki_reader.expect_tlv(TAG_SEQUENCE, "algorithm")?;
    let mut alg_reader = DerReader::new(alg_id);
    let oid = alg_reader.expect_tlv(TAG_OID, "algorithm OID")?;
    if oid != ED25519_OID {
        return Err(malformed("subjectPublicKeyInfo algorithm is not Ed25519"));
    }
    let key_bits = spki_reader.expect_tlv(TAG_BIT_STRING, "subjectPublicKey")?;
    if key_bits.len() != 1 + PUBLIC_KEY_SIZE || key_bits[0] != 0x00 {
        return Err(malformed(
            "subjectPublicKey BIT STRING must hold exactly 32 bytes",
        ));
    }
    let mut ed25519_public_key = [0u8; PUBLIC_KEY_SIZE];
    ed25519_public_key.copy_from_slice(&key_bits[1..]);

    // Optional [3] extensions. Extensions[0].Value is read purely by
    // position, so the ML-DSA-65 signature is extracted the same way: first
    // extension, value octets, regardless of the encoded OID.
    let mut mldsa65_signature = None;
    if tbs.peek_tag() == Some(TAG_EXTENSIONS) {
        let exts = tbs.expect_tlv(TAG_EXTENSIONS, "extensions")?;
        let mut exts_reader = DerReader::new(exts);
        let list = exts_reader.expect_tlv(TAG_SEQUENCE, "extensions list")?;
        let mut list_reader = DerReader::new(list);
        let first = list_reader.expect_tlv(TAG_SEQUENCE, "extension")?;
        let mut ext_reader = DerReader::new(first);
        ext_reader.expect_tlv(TAG_OID, "extension OID")?;
        // critical BOOLEAN DEFAULT FALSE: encoded only when true.
        if ext_reader.peek_tag() == Some(TAG_BOOLEAN) {
            ext_reader.expect_tlv(TAG_BOOLEAN, "critical")?;
        }
        let value = ext_reader.expect_tlv(TAG_OCTET_STRING, "extension value")?;
        if value.len() != MLDSA65_SIGNATURE_SIZE {
            return Err(malformed("extension value must hold exactly 3309 bytes"));
        }
        let mut signature = [0u8; MLDSA65_SIGNATURE_SIZE];
        signature.copy_from_slice(value);
        mldsa65_signature = Some(signature);
    }

    Ok(ParsedTempCertificate {
        ed25519_public_key,
        signature,
        mldsa65_signature,
    })
}

/// Verify the HMAC tail of a REALITY temporary certificate.
///
/// Returns the verified Ed25519 public key, which the caller uses to verify
/// the TLS 1.3 CertificateVerify signature.
pub fn verify_temp_certificate(auth_key: &AuthKey, cert_der: &[u8]) -> RealityResult<[u8; 32]> {
    let parsed = parse_temp_certificate(cert_der)?;
    HmacSha512::verify(
        auth_key.as_bytes(),
        &parsed.ed25519_public_key,
        &parsed.signature,
    )
    .map_err(|_| RealityError::CertificateVerificationFailed("HMAC tail mismatch".into()))?;
    Ok(parsed.ed25519_public_key)
}

fn malformed(reason: &str) -> RealityError {
    RealityError::CertificateVerificationFailed(format!("malformed certificate: {reason}"))
}

/// Append a DER TLV with the given tag and content to `out`.
fn der_tlv(tag: u8, content: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    der_length(content.len(), out);
    out.extend_from_slice(content);
}

/// Header size of a definite shortest-form DER length for `len`
/// (mirrors [`der_length`]): used to precompute nested TLV sizes so the
/// certificate can be written into a single buffer.
fn der_length_len(len: usize) -> usize {
    if len < 0x80 {
        1
    } else if len <= 0xff {
        2
    } else {
        3
    }
}

/// Total encoded size of a DER TLV with the given content length.
fn der_tlv_len(content_len: usize) -> usize {
    1 + der_length_len(content_len) + content_len
}

/// Append a DER length (definite, short or long form) to `out`.
fn der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

/// AlgorithmIdentifier for id-Ed25519 (no parameters, RFC 8410):
/// SEQUENCE { OID 1.3.101.112 }. Field values are fixed, so this is a
/// constant instead of a per-certificate assembly.
const ED25519_ALG_ID: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

/// INTEGER 2, the certificate version inside [0] EXPLICIT.
const INTEGER_TWO: [u8; 3] = [0x02, 0x01, 0x02];

/// Encoded byte length of a UTCTime value ("yymmddHHMMSSZ").
const UTC_TIME_LEN: usize = 13;

/// Encode an X.501 Name with a single CN attribute.
///
/// Uses PrintableString when the name fits the printable character set and
/// UTF8String otherwise. Single allocation: the nested TLV sizes are computed
/// before any byte is written.
fn encode_name(common_name: Option<&str>) -> Vec<u8> {
    let Some(cn) = common_name else {
        // Name ::= SEQUENCE with no RDNs.
        return vec![TAG_SEQUENCE, 0x00];
    };
    let value_tag = if cn.bytes().all(is_printable) {
        TAG_PRINTABLE_STRING
    } else {
        TAG_UTF8_STRING
    };
    // AttributeTypeAndValue ::= SEQUENCE { type OID, value ANY } (RFC 5280)
    let atv_content_len = der_tlv_len(COMMON_NAME_OID.len()) + der_tlv_len(cn.len());
    // RelativeDistinguishedName ::= SET OF AttributeTypeAndValue
    let atv_len = der_tlv_len(atv_content_len);
    let rdn_len = der_tlv_len(atv_len);
    let mut out = Vec::with_capacity(der_tlv_len(rdn_len));
    out.push(TAG_SEQUENCE);
    der_length(rdn_len, &mut out);
    out.push(TAG_SET);
    der_length(atv_len, &mut out);
    out.push(TAG_SEQUENCE);
    der_length(atv_content_len, &mut out);
    der_tlv(TAG_OID, COMMON_NAME_OID, &mut out);
    der_tlv(value_tag, cn.as_bytes(), &mut out);
    out
}

/// Printable-string character set for X.509 names.
fn is_printable(b: u8) -> bool {
    matches!(b,
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9'
        | b' ' | b'(' | b')' | b'+' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?')
}

/// Minimal bounds-checked DER reader over a single buffer.
struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Tag of the next TLV, if any.
    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    /// Read the next TLV and return its content slice.
    fn read_tlv(&mut self) -> RealityResult<(u8, &'a [u8])> {
        let tag = *self
            .data
            .get(self.pos)
            .ok_or_else(|| malformed("unexpected end of DER"))?;
        self.pos += 1;

        let first_len = *self
            .data
            .get(self.pos)
            .ok_or_else(|| malformed("missing length"))?;
        self.pos += 1;

        let len: usize = if first_len < 0x80 {
            first_len as usize
        } else {
            let num_bytes = (first_len & 0x7f) as usize;
            if num_bytes == 0 || num_bytes > 2 {
                return Err(malformed("unsupported long-form length"));
            }
            let mut len: usize = 0;
            for _ in 0..num_bytes {
                let b = *self
                    .data
                    .get(self.pos)
                    .ok_or_else(|| malformed("truncated length"))?;
                self.pos += 1;
                len = (len << 8) | b as usize;
            }
            len
        };

        if self.pos + len > self.data.len() {
            return Err(malformed("content extends past end of DER"));
        }
        let content = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, content))
    }

    /// Read the next TLV, requiring the given tag.
    fn expect_tlv(&mut self, tag: u8, name: &str) -> RealityResult<&'a [u8]> {
        let (actual, content) = self.read_tlv()?;
        if actual != tag {
            return Err(malformed(&format!(
                "expected {name} (tag 0x{tag:02x}), found tag 0x{actual:02x}"
            )));
        }
        Ok(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xray_crypto::ecdh::X25519StaticSecret;

    fn test_auth_key() -> AuthKey {
        let secret = X25519StaticSecret::random();
        let public = secret.public_key();
        AuthKey::from_key_exchange(&secret, &public).unwrap()
    }

    #[test]
    fn test_build_parse_verify_roundtrip() {
        let auth_key = test_auth_key();
        let keypair = Ed25519Keypair::generate();
        let der = build_temp_certificate(&auth_key, &keypair, "example.com", Utc::now());

        let parsed = parse_temp_certificate(&der).expect("parse");
        assert_eq!(parsed.ed25519_public_key, keypair.public_key().to_bytes());

        let verified = verify_temp_certificate(&auth_key, &der).expect("verify");
        assert_eq!(verified, keypair.public_key().to_bytes());
    }

    #[test]
    fn test_verify_wrong_auth_key_fails() {
        let auth_key = test_auth_key();
        let other_key = test_auth_key();
        let keypair = Ed25519Keypair::generate();
        let der = build_temp_certificate(&auth_key, &keypair, "example.com", Utc::now());

        assert!(verify_temp_certificate(&other_key, &der).is_err());
    }

    #[test]
    fn test_verify_tampered_tail_fails() {
        let auth_key = test_auth_key();
        let keypair = Ed25519Keypair::generate();
        let mut der = build_temp_certificate(&auth_key, &keypair, "example.com", Utc::now());

        let len = der.len();
        der[len - 1] ^= 0x01;
        assert!(verify_temp_certificate(&auth_key, &der).is_err());
    }

    #[test]
    fn test_der_structure_matches_xray_core_shape() {
        let auth_key = test_auth_key();
        let keypair = Ed25519Keypair::generate();
        let der = build_temp_certificate(&auth_key, &keypair, "example.com", Utc::now());

        // Outer SEQUENCE uses long-form length (certificate is > 127 bytes).
        assert_eq!(der[0], 0x30);
        assert!(der[1] >= 0x81, "outer length must use long form");

        // v3 version: A0 03 02 01 02
        assert!(
            der.windows(5).any(|w| w == [0xa0, 0x03, 0x02, 0x01, 0x02]),
            "v3 version field missing"
        );

        // Empty serial: 02 01 00
        assert!(
            der.windows(3).any(|w| w == [0x02, 0x01, 0x00]),
            "serialNumber 02 01 00 missing"
        );

        // id-Ed25519 OID appears three times: tbs.signature, SPKI algorithm,
        // outer signatureAlgorithm.
        let oid_count = der
            .windows(5)
            .filter(|w| *w == [0x06, 0x03, 0x2b, 0x65, 0x70])
            .count();
        assert_eq!(oid_count, 3);

        // Last 64 bytes are the HMAC over the public key.
        let len = der.len();
        let expected = HmacSha512::compute(auth_key.as_bytes(), &keypair.public_key().to_bytes());
        assert_eq!(&der[len - 64..], expected.as_bytes());
    }

    #[test]
    fn test_parse_rejects_truncated_der() {
        let auth_key = test_auth_key();
        let keypair = Ed25519Keypair::generate();
        let der = build_temp_certificate(&auth_key, &keypair, "example.com", Utc::now());

        assert!(parse_temp_certificate(&der[..der.len() - 10]).is_err());
        assert!(parse_temp_certificate(&[]).is_err());
        assert!(parse_temp_certificate(&[0x30, 0x82, 0x01]).is_err());
    }

    #[test]
    fn test_parse_rejects_wrong_oid() {
        let auth_key = test_auth_key();
        let keypair = Ed25519Keypair::generate();
        let mut der = build_temp_certificate(&auth_key, &keypair, "example.com", Utc::now());

        // Corrupt every Ed25519 OID occurrence.
        for i in 0..der.len() - 5 {
            if der[i..i + 5] == [0x06, 0x03, 0x2b, 0x65, 0x70] {
                der[i + 4] = 0x71;
            }
        }
        assert!(parse_temp_certificate(&der).is_err());
    }

    #[test]
    fn test_name_printable_vs_utf8() {
        let printable = encode_name(Some("www.example.com"));
        assert!(
            printable
                .windows(2)
                .any(|w| w == [TAG_PRINTABLE_STRING, 0x0f]),
            "expected PrintableString for ASCII CN"
        );

        let utf8 = encode_name(Some("例子.com"));
        assert!(
            utf8.windows(2).any(|w| w == [TAG_UTF8_STRING, 10]),
            "expected UTF8String for non-ASCII CN"
        );
    }

    /// NIST ACVP example seed; keeps the ML-DSA signature in cert tests
    /// deterministic (same seed, same message, deterministic signing).
    fn test_mldsa_signature(message: &[u8]) -> Mldsa65Signature {
        use xray_crypto::mldsa::Mldsa65SigningKey;
        let seed = [0x5au8; 32];
        Mldsa65SigningKey::from_seed(&seed)
            .sign(message)
            .expect("mldsa sign")
    }

    #[test]
    fn test_build_without_mldsa_has_no_extension() {
        let auth_key = test_auth_key();
        let keypair = Ed25519Keypair::generate();
        let der = build_temp_certificate(&auth_key, &keypair, "example.com", Utc::now());

        let parsed = parse_temp_certificate(&der).expect("parse");
        assert!(parsed.mldsa65_signature.is_none());
    }

    #[test]
    fn test_build_with_mldsa_roundtrip() {
        let auth_key = test_auth_key();
        let keypair = Ed25519Keypair::generate();
        let signature = test_mldsa_signature(b"handshake message");
        let der = build_temp_certificate_with_mldsa(
            &auth_key,
            &keypair,
            "example.com",
            Utc::now(),
            &signature,
        );

        let parsed = parse_temp_certificate(&der).expect("parse");
        assert_eq!(
            parsed.mldsa65_signature.as_ref(),
            Some(signature.as_bytes())
        );

        // The HMAC tail stays intact and verifiable with the same auth key.
        let verified = verify_temp_certificate(&auth_key, &der).expect("verify");
        assert_eq!(verified, keypair.public_key().to_bytes());
    }

    #[test]
    fn test_mldsa_extension_matches_xray_core_shape() {
        let auth_key = test_auth_key();
        let keypair = Ed25519Keypair::generate();
        let signature = test_mldsa_signature(b"shape check");
        let der = build_temp_certificate_with_mldsa(
            &auth_key,
            &keypair,
            "example.com",
            Utc::now(),
            &signature,
        );

        // Extensions block: [3] EXPLICIT -> Extensions list SEQUENCE ->
        // Extension entry SEQUENCE -> OID 0.0 -> 3309-byte OCTET STRING.
        // Exact nesting and lengths are pinned: the [3] content must be a
        // list of Extension SEQUENCEs; any other shape is rejected.
        assert!(
            der.windows(19).any(|w| {
                w == [
                    TAG_EXTENSIONS,
                    0x82,
                    0x0c,
                    0xfc, // [3] content = 3324
                    TAG_SEQUENCE,
                    0x82,
                    0x0c,
                    0xf8, // list content = 3320
                    TAG_SEQUENCE,
                    0x82,
                    0x0c,
                    0xf4, // entry content = 3316
                    TAG_OID,
                    0x01,
                    0x00, // OID 0.0
                    TAG_OCTET_STRING,
                    0x82,
                    0x0c,
                    0xed, // value = 3309
                ]
            }),
            "[3] extensions block must be [3] -> list SEQ -> entry SEQ -> OID -> OCTET STRING"
        );
        // Extension OID 0.0: 06 01 00.
        assert!(der.windows(3).any(|w| w == [0x06, 0x01, 0x00]));
        // Extension value: OCTET STRING, long form, 3309 bytes (0x0ced).
        assert!(
            der.windows(4).any(|w| w == [0x04, 0x82, 0x0c, 0xed]),
            "3309-byte OCTET STRING header missing"
        );

        // Exactly one OID 0.0 (no additional extensions).
        assert_eq!(
            der.windows(3).filter(|w| *w == [0x06, 0x01, 0x00]).count(),
            1
        );

        // The last 64 bytes remain the Ed25519-signature-position HMAC.
        let len = der.len();
        let expected = HmacSha512::compute(auth_key.as_bytes(), &keypair.public_key().to_bytes());
        assert_eq!(&der[len - 64..], expected.as_bytes());
    }

    #[test]
    fn test_mldsa_extension_tamper_detected_by_parse_length() {
        let auth_key = test_auth_key();
        let keypair = Ed25519Keypair::generate();
        let signature = test_mldsa_signature(b"tamper");
        let mut der = build_temp_certificate_with_mldsa(
            &auth_key,
            &keypair,
            "example.com",
            Utc::now(),
            &signature,
        );

        // Flipping a byte inside the extension value yields a parseable
        // certificate whose extracted signature differs from the original.
        let pos = der
            .windows(4)
            .position(|w| w == [0x04, 0x82, 0x0c, 0xed])
            .expect("OCTET STRING header");
        der[pos + 4] ^= 0x01;
        let parsed = parse_temp_certificate(&der).expect("parse succeeds structurally");
        assert_ne!(
            parsed.mldsa65_signature.as_ref(),
            Some(signature.as_bytes())
        );
    }
}
