//! TLS 1.3 handshake messages.
//!
//! This module provides TLS 1.3 specific handshake message types:
//! - EncryptedExtensions
//! - Certificate (TLS 1.3 format)
//! - CertificateVerify
//! - Finished

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::error::{TlsError, TlsResult};
use crate::extensions::Extension;
use crate::handshake::{HandshakeType, get_u24, parse_handshake_header, put_u24};

/// TLS 1.3 EncryptedExtensions message.
#[derive(Clone, Debug, Default)]
pub struct EncryptedExtensions {
    /// Extensions list.
    pub extensions: Vec<Extension>,
}

impl EncryptedExtensions {
    /// Create a new empty EncryptedExtensions.
    pub fn new() -> Self {
        Self {
            extensions: Vec::new(),
        }
    }

    /// Add an extension.
    pub fn add_extension(&mut self, ext: Extension) {
        self.extensions.push(ext);
    }

    /// Serialize to handshake message bytes.
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::new();
        self.write_to(&mut buf);
        buf.freeze()
    }

    /// Write to buffer.
    pub fn write_to(&self, buf: &mut impl BufMut) {
        let mut ext_buf = BytesMut::new();
        for ext in &self.extensions {
            ext.write_to(&mut ext_buf);
        }

        buf.put_u8(HandshakeType::EncryptedExtensions.to_byte());
        put_u24(buf, 2 + ext_buf.len());

        buf.put_u16(ext_buf.len() as u16);
        buf.put_slice(&ext_buf);
    }

    /// Parse an EncryptedExtensions handshake message (including the 4-byte
    /// handshake header).
    pub fn parse(buf: &mut impl Buf) -> TlsResult<Self> {
        let length = parse_handshake_header(buf, HandshakeType::EncryptedExtensions)?;

        let mut body = buf.copy_to_bytes(length);
        // The declared body may be shorter than the extensions length field
        // itself; check before reading instead of panicking on `Buf` underrun
        // (this input is remote-controlled and reachable before the server is
        // authenticated).
        if body.remaining() < 2 {
            return Err(TlsError::BufferTooShort {
                needed: 2,
                available: body.remaining(),
            });
        }
        let _extensions_len = body.get_u16() as usize;
        let extensions = Extension::parse_list(&mut body)?;
        Ok(Self { extensions })
    }
}

/// TLS 1.3 Certificate message.
#[derive(Clone, Debug)]
pub struct Certificate13 {
    /// Certificate request context (empty for server).
    pub context: Vec<u8>,
    /// Certificate entries.
    pub entries: Vec<CertificateEntry>,
}

/// Certificate entry in TLS 1.3.
#[derive(Clone, Debug)]
pub struct CertificateEntry {
    /// Certificate data (DER encoded).
    pub cert_data: Vec<u8>,
    /// Extensions for this certificate.
    pub extensions: Vec<Extension>,
}

impl Certificate13 {
    /// Create a new Certificate message.
    pub fn new() -> Self {
        Self {
            context: Vec::new(),
            entries: Vec::new(),
        }
    }

    /// Add a certificate entry.
    pub fn add_entry(&mut self, cert_data: &[u8]) {
        self.entries.push(CertificateEntry {
            cert_data: cert_data.to_vec(),
            extensions: Vec::new(),
        });
    }

    /// Serialize to handshake message bytes.
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(Self::HEADER_SIZE + self.body_len());
        self.write_to(&mut buf);
        buf.freeze()
    }

    /// Handshake header size (type + 24-bit length).
    const HEADER_SIZE: usize = 4;

    /// Exact body length, so the whole message can be written into one
    /// pre-sized buffer: the nested list lengths are computed rather than
    /// assembled through intermediate `BytesMut`s (one per entry and one per
    /// extension), which on a certificate chain was the largest allocation
    /// amplifier of the server flight.
    fn body_len(&self) -> usize {
        let entries: usize = self
            .entries
            .iter()
            .map(|entry| {
                let ext_len: usize = entry.extensions.iter().map(|ext| 4 + ext.data.len()).sum();
                3 + entry.cert_data.len() + 2 + ext_len
            })
            .sum();
        1 + self.context.len() + 3 + entries
    }

    /// Write to buffer.
    pub fn write_to(&self, buf: &mut impl BufMut) {
        buf.put_u8(HandshakeType::Certificate.to_byte());
        put_u24(buf, self.body_len());

        buf.put_u8(self.context.len() as u8);
        buf.put_slice(&self.context);

        let entries_len: usize = self
            .entries
            .iter()
            .map(|entry| {
                let ext_len: usize = entry.extensions.iter().map(|ext| 4 + ext.data.len()).sum();
                3 + entry.cert_data.len() + 2 + ext_len
            })
            .sum();
        put_u24(buf, entries_len);
        for entry in &self.entries {
            put_u24(buf, entry.cert_data.len());
            buf.put_slice(&entry.cert_data);
            let ext_len: usize = entry.extensions.iter().map(|ext| 4 + ext.data.len()).sum();
            buf.put_u16(ext_len as u16);
            for ext in &entry.extensions {
                ext.write_to(buf);
            }
        }
    }

    /// Parse a Certificate handshake message (including the 4-byte handshake
    /// header) and return the DER data of the certificate entries.
    pub fn parse(buf: &mut impl Buf) -> TlsResult<Self> {
        let length = parse_handshake_header(buf, HandshakeType::Certificate)?;

        let mut body = buf.copy_to_bytes(length);

        // certificate_request_context<0..2^8-1>
        // Guard the 1-byte context length the same way: an empty declared
        // body is malformed input, not a panic.
        if body.remaining() < 1 {
            return Err(TlsError::BufferTooShort {
                needed: 1,
                available: body.remaining(),
            });
        }
        let context_len = body.get_u8() as usize;
        if body.remaining() < context_len {
            return Err(TlsError::InvalidHandshake(
                "certificate context truncated".into(),
            ));
        }
        let context = body.copy_to_bytes(context_len).to_vec();

        // certificate_list<3..2^24-1>
        if body.remaining() < 3 {
            return Err(TlsError::InvalidHandshake(
                "certificate list length missing".into(),
            ));
        }
        let entries_len = get_u24(&mut body);
        if body.remaining() < entries_len {
            return Err(TlsError::BufferTooShort {
                needed: entries_len,
                available: body.remaining(),
            });
        }
        let mut entries_buf = body.copy_to_bytes(entries_len);

        let mut entries = Vec::new();
        while entries_buf.has_remaining() {
            if entries_buf.remaining() < 3 {
                return Err(TlsError::InvalidHandshake(
                    "certificate entry length missing".into(),
                ));
            }
            let cert_len = get_u24(&mut entries_buf);
            if entries_buf.remaining() < cert_len {
                return Err(TlsError::BufferTooShort {
                    needed: cert_len,
                    available: entries_buf.remaining(),
                });
            }
            let cert_data = entries_buf.copy_to_bytes(cert_len).to_vec();

            // Per-entry extensions<0..2^16-1>
            if entries_buf.remaining() < 2 {
                return Err(TlsError::InvalidHandshake(
                    "certificate entry extensions length missing".into(),
                ));
            }
            let ext_len = entries_buf.get_u16() as usize;
            if entries_buf.remaining() < ext_len {
                return Err(TlsError::BufferTooShort {
                    needed: ext_len,
                    available: entries_buf.remaining(),
                });
            }
            let mut ext_buf = entries_buf.copy_to_bytes(ext_len);
            let extensions = Extension::parse_list(&mut ext_buf)?;

            entries.push(CertificateEntry {
                cert_data,
                extensions,
            });
        }

        Ok(Self { context, entries })
    }
}

impl Default for Certificate13 {
    fn default() -> Self {
        Self::new()
    }
}

/// TLS 1.3 CertificateVerify message.
#[derive(Clone, Debug)]
pub struct CertificateVerify {
    /// Signature algorithm.
    pub algorithm: u16,
    /// Signature data.
    pub signature: Vec<u8>,
}

impl CertificateVerify {
    /// Ed25519 signature algorithm.
    pub const ED25519: u16 = 0x0807;

    /// Build the signed/verified content of a CertificateVerify
    /// (RFC 8446 §4.4.3):
    ///
    /// ```text
    /// 64 * 0x20 || "TLS 1.3, server CertificateVerify" || 0x00 || transcript_hash
    /// ```
    ///
    /// Single authority for the recipe: the server signs exactly these
    /// bytes and the client verifies against exactly these bytes.
    pub fn content(transcript_hash: &[u8]) -> Vec<u8> {
        let mut content = Vec::with_capacity(64 + 34 + 1 + transcript_hash.len());
        content.extend_from_slice(&[0x20u8; 64]);
        content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        content.push(0x00);
        content.extend_from_slice(transcript_hash);
        content
    }

    /// Create a new CertificateVerify.
    pub fn new(algorithm: u16, signature: Vec<u8>) -> Self {
        Self {
            algorithm,
            signature,
        }
    }

    /// Serialize to handshake message bytes.
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::new();
        self.write_to(&mut buf);
        buf.freeze()
    }

    /// Write to buffer.
    pub fn write_to(&self, buf: &mut impl BufMut) {
        let body_len = 2 + 2 + self.signature.len();

        buf.put_u8(HandshakeType::CertificateVerify.to_byte());
        put_u24(buf, body_len);

        buf.put_u16(self.algorithm);

        buf.put_u16(self.signature.len() as u16);
        buf.put_slice(&self.signature);
    }

    /// Parse a CertificateVerify handshake message (including the 4-byte
    /// handshake header).
    pub fn parse(buf: &mut impl Buf) -> TlsResult<Self> {
        let length = parse_handshake_header(buf, HandshakeType::CertificateVerify)?;

        let mut body = buf.copy_to_bytes(length);
        if body.remaining() < 4 {
            return Err(TlsError::InvalidHandshake(
                "CertificateVerify body too short".into(),
            ));
        }
        let algorithm = body.get_u16();
        let sig_len = body.get_u16() as usize;
        if body.remaining() < sig_len {
            return Err(TlsError::BufferTooShort {
                needed: sig_len,
                available: body.remaining(),
            });
        }
        let signature = body.copy_to_bytes(sig_len).to_vec();

        Ok(Self {
            algorithm,
            signature,
        })
    }
}

/// TLS 1.3 Finished message.
#[derive(Clone, Debug)]
pub struct Finished {
    /// Verify data: `HMAC(finished_key, transcript_hash)` (RFC 8446 §4.4.4).
    pub verify_data: Vec<u8>,
}

impl Finished {
    /// Create a new Finished message.
    pub fn new(verify_data: Vec<u8>) -> Self {
        Self { verify_data }
    }

    /// Serialize to handshake message bytes.
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::new();
        self.write_to(&mut buf);
        buf.freeze()
    }

    /// Write to buffer.
    pub fn write_to(&self, buf: &mut impl BufMut) {
        buf.put_u8(HandshakeType::Finished.to_byte());
        put_u24(buf, self.verify_data.len());

        buf.put_slice(&self.verify_data);
    }

    /// Parse a Finished handshake message (including the 4-byte handshake
    /// header).
    pub fn parse(buf: &mut impl Buf) -> TlsResult<Self> {
        let length = parse_handshake_header(buf, HandshakeType::Finished)?;
        let verify_data = buf.copy_to_bytes(length).to_vec();
        Ok(Self { verify_data })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypted_extensions_empty() {
        let ee = EncryptedExtensions::new();
        let bytes = ee.to_bytes();
        // Header (4) + extensions length (2)
        assert_eq!(bytes.len(), 6);
        assert_eq!(bytes[0], 8); // EncryptedExtensions type
    }

    #[test]
    fn test_finished_message() {
        let verify_data = vec![0x01, 0x02, 0x03, 0x04];
        let finished = Finished::new(verify_data.clone());
        let bytes = finished.to_bytes();
        // Header (4) + verify_data (4)
        assert_eq!(bytes.len(), 8);
        assert_eq!(bytes[0], 20); // Finished type
        assert_eq!(&bytes[4..], &verify_data[..]);
    }

    #[test]
    fn test_certificate_verify() {
        let sig = vec![0xaa; 64];
        let cv = CertificateVerify::new(CertificateVerify::ED25519, sig);
        let bytes = cv.to_bytes();
        // Header (4) + algorithm (2) + sig_len (2) + sig (64)
        assert_eq!(bytes.len(), 72);
        assert_eq!(bytes[0], 15); // CertificateVerify type
    }

    #[test]
    fn test_certificate_roundtrip() {
        let mut cert = Certificate13::new();
        cert.add_entry(&[0x30, 0x82, 0x01, 0x00]);
        cert.add_entry(&[0xde, 0xad]);
        let bytes = cert.to_bytes();

        let mut cursor = bytes.as_ref();
        let parsed = Certificate13::parse(&mut cursor).unwrap();
        assert!(parsed.context.is_empty());
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].cert_data, vec![0x30, 0x82, 0x01, 0x00]);
        assert_eq!(parsed.entries[1].cert_data, vec![0xde, 0xad]);
    }

    #[test]
    fn test_certificate_verify_parse_roundtrip() {
        let sig = vec![0xbb; 64];
        let cv = CertificateVerify::new(CertificateVerify::ED25519, sig.clone());
        let bytes = cv.to_bytes();

        let mut cursor = bytes.as_ref();
        let parsed = CertificateVerify::parse(&mut cursor).unwrap();
        assert_eq!(parsed.algorithm, CertificateVerify::ED25519);
        assert_eq!(parsed.signature, sig);
    }

    #[test]
    fn test_finished_parse_roundtrip() {
        let finished = Finished::new(vec![0x07; 32]);
        let bytes = finished.to_bytes();

        let mut cursor = bytes.as_ref();
        let parsed = Finished::parse(&mut cursor).unwrap();
        assert_eq!(parsed.verify_data, vec![0x07; 32]);
    }

    #[test]
    fn test_parse_rejects_wrong_message_type() {
        let finished = Finished::new(vec![0x07; 32]);
        let bytes = finished.to_bytes();
        let mut cursor = bytes.as_ref();
        assert!(CertificateVerify::parse(&mut cursor).is_err());
    }

    /// Regression: a declared EncryptedExtensions body shorter than its
    /// 2-byte extensions length field must error, not panic on `Buf`
    /// underrun. A MITM can complete the ECDH and encrypt the server flight
    /// itself, so this input is remote-controlled and reachable before
    /// server authentication.
    #[test]
    fn test_ee_parse_rejects_body_shorter_than_length_field() {
        for body_len in [0u8, 1] {
            let bytes = [0x08, 0x00, 0x00, body_len];
            let mut cursor: &[u8] = &bytes;
            assert!(EncryptedExtensions::parse(&mut cursor).is_err());
        }
    }

    /// Same underrun guard for the Certificate message's 1-byte
    /// certificate_request_context length.
    #[test]
    fn test_certificate_parse_rejects_body_shorter_than_context_length() {
        for body_len in [0u8, 1] {
            let bytes = [0x0b, 0x00, 0x00, body_len];
            let mut cursor: &[u8] = &bytes;
            assert!(Certificate13::parse(&mut cursor).is_err());
        }
    }
}
