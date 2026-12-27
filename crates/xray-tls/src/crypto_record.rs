//! TLS 1.3 encrypted record layer.
//!
//! This module provides encryption and decryption of TLS 1.3 records
//! using AEAD ciphers (AES-GCM or ChaCha20-Poly1305).

use bytes::{Bytes, BytesMut};
use tokio::io::ReadBuf;
use xray_crypto::aead::{AeadAlgorithm, AeadCipher, AeadKey, Nonce, TAG_SIZE};
use zeroize::Zeroize;

use crate::error::{TlsError, TlsResult};
use crate::record::{ContentType, RECORD_HEADER_SIZE};
use crate::tls13_key_schedule::{IV_SIZE, TrafficKeys};

/// Maximum plaintext size per record (16KB).
pub const MAX_PLAINTEXT_SIZE: usize = 16384;

/// Maximum number of records protected under one set of traffic keys.
///
/// This cap encodes only the sequence-number rule of RFC 8446 §5.5: the
/// 64-bit sequence number MUST NOT wrap, so encrypt/decrypt refuse further
/// records once the cap is reached and the caller must tear the connection
/// down. The separate AEAD confidentiality bounds of the same section
/// (rekeying is RECOMMENDED well before 2^24.5 records) are not enforced
/// here — this implementation has no rekey mechanism, so long-lived
/// connections must be closed by the caller well before that limit.
pub const MAX_RECORD_SEQUENCE: u64 = (1u64 << 48) - 1;

/// TLS 1.3 record encryptor.
pub struct RecordEncryptor {
    /// Shared cipher, base IV and sequence state.
    crypto: RecordCrypto,
}

/// TLS 1.3 record decryptor.
pub struct RecordDecryptor {
    /// Shared cipher, base IV and sequence state.
    crypto: RecordCrypto,
}

/// Cipher, base IV and sequence state shared by the record encryptor and
/// decryptor.
struct RecordCrypto {
    /// AEAD cipher for the record direction.
    cipher: AeadCipher,
    /// Base IV (from traffic keys).
    iv: [u8; IV_SIZE],
    /// Sequence number (incremented per record).
    sequence: u64,
}

impl Drop for RecordCrypto {
    fn drop(&mut self) {
        // The base IV is per-connection key material. `AeadCipher` wipes its
        // own state (ChaCha unconditionally; AES via the `zeroize` feature on
        // the workspace `aes-gcm` dependency, which propagates to `aes`).
        self.iv.zeroize();
    }
}

impl RecordCrypto {
    fn new(keys: &TrafficKeys, algorithm: AeadAlgorithm) -> TlsResult<Self> {
        let aead_key = AeadKey::try_from_slice(&keys.key)
            .map_err(|e| TlsError::CryptoError(format!("{:?}", e)))?;
        let cipher = AeadCipher::new(algorithm, &aead_key)
            .map_err(|e| TlsError::CryptoError(format!("{:?}", e)))?;

        Ok(Self {
            cipher,
            iv: keys.iv,
            sequence: 0,
        })
    }

    /// Compute nonce by XORing IV with sequence number.
    ///
    /// The sequence occupies the IV's last 8 bytes; a single big-endian
    /// 64-bit XOR replaces the per-byte loop (the offset is not 8-byte
    /// aligned, so the compiler cannot fold that loop itself).
    fn compute_nonce(&self) -> Nonce {
        let mut nonce = self.iv;
        let tail = u64::from_be_bytes(
            nonce[IV_SIZE - 8..]
                .try_into()
                .expect("the IV tail is 8 bytes"),
        ) ^ self.sequence;
        nonce[IV_SIZE - 8..].copy_from_slice(&tail.to_be_bytes());
        Nonce::from_bytes(nonce)
    }

    /// Advance the sequence number after a successful AEAD operation. The
    /// `MAX_RECORD_SEQUENCE` guard runs before every use, so the increment
    /// cannot overflow.
    fn advance(&mut self) {
        self.sequence = self.sequence.wrapping_add(1);
    }
}

impl RecordEncryptor {
    /// Create a new record encryptor.
    pub fn new(keys: &TrafficKeys, algorithm: AeadAlgorithm) -> TlsResult<Self> {
        Ok(Self {
            crypto: RecordCrypto::new(keys, algorithm)?,
        })
    }

    /// Build AAD (Additional Authenticated Data) for TLS 1.3.
    /// AAD = record header with encrypted content type (0x17) and length.
    fn build_aad(&self, ciphertext_len: usize) -> [u8; RECORD_HEADER_SIZE] {
        [
            ContentType::ApplicationData.to_byte(), // Always 0x17 for encrypted records
            0x03,
            0x03, // TLS 1.2 version (for compatibility)
            (ciphertext_len >> 8) as u8,
            ciphertext_len as u8,
        ]
    }

    /// Encrypt a record.
    pub fn encrypt(&mut self, content_type: ContentType, plaintext: &[u8]) -> TlsResult<Bytes> {
        let mut record = BytesMut::with_capacity(self.record_capacity(plaintext.len()));
        self.encrypt_into(content_type, plaintext, &mut record)?;
        Ok(record.freeze())
    }

    /// Encrypt with zero padding to an exact wire length, including the five-byte header.
    ///
    /// The content and padding together may not exceed 16 KiB. Invalid lengths
    /// are rejected before the sequence number is advanced.
    pub fn encrypt_padded(
        &mut self,
        content_type: ContentType,
        plaintext: &[u8],
        wire_len: usize,
    ) -> TlsResult<Bytes> {
        let overhead = RECORD_HEADER_SIZE + 1 + TAG_SIZE;
        let padded_len = wire_len
            .checked_sub(overhead)
            .filter(|&n| n >= plaintext.len() && n <= MAX_PLAINTEXT_SIZE)
            .ok_or_else(|| TlsError::InvalidRecord("invalid padded record length".into()))?;
        if self.crypto.sequence >= MAX_RECORD_SEQUENCE {
            return Err(TlsError::SequenceNumberExhausted);
        }
        let aad = self.build_aad(wire_len - RECORD_HEADER_SIZE);
        let nonce = self.crypto.compute_nonce();
        let mut record = BytesMut::with_capacity(wire_len);
        record.extend_from_slice(&aad);
        record.extend_from_slice(plaintext);
        record.extend_from_slice(&[content_type.to_byte()]);
        record.resize(RECORD_HEADER_SIZE + padded_len + 1, 0);
        let mut tag = [0u8; TAG_SIZE];
        self.crypto
            .cipher
            .encrypt_detached(&nonce, &mut record[RECORD_HEADER_SIZE..], &aad, &mut tag)
            .map_err(|e| TlsError::CryptoError(format!("{:?}", e)))?;
        record.extend_from_slice(&tag);
        self.crypto.advance();
        Ok(record.freeze())
    }

    /// Reserved size for a record carrying `plaintext_len` bytes.
    fn record_capacity(&self, plaintext_len: usize) -> usize {
        RECORD_HEADER_SIZE + plaintext_len + 1 + TAG_SIZE
    }

    /// Encrypt a record directly into `out` (header, ciphertext, tag).
    ///
    /// Hot-path variant of [`RecordEncryptor::encrypt`]: appends to the
    /// caller's buffer with no intermediate allocation and a single payload
    /// copy, letting the caller reuse capacity across records. On error `out`
    /// is left unchanged.
    pub fn encrypt_into(
        &mut self,
        content_type: ContentType,
        plaintext: &[u8],
        out: &mut BytesMut,
    ) -> TlsResult<()> {
        if plaintext.len() > MAX_PLAINTEXT_SIZE {
            return Err(TlsError::InvalidRecord("plaintext too large".into()));
        }
        if self.crypto.sequence >= MAX_RECORD_SEQUENCE {
            return Err(TlsError::SequenceNumberExhausted);
        }

        // Inner plaintext = data + trailing content type byte.
        let inner_len = plaintext.len() + 1;
        let ciphertext_len = inner_len + TAG_SIZE;
        let nonce = self.crypto.compute_nonce();

        // The encrypted-record header doubles as the AEAD AAD, so writing it
        // once into `out` yields both the wire prefix and the AAD.
        let aad = self.build_aad(ciphertext_len);
        out.reserve(self.record_capacity(plaintext.len()));
        out.extend_from_slice(&aad);
        let inner_start = out.len();
        out.extend_from_slice(plaintext);
        out.extend_from_slice(&[content_type.to_byte()]);

        let mut tag = [0u8; TAG_SIZE];
        self.crypto
            .cipher
            .encrypt_detached(&nonce, &mut out[inner_start..], &aad, &mut tag)
            .map_err(|e| TlsError::CryptoError(format!("{:?}", e)))?;
        out.extend_from_slice(&tag);

        self.crypto.advance();
        Ok(())
    }

    /// Get current sequence number.
    pub fn sequence(&self) -> u64 {
        self.crypto.sequence
    }
}

impl RecordDecryptor {
    /// Create a new record decryptor.
    pub fn new(keys: &TrafficKeys, algorithm: AeadAlgorithm) -> TlsResult<Self> {
        Ok(Self {
            crypto: RecordCrypto::new(keys, algorithm)?,
        })
    }

    /// Decrypt a record.
    /// Input should be the ciphertext portion (after record header).
    pub fn decrypt(
        &mut self,
        ciphertext: &[u8],
        record_header: &[u8; 5],
    ) -> TlsResult<(ContentType, Bytes)> {
        let mut out = BytesMut::with_capacity(ciphertext.len());
        let (content_type, _payload_len) =
            self.decrypt_into(ciphertext, record_header, &mut out)?;
        Ok((content_type, out.freeze()))
    }

    /// Decrypt a record directly into `out`, appending the plaintext payload.
    ///
    /// Hot-path variant of [`RecordDecryptor::decrypt`]: the ciphertext is
    /// copied once into `out` and decrypted there (no intermediate
    /// allocation). Returns the payload length appended. The record sequence
    /// advances as soon as AEAD verification succeeds (before payload
    /// parsing, matching the historical `decrypt` ordering); on any error
    /// `out` is truncated back to its original length.
    pub fn decrypt_into(
        &mut self,
        ciphertext: &[u8],
        record_header: &[u8; 5],
        out: &mut BytesMut,
    ) -> TlsResult<(ContentType, usize)> {
        if ciphertext.len() < TAG_SIZE + 1 {
            return Err(TlsError::InvalidRecord("ciphertext too short".into()));
        }
        if self.crypto.sequence >= MAX_RECORD_SEQUENCE {
            return Err(TlsError::SequenceNumberExhausted);
        }

        let nonce = self.crypto.compute_nonce();
        let start = out.len();
        out.extend_from_slice(ciphertext);

        match self.decrypt_region(&mut out[start..], &nonce, record_header) {
            Ok((payload_len, content_type)) => {
                // Sequence was already advanced inside decrypt_region, right
                // after successful AEAD verification.
                out.truncate(start + payload_len);
                Ok((content_type, payload_len))
            }
            Err(e) => {
                out.truncate(start);
                Err(e)
            }
        }
    }

    /// Decrypt, strip padding, and locate the content type within `region`
    /// (ciphertext + tag, already placed in the output buffer). Advances the
    /// sequence number after successful AEAD verification, mirroring the
    /// historical `decrypt` ordering.
    fn decrypt_region(
        &mut self,
        region: &mut [u8],
        nonce: &Nonce,
        record_header: &[u8; 5],
    ) -> TlsResult<(usize, ContentType)> {
        let (plaintext, tag) = region.split_at_mut(region.len() - TAG_SIZE);
        let tag: &[u8; TAG_SIZE] = (&*tag).try_into().unwrap();
        self.crypto
            .cipher
            .decrypt_detached(nonce, plaintext, record_header, tag)
            .map_err(|_| TlsError::DecryptionFailed)?;
        self.crypto.advance();

        if plaintext.is_empty() {
            return Err(TlsError::InvalidRecord("empty plaintext".into()));
        }

        // Remove padding zeros and find content type
        let mut content_type_idx = plaintext.len() - 1;
        while content_type_idx > 0 && plaintext[content_type_idx] == 0 {
            content_type_idx -= 1;
        }

        let content_type = ContentType::from_byte(plaintext[content_type_idx])?;
        Ok((content_type_idx, content_type))
    }

    /// Decrypt a record into `out`'s leading bytes.
    ///
    /// Direct-into-caller variant of [`RecordDecryptor::decrypt_into`]: the
    /// ciphertext is copied into the caller's buffer and decrypted there,
    /// so the payload lands in place with no staging buffer. `out` must be
    /// at least `ciphertext.len()` long (the payload is never longer than
    /// the ciphertext). Returns the payload length written at the front of
    /// `out`; bytes beyond it are scratch and must not be read as plaintext.
    /// The sequence advances as soon as AEAD verification succeeds; on any
    /// error the caller's buffer content is unspecified but still safe to
    /// ignore (nothing was reported as plaintext).
    pub fn decrypt_into_slice(
        &mut self,
        ciphertext: &[u8],
        record_header: &[u8; 5],
        out: &mut [u8],
    ) -> TlsResult<(ContentType, usize)> {
        if ciphertext.len() < TAG_SIZE + 1 {
            return Err(TlsError::InvalidRecord("ciphertext too short".into()));
        }
        if self.crypto.sequence >= MAX_RECORD_SEQUENCE {
            return Err(TlsError::SequenceNumberExhausted);
        }
        if out.len() < ciphertext.len() {
            return Err(TlsError::InvalidRecord("output slice too small".into()));
        }

        let nonce = self.crypto.compute_nonce();
        out[..ciphertext.len()].copy_from_slice(ciphertext);
        let (payload_len, content_type) =
            self.decrypt_region(&mut out[..ciphertext.len()], &nonce, record_header)?;
        Ok((content_type, payload_len))
    }

    /// Decrypt into the unfilled part of `out`, which must fit the ciphertext.
    ///
    /// Returns the authenticated payload for inspection. Only application data
    /// advances the filled length; control records and errors leave it unchanged.
    pub fn decrypt_into_read_buf<'a>(
        &mut self,
        ciphertext: &[u8],
        record_header: &[u8; RECORD_HEADER_SIZE],
        out: &'a mut ReadBuf<'_>,
    ) -> TlsResult<(ContentType, &'a [u8])> {
        if out.remaining() < ciphertext.len() {
            return Err(TlsError::InvalidRecord("output slice too small".into()));
        }
        let start = out.filled().len();
        out.put_slice(ciphertext);
        out.set_filled(start);
        let region = &mut out.initialized_mut()[start..start + ciphertext.len()];
        let (kind, len) = self.decrypt_in_place(region, record_header)?;
        if kind == ContentType::ApplicationData {
            out.advance(len);
        }
        Ok((kind, &out.initialized()[start..start + len]))
    }

    /// Decrypt a record in place inside a buffer the caller already owns.
    ///
    /// `region` must start at the record's ciphertext (header excluded) and
    /// hold exactly the bytes the wire carried. The plaintext replaces the
    /// ciphertext's prefix, so no staging allocation and no ciphertext copy
    /// happen; the caller learns the payload length and reads
    /// `region[..payload_len]`.
    pub fn decrypt_in_place(
        &mut self,
        region: &mut [u8],
        record_header: &[u8; 5],
    ) -> TlsResult<(ContentType, usize)> {
        if region.len() < TAG_SIZE + 1 {
            return Err(TlsError::InvalidRecord("ciphertext too short".into()));
        }
        if self.crypto.sequence >= MAX_RECORD_SEQUENCE {
            return Err(TlsError::SequenceNumberExhausted);
        }
        let nonce = self.crypto.compute_nonce();
        let (payload_len, content_type) = self.decrypt_region(region, &nonce, record_header)?;
        Ok((content_type, payload_len))
    }

    /// Get current sequence number.
    pub fn sequence(&self) -> u64 {
        self.crypto.sequence
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls13_key_schedule::Tls13KeySchedule;
    use proptest::prelude::*;

    fn arb_algorithm() -> impl Strategy<Value = AeadAlgorithm> {
        prop_oneof![
            Just(AeadAlgorithm::Aes128Gcm),
            Just(AeadAlgorithm::Aes256Gcm),
            Just(AeadAlgorithm::ChaCha20Poly1305),
        ]
    }

    fn traffic_keys(algorithm: AeadAlgorithm) -> TrafficKeys {
        Tls13KeySchedule::new().derive_traffic_keys(&[0x42u8; 32], algorithm.key_size())
    }

    #[test]
    fn read_buf_commits_only_authenticated_application_data() {
        let algorithm = AeadAlgorithm::Aes128Gcm;
        let keys = traffic_keys(algorithm);
        let mut encryptor = RecordEncryptor::new(&keys, algorithm).unwrap();
        let mut decryptor = RecordDecryptor::new(&keys, algorithm).unwrap();
        let mut storage = [std::mem::MaybeUninit::uninit(); 128];
        let mut dst = ReadBuf::uninit(&mut storage);
        dst.put_slice(b"prefix");

        for (kind, payload, filled) in [
            (ContentType::ApplicationData, &b"one"[..], &b"prefixone"[..]),
            (ContentType::Handshake, b"ticket", b"prefixone"),
            (ContentType::ApplicationData, b"two", b"prefixonetwo"),
            (ContentType::Alert, &[1, 0], b"prefixonetwo"),
        ] {
            let wire = encryptor.encrypt_padded(kind, payload, 48).unwrap();
            let (header, ciphertext) = wire.split_first_chunk::<RECORD_HEADER_SIZE>().unwrap();
            let mut bad = ciphertext.to_vec();
            *bad.last_mut().unwrap() ^= 1;
            let before = dst.filled().to_vec();
            assert!(
                decryptor
                    .decrypt_into_read_buf(&bad, header, &mut dst)
                    .is_err()
            );
            assert_eq!(dst.filled(), before);
            let result = decryptor
                .decrypt_into_read_buf(ciphertext, header, &mut dst)
                .unwrap();
            assert_eq!(result, (kind, payload));
            assert_eq!(dst.filled(), filled);
            assert_eq!(dst.initialized().len(), before.len() + ciphertext.len());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(96))]

        #[test]
        fn sequence_advances_only_after_aead_success(
            algorithm in arb_algorithm(),
            plaintext in prop::collection::vec(any::<u8>(), 1..2048),
            tamper in any::<usize>(),
        ) {
            let keys = traffic_keys(algorithm);
            let mut encryptor = RecordEncryptor::new(&keys, algorithm).unwrap();
            let record = encryptor
                .encrypt(ContentType::ApplicationData, &plaintext)
                .unwrap();
            let header: [u8; 5] = record[..5].try_into().unwrap();
            let good = record[5..].to_vec();
            let mut bad = good.clone();
            let at = tamper % bad.len();
            bad[at] ^= 0x80;

            let mut decryptor = RecordDecryptor::new(&keys, algorithm).unwrap();
            prop_assert!(decryptor.decrypt(&bad, &header).is_err());
            prop_assert_eq!(decryptor.sequence(), 0);

            let (content_type, payload) = decryptor.decrypt(&good, &header).unwrap();
            prop_assert_eq!(content_type, ContentType::ApplicationData);
            prop_assert_eq!(payload.as_ref(), &plaintext[..]);
            prop_assert_eq!(decryptor.sequence(), 1);
        }
    }

    #[test]
    fn sequence_cap_refuses_without_wrapping_in_either_direction() {
        for algorithm in [
            AeadAlgorithm::Aes128Gcm,
            AeadAlgorithm::Aes256Gcm,
            AeadAlgorithm::ChaCha20Poly1305,
        ] {
            let keys = traffic_keys(algorithm);
            let mut encryptor = RecordEncryptor::new(&keys, algorithm).unwrap();
            encryptor.crypto.sequence = MAX_RECORD_SEQUENCE - 1;
            let record = encryptor
                .encrypt(ContentType::ApplicationData, b"last record")
                .unwrap();
            assert_eq!(encryptor.sequence(), MAX_RECORD_SEQUENCE);
            assert!(matches!(
                encryptor.encrypt(ContentType::ApplicationData, b"overflow"),
                Err(TlsError::SequenceNumberExhausted)
            ));
            assert_eq!(encryptor.sequence(), MAX_RECORD_SEQUENCE);

            let header: [u8; 5] = record[..5].try_into().unwrap();
            let mut decryptor = RecordDecryptor::new(&keys, algorithm).unwrap();
            decryptor.crypto.sequence = MAX_RECORD_SEQUENCE - 1;
            let (_, payload) = decryptor.decrypt(&record[5..], &header).unwrap();
            assert_eq!(payload.as_ref(), b"last record");
            assert_eq!(decryptor.sequence(), MAX_RECORD_SEQUENCE);
            assert!(matches!(
                decryptor.decrypt(&record[5..], &header),
                Err(TlsError::SequenceNumberExhausted)
            ));
            assert_eq!(decryptor.sequence(), MAX_RECORD_SEQUENCE);
        }
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let schedule = Tls13KeySchedule::new();
        let secret = [0x42u8; 32];
        let keys = schedule.derive_traffic_keys(&secret, 16);

        let mut encryptor = RecordEncryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();
        let mut decryptor = RecordDecryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();

        let plaintext = b"Hello, TLS 1.3!";
        let encrypted = encryptor
            .encrypt(ContentType::ApplicationData, plaintext)
            .unwrap();

        let header: [u8; 5] = encrypted[..5].try_into().unwrap();
        let ciphertext = &encrypted[5..];

        let (content_type, decrypted) = decryptor.decrypt(ciphertext, &header).unwrap();

        assert_eq!(content_type, ContentType::ApplicationData);
        assert_eq!(decrypted.as_ref(), plaintext);
    }

    #[test]
    fn test_sequence_increment() {
        let schedule = Tls13KeySchedule::new();
        let secret = [0x42u8; 32];
        let keys = schedule.derive_traffic_keys(&secret, 16);

        let mut encryptor = RecordEncryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();

        assert_eq!(encryptor.sequence(), 0);
        let _ = encryptor
            .encrypt(ContentType::ApplicationData, b"test")
            .unwrap();
        assert_eq!(encryptor.sequence(), 1);
        let _ = encryptor
            .encrypt(ContentType::ApplicationData, b"test")
            .unwrap();
        assert_eq!(encryptor.sequence(), 2);
    }

    #[test]
    fn test_encrypt_refuses_past_sequence_limit() {
        let schedule = Tls13KeySchedule::new();
        let secret = [0x42u8; 32];
        let keys = schedule.derive_traffic_keys(&secret, 16);

        let mut encryptor = RecordEncryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();
        encryptor.crypto.sequence = MAX_RECORD_SEQUENCE;
        assert!(matches!(
            encryptor.encrypt(ContentType::ApplicationData, b"test"),
            Err(TlsError::SequenceNumberExhausted)
        ));
        // Sequence must not advance past the cap.
        assert_eq!(encryptor.sequence(), MAX_RECORD_SEQUENCE);
    }

    #[test]
    fn test_decrypt_refuses_past_sequence_limit() {
        let schedule = Tls13KeySchedule::new();
        let secret = [0x42u8; 32];
        let keys = schedule.derive_traffic_keys(&secret, 16);

        // Produce a valid ciphertext at sequence 0 to feed to the capped decryptor.
        let mut encryptor = RecordEncryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();
        let encrypted = encryptor
            .encrypt(ContentType::ApplicationData, b"test")
            .unwrap();
        let header: [u8; 5] = encrypted[..5].try_into().unwrap();
        let ciphertext = encrypted[5..].to_vec();

        let mut decryptor = RecordDecryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();
        decryptor.crypto.sequence = MAX_RECORD_SEQUENCE;
        assert!(matches!(
            decryptor.decrypt(&ciphertext, &header),
            Err(TlsError::SequenceNumberExhausted)
        ));
        assert_eq!(decryptor.sequence(), MAX_RECORD_SEQUENCE);
    }

    #[test]
    fn test_into_roundtrip_reuses_buffer() {
        let schedule = Tls13KeySchedule::new();
        let secret = [0x42u8; 32];
        let keys = schedule.derive_traffic_keys(&secret, 16);

        let mut encryptor = RecordEncryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();
        let mut decryptor = RecordDecryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();

        let mut wire = BytesMut::new();
        let mut plaintexts = BytesMut::new();
        for (i, chunk) in [vec![7u8; 100], vec![0u8; 50], vec![9u8; 16000]]
            .into_iter()
            .enumerate()
        {
            let records_end = wire.len();
            encryptor
                .encrypt_into(ContentType::ApplicationData, &chunk, &mut wire)
                .unwrap();
            let header: [u8; 5] = wire[records_end..records_end + 5].try_into().unwrap();
            let length = ((header[3] as usize) << 8) | (header[4] as usize);
            let ciphertext = &wire[records_end + 5..records_end + 5 + length];
            let (content_type, payload_len) = decryptor
                .decrypt_into(ciphertext, &header, &mut plaintexts)
                .unwrap();
            assert_eq!(content_type, ContentType::ApplicationData);
            assert_eq!(payload_len, chunk.len());
            assert_eq!(i as u64 + 1, encryptor.sequence());
        }
        assert_eq!(&plaintexts[..100], &[7u8; 100]);
        assert_eq!(&plaintexts[100..150], &[0u8; 50]);
        assert_eq!(&plaintexts[150..], &[9u8; 16000]);
    }

    #[test]
    fn test_decrypt_into_restores_buffer_on_failure() {
        let schedule = Tls13KeySchedule::new();
        let secret = [0x42u8; 32];
        let keys = schedule.derive_traffic_keys(&secret, 16);

        let mut encryptor = RecordEncryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();
        let encrypted = encryptor
            .encrypt(ContentType::ApplicationData, b"payload")
            .unwrap();
        let header: [u8; 5] = encrypted[..5].try_into().unwrap();
        let mut ciphertext = encrypted[5..].to_vec();
        ciphertext[0] ^= 0xff; // corrupt ciphertext

        let mut decryptor = RecordDecryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();
        let mut out = BytesMut::from(&b"keep"[..]);
        assert!(matches!(
            decryptor.decrypt_into(&ciphertext, &header, &mut out),
            Err(TlsError::DecryptionFailed)
        ));
        // Failed record must leave prior buffered plaintext untouched.
        assert_eq!(&out[..], b"keep");
        // Sequence advances only after successful AEAD verification.
        assert_eq!(decryptor.sequence(), 0);
    }
}
