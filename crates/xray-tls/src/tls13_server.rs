//! TLS 1.3 server handshake state machine.
//!
//! Wraps the role-independent `HandshakeCore`
//! (transcript + RFC 8446 §7.1 key schedule) with the server role: state
//! transitions, the encrypted handshake flight (EncryptedExtensions,
//! Certificate, CertificateVerify, Finished) and client Finished verification.

use std::sync::Arc;

use bytes::{Bytes, BytesMut};

use crate::crypto_record::{RecordDecryptor, RecordEncryptor};
use crate::error::{TlsError, TlsResult};
use crate::extensions::Extension;
use crate::record::ContentType;
use crate::tls13_common::HandshakeCore;
use crate::tls13_handshake::{Certificate13, CertificateVerify, EncryptedExtensions, Finished};
use crate::tls13_key_schedule::{ScheduleHash, TrafficKeys};

use subtle::ConstantTimeEq;
use xray_crypto::aead::AeadAlgorithm;
use xray_crypto::sign::Ed25519Keypair;

/// Signs the `CertificateVerify` message of a TLS 1.3 server.
///
/// The signature covers the content of RFC 8446 §4.4.3 — the transcript
/// hash the server computed — and the scheme tells the peer which algorithm
/// was used (RFC 8446 §4.2.3). The key must be the one of the certificate
/// the server sends, or the peer rejects the handshake.
pub trait CertificateSigner: Send + Sync {
    /// The TLS signature scheme of the produced signature.
    fn signature_scheme(&self) -> u16;

    /// Sign the `CertificateVerify` content.
    fn sign(&self, content: &[u8]) -> TlsResult<Vec<u8>>;
}

/// A [`CertificateSigner`] backed by an Ed25519 key (signature scheme
/// 0x0807).
pub(crate) struct Ed25519Signer(pub(crate) Ed25519Keypair);

impl CertificateSigner for Ed25519Signer {
    fn signature_scheme(&self) -> u16 {
        CertificateVerify::ED25519
    }

    fn sign(&self, content: &[u8]) -> TlsResult<Vec<u8>> {
        Ok(self.0.sign(content).to_bytes().to_vec())
    }
}

/// TLS 1.3 server handshake state.
///
/// The machine occupies [`ServerState::Start`],
/// [`ServerState::HandshakeKeysDerived`],
/// [`ServerState::SentEncryptedHandshake`],
/// [`ServerState::VerifiedClientFinished`] and [`ServerState::Connected`]:
/// handshake-key derivation enters `HandshakeKeysDerived`, the whole
/// encrypted flight (EncryptedExtensions through Finished) is generated in
/// one step from there, and application-key derivation — which requires
/// the client Finished to have been verified first — moves it to
/// `Connected`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerState {
    /// Waiting for ClientHello.
    Start,
    /// Handshake keys derived; the encrypted flight has not been sent yet.
    HandshakeKeysDerived,
    /// Encrypted handshake messages sent; the client Finished is not
    /// verified yet.
    SentEncryptedHandshake,
    /// Client Finished verified by
    /// [`Tls13ServerHandshake::verify_client_finished`]; only from here may
    /// [`Tls13ServerHandshake::derive_application_keys`] advance, so
    /// `Connected` is reachable only for an authenticated client.
    VerifiedClientFinished,
    /// Handshake complete.
    Connected,
}

/// Wire lengths (including record headers) for a target's encrypted server flight.
#[derive(Clone, Copy, Debug)]
pub enum TargetFlightLayout {
    /// All handshake messages through Finished in one encrypted record.
    Merged(usize),
    /// One record per message: EncryptedExtensions, Certificate,
    /// CertificateVerify and Finished. Requires a certificate.
    Separate([usize; 4]),
    /// Up to four records, each described by (wire length, number of consecutive
    /// complete handshake messages). Unused entries must be (0, 0), and the
    /// message counts must total four.
    Grouped([(usize, u8); 4]),
}

/// TLS 1.3 server handshake manager.
pub struct Tls13ServerHandshake {
    /// Current state.
    state: ServerState,
    /// Role-independent schedule/transcript state (RFC 8446 §7.1).
    core: HandshakeCore,
    /// The key used to sign the CertificateVerify.
    signer: Option<Arc<dyn CertificateSigner>>,
    /// The extensions of the EncryptedExtensions message.
    encrypted_extensions: Vec<Extension>,
}

impl Tls13ServerHandshake {
    /// Create a new server handshake.
    pub fn new() -> Self {
        Self {
            state: ServerState::Start,
            core: HandshakeCore::new(),
            signer: None,
            encrypted_extensions: Vec::new(),
        }
    }

    /// Get the negotiated AEAD algorithm.
    pub fn algorithm(&self) -> AeadAlgorithm {
        self.core.algorithm()
    }

    /// Get current state.
    pub fn state(&self) -> ServerState {
        self.state
    }

    /// Update transcript with a handshake message.
    pub fn update_transcript(&mut self, data: &[u8]) -> TlsResult<()> {
        self.core.update_transcript(data)
    }

    /// Set the Ed25519 key used to sign CertificateVerify.
    ///
    /// The corresponding public key must appear in the certificate entries
    /// passed to [`generate_encrypted_handshake`](Self::generate_encrypted_handshake),
    /// or TLS peers will reject the handshake.
    pub fn set_signing_key(&mut self, key: Ed25519Keypair) {
        self.signer = Some(Arc::new(Ed25519Signer(key)));
    }

    /// Set the signer of the CertificateVerify message.
    ///
    /// The signer's key must be the one of the certificate the server sends.
    pub fn set_signer(&mut self, signer: Box<dyn CertificateSigner>) {
        self.signer = Some(Arc::from(signer));
    }

    /// Set the signer from a shared handle.
    ///
    /// A server configuration that is cloned per connection keeps its signer
    /// behind an [`Arc`], so the key is not rebuilt (or copied) for every
    /// handshake.
    pub fn set_shared_signer(&mut self, signer: Arc<dyn CertificateSigner>) {
        self.signer = Some(signer);
    }

    /// Set the extensions of the EncryptedExtensions message.
    ///
    /// The ALPN protocol the server selects is one of them.
    pub fn set_encrypted_extensions(&mut self, extensions: Vec<Extension>) {
        self.encrypted_extensions = extensions;
    }

    /// Derive handshake keys from the ECDHE shared secret.
    ///
    /// This should be called before the encrypted handshake flight. The
    /// RFC 8446 §7.1 chain and the meaning of `algorithm` (the server's
    /// cipher suite choice, RFC 8446 §4.1.3) live in `HandshakeCore`.
    pub fn derive_handshake_keys(
        &mut self,
        shared_secret: &[u8],
        algorithm: AeadAlgorithm,
    ) -> TlsResult<()> {
        if self.state != ServerState::Start {
            return Err(TlsError::InvalidHandshake(format!(
                "cannot derive handshake keys in state {:?}",
                self.state
            )));
        }
        self.core.derive_handshake_keys(shared_secret, algorithm)?;
        self.state = ServerState::HandshakeKeysDerived;
        Ok(())
    }

    /// Generate encrypted handshake messages.
    pub fn generate_encrypted_handshake(&mut self, certificate: Option<&[u8]>) -> TlsResult<Bytes> {
        match certificate {
            Some(certificate) => self.generate_encrypted_handshake_with_chain(&[certificate]),
            None => self.generate_encrypted_handshake_with_chain(&[]),
        }
    }

    /// Generate encrypted handshake messages with a certificate chain.
    ///
    /// The chain is sent leaf first (RFC 8446 §4.4.2); a client that cannot
    /// build a path to a trust anchor rejects the handshake.
    pub fn generate_encrypted_handshake_with_chain(
        &mut self,
        certificates: &[&[u8]],
    ) -> TlsResult<Bytes> {
        if self.state != ServerState::HandshakeKeysDerived {
            return Err(TlsError::InvalidHandshake(format!(
                "cannot generate the server flight in state {:?}",
                self.state
            )));
        }
        let server_keys = self.core.server_hs_keys()?;

        let mut encryptor = RecordEncryptor::new(server_keys, self.core.algorithm())?;
        let mut result = BytesMut::new();

        // 1. EncryptedExtensions
        let mut ee = EncryptedExtensions::new();
        for extension in &self.encrypted_extensions {
            ee.add_extension(extension.clone());
        }
        let ee_bytes = ee.to_bytes();
        self.update_transcript(&ee_bytes)?;
        encryptor.encrypt_into(ContentType::Handshake, &ee_bytes, &mut result)?;

        // 2. Certificate (if provided)
        if !certificates.is_empty() {
            let mut cert = Certificate13::new();
            for certificate in certificates {
                cert.add_entry(certificate);
            }
            let cert_bytes = cert.to_bytes();
            self.update_transcript(&cert_bytes)?;
            encryptor.encrypt_into(ContentType::Handshake, &cert_bytes, &mut result)?;
        }

        // 3. CertificateVerify (signature over the transcript)
        if !certificates.is_empty() {
            let (scheme, signature) = self.compute_certificate_verify()?;
            let cv = CertificateVerify::new(scheme, signature);
            let cv_bytes = cv.to_bytes();
            self.update_transcript(&cv_bytes)?;
            encryptor.encrypt_into(ContentType::Handshake, &cv_bytes, &mut result)?;
        }

        // 4. Finished
        let verify_data = self.compute_finished_verify_data()?;
        let finished = Finished::new(verify_data);
        let finished_bytes = finished.to_bytes();
        self.update_transcript(&finished_bytes)?;
        self.core.capture_app_transcript_hash()?;
        encryptor.encrypt_into(ContentType::Handshake, &finished_bytes, &mut result)?;

        self.state = ServerState::SentEncryptedHandshake;
        Ok(result.freeze())
    }

    /// Generate a server flight with exact target record wire lengths.
    ///
    /// Padding is TLSInnerPlaintext padding and is excluded from the transcript.
    /// The merged layout contains complete messages through Finished. Both
    /// layouts require a certificate and its signing key; PSK is not supported.
    /// Lengths that cannot contain the messages,
    /// or exceed the 16 KiB padded-plaintext bound, are rejected before the
    /// transcript is changed. This does not generate post-handshake records.
    pub fn generate_target_encrypted_handshake(
        &mut self,
        certificate: Option<&[u8]>,
        layout: TargetFlightLayout,
    ) -> TlsResult<Bytes> {
        if self.state != ServerState::HandshakeKeysDerived {
            return Err(TlsError::InvalidHandshake(format!(
                "cannot generate the server flight in state {:?}",
                self.state
            )));
        }
        const OVERHEAD: usize = 5 + 1 + 16;
        const CV_LEN: usize = 4 + 2 + 2 + 64;
        let finished_len = 4 + ScheduleHash::for_algorithm(self.algorithm()).hash_len();
        let certificate = certificate.ok_or_else(|| {
            TlsError::InvalidHandshake("target flight requires a certificate".into())
        })?;
        if certificate.len() > crate::crypto_record::MAX_PLAINTEXT_SIZE - 13 {
            return Err(TlsError::InvalidHandshake(
                "certificate too large for target flight".into(),
            ));
        }
        let cert_len = certificate.len() + 13;
        if self.signer.is_none() {
            return Err(TlsError::CryptoError(
                "no CertificateVerify signing key set".into(),
            ));
        }
        let valid = |wire: usize, content: usize| {
            wire.checked_sub(OVERHEAD)
                .is_some_and(|n| n >= content && n <= crate::crypto_record::MAX_PLAINTEXT_SIZE)
        };
        let groups = match layout {
            TargetFlightLayout::Merged(wire) => [(wire, 4), (0, 0), (0, 0), (0, 0)],
            TargetFlightLayout::Separate(lengths) => lengths.map(|wire| (wire, 1)),
            TargetFlightLayout::Grouped(groups) => groups,
        };
        let sizes = [6, cert_len, CV_LEN, finished_len];
        let mut index = 0usize;
        let mut ended = false;
        for (wire, count) in groups {
            if (wire, count) == (0, 0) {
                ended = true;
                continue;
            }
            let end = index + usize::from(count);
            if ended
                || count == 0
                || end > sizes.len()
                || !valid(wire, sizes[index..end].iter().sum())
            {
                return Err(TlsError::InvalidRecord(
                    "invalid target flight layout".into(),
                ));
            }
            index = end;
        }
        if index != sizes.len() {
            return Err(TlsError::InvalidRecord(
                "incomplete target flight layout".into(),
            ));
        }
        let mut encryptor =
            RecordEncryptor::new(self.core.server_hs_keys()?, self.core.algorithm())?;
        let mut messages = Vec::with_capacity(4);
        let ee = EncryptedExtensions::new().to_bytes();
        self.update_transcript(&ee)?;
        messages.push(ee);
        let mut cert = Certificate13::new();
        cert.add_entry(certificate);
        let bytes = cert.to_bytes();
        self.update_transcript(&bytes)?;
        messages.push(bytes);
        let (scheme, signature) = self.compute_certificate_verify()?;
        let cv = CertificateVerify::new(scheme, signature).to_bytes();
        self.update_transcript(&cv)?;
        messages.push(cv);
        let finished = Finished::new(self.compute_finished_verify_data()?).to_bytes();
        self.update_transcript(&finished)?;
        self.core.capture_app_transcript_hash()?;
        messages.push(finished);
        let mut result = BytesMut::new();
        let mut index = 0usize;
        for (wire, count) in groups {
            if count == 0 {
                break;
            }
            let end = index + usize::from(count);
            let mut content = BytesMut::new();
            for message in &messages[index..end] {
                content.extend_from_slice(message);
            }
            result.extend_from_slice(&encryptor.encrypt_padded(
                ContentType::Handshake,
                &content,
                wire,
            )?);
            index = end;
        }
        self.state = ServerState::SentEncryptedHandshake;
        Ok(result.freeze())
    }

    /// Verify the client Finished verify_data (RFC 8446 §4.4.4).
    ///
    /// The transcript must contain every handshake message the server
    /// processed, i.e. `ClientHello...server Finished`; the client Finished
    /// itself is verified over that transcript and is not part of it.
    pub fn verify_client_finished(&mut self, received_verify_data: &[u8]) -> TlsResult<()> {
        if !matches!(
            self.state,
            ServerState::SentEncryptedHandshake | ServerState::VerifiedClientFinished
        ) {
            return Err(TlsError::InvalidHandshake(format!(
                "cannot verify client Finished in state {:?}",
                self.state
            )));
        }
        let secret = self.core.client_hs_secret()?;
        let expected = self.core.finished_verify_data(secret);
        // Constant-time: verify_data is secret-derived; a plain byte-slice
        // comparison could leak match progress through timing.
        if !bool::from(expected.as_slice().ct_eq(received_verify_data)) {
            return Err(TlsError::CryptoError(
                "client Finished verify_data mismatch".into(),
            ));
        }
        self.state = ServerState::VerifiedClientFinished;
        Ok(())
    }

    /// Compute the CertificateVerify signature (RFC 8446 §4.4.3) over the
    /// shared [`CertificateVerify::content`] recipe, with the configured
    /// signer.
    fn compute_certificate_verify(&self) -> TlsResult<(u16, Vec<u8>)> {
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| TlsError::CryptoError("no CertificateVerify signing key set".into()))?;

        let content = CertificateVerify::content(&self.core.current_transcript_hash());
        Ok((signer.signature_scheme(), signer.sign(&content)?))
    }

    /// Compute Finished verify_data (RFC 8446 §4.4.4).
    fn compute_finished_verify_data(&self) -> TlsResult<Vec<u8>> {
        Ok(self
            .core
            .finished_verify_data(self.core.server_hs_secret()?))
    }

    /// Get client handshake decryptor.
    pub fn client_decryptor(&self) -> TlsResult<RecordDecryptor> {
        RecordDecryptor::new(self.core.client_hs_keys()?, self.core.algorithm())
    }

    /// Derive application traffic keys from the key schedule
    /// (`VerifiedClientFinished` → `Connected`).
    ///
    /// Requires [`Self::verify_client_finished`] to have succeeded in the
    /// current state: the machine never reaches `Connected` — and the caller
    /// never gets application keys — for a client whose Finished did not
    /// verify. The transcript binding (`ClientHello...server Finished`) is
    /// captured when the server Finished was generated.
    pub fn derive_application_keys(&mut self) -> TlsResult<()> {
        if self.state != ServerState::VerifiedClientFinished {
            return Err(if self.state == ServerState::SentEncryptedHandshake {
                TlsError::InvalidHandshake("the client Finished was not verified".into())
            } else {
                TlsError::InvalidHandshake(format!(
                    "cannot derive application keys in state {:?}",
                    self.state
                ))
            });
        }
        self.core.derive_application_keys()?;
        self.state = ServerState::Connected;
        Ok(())
    }

    /// Get server application traffic keys.
    pub fn server_app_keys(&self) -> Option<&TrafficKeys> {
        self.core.server_app_keys()
    }

    /// Get client application traffic keys.
    pub fn client_app_keys(&self) -> Option<&TrafficKeys> {
        self.core.client_app_keys()
    }

    /// Take ownership of server application traffic keys.
    pub fn take_server_app_keys(&mut self) -> Option<TrafficKeys> {
        self.core.take_server_app_keys()
    }

    /// Take ownership of client application traffic keys.
    pub fn take_client_app_keys(&mut self) -> Option<TrafficKeys> {
        self.core.take_client_app_keys()
    }

    /// Check if handshake is complete and ready for application data.
    pub fn is_connected(&self) -> bool {
        self.state == ServerState::Connected
    }
}

impl Default for Tls13ServerHandshake {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent_server() -> Tls13ServerHandshake {
        let mut server = Tls13ServerHandshake::new();
        server
            .update_transcript(b"client hello")
            .expect("update transcript");
        server
            .update_transcript(b"server hello")
            .expect("update transcript");
        server
            .derive_handshake_keys(&[0x42u8; 32], AeadAlgorithm::Aes128Gcm)
            .expect("server handshake keys");
        server
            .generate_encrypted_handshake(None)
            .expect("encrypted handshake flight");
        server
    }

    fn client_verify_data(server: &Tls13ServerHandshake) -> Vec<u8> {
        let secret = server
            .core
            .client_hs_secret()
            .expect("client handshake secret derived")
            .to_vec();
        server.core.finished_verify_data(&secret)
    }

    #[test]
    fn negative_application_keys_require_verified_client_finished() {
        let mut server = sent_server();
        assert_eq!(server.state(), ServerState::SentEncryptedHandshake);

        let error = server
            .derive_application_keys()
            .expect_err("an unverified client Finished must refuse application keys");
        assert!(error.to_string().contains("not verified"), "{error}");
        assert_eq!(server.state(), ServerState::SentEncryptedHandshake);

        server
            .verify_client_finished(&client_verify_data(&server))
            .expect("client Finished verifies");
        assert_eq!(server.state(), ServerState::VerifiedClientFinished);
        server
            .derive_application_keys()
            .expect("a verified client Finished derives application keys");
        assert_eq!(server.state(), ServerState::Connected);
    }

    #[test]
    fn negative_connected_rejects_verify_and_rederive() {
        let mut server = sent_server();
        server
            .verify_client_finished(&client_verify_data(&server))
            .expect("client Finished verifies");
        server
            .derive_application_keys()
            .expect("application keys derive");
        assert_eq!(server.state(), ServerState::Connected);

        assert!(
            server
                .verify_client_finished(&client_verify_data(&server))
                .is_err()
        );
        assert!(server.derive_application_keys().is_err());
        assert_eq!(server.state(), ServerState::Connected);
    }

    #[test]
    fn negative_generate_flight_before_handshake_keys_is_rejected() {
        let mut server = Tls13ServerHandshake::new();
        server
            .update_transcript(b"client hello")
            .expect("Fresh accepts");
        server
            .update_transcript(b"server hello")
            .expect("Fresh accepts");
        let error = server
            .generate_encrypted_handshake(None)
            .expect_err("flight before handshake keys must be refused");
        assert!(
            matches!(error, TlsError::InvalidHandshake(_)),
            "guard, not missing keys: {error}"
        );
        assert!(
            error
                .to_string()
                .contains("cannot generate the server flight in state Start"),
            "{error}"
        );
        assert_eq!(server.state(), ServerState::Start);
        let error = server
            .generate_target_encrypted_handshake(Some(b"cert"), TargetFlightLayout::Merged(4096))
            .expect_err("target flight before handshake keys must be refused");
        assert!(
            error
                .to_string()
                .contains("cannot generate the server flight in state Start"),
            "{error}"
        );
        assert_eq!(server.state(), ServerState::Start);
    }

    #[test]
    fn sha384_target_finished_requires_48_bytes_before_transcript_update() {
        let mut server = Tls13ServerHandshake::new();
        server.update_transcript(b"hello").unwrap();
        server
            .derive_handshake_keys(&[42; 32], AeadAlgorithm::Aes256Gcm)
            .unwrap();
        server.set_signing_key(Ed25519Keypair::generate());
        let before = server.core.transcript.clone();
        let layout = |wire| TargetFlightLayout::Separate([28, 39, 94, wire]);
        assert!(
            server
                .generate_target_encrypted_handshake(Some(b"cert"), layout(73))
                .is_err()
        );
        assert_eq!(server.core.transcript, before);
        server
            .generate_target_encrypted_handshake(Some(b"cert"), layout(74))
            .unwrap();
    }

    #[test]
    fn negative_generate_flight_twice_is_rejected_and_transcript_unchanged() {
        let mut server = sent_server();
        assert_eq!(server.state(), ServerState::SentEncryptedHandshake);
        let transcript_before = server.core.transcript.clone();
        assert!(server.generate_encrypted_handshake(None).is_err());
        assert!(
            server
                .generate_target_encrypted_handshake(
                    Some(b"cert"),
                    TargetFlightLayout::Merged(4096)
                )
                .is_err()
        );
        assert_eq!(server.state(), ServerState::SentEncryptedHandshake);
        assert_eq!(server.core.transcript, transcript_before);
    }

    #[test]
    fn contract_verify_client_finished_repeat_is_idempotent() {
        let mut server = sent_server();
        server
            .verify_client_finished(&client_verify_data(&server))
            .expect("verify first");
        assert_eq!(server.state(), ServerState::VerifiedClientFinished);
        server
            .verify_client_finished(&client_verify_data(&server))
            .expect("verify repeat is idempotent");
        assert_eq!(server.state(), ServerState::VerifiedClientFinished);
    }
}
