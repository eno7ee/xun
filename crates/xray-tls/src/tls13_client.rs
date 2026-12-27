//! TLS 1.3 client handshake state machine.
//!
//! Wraps the role-independent `HandshakeCore`
//! (transcript + RFC 8446 §7.1 key schedule) with the client role: state
//! transitions, server Finished verification and client Finished generation.

use bytes::Bytes;

use crate::crypto_record::{RecordDecryptor, RecordEncryptor};
use crate::error::{TlsError, TlsResult};
use crate::record::ContentType;
use crate::tls13_common::HandshakeCore;
use crate::tls13_handshake::Finished;
use crate::tls13_key_schedule::TrafficKeys;

use subtle::ConstantTimeEq;
use xray_crypto::aead::AeadAlgorithm;

/// TLS 1.3 client handshake state.
///
/// The machine only ever walks the linear path [`ClientState::Start`] →
/// [`ClientState::SentClientHello`] →
/// [`ClientState::ReceivedServerHelloPendingVerify`] →
/// [`ClientState::ReceivedServerHelloVerified`] →
/// [`ClientState::ReceivedServerFinished`] →
/// [`ClientState::SentClientFinished`] → [`ClientState::Connected`].
/// Every transition is guarded: a method that moves the machine forward
/// errors with [`TlsError::InvalidHandshake`] unless it is called in the
/// exact source state, so wrong-order callers fail at the transition instead
/// of with a misleading downstream key-schedule error. `HandshakeCore`
/// (key-schedule phase and transcript) is the backing store behind these
/// states; `ClientState` never advances unless the core accepted the
/// transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientState {
    /// Initial state.
    Start,
    /// ClientHello sent.
    SentClientHello,
    /// ServerHello received and handshake keys derived, but the server
    /// Finished is not verified yet.
    ReceivedServerHelloPendingVerify,
    /// Server Finished verified by
    /// [`Tls13ClientHandshake::verify_server_finished`]; only from here may
    /// [`Tls13ClientHandshake::received_server_finished`] advance, so
    /// `Connected` is reachable only for an authenticated server.
    ReceivedServerHelloVerified,
    /// Server Finished received and verified.
    ReceivedServerFinished,
    /// Client Finished sent.
    SentClientFinished,
    /// Handshake complete.
    Connected,
}

/// TLS 1.3 client handshake manager.
pub struct Tls13ClientHandshake {
    /// Current state.
    state: ClientState,
    /// Role-independent schedule/transcript state (RFC 8446 §7.1).
    core: HandshakeCore,
}

impl Tls13ClientHandshake {
    /// Create a new client handshake.
    pub fn new() -> Self {
        Self {
            state: ClientState::Start,
            core: HandshakeCore::new(),
        }
    }

    /// Get current state.
    ///
    /// Read seam over the machine: drivers may poll it, but progress is made
    /// only by the guarded transition methods. `Connected` reports a complete,
    /// authenticated handshake; the application keys themselves may already
    /// have been handed off via [`Self::take_client_app_keys`] /
    /// [`Self::take_server_app_keys`].
    pub fn state(&self) -> ClientState {
        self.state
    }

    /// Update transcript with a handshake message.
    pub fn update_transcript(&mut self, data: &[u8]) -> TlsResult<()> {
        self.core.update_transcript(data)
    }

    /// Get the hash of the handshake transcript as currently accumulated.
    ///
    /// Used to verify the CertificateVerify content, which binds to the
    /// transcript `ClientHello...Certificate` (RFC 8446 §4.4.3).
    pub fn current_transcript_hash(&self) -> Vec<u8> {
        self.core.current_transcript_hash()
    }

    /// Record that ClientHello was sent (`Start` → `SentClientHello`).
    ///
    /// Errors unless the machine is in [`ClientState::Start`]; the transition
    /// is one-shot.
    pub fn sent_client_hello(&mut self) -> TlsResult<()> {
        if self.state != ClientState::Start {
            return Err(TlsError::InvalidHandshake(format!(
                "ClientHello already sent in state {:?}",
                self.state
            )));
        }
        self.state = ClientState::SentClientHello;
        Ok(())
    }

    /// Get the negotiated AEAD algorithm.
    pub fn algorithm(&self) -> AeadAlgorithm {
        self.core.algorithm()
    }

    /// Derive handshake keys from the ECDHE shared secret
    /// (`SentClientHello` → `ReceivedServerHelloPendingVerify`).
    ///
    /// Must follow [`Self::sent_client_hello`] and must precede the encrypted
    /// server flight: the call errors once the machine has processed the
    /// ServerHello (`ReceivedServerHelloPendingVerify` or later). The transcript-only form
    /// (state still `Start`) stays legal so a handshake can be assembled from
    /// externally captured messages. The RFC 8446 §7.1 chain and the meaning
    /// of `algorithm` (the suite announced in the ServerHello, RFC 8446
    /// §4.1.3) live in `HandshakeCore`.
    pub fn derive_handshake_keys(
        &mut self,
        shared_secret: &[u8],
        algorithm: AeadAlgorithm,
    ) -> TlsResult<()> {
        if !matches!(
            self.state,
            ClientState::Start | ClientState::SentClientHello
        ) {
            return Err(TlsError::InvalidHandshake(format!(
                "cannot derive handshake keys in state {:?}",
                self.state
            )));
        }
        self.core.derive_handshake_keys(shared_secret, algorithm)?;
        self.state = ClientState::ReceivedServerHelloPendingVerify;
        Ok(())
    }

    /// Record that server Finished was received
    /// (`ReceivedServerHelloVerified` → `ReceivedServerFinished`).
    ///
    /// Requires [`Self::verify_server_finished`] to have succeeded in the
    /// current state, so the machine never reaches `Connected` for an
    /// unauthenticated server. Captures the application-traffic transcript
    /// hash (`ClientHello...server Finished`, RFC 8446 §7.1); the transcript
    /// must already contain every message up to and including the server
    /// Finished.
    pub fn received_server_finished(&mut self) -> TlsResult<()> {
        if self.state != ClientState::ReceivedServerHelloVerified {
            return Err(
                if self.state == ClientState::ReceivedServerHelloPendingVerify {
                    TlsError::InvalidHandshake("server Finished was not verified".into())
                } else {
                    TlsError::InvalidHandshake(format!(
                        "cannot record server Finished in state {:?}",
                        self.state
                    ))
                },
            );
        }
        self.core.capture_app_transcript_hash()?;
        self.state = ClientState::ReceivedServerFinished;
        Ok(())
    }

    /// Verify the server Finished verify_data (RFC 8446 §4.4.4).
    ///
    /// Only legal in [`ClientState::ReceivedServerHelloPendingVerify`] or
    /// [`ClientState::ReceivedServerHelloVerified`] (handshake keys derived,
    /// server flight not yet completed); a successful call marks the
    /// server Finished as verified, which [`Self::received_server_finished`]
    /// requires. The transcript must contain every handshake message up to
    /// and including CertificateVerify (i.e. the server Finished itself must
    /// not be part of the transcript yet).
    pub fn verify_server_finished(&mut self, received_verify_data: &[u8]) -> TlsResult<()> {
        if !matches!(
            self.state,
            ClientState::ReceivedServerHelloPendingVerify
                | ClientState::ReceivedServerHelloVerified
        ) {
            return Err(TlsError::InvalidHandshake(format!(
                "cannot verify server Finished in state {:?}",
                self.state
            )));
        }
        let secret = self.core.server_hs_secret()?;
        let expected = self.core.finished_verify_data(secret);
        // Constant-time: verify_data is secret-derived; a plain byte-slice
        // comparison could leak match progress through timing.
        if !bool::from(expected.as_slice().ct_eq(received_verify_data)) {
            return Err(TlsError::CryptoError(
                "server Finished verify_data mismatch".into(),
            ));
        }
        self.state = ClientState::ReceivedServerHelloVerified;
        Ok(())
    }

    /// Generate encrypted client Finished message
    /// (`ReceivedServerFinished` → `SentClientFinished`).
    ///
    /// Returns the encrypted TLS record containing the Finished message. The
    /// transition is one-shot: the Finished is appended to the transcript
    /// exactly once, so a second call errors instead of silently corrupting
    /// the transcript binding of the application keys.
    pub fn generate_client_finished(&mut self) -> TlsResult<Bytes> {
        if self.state != ClientState::ReceivedServerFinished {
            return Err(TlsError::InvalidHandshake(format!(
                "cannot generate client Finished in state {:?}",
                self.state
            )));
        }
        let keys = self.core.client_hs_keys()?;
        let mut encryptor = RecordEncryptor::new(keys, self.core.algorithm())?;

        let verify_data = self
            .core
            .finished_verify_data(self.core.client_hs_secret()?);

        let finished = Finished::new(verify_data);
        let finished_bytes = finished.to_bytes();

        self.core.update_transcript_privileged(&finished_bytes);

        let encrypted = encryptor.encrypt(ContentType::Handshake, &finished_bytes)?;

        self.state = ClientState::SentClientFinished;
        Ok(encrypted)
    }

    /// Derive application traffic keys from the key schedule
    /// (`SentClientFinished` → `Connected`).
    ///
    /// The client Finished must already be sent: deriving in
    /// `ReceivedServerFinished` is refused, because the one-shot core
    /// derivation would make `Connected` unreachable afterwards. The
    /// transcript binding is captured by [`Self::received_server_finished`].
    /// `Connected` is terminal, so derivation cannot run twice.
    pub fn derive_application_keys(&mut self) -> TlsResult<()> {
        if self.state != ClientState::SentClientFinished {
            return Err(TlsError::InvalidHandshake(format!(
                "cannot derive application keys in state {:?}; \
                 the client Finished must be sent first",
                self.state
            )));
        }
        self.core.derive_application_keys()?;
        self.state = ClientState::Connected;
        Ok(())
    }

    /// Get client application traffic keys.
    pub fn client_app_keys(&self) -> Option<&TrafficKeys> {
        self.core.client_app_keys()
    }

    /// Get server application traffic keys.
    pub fn server_app_keys(&self) -> Option<&TrafficKeys> {
        self.core.server_app_keys()
    }

    /// Take ownership of client application traffic keys.
    pub fn take_client_app_keys(&mut self) -> Option<TrafficKeys> {
        self.core.take_client_app_keys()
    }

    /// Take ownership of server application traffic keys.
    pub fn take_server_app_keys(&mut self) -> Option<TrafficKeys> {
        self.core.take_server_app_keys()
    }

    /// Check if handshake is complete.
    ///
    /// Read seam over the machine: true exactly in [`ClientState::Connected`],
    /// i.e. after a fully authenticated handshake. The application keys may
    /// already have been handed off via [`Self::take_client_app_keys`] /
    /// [`Self::take_server_app_keys`].
    pub fn is_connected(&self) -> bool {
        self.state == ClientState::Connected
    }

    /// Get client handshake encryptor.
    pub fn client_encryptor(&self) -> TlsResult<RecordEncryptor> {
        RecordEncryptor::new(self.core.client_hs_keys()?, self.core.algorithm())
    }

    /// Get server handshake decryptor.
    pub fn server_decryptor(&self) -> TlsResult<RecordDecryptor> {
        RecordDecryptor::new(self.core.server_hs_keys()?, self.core.algorithm())
    }
}

impl Default for Tls13ClientHandshake {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_record::{RecordDecryptor, RecordEncryptor};
    use crate::record::RECORD_HEADER_SIZE;
    use crate::tls13_server::Tls13ServerHandshake;

    /// Split a concatenation of TLS records into single records.
    fn split_records(flight: &[u8]) -> Vec<&[u8]> {
        let mut records = Vec::new();
        let mut offset = 0usize;
        while offset < flight.len() {
            let length = ((flight[offset + 3] as usize) << 8) | (flight[offset + 4] as usize);
            let end = offset + RECORD_HEADER_SIZE + length;
            records.push(&flight[offset..end]);
            offset = end;
        }
        records
    }

    /// Drive a complete two-party TLS 1.3 handshake through the public API,
    /// in exactly the order the `tls_client` and REALITY drivers use:
    /// ClientHello → ServerHello → handshake keys → encrypted server flight
    /// (EncryptedExtensions, Finished) → client Finished, with both Finished
    /// messages verified by the receiving side.
    ///
    /// Returns both sides with application keys *not yet derived*; tests that
    /// need them derive them explicitly so key derivation stays observable.
    fn handshake_pair_at_server_finished(
        algorithm: AeadAlgorithm,
    ) -> (Tls13ClientHandshake, Tls13ServerHandshake) {
        // Stand-in handshake messages; only the transcript bytes matter here.
        let client_hello = [0x01, 0x00, 0x00, 0x00];
        let server_hello = [0x02, 0x00, 0x00, 0x00];
        let shared = [0x42u8; 32];

        let mut server = Tls13ServerHandshake::new();
        server
            .update_transcript(&client_hello)
            .expect("update transcript");
        server
            .update_transcript(&server_hello)
            .expect("update transcript");
        server
            .derive_handshake_keys(&shared, algorithm)
            .expect("server handshake keys");
        // Certificate-less flight: EncryptedExtensions + Finished.
        let flight = server
            .generate_encrypted_handshake(None)
            .expect("server flight");

        let mut client = Tls13ClientHandshake::new();
        client
            .update_transcript(&client_hello)
            .expect("update transcript");
        client.sent_client_hello().expect("ClientHello transition");
        client
            .update_transcript(&server_hello)
            .expect("update transcript");
        client
            .derive_handshake_keys(&shared, algorithm)
            .expect("client handshake keys");

        let mut decryptor = client.server_decryptor().expect("client decryptor");
        for record in split_records(&flight) {
            let header: [u8; RECORD_HEADER_SIZE] = record[..RECORD_HEADER_SIZE].try_into().unwrap();
            let (inner, plaintext) = decryptor
                .decrypt(&record[RECORD_HEADER_SIZE..], &header)
                .expect("flight record decrypts");
            assert_eq!(inner, ContentType::Handshake);
            // Verify the server Finished *before* it enters the transcript
            // (RFC 8446 §4.4.4 binding), as both drivers do.
            if plaintext[0] == 20 {
                let finished = Finished::parse(&mut &plaintext[..]).expect("server Finished");
                client
                    .verify_server_finished(&finished.verify_data)
                    .expect("server Finished verifies on client");
            }
            client
                .update_transcript(&plaintext)
                .expect("update transcript");
        }
        client
            .received_server_finished()
            .expect("server flight completion");
        (client, server)
    }

    fn handshake_pair(algorithm: AeadAlgorithm) -> (Tls13ClientHandshake, Tls13ServerHandshake) {
        let (mut client, mut server) = handshake_pair_at_server_finished(algorithm);
        let client_finished = client
            .generate_client_finished()
            .expect("client Finished record");

        let mut server_decryptor = server.client_decryptor().expect("server decryptor");
        let header: [u8; RECORD_HEADER_SIZE] =
            client_finished[..RECORD_HEADER_SIZE].try_into().unwrap();
        let (inner, plaintext) = server_decryptor
            .decrypt(&client_finished[RECORD_HEADER_SIZE..], &header)
            .expect("client Finished record decrypts");
        assert_eq!(inner, ContentType::Handshake);
        let finished = Finished::parse(&mut &plaintext[..]).expect("client Finished");
        server
            .verify_client_finished(&finished.verify_data)
            .expect("client Finished verifies on server");

        (client, server)
    }

    /// K1: a correct-order handshake binds matching application traffic keys
    /// on both sides, and records encrypted under the client's keys decrypt
    /// under the server's.
    #[test]
    fn contract_full_handshake_yields_matching_application_keys() {
        let (mut client, mut server) = handshake_pair(AeadAlgorithm::Aes128Gcm);
        client
            .derive_application_keys()
            .expect("client application keys");
        server
            .derive_application_keys()
            .expect("server application keys");

        let c2s_client = client.client_app_keys().expect("client->server keys");
        let c2s_server = server.client_app_keys().expect("client->server keys");
        assert_eq!(c2s_client.key, c2s_server.key);
        assert_eq!(c2s_client.iv, c2s_server.iv);

        let s2c_client = client.server_app_keys().expect("server->client keys");
        let s2c_server = server.server_app_keys().expect("server->client keys");
        assert_eq!(s2c_client.key, s2c_server.key);
        assert_ne!(c2s_client.key, s2c_client.key, "directions must differ");

        let mut writer =
            RecordEncryptor::new(client.client_app_keys().unwrap(), client.algorithm())
                .expect("client record encryptor");
        let mut reader =
            RecordDecryptor::new(server.client_app_keys().unwrap(), server.algorithm())
                .expect("server record decryptor");
        let record = writer
            .encrypt(ContentType::ApplicationData, b"contract payload")
            .expect("encrypt application record");
        let header: [u8; RECORD_HEADER_SIZE] = record[..RECORD_HEADER_SIZE].try_into().unwrap();
        let (inner, plaintext) = reader
            .decrypt(&record[RECORD_HEADER_SIZE..], &header)
            .expect("decrypt application record");
        assert_eq!(inner, ContentType::ApplicationData);
        assert_eq!(&plaintext[..], b"contract payload");
    }

    /// K3 (tamper leg): a fabricated server Finished verify_data is rejected
    /// by the client; the acceptance leg is asserted inside `handshake_pair`.
    #[test]
    fn contract_tampered_server_finished_is_rejected() {
        let mut client = Tls13ClientHandshake::new();
        client
            .update_transcript(b"client hello")
            .expect("update transcript");
        client.sent_client_hello().expect("ClientHello transition");
        client
            .update_transcript(b"server hello")
            .expect("update transcript");
        client
            .derive_handshake_keys(&[0x42u8; 32], AeadAlgorithm::Aes128Gcm)
            .unwrap();
        client
            .verify_server_finished(&[0xabu8; 32])
            .expect_err("fabricated verify_data must be rejected");
    }

    /// N1: recording the server Finished before handshake keys exist errors
    /// at the transition (the old machine advanced silently and failed later
    /// as "handshake keys not derived").
    #[test]
    fn negative_received_server_finished_without_handshake_keys_is_rejected() {
        let mut client = Tls13ClientHandshake::new();
        client
            .update_transcript(b"client hello")
            .expect("update transcript");
        assert!(client.received_server_finished().is_err());
        assert_eq!(client.state(), ClientState::Start);
    }

    /// N2: completing the server flight without a verified server Finished is
    /// rejected — the old machine permitted an unauthenticated path to
    /// `Connected`.
    #[test]
    fn negative_received_server_finished_without_verification_is_rejected() {
        let mut client = Tls13ClientHandshake::new();
        client
            .update_transcript(b"client hello")
            .expect("update transcript");
        client.sent_client_hello().unwrap();
        client
            .update_transcript(b"server hello")
            .expect("update transcript");
        client
            .derive_handshake_keys(&[0x42u8; 32], AeadAlgorithm::Aes128Gcm)
            .unwrap();
        assert!(client.received_server_finished().is_err());
        assert_eq!(
            client.state(),
            ClientState::ReceivedServerHelloPendingVerify
        );
    }

    /// N3: the client Finished is one-shot — a second generation errors
    /// instead of appending Finished to the transcript a second time.
    #[test]
    fn negative_client_finished_cannot_be_generated_twice() {
        let (mut client, _server) = handshake_pair(AeadAlgorithm::Aes128Gcm);
        let transcript_before = {
            // The transcript is private; observe corruption through the
            // transcript hash the app keys would bind to instead.
            client.current_transcript_hash()
        };
        assert!(client.generate_client_finished().is_err());
        assert_eq!(client.current_transcript_hash(), transcript_before);
    }

    /// N4: application keys require the client Finished to have been sent.
    #[test]
    fn negative_application_keys_require_client_finished() {
        let mut client = Tls13ClientHandshake::new();
        client
            .update_transcript(b"client hello")
            .expect("update transcript");
        client.sent_client_hello().unwrap();
        client
            .update_transcript(b"server hello")
            .expect("update transcript");
        client
            .derive_handshake_keys(&[0x42u8; 32], AeadAlgorithm::Aes128Gcm)
            .unwrap();
        assert!(client.derive_application_keys().is_err());
        assert_eq!(
            client.state(),
            ClientState::ReceivedServerHelloPendingVerify
        );
    }

    /// N5: ClientHello transition is one-shot.
    #[test]
    fn negative_client_hello_cannot_be_sent_twice() {
        let mut client = Tls13ClientHandshake::new();
        client.sent_client_hello().unwrap();
        assert!(client.sent_client_hello().is_err());
    }

    /// N6: `Connected` is terminal — application keys cannot be derived twice.
    #[test]
    fn negative_application_keys_cannot_be_derived_twice() {
        let (mut client, _server) = handshake_pair(AeadAlgorithm::Aes128Gcm);
        client.derive_application_keys().unwrap();
        assert!(client.derive_application_keys().is_err());
    }

    /// N7: handshake keys cannot be (re)derived once the server flight was
    /// processed.
    #[test]
    fn negative_handshake_keys_cannot_be_derived_after_server_flight() {
        let (mut client, _server) = handshake_pair(AeadAlgorithm::Aes128Gcm);
        assert!(
            client
                .derive_handshake_keys(&[0x42u8; 32], AeadAlgorithm::Aes128Gcm)
                .is_err()
        );
    }

    #[test]
    fn contract_take_app_keys_drains_the_core() {
        let (mut client, mut server) = handshake_pair(AeadAlgorithm::Aes128Gcm);
        client.derive_application_keys().unwrap();
        server.derive_application_keys().unwrap();

        assert!(client.take_client_app_keys().is_some());
        assert!(client.client_app_keys().is_none());
        assert!(client.take_client_app_keys().is_none());
        assert!(server.take_server_app_keys().is_some());
        assert!(server.server_app_keys().is_none());
        assert!(server.take_server_app_keys().is_none());
    }

    /// K5: `state()`/`is_connected()` are the read seam over the machine:
    /// not connected before completion, connected exactly after it.
    #[test]
    fn contract_connected_read_seam_reflects_completion() {
        let (mut client, mut server) = handshake_pair(AeadAlgorithm::Aes128Gcm);
        assert_eq!(client.state(), ClientState::SentClientFinished);
        assert!(!client.is_connected());
        assert_eq!(
            server.state(),
            crate::tls13_server::ServerState::VerifiedClientFinished
        );
        assert!(!server.is_connected());

        client.derive_application_keys().unwrap();
        server.derive_application_keys().unwrap();
        assert_eq!(client.state(), ClientState::Connected);
        assert!(client.is_connected());
        assert_eq!(server.state(), crate::tls13_server::ServerState::Connected);
        assert!(server.is_connected());
    }

    #[test]
    fn contract_verify_server_finished_repeat_is_idempotent() {
        let mut client = Tls13ClientHandshake::new();
        client
            .update_transcript(b"client hello")
            .expect("update transcript");
        client.sent_client_hello().expect("ClientHello transition");
        client
            .update_transcript(b"server hello")
            .expect("update transcript");
        client
            .derive_handshake_keys(&[0x42u8; 32], AeadAlgorithm::Aes128Gcm)
            .expect("client handshake keys");
        assert_eq!(
            client.state(),
            ClientState::ReceivedServerHelloPendingVerify
        );
        let secret = client
            .core
            .server_hs_secret()
            .expect("server handshake secret derived")
            .to_vec();
        let verify_data = client.core.finished_verify_data(&secret);
        client
            .verify_server_finished(&verify_data)
            .expect("verify first");
        assert_eq!(client.state(), ClientState::ReceivedServerHelloVerified);
        client
            .verify_server_finished(&verify_data)
            .expect("verify repeat is idempotent");
        assert_eq!(client.state(), ClientState::ReceivedServerHelloVerified);
        assert!(client.verify_server_finished(&[0xabu8; 32]).is_err());
        assert_eq!(client.state(), ClientState::ReceivedServerHelloVerified);
    }

    #[test]
    fn negative_application_keys_before_client_finished_are_rejected() {
        let (mut client, _server) = handshake_pair_at_server_finished(AeadAlgorithm::Aes128Gcm);
        assert_eq!(client.state(), ClientState::ReceivedServerFinished);
        let hash_before = client.current_transcript_hash();
        assert!(client.derive_application_keys().is_err());
        assert_eq!(client.state(), ClientState::ReceivedServerFinished);
        assert_eq!(client.current_transcript_hash(), hash_before);
        assert!(client.client_app_keys().is_none());
        assert!(client.server_app_keys().is_none());
        client
            .generate_client_finished()
            .expect("client Finished still generatable");
        client
            .derive_application_keys()
            .expect("derivation succeeds after client Finished");
        assert_eq!(client.state(), ClientState::Connected);
    }
}
