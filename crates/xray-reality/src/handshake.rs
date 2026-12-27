//! REALITY client handshake module.
//!
//! This module provides the complete TLS handshake flow for REALITY clients:
//! - Building ClientHello with browser fingerprint simulation
//! - Sending and receiving TLS handshake messages
//! - Certificate verification (temporary vs real)
//! - Result handling based on certificate type

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

use xray_crypto::aead::AeadAlgorithm;
use xray_tls::CipherSuite;
use xray_tls::ServerFlightPhase;
use xray_tls::builder::ClientHelloBuilder;
use xray_tls::extensions::NamedGroup;
use xray_tls::fingerprint::{
    BrowserFingerprint, ChromeFingerprint, Fingerprint, FirefoxFingerprint, SafariFingerprint,
};
use xray_tls::handshake::{HandshakeType, SESSION_ID_OFFSET, ServerHello};
use xray_tls::record::{ContentType, RECORD_HEADER_SIZE};
use xray_tls::tls13_client::Tls13ClientHandshake;
use xray_tls::tls13_handshake::{Certificate13, CertificateVerify, EncryptedExtensions, Finished};
use xray_tls::tls13_key_schedule::TrafficKeys;

use xray_crypto::ecdh::X25519PublicKey;
use xray_crypto::hmac::HmacSha512;
use xray_crypto::mldsa::{Mldsa65PublicKey, Mldsa65Signature};
use xray_crypto::sign::{Ed25519PublicKey, Ed25519Signature};

use crate::auth::{AuthKey, ENCRYPTED_SESSION_ID_SIZE};
use crate::cert::parse_temp_certificate;
use crate::client::{ClientHandshake, RealityClient};
use crate::config::RealityClientConfig;
use crate::error::{RealityError, RealityResult};

use xray_tls::record::read_record;

/// Default handshake timeout in seconds.
pub const DEFAULT_HANDSHAKE_TIMEOUT_SECS: u64 = 30;

/// Outcome of server certificate verification.
enum CertVerification {
    /// REALITY temporary certificate verified.
    Verified,
    /// The certificate is not REALITY-authenticated; peer is a real TLS server.
    RealCertificate,
}

/// Result of a REALITY handshake.
#[derive(Debug)]
pub enum HandshakeResult {
    /// Handshake successful with temporary certificate.
    /// Contains the established TLS stream ready for proxy data.
    Success {
        /// The TCP stream after successful handshake.
        stream: TcpStream,
        /// The authentication key for the session.
        auth_key: AuthKey,
        /// Client application traffic keys (write direction).
        client_app_keys: TrafficKeys,
        /// Server application traffic keys (read direction).
        server_app_keys: TrafficKeys,
        /// Named group of the negotiated key_share extension
        /// (0x001d X25519, 0x11ec X25519MLKEM768).
        key_share_group: u16,
        /// AEAD the server selected in its ServerHello (RFC 8446 §4.1.3);
        /// fixes the record-layer algorithm for this connection.
        algorithm: AeadAlgorithm,
    },
    /// The peer answered with a real certificate: it is a plain TLS server
    /// (the REALITY server forwarded an unauthenticated ClientHello to its
    /// fallback target). The caller must abort the connection; the target is
    /// not spider-crawled first (behavior difference,
    /// docs/06-compatibility.md §2.1).
    RealCertificate,
    /// Handshake failed - connection should be closed.
    Failed {
        /// Reason for failure.
        reason: String,
    },
}

/// Outcome of the encrypted server flight (handshake phase 4).
enum ServerFlight {
    /// All four flight messages processed and verified.
    Completed,
    /// The peer presented a real certificate: it is a plain TLS server
    /// (fallback target) and the connection must be closed.
    RealCertificate,
}

/// The ClientHello flight (handshake phase 1 output): what was sent and
/// what the server's CertificateVerify binds to.
struct ClientHelloFlight {
    /// Session authentication key derived alongside the hello.
    auth_key: AuthKey,
    /// ClientHello handshake message without the record header; the
    /// transcript input the server's CertificateVerify signs over.
    handshake_message: Vec<u8>,
    /// Cipher suites the hello offered, in order; the server must pick one of
    /// these (RFC 8446 §4.1.3).
    cipher_suites: Vec<CipherSuite>,
}

/// Facts fixed by the ServerHello record (handshake phase 2 output) and
/// needed by the later phases.
struct ServerHelloInfo {
    /// AEAD the server selected (RFC 8446 §4.1.3).
    algorithm: AeadAlgorithm,
    /// The server's key_share extension entry (ephemeral public key).
    key_share: xray_tls::extensions::KeyShareEntry,
    /// Negotiated named group (0x001d X25519, 0x11ec X25519MLKEM768).
    key_share_group: u16,
    /// ServerHello handshake message without the record header; part of
    /// the transcript the server's CertificateVerify signs over.
    transcript_bytes: Vec<u8>,
}

/// REALITY client connector for establishing connections.
pub struct RealityConnector {
    /// Client configuration.
    config: RealityClientConfig,
    /// Underlying REALITY client.
    client: RealityClient,
    /// Handshake timeout.
    timeout: Duration,
    /// ML-DSA-65 verification key when `mldsa65Verify` is configured.
    mldsa65_verify_key: Option<Mldsa65PublicKey>,
    /// Fingerprint template, built once and shared across handshakes: each
    /// handshake starts its ClientHello from an `Arc` clone instead of
    /// re-cloning the full extension/group/suite lists.
    fingerprint: Arc<Fingerprint>,
}

impl RealityConnector {
    /// Create a new REALITY connector.
    pub fn new(config: RealityClientConfig) -> RealityResult<Self> {
        let client = RealityClient::new(config.clone())?;
        let mldsa65_verify_key = match config.decoded_mldsa65_verify() {
            Some(Ok(key)) => Some(key),
            Some(Err(e)) => return Err(RealityError::Config(e)),
            None => None,
        };
        let fingerprint = Arc::new(Self::fingerprint_from_config(&config.fingerprint));
        Ok(Self {
            config,
            client,
            timeout: Duration::from_secs(DEFAULT_HANDSHAKE_TIMEOUT_SECS),
            mldsa65_verify_key,
            fingerprint,
        })
    }

    /// Set the handshake timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Connect to the REALITY server and perform handshake.
    pub async fn connect(&self, addr: SocketAddr) -> RealityResult<HandshakeResult> {
        self.connect_to(addr).await
    }

    /// Resolve, dial and complete the handshake within one timeout budget.
    pub async fn connect_to(
        &self,
        addr: impl tokio::net::ToSocketAddrs,
    ) -> RealityResult<HandshakeResult> {
        timeout(self.timeout, async {
            let stream = TcpStream::connect(addr).await?;
            self.handshake_inner(stream).await
        })
        .await
        .map_err(|_| {
            RealityError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "handshake timeout",
            ))
        })?
    }

    /// Perform REALITY handshake on an existing stream.
    ///
    /// Runs a real TLS 1.3 handshake: the server is authenticated by the
    /// HMAC tail of its temporary certificate (verified with the AuthKey),
    /// the CertificateVerify Ed25519 signature, and the TLS 1.3 Finished
    /// verify_data. Traffic keys come from the standard key schedule fed
    /// with the ephemeral ECDH shared secret.
    ///
    /// The flow is a fixed flight sequence; each phase is a named method so
    /// its byte-level steps can be read and tested in isolation. The phases
    /// run in order: `send_client_hello`, `read_server_hello`,
    /// `derive_handshake_keys`, `read_server_flight`, `finish_handshake`.
    pub async fn handshake(&self, stream: TcpStream) -> RealityResult<HandshakeResult> {
        timeout(self.timeout, self.handshake_inner(stream))
            .await
            .map_err(|_| {
                RealityError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "handshake timeout",
                ))
            })?
    }

    async fn handshake_inner(&self, mut stream: TcpStream) -> RealityResult<HandshakeResult> {
        // REALITY handshakes are small-request/response flights; disable
        // Nagle so each flight goes out immediately.
        stream.set_nodelay(true).map_err(RealityError::Io)?;

        let handshake = self.client.start_handshake()?;

        let mut tls_handshake = Tls13ClientHandshake::new();

        // Phase 1: build and send ClientHello (also derives the AuthKey)
        let client_hello = self
            .send_client_hello(&handshake, &mut tls_handshake, &mut stream)
            .await?;

        // Phase 2: ServerHello fixes the cipher suite and key share
        let server_hello = self
            .read_server_hello(&client_hello, &mut tls_handshake, &mut stream)
            .await?;

        // Phase 3: TLS 1.3 handshake keys from the negotiated group
        self.derive_handshake_keys(&handshake, &server_hello, &mut tls_handshake)?;

        // Phase 4: encrypted server flight (EE, Certificate, CV, Finished)
        let flight = self
            .read_server_flight(
                &client_hello,
                &server_hello,
                &mut tls_handshake,
                &mut stream,
            )
            .await?;
        if matches!(flight, ServerFlight::RealCertificate) {
            // Dropping `stream` at function exit closes the connection.
            return Ok(HandshakeResult::RealCertificate);
        }

        // Phase 5: client Finished and application traffic keys
        let (client_app_keys, server_app_keys) = self
            .finish_handshake(&mut tls_handshake, &mut stream)
            .await?;

        Ok(HandshakeResult::Success {
            stream,
            auth_key: client_hello.auth_key,
            client_app_keys,
            server_app_keys,
            key_share_group: server_hello.key_share_group,
            algorithm: tls_handshake.algorithm(),
        })
    }

    /// Phase 1 — build the ClientHello and send it.
    ///
    /// Returns the derived AuthKey and the handshake message bytes (the
    /// transcript/AAD input for the later verification phases).
    async fn send_client_hello(
        &self,
        handshake: &ClientHandshake,
        tls_handshake: &mut Tls13ClientHandshake,
        stream: &mut TcpStream,
    ) -> RealityResult<ClientHelloFlight> {
        let (client_hello, auth_key, cipher_suites) = self.build_client_hello(handshake)?;

        // Transcript: ClientHello handshake message (without TLS record header)
        tls_handshake.update_transcript(&client_hello[RECORD_HEADER_SIZE..])?;

        stream.write_all(&client_hello).await?;

        tls_handshake
            .sent_client_hello()
            .map_err(|e| RealityError::HandshakeFailed(format!("state error: {e}")))?;

        // Suites come straight from the builder (wire order, GREASE
        // included): the RFC 8446 §4.1.3 selection check in phase 2 no
        // longer re-parses the hello it just built.
        let handshake_message = client_hello[RECORD_HEADER_SIZE..].to_vec();

        Ok(ClientHelloFlight {
            auth_key,
            handshake_message,
            cipher_suites,
        })
    }

    /// Reject a ServerHello cipher suite this connection cannot complete
    /// (RFC 8446 §4.1.3).
    ///
    /// The server must select a suite the client offered. All TLS 1.3 suites
    /// are implemented (SHA-384 included), and the suite must stay in the
    /// offered set: a REALITY server copies the suite from the target site's
    /// ServerHello, so the frontend's choice is what completes here.
    fn validate_server_suite(suite: CipherSuite, offered: &[CipherSuite]) -> RealityResult<()> {
        if !offered.contains(&suite) {
            return Err(RealityError::HandshakeFailed(format!(
                "server selected cipher suite 0x{:04x} that the client did not offer",
                suite.0
            )));
        }
        Ok(())
    }

    /// Phase 2 — read and parse the ServerHello record.
    ///
    /// Rejects an Alert or any other unexpected outer record type, extracts
    /// the negotiated AEAD and the server key share, and updates the
    /// transcript.
    async fn read_server_hello(
        &self,
        client_hello: &ClientHelloFlight,
        tls_handshake: &mut Tls13ClientHandshake,
        stream: &mut TcpStream,
    ) -> RealityResult<ServerHelloInfo> {
        // Read ServerHello (blocking: a REALITY server answers a validated
        // ClientHello immediately; a fallback target speaking real TLS 1.3
        // does so as well).
        let sh_record = read_record(stream).await?;
        if sh_record.first() == Some(&ContentType::Alert.to_byte()) {
            return Err(RealityError::HandshakeFailed(
                "received TLS Alert instead of ServerHello".into(),
            ));
        }
        if sh_record.first() != Some(&ContentType::Handshake.to_byte()) {
            return Err(RealityError::HandshakeFailed(format!(
                "expected ServerHello record, got content type 0x{:02x}",
                sh_record.first().copied().unwrap_or(0)
            )));
        }

        let sh_msg = &sh_record[RECORD_HEADER_SIZE..];
        let mut sh_cursor = sh_msg;
        let server_hello = ServerHello::parse(&mut sh_cursor)
            .map_err(|e| RealityError::HandshakeFailed(format!("invalid ServerHello: {e}")))?;

        // The server's cipher suite pick (RFC 8446 §4.1.3) fixes the record
        // AEAD and traffic-key length for the whole connection. A server
        // without AES hardware legitimately selects ChaCha20, so the suite must
        // be honored, not assumed.
        let suite = server_hello.cipher_suite;
        Self::validate_server_suite(suite, &client_hello.cipher_suites)?;
        let algorithm = suite.algorithm().ok_or_else(|| {
            RealityError::HandshakeFailed(format!(
                "server selected unsupported cipher suite 0x{:04x}",
                suite.0
            ))
        })?;

        // The server's per-connection ephemeral key drives the TLS 1.3 key
        // schedule (docs/01a-protocol-details.md §3.1).
        let key_share = server_hello
            .extensions
            .iter()
            .find(|e| e.extension_type == 0x0033)
            .ok_or_else(|| RealityError::HandshakeFailed("ServerHello missing key_share".into()))?;
        let mut ks_cursor = key_share.data.clone();
        let entry = xray_tls::extensions::KeyShareEntry::parse(&mut ks_cursor)
            .map_err(|e| RealityError::HandshakeFailed(format!("invalid key_share: {e}")))?;

        // Transcript: ServerHello handshake message
        tls_handshake.update_transcript(sh_msg)?;

        Ok(ServerHelloInfo {
            algorithm,
            key_share_group: entry.group.0,
            key_share: entry,
            transcript_bytes: sh_msg.to_vec(),
        })
    }

    /// Phase 3 — TLS 1.3 handshake keys from the negotiated group's shared
    /// secret (independent of AuthKey). X25519MLKEM768 (0x11ec) combines the
    /// ML-KEM shared secret with X25519 into a 64-byte IKM
    /// (draft-ietf-tls-ecdhe-mlkem §3.1.3); plain X25519 (0x001d) yields
    /// 32 bytes.
    fn derive_handshake_keys(
        &self,
        handshake: &ClientHandshake,
        server_hello: &ServerHelloInfo,
        tls_handshake: &mut Tls13ClientHandshake,
    ) -> RealityResult<()> {
        let entry = &server_hello.key_share;
        match entry.group {
            NamedGroup::X25519_MLKEM768 => {
                let tls_shared = handshake.hybrid_handshake_secret(&entry.public_key)?;
                tls_handshake
                    .derive_handshake_keys(&tls_shared[..], server_hello.algorithm)
                    .map_err(|e| {
                        RealityError::HandshakeFailed(format!("key derivation failed: {e}"))
                    })?;
            }
            NamedGroup::X25519 => {
                let server_ephemeral_bytes = entry.x25519_public_key().ok_or_else(|| {
                    RealityError::HandshakeFailed("key_share is not X25519".into())
                })?;
                let server_ephemeral = X25519PublicKey::from_bytes(server_ephemeral_bytes);
                let tls_shared = handshake.tls_key_agreement(&server_ephemeral)?;
                tls_handshake
                    .derive_handshake_keys(tls_shared.as_bytes(), server_hello.algorithm)
                    .map_err(|e| {
                        RealityError::HandshakeFailed(format!("key derivation failed: {e}"))
                    })?;
            }
            other => {
                return Err(RealityError::HandshakeFailed(format!(
                    "server selected unsupported key share group 0x{:04x}",
                    other.0
                )));
            }
        }
        Ok(())
    }

    /// Phase 4 — read and process the encrypted server flight:
    /// EncryptedExtensions, Certificate, CertificateVerify, Finished.
    async fn read_server_flight(
        &self,
        client_hello: &ClientHelloFlight,
        server_hello: &ServerHelloInfo,
        tls_handshake: &mut Tls13ClientHandshake,
        stream: &mut TcpStream,
    ) -> RealityResult<ServerFlight> {
        let mut decryptor = tls_handshake
            .server_decryptor()
            .map_err(|e| RealityError::HandshakeFailed(format!("decryptor error: {e}")))?;

        const MAX_CONSECUTIVE_CCS: usize = 32;
        let mut consecutive_ccs = 0;
        let mut phase: Option<ServerFlightPhase<Vec<u8>>> =
            Some(ServerFlightPhase::EncryptedExtensions);

        while phase.is_some() {
            let record = read_record(stream).await?;
            match record.first().copied().unwrap_or(0) {
                0x14 => {
                    if record[RECORD_HEADER_SIZE..] != [1] {
                        return Err(RealityError::HandshakeFailed(
                            "invalid ChangeCipherSpec payload".into(),
                        ));
                    }
                    consecutive_ccs += 1;
                    if consecutive_ccs > MAX_CONSECUTIVE_CCS {
                        return Err(RealityError::HandshakeFailed(
                            "too many ChangeCipherSpec records".into(),
                        ));
                    }
                    continue;
                }
                0x15 => {
                    return Err(RealityError::HandshakeFailed(
                        "received TLS Alert during handshake".into(),
                    ));
                }
                0x17 => {}
                t => {
                    return Err(RealityError::HandshakeFailed(format!(
                        "unexpected record type 0x{t:02x} in server flight"
                    )));
                }
            }

            let header: [u8; RECORD_HEADER_SIZE] = record[..RECORD_HEADER_SIZE]
                .try_into()
                .expect("record length checked by read_record");
            let (inner_type, plaintext) = decryptor
                .decrypt(&record[RECORD_HEADER_SIZE..], &header)
                .map_err(|e| {
                    RealityError::HandshakeFailed(format!(
                        "failed to decrypt server handshake flight: {e}"
                    ))
                })?;

            if inner_type != ContentType::Handshake {
                return Err(RealityError::HandshakeFailed(format!(
                    "unexpected inner content type {inner_type:?} in server flight"
                )));
            }

            if plaintext.is_empty() {
                return Err(RealityError::HandshakeFailed(
                    "empty server handshake record".into(),
                ));
            }
            consecutive_ccs = 0;

            // A record may carry several handshake messages.
            let mut offset = 0usize;
            while offset < plaintext.len() {
                let msg_start = offset;
                let mut cursor = &plaintext[offset..];
                let Ok(msg_type) = HandshakeType::from_byte(plaintext[offset]) else {
                    return Err(RealityError::HandshakeFailed(format!(
                        "unexpected handshake message type 0x{:02x} in server flight",
                        plaintext[offset]
                    )));
                };
                // The expected message type and the phase it is allowed to
                // appear in are matched together, so a reordered or duplicated
                // message is rejected instead of silently accepted. Each phase
                // is consumed before its successor is installed, so a parse
                // failure cannot advance the flight.
                let Some(previous) = phase else {
                    return Err(RealityError::HandshakeFailed(
                        "the server sent handshake data after Finished".to_string(),
                    ));
                };
                if previous.expected_message() != msg_type {
                    return Err(RealityError::HandshakeFailed(format!(
                        "unexpected or out-of-order handshake message 0x{:02x} in server flight",
                        msg_type.to_byte()
                    )));
                }
                phase = match previous {
                    ServerFlightPhase::EncryptedExtensions => {
                        EncryptedExtensions::parse(&mut cursor).map_err(|e| {
                            RealityError::HandshakeFailed(format!(
                                "invalid EncryptedExtensions: {e}"
                            ))
                        })?;
                        Some(ServerFlightPhase::Certificate)
                    }
                    ServerFlightPhase::Certificate => {
                        let cert_msg = Certificate13::parse(&mut cursor).map_err(|e| {
                            RealityError::HandshakeFailed(format!("invalid Certificate: {e}"))
                        })?;
                        let certificate = cert_msg
                            .entries
                            .first()
                            .map(|entry| entry.cert_data.clone())
                            .ok_or_else(|| {
                                RealityError::HandshakeFailed(
                                    "the server sent an empty Certificate".into(),
                                )
                            })?;
                        Some(ServerFlightPhase::CertificateVerify(certificate))
                    }
                    ServerFlightPhase::CertificateVerify(certificate) => {
                        let cv = CertificateVerify::parse(&mut cursor).map_err(|e| {
                            RealityError::HandshakeFailed(format!("invalid CertificateVerify: {e}"))
                        })?;
                        match self.verify_certificate_and_cv(
                            &client_hello.auth_key,
                            tls_handshake,
                            &certificate,
                            &client_hello.handshake_message,
                            &server_hello.transcript_bytes,
                            &cv,
                        )? {
                            CertVerification::Verified => Some(ServerFlightPhase::Finished),
                            CertVerification::RealCertificate => {
                                // The peer presented a real certificate
                                // (fallback target): the caller closes the
                                // connection when it sees the outcome.
                                return Ok(ServerFlight::RealCertificate);
                            }
                        }
                    }
                    ServerFlightPhase::Finished => {
                        let fin = Finished::parse(&mut cursor).map_err(|e| {
                            RealityError::HandshakeFailed(format!("invalid Finished: {e}"))
                        })?;
                        tls_handshake
                            .verify_server_finished(&fin.verify_data)
                            .map_err(|e| {
                                RealityError::HandshakeFailed(format!(
                                    "server Finished verification failed: {e}"
                                ))
                            })?;
                        None
                    }
                };
                offset = plaintext.len() - cursor.len();
                tls_handshake.update_transcript(&plaintext[msg_start..offset])?;
            }
        }

        // Transcript through server Finished is complete.
        tls_handshake
            .received_server_finished()
            .map_err(|e| RealityError::HandshakeFailed(format!("state error: {e}")))?;

        Ok(ServerFlight::Completed)
    }

    /// Phase 5 — send the encrypted client Finished and derive the
    /// application traffic keys (RFC 8446 §7.1, transcript through server
    /// Finished).
    async fn finish_handshake(
        &self,
        tls_handshake: &mut Tls13ClientHandshake,
        stream: &mut TcpStream,
    ) -> RealityResult<(TrafficKeys, TrafficKeys)> {
        // Generate and send encrypted client Finished
        let client_finished = tls_handshake.generate_client_finished().map_err(|e| {
            RealityError::HandshakeFailed(format!("failed to generate Finished: {e}"))
        })?;

        stream.write_all(&client_finished).await?;

        // Application traffic keys (transcript ClientHello...server Finished)
        tls_handshake.derive_application_keys().map_err(|e| {
            RealityError::HandshakeFailed(format!("app key derivation failed: {e}"))
        })?;
        let client_app_keys = tls_handshake
            .take_client_app_keys()
            .ok_or_else(|| RealityError::HandshakeFailed("missing client app keys".into()))?;
        let server_app_keys = tls_handshake
            .take_server_app_keys()
            .ok_or_else(|| RealityError::HandshakeFailed("missing server app keys".into()))?;

        Ok((client_app_keys, server_app_keys))
    }

    /// Verify the server's temporary certificate (HMAC tail with the AuthKey,
    /// plus the optional ML-DSA-65 extension when `mldsa65Verify` is
    /// configured) and its CertificateVerify signature.
    ///
    /// If the certificate is structurally valid but the HMAC tail does not
    /// match, the peer is a real TLS server (fallback target) and
    /// [`CertVerification::RealCertificate`] is returned.
    ///
    /// `client_hello_raw` / `server_hello_raw` are the handshake-message bytes
    /// (record payloads) as sent/received; they feed the reused-HMAC message
    /// of the ML-DSA-65 signature (docs/01a-protocol-details.md §2.3).
    ///
    /// `certificate` is the leaf certificate of the Certificate message; the
    /// caller guarantees that it was received before the CertificateVerify,
    /// because the server flight is processed by an explicit phase machine.
    fn verify_certificate_and_cv(
        &self,
        auth_key: &AuthKey,
        tls_handshake: &Tls13ClientHandshake,
        certificate: &[u8],
        client_hello_raw: &[u8],
        server_hello_raw: &[u8],
        cv: &CertificateVerify,
    ) -> RealityResult<CertVerification> {
        // Certificate authentication: HMAC-SHA512(auth_key, ed25519_pubkey)
        // must occupy the last 64 bytes of the certificate DER.
        let parsed = match parse_temp_certificate(certificate) {
            Ok(parsed) => parsed,
            Err(_) => return Ok(CertVerification::RealCertificate),
        };
        HmacSha512::verify(
            auth_key.as_bytes(),
            &parsed.ed25519_public_key,
            &parsed.signature,
        )
        .map_err(|_| RealityError::CertificateVerificationFailed("HMAC tail mismatch".into()))?;

        // Optional post-quantum check: when mldsa65Verify is configured, a
        // validated certificate MUST carry a valid Extensions[0].Value
        // signature; without the config the extension is ignored.
        if let Some(verify_key) = &self.mldsa65_verify_key {
            let ext_signature = parsed.mldsa65_signature.ok_or_else(|| {
                RealityError::CertificateVerificationFailed(
                    "mldsa65Verify is configured but the certificate carries no ML-DSA-65 extension"
                        .into(),
                )
            })?;
            let mut mac = HmacSha512::new(auth_key.as_bytes());
            mac.update(&parsed.ed25519_public_key);
            mac.update(client_hello_raw);
            mac.update(server_hello_raw);
            let message = mac.finalize();
            verify_key
                .verify(
                    message.as_bytes(),
                    &Mldsa65Signature::from_bytes(ext_signature),
                )
                .map_err(|_| {
                    RealityError::CertificateVerificationFailed(
                        "ML-DSA-65 signature mismatch".into(),
                    )
                })?;
        }

        let pubkey_bytes = parsed.ed25519_public_key;

        if cv.algorithm != CertificateVerify::ED25519 {
            return Err(RealityError::CertificateVerificationFailed(format!(
                "unexpected CertificateVerify algorithm 0x{:04x}",
                cv.algorithm
            )));
        }

        // CertificateVerify content (RFC 8446 §4.4.3), bound to the
        // transcript ClientHello...Certificate.
        let transcript_hash = tls_handshake.current_transcript_hash();
        let content = CertificateVerify::content(&transcript_hash);

        let pubkey = Ed25519PublicKey::from_bytes(pubkey_bytes)
            .map_err(|e| RealityError::CertificateVerificationFailed(format!("{e:?}")))?;
        let signature = Ed25519Signature::try_from_slice(&cv.signature)
            .map_err(|e| RealityError::CertificateVerificationFailed(format!("{e:?}")))?;
        pubkey.verify(&content, &signature).map_err(|_| {
            RealityError::CertificateVerificationFailed(
                "CertificateVerify signature mismatch".into(),
            )
        })?;

        Ok(CertVerification::Verified)
    }

    /// Build ClientHello message with REALITY session ID.
    /// Returns (ClientHello bytes, AuthKey derived with random as salt,
    /// cipher suites offered on the wire).
    fn build_client_hello(
        &self,
        handshake: &ClientHandshake,
    ) -> RealityResult<(BytesMut, AuthKey, Vec<CipherSuite>)> {
        let mut random = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut random);

        // Build ClientHello with ZERO session_id for AAD calculation
        // Both client and server use zeros in session_id field for AAD
        let zero_session_id = [0u8; ENCRYPTED_SESSION_ID_SIZE];

        let mut builder = ClientHelloBuilder::from_arc(Arc::clone(&self.fingerprint))
            .server_name(&self.config.server_name)
            .public_key(handshake.public_key_bytes())
            .random(random)
            .session_id(zero_session_id.to_vec());
        if let Some(share) = handshake.hybrid_client_share() {
            builder = builder
                .mlkem_encaps_key(share.encaps_key)
                .hybrid_public_key(share.x25519_public);
        }

        // Keep the record unfrozen so the encrypted session id can replace
        // the zero placeholder in place: AAD is computed over the
        // placeholder form first (that is what both peers bind), then the
        // bytes are swapped in place.
        let (mut client_hello, cipher_suites) = builder.build_with_suites();

        // Use handshake message (without TLS record header) as AAD: the
        // handshake portion only.
        let aad = &client_hello[RECORD_HEADER_SIZE..];

        // Encrypt session ID using ClientHello as AAD
        // This also derives AuthKey with random[:20] as salt
        let (auth_key, encrypted_session_id) = handshake.encrypt_session_id(&random, aad)?;

        // Session ID starts at SESSION_ID_OFFSET (44, record-relative;
        // 39 within the handshake message)
        let session_id_start = SESSION_ID_OFFSET;
        let session_id_end = session_id_start + ENCRYPTED_SESSION_ID_SIZE;

        // Copy encrypted session ID (same length, no structure change)
        client_hello[session_id_start..session_id_end].copy_from_slice(&encrypted_session_id);

        Ok((client_hello, auth_key, cipher_suites))
    }

    /// Fingerprint template for the configured name.
    ///
    /// Bare browser names track the browser templates (Chrome 133 / Firefox
    /// 148 / Safari 26.3); versioned aliases keep older presets reachable.
    /// Called once per connector, not per handshake.
    fn fingerprint_from_config(name: &str) -> Fingerprint {
        match name.to_lowercase().as_str() {
            "chrome" | "chrome133" => ChromeFingerprint::chrome_133().fingerprint().clone(),
            "chrome120" => ChromeFingerprint::chrome_120().fingerprint().clone(),
            "chrome110" => ChromeFingerprint::chrome_110().fingerprint().clone(),
            "chrome100" => ChromeFingerprint::chrome_100().fingerprint().clone(),
            "firefox" | "firefox148" => FirefoxFingerprint::firefox_148().fingerprint().clone(),
            "firefox120" => FirefoxFingerprint::firefox_120().fingerprint().clone(),
            "safari" | "safari26" => SafariFingerprint::safari_26_3().fingerprint().clone(),
            _ => ChromeFingerprint::latest().fingerprint().clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn server_flight_error(records: &[u8], delay: Duration, budget: Duration) -> String {
        use xray_tls::extensions::Extension;
        use xray_tls::handshake::{Random, SessionId};
        use xray_tls::record::TlsRecord;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connector = RealityConnector::new(RealityClientConfig {
            public_key: "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4".into(),
            server_name: "example.com".into(),
            short_id: "abcd1234".into(),
            fingerprint: "chrome".into(),
            post_quantum: false,
            mldsa65_verify: None,
        })
        .unwrap()
        .with_timeout(budget);
        let start_time = tokio::time::Instant::now();
        let server = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let hello = read_record(&mut socket).await.unwrap();
            let start = RECORD_HEADER_SIZE + SESSION_ID_OFFSET;
            let reply = ServerHello::new(
                Random::from_bytes([7; 32]),
                SessionId::from_bytes(hello[start..start + 32].to_vec()).unwrap(),
                CipherSuite::TLS_AES_128_GCM_SHA256,
                vec![
                    Extension::key_share(0x001d, &[9; 32]),
                    Extension::supported_versions_server(0x0304),
                ],
            );
            let mut flight = TlsRecord::handshake(reply.to_bytes()).to_bytes().to_vec();
            flight.extend_from_slice(records);
            tokio::time::sleep(delay).await;
            socket.write_all(&flight).await.unwrap();
            assert!(
                start_time.elapsed() < budget,
                "server flight missed the deadline"
            );
            tokio::time::sleep(delay).await;
            let _ = socket.write_all(&[0x15, 3, 3, 0, 2, 2, 40]).await;
        };
        let client = connector.connect(listener.local_addr().unwrap());
        let (result, ()) = tokio::join!(client, server);
        result.expect_err("handshake must fail").to_string()
    }

    #[tokio::test]
    async fn server_records_do_not_extend_handshake_deadline() {
        let error = server_flight_error(
            &[0x14, 3, 3, 0, 1, 1],
            Duration::from_millis(300),
            Duration::from_millis(500),
        )
        .await;
        assert!(error.contains("timeout"), "{error}");
    }

    #[tokio::test]
    async fn compatibility_ccs_requires_exact_payload() {
        for payload in [vec![], vec![2], vec![1, 1]] {
            let mut record = vec![0x14, 3, 3, 0, payload.len() as u8];
            record.extend(payload);
            let error = server_flight_error(&record, Duration::ZERO, Duration::from_secs(5)).await;
            assert!(error.contains("invalid ChangeCipherSpec"), "{error}");
        }
    }

    #[tokio::test]
    async fn compatibility_ccs_is_bounded_between_handshake_records() {
        let ccs = [0x14, 3, 3, 0, 1, 1];
        let budget = Duration::from_secs(5);
        let error = server_flight_error(&ccs.repeat(32), Duration::ZERO, budget).await;
        assert!(error.contains("TLS Alert"), "{error}");
        let error = server_flight_error(&ccs.repeat(33), Duration::ZERO, budget).await;
        assert!(error.contains("too many ChangeCipherSpec"), "{error}");
    }

    #[test]
    fn server_suite_selection_is_fail_closed() {
        // Every TLS 1.3 suite is implemented, including the SHA-384 one:
        // the REALITY server copies the suite from the target site's
        // ServerHello, so any offered suite may come back.
        let offered = [
            CipherSuite::TLS_AES_256_GCM_SHA384,
            CipherSuite::TLS_AES_128_GCM_SHA256,
        ];
        RealityConnector::validate_server_suite(CipherSuite::TLS_AES_256_GCM_SHA384, &offered)
            .unwrap();

        // A suite the client did not offer must be rejected even if supported.
        let err = RealityConnector::validate_server_suite(
            CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
            &[CipherSuite::TLS_AES_128_GCM_SHA256],
        )
        .unwrap_err();
        assert!(err.to_string().contains("did not offer"), "{err}");

        RealityConnector::validate_server_suite(CipherSuite::TLS_AES_128_GCM_SHA256, &offered)
            .unwrap();
    }
}
