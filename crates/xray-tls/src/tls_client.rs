//! Standard TLS 1.3 client.
//!
//! Unlike the REALITY client — which forges a browser fingerprint and
//! authenticates the peer with an HMAC tail of a temporary certificate —
//! this client behaves like any other TLS client: it sends a plain
//! ClientHello, verifies the server's certificate chain against a trust
//! store, matches the host name against the certificate's `subjectAltName`
//! entries and verifies the `CertificateVerify` signature
//! (RFC 8446 §4.4.3).
//!
//! The handshake reuses the TLS 1.3 state machine of
//! [`crate::tls13_client`]; this module adds the certificate handling, the
//! wire I/O and the record stream the application data runs on.
//!
//! The host name matches the SANs only (no Common Name fallback), the server
//! must send the whole chain, and an `allowInsecure` equivalent does not
//! exist — a certificate that does not verify ends the handshake. See
//! `docs/01a-protocol-details.md` §11.

use std::io::{self, ErrorKind, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use xray_crypto::ecdh::{EphemeralSecret, X25519PublicKey};
use xray_crypto::verify::{DigestAlgorithm, EcdsaCurve};

use crate::CipherSuite;
use crate::ServerFlightPhase;
use crate::crypto_record::{MAX_PLAINTEXT_SIZE, RecordDecryptor, RecordEncryptor};
use crate::error::{TlsError, TlsResult};
use crate::extensions::{Extension, KeyShareEntry, NamedGroup};
use crate::handshake::{HandshakeType, ServerHello, put_u24};
use crate::record::{ContentType, MAX_RECORD_SIZE, RECORD_HEADER_SIZE, read_record};
use crate::tls13_client::Tls13ClientHandshake;
use crate::tls13_handshake::{Certificate13, CertificateVerify, EncryptedExtensions, Finished};
use crate::x509::{Certificate, SubjectPublicKey, TrustStore, verify_chain};

/// Cipher suites the client offers.
///
/// Only the SHA-256 suites are offered: the transcript hash and the HKDF
/// hash of the TLS 1.3 key schedule are SHA-256 here, so a suite with
/// SHA-384 (`TLS_AES_256_GCM_SHA384`) could not be verified.
const OFFERED_CIPHER_SUITES: [u16; 2] = [
    CipherSuite::TLS_AES_128_GCM_SHA256.0,
    CipherSuite::TLS_CHACHA20_POLY1305_SHA256.0,
];

/// The TLS 1.3 version this client speaks.
const TLS_1_3: u16 = 0x0304;

/// The signature schemes the client accepts for the `CertificateVerify`
/// message (RFC 8446 §4.2.3).
const ACCEPTED_SIGNATURE_SCHEMES: [u16; 5] = [
    0x0403, // ecdsa_secp256r1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0804, // rsa_pss_rsae_sha256
    0x0805, // rsa_pss_rsae_sha384
    0x0806, // rsa_pss_rsae_sha512
];

/// The `random` of a HelloRetryRequest (RFC 8446 §4.1.3).
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Configuration of the standard TLS client.
#[derive(Clone, Debug)]
pub struct TlsClientConfig {
    /// The name the certificate is verified against; also the SNI sent to
    /// the server.
    server_name: String,
    /// The protocols offered through ALPN, most preferred first.
    alpn_protocols: Vec<String>,
    /// The trust anchors the server's chain is verified against.
    trust_store: TrustStore,
    /// When set, the chain is verified once per candidate name instead of
    /// against [`Self::server_name`] — the first name that yields a valid
    /// chain accepts the connection (core `RandCarrier.verifyPeerCertByName`
    /// tries each `VerifyPeerCertByName` entry as the x509 `DNSName`).
    verify_by_name: Option<Vec<String>>,
}

impl TlsClientConfig {
    /// A configuration for `server_name`, verified against the built-in
    /// Mozilla root set.
    pub fn new(server_name: impl Into<String>) -> Self {
        Self {
            server_name: server_name.into(),
            alpn_protocols: Vec::new(),
            trust_store: TrustStore::new(),
            verify_by_name: None,
        }
    }

    /// Set the protocols offered through ALPN.
    pub fn with_alpn_protocols(
        mut self,
        protocols: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.alpn_protocols = protocols.into_iter().map(Into::into).collect();
        self
    }

    /// Set the trust anchors the server's chain is verified against.
    pub fn with_trust_store(mut self, trust_store: TrustStore) -> Self {
        self.trust_store = trust_store;
        self
    }

    /// Enable the by-name verification mode (see the `verify_by_name`
    /// field for the full rule).
    pub fn with_verify_by_names(
        mut self,
        names: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.verify_by_name = Some(names.into_iter().map(Into::into).collect());
        self
    }

    /// The name the certificate is verified against.
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// The protocols offered through ALPN.
    pub fn alpn_protocols(&self) -> &[String] {
        &self.alpn_protocols
    }

    /// The per-name verification candidates, if the by-name mode is on.
    pub fn verify_by_name(&self) -> Option<&[String]> {
        self.verify_by_name.as_deref()
    }
}

/// A standard TLS 1.3 client.
pub struct TlsClient<S> {
    /// The stream to speak TLS over.
    stream: S,
    /// The client configuration.
    config: TlsClientConfig,
    /// The handshake timeout, when set.
    timeout: Option<Duration>,
}

impl<S> TlsClient<S> {
    /// A client that speaks TLS over `stream`.
    pub fn new(stream: S, config: TlsClientConfig) -> Self {
        Self {
            stream,
            config,
            timeout: None,
        }
    }

    /// Limit the handshake to `timeout`.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

impl<S> TlsClient<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Run the handshake and return the encrypted stream.
    pub async fn connect(self) -> TlsResult<TlsStream<S>> {
        let timeout = self.timeout;
        match timeout {
            Some(timeout) => match tokio::time::timeout(timeout, self.handshake()).await {
                Ok(result) => result,
                Err(_) => Err(TlsError::Timeout),
            },
            None => self.handshake().await,
        }
    }

    /// The handshake itself.
    async fn handshake(mut self) -> TlsResult<TlsStream<S>> {
        let secret = EphemeralSecret::random();
        let public_key = secret
            .public_key()
            .map_err(|e| TlsError::CryptoError(e.to_string()))?;

        let mut handshake = Tls13ClientHandshake::new();

        // Phase 1 — ClientHello.
        let hello = build_client_hello(&self.config, &public_key.to_bytes());
        handshake.update_transcript(&hello[RECORD_HEADER_SIZE..])?;
        self.stream.write_all(&hello).await?;
        handshake.sent_client_hello()?;

        // Phase 2 — ServerHello: the cipher suite and the key share.
        let server_hello = self.read_server_hello(&mut handshake).await?;
        let algorithm = server_hello.cipher_suite.algorithm().ok_or_else(|| {
            TlsError::InvalidHandshake(format!(
                "server selected unsupported cipher suite 0x{:04x}",
                server_hello.cipher_suite.0
            ))
        })?;
        let key_share = server_hello
            .extensions
            .iter()
            .find(|e| e.extension_type == Extension::KEY_SHARE)
            .ok_or_else(|| TlsError::InvalidHandshake("ServerHello without key_share".into()))?;
        let mut key_share_cursor = key_share.data.clone();
        let entry = KeyShareEntry::parse(&mut key_share_cursor)
            .map_err(|e| TlsError::InvalidHandshake(format!("invalid key_share: {e}")))?;
        if entry.group != NamedGroup::X25519 {
            return Err(TlsError::InvalidHandshake(format!(
                "server selected unsupported key share group 0x{:04x}",
                entry.group.0
            )));
        }
        let peer = entry
            .x25519_public_key()
            .ok_or_else(|| TlsError::InvalidHandshake("key_share is not X25519".into()))?;
        let shared = secret
            .diffie_hellman(&X25519PublicKey::from_bytes(peer))
            .map_err(|e| TlsError::CryptoError(e.to_string()))?;

        // The handshake traffic secrets are bound to the transcript through
        // the ServerHello, so the transcript is updated before the keys are
        // derived.
        handshake.derive_handshake_keys(shared.as_bytes(), algorithm)?;

        // Phase 3 — the encrypted server flight.
        let flight = self.read_server_flight(&mut handshake).await?;

        // Phase 4 — the client Finished and the application traffic keys.
        let client_finished = handshake.generate_client_finished()?;
        self.stream.write_all(&client_finished).await?;
        handshake.derive_application_keys()?;

        let client_keys = handshake
            .take_client_app_keys()
            .ok_or_else(|| TlsError::CryptoError("missing client application keys".into()))?;
        let server_keys = handshake
            .take_server_app_keys()
            .ok_or_else(|| TlsError::CryptoError("missing server application keys".into()))?;

        TlsStream::new(
            self.stream,
            client_keys,
            server_keys,
            algorithm,
            flight.alpn,
        )
    }

    /// Read the ServerHello record and update the transcript.
    async fn read_server_hello(
        &mut self,
        handshake: &mut Tls13ClientHandshake,
    ) -> TlsResult<ServerHello> {
        let record = read_record(&mut self.stream).await?;
        let content_type = record.first().copied().unwrap_or(0);
        if content_type == ContentType::Alert.to_byte() {
            return Err(TlsError::InvalidHandshake(
                "the server sent an alert instead of a ServerHello".into(),
            ));
        }
        if content_type != ContentType::Handshake.to_byte() {
            return Err(TlsError::InvalidRecord(format!(
                "expected a handshake record, got content type 0x{content_type:02x}"
            )));
        }

        let message = &record[RECORD_HEADER_SIZE..];
        let mut cursor = message;
        let server_hello = ServerHello::parse(&mut cursor)
            .map_err(|e| TlsError::InvalidHandshake(format!("invalid ServerHello: {e}")))?;

        if !OFFERED_CIPHER_SUITES.contains(&server_hello.cipher_suite.0) {
            return Err(TlsError::InvalidHandshake(format!(
                "server selected cipher suite 0x{:04x}, which the client did not offer",
                server_hello.cipher_suite.0
            )));
        }

        if server_hello.random.as_bytes() == &HELLO_RETRY_REQUEST_RANDOM {
            return Err(TlsError::InvalidHandshake(
                "the server asked for a key exchange this client does not offer".into(),
            ));
        }

        handshake.update_transcript(message)?;
        Ok(server_hello)
    }

    /// Read and check the encrypted server flight.
    ///
    /// The flight holds the EncryptedExtensions, the Certificate chain, the
    /// CertificateVerify signature and the server Finished (RFC 8446 §4.4).
    async fn read_server_flight(
        &mut self,
        handshake: &mut Tls13ClientHandshake,
    ) -> TlsResult<ServerFlight> {
        let mut decryptor = handshake.server_decryptor()?;
        let mut phase: Option<ServerFlightPhase<SubjectPublicKey>> =
            Some(ServerFlightPhase::EncryptedExtensions);
        let mut alpn: Option<String> = None;

        while phase.is_some() {
            let record = read_record(&mut self.stream).await?;
            let content_type = record.first().copied().unwrap_or(0);
            match content_type {
                // ChangeCipherSpec: middlebox compatibility only.
                0x14 => continue,
                0x15 => {
                    return Err(TlsError::InvalidHandshake(
                        "the server sent an alert during the handshake".into(),
                    ));
                }
                0x17 => {}
                other => {
                    return Err(TlsError::InvalidRecord(format!(
                        "unexpected record type 0x{other:02x} in the server flight"
                    )));
                }
            }

            let header: [u8; RECORD_HEADER_SIZE] = record[..RECORD_HEADER_SIZE]
                .try_into()
                .expect("the record header was checked by read_record");
            let (inner_type, plaintext) =
                decryptor.decrypt(&record[RECORD_HEADER_SIZE..], &header)?;
            if inner_type != ContentType::Handshake {
                return Err(TlsError::InvalidRecord(format!(
                    "unexpected inner content type {inner_type:?} in the server flight"
                )));
            }

            // A record may carry several handshake messages. Each state is
            // consumed before its successor is installed, so a parse failure
            // cannot advance the flight.
            let mut offset = 0usize;
            while offset < plaintext.len() {
                // Finished is the last message of the flight; any following
                // bytes — including another Finished — would change the
                // transcript bound to the application keys.
                let Some(previous) = phase else {
                    return Err(TlsError::InvalidHandshake(
                        "the server sent handshake data after Finished".into(),
                    ));
                };
                let start = offset;
                let mut cursor = &plaintext[offset..];
                let message_type = HandshakeType::from_byte(plaintext[offset])?;
                if previous.expected_message() != message_type {
                    return Err(TlsError::InvalidHandshake(format!(
                        "unexpected or out-of-order handshake message \
                         0x{:02x} in the server flight",
                        message_type.to_byte()
                    )));
                }
                phase = match previous {
                    ServerFlightPhase::EncryptedExtensions => {
                        let message = EncryptedExtensions::parse(&mut cursor)?;
                        alpn = self.select_alpn(&message)?;
                        Some(ServerFlightPhase::Certificate)
                    }
                    ServerFlightPhase::Certificate => {
                        let message = Certificate13::parse(&mut cursor)?;
                        let leaf_key = self.verify_certificate_chain(&message)?;
                        Some(ServerFlightPhase::CertificateVerify(leaf_key))
                    }
                    ServerFlightPhase::CertificateVerify(key) => {
                        let message = CertificateVerify::parse(&mut cursor)?;
                        let content =
                            CertificateVerify::content(&handshake.current_transcript_hash());
                        verify_certificate_verify(
                            message.algorithm,
                            &key,
                            &content,
                            &message.signature,
                        )?;
                        Some(ServerFlightPhase::Finished)
                    }
                    ServerFlightPhase::Finished => {
                        let message = Finished::parse(&mut cursor)?;
                        handshake.verify_server_finished(&message.verify_data)?;
                        None
                    }
                };
                offset = plaintext.len() - cursor.len();
                handshake.update_transcript(&plaintext[start..offset])?;
            }
        }

        // The transcript through the server Finished is complete.
        handshake.received_server_finished()?;
        Ok(ServerFlight { alpn })
    }

    /// Verify the chain the server sent and return the leaf's public key.
    ///
    /// By default the chain is verified against the configured server name.
    /// With `verify_by_name` set, each candidate name is tried as the
    /// hostname instead (core `RandCarrier.verifyPeerCertByName`); the
    /// first name that yields a valid chain accepts the connection.
    fn verify_certificate_chain(&self, message: &Certificate13) -> TlsResult<SubjectPublicKey> {
        let mut certificates = Vec::with_capacity(message.entries.len());
        for entry in &message.entries {
            certificates.push(Certificate::from_der(&entry.cert_data)?);
        }
        let Some(leaf) = certificates.first().cloned() else {
            return Err(TlsError::CertificateError(
                "the server sent no certificate".into(),
            ));
        };
        let intermediates = &certificates[1..];

        if let Some(candidates) = &self.config.verify_by_name {
            let mut last_error = None;
            for name in candidates {
                match verify_chain(
                    &leaf,
                    intermediates,
                    &self.config.trust_store,
                    name,
                    SystemTime::now(),
                ) {
                    Ok(chain) => return chain.leaf().public_key(),
                    Err(error) => last_error = Some(error),
                }
            }
            return Err(TlsError::CertificateError(format!(
                "peer cert is invalid (against root CAs and verifyPeerCertByName): {}",
                last_error
                    .map(|error| error.to_string())
                    .unwrap_or_else(|| "no candidates".into())
            )));
        }

        let chain = verify_chain(
            &leaf,
            intermediates,
            &self.config.trust_store,
            &self.config.server_name,
            SystemTime::now(),
        )?;
        chain.leaf().public_key()
    }

    /// Check the ALPN the server selected.
    ///
    /// A server that selects nothing is accepted; a server that selects a
    /// protocol the client did not offer is not.
    fn select_alpn(&self, message: &EncryptedExtensions) -> TlsResult<Option<String>> {
        let Some(extension) = message
            .extensions
            .iter()
            .find(|e| e.extension_type == Extension::ALPN)
        else {
            return Ok(None);
        };
        let selected = parse_alpn(&extension.data)?;
        let Some(selected) = selected else {
            return Ok(None);
        };
        if !self.config.alpn_protocols.contains(&selected) {
            return Err(TlsError::InvalidHandshake(format!(
                "the server selected the unadvertised ALPN protocol {selected:?}"
            )));
        }
        Ok(Some(selected))
    }
}

/// The result of the server flight.
struct ServerFlight {
    /// The ALPN protocol the server selected.
    alpn: Option<String>,
}

/// Verify a `CertificateVerify` signature (RFC 8446 §4.4.3).
///
/// The signature covers
/// `64 * 0x20 || "TLS 1.3, server CertificateVerify" || 0x00 || transcript_hash`
/// and must match the scheme the server announced and the key of the
/// certificate it sent.
fn verify_certificate_verify(
    scheme: u16,
    key: &SubjectPublicKey,
    content: &[u8],
    signature: &[u8],
) -> TlsResult<()> {
    let result = match (scheme, key) {
        // rsa_pss_rsae_* (RFC 8446 §4.2.3): the salt length is the digest
        // length.
        (0x0804, SubjectPublicKey::Rsa(key)) => {
            key.verify_pss(DigestAlgorithm::Sha256, content, signature, 32)
        }
        (0x0805, SubjectPublicKey::Rsa(key)) => {
            key.verify_pss(DigestAlgorithm::Sha384, content, signature, 48)
        }
        (0x0806, SubjectPublicKey::Rsa(key)) => {
            key.verify_pss(DigestAlgorithm::Sha512, content, signature, 64)
        }
        // ecdsa_* : the digest follows the curve.
        (0x0403, SubjectPublicKey::Ecdsa(key)) if key.curve() == EcdsaCurve::P256 => {
            key.verify(content, signature)
        }
        (0x0503, SubjectPublicKey::Ecdsa(key)) if key.curve() == EcdsaCurve::P384 => {
            key.verify(content, signature)
        }
        (0x0807, SubjectPublicKey::Ed25519(_)) => {
            return Err(TlsError::CertificateError(
                "Ed25519 CertificateVerify signatures are not supported yet".into(),
            ));
        }
        _ => {
            return Err(TlsError::CertificateError(format!(
                "the signature scheme 0x{scheme:04x} does not match the certificate key"
            )));
        }
    };
    result.map_err(|_| {
        TlsError::CertificateError("the CertificateVerify signature is invalid".into())
    })
}

/// Build the ClientHello of a standard TLS 1.3 client.
///
/// The hello is deliberately plain — no GREASE, no browser fingerprint: the
/// extensions are the ones a TLS 1.3 client needs (RFC 8446 §4.2).
fn build_client_hello(config: &TlsClientConfig, key_share: &[u8; 32]) -> Bytes {
    let mut body = BytesMut::new();

    // Legacy version.
    body.put_u8(0x03);
    body.put_u8(0x03);

    let mut random = [0u8; 32];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut random);
    body.put_slice(&random);

    // Legacy session id: a random value, as every TLS 1.3 client sends, to
    // keep middleboxes happy.
    let mut session_id = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut session_id);
    body.put_u8(session_id.len() as u8);
    body.put_slice(&session_id);

    body.put_u16((OFFERED_CIPHER_SUITES.len() * 2) as u16);
    for suite in OFFERED_CIPHER_SUITES {
        body.put_u16(suite);
    }

    body.put_u8(1);
    body.put_u8(0);

    let mut extensions = BytesMut::new();

    // IP literals are not sent (RFC 6066 §3).
    if !config.server_name.parse::<std::net::IpAddr>().is_ok() && !config.server_name.is_empty() {
        let extension = Extension::server_name(&config.server_name);
        extension.write_to(&mut extensions);
    }

    let extension = Extension::new(
        Extension::SUPPORTED_GROUPS,
        Extension::supported_groups_body(&[NamedGroup::X25519.0]),
    );
    extension.write_to(&mut extensions);

    let extension = Extension::new(
        Extension::SIGNATURE_ALGORITHMS,
        Extension::signature_algorithms_body(&ACCEPTED_SIGNATURE_SCHEMES),
    );
    extension.write_to(&mut extensions);

    if !config.alpn_protocols.is_empty() {
        let extension = Extension::new(
            Extension::ALPN,
            Extension::alpn_body(config.alpn_protocols.iter().map(String::as_str)),
        );
        extension.write_to(&mut extensions);
    }

    let extension = Extension::supported_versions_client(&[TLS_1_3]);
    extension.write_to(&mut extensions);

    let shares = [KeyShareEntry::new(
        NamedGroup::X25519,
        Bytes::copy_from_slice(key_share),
    )];
    let extension = Extension::new(
        Extension::KEY_SHARE,
        Extension::client_key_share_body(&shares),
    );
    extension.write_to(&mut extensions);

    body.put_u16(extensions.len() as u16);
    body.put_slice(&extensions);

    let mut handshake = BytesMut::new();
    handshake.put_u8(HandshakeType::ClientHello.to_byte());
    put_u24(&mut handshake, body.len());
    handshake.put_slice(&body);

    // Record: the legacy version of the first flight is TLS 1.0, like every
    // other client sends.
    let mut record = BytesMut::new();
    record.put_u8(ContentType::Handshake.to_byte());
    record.put_u8(0x03);
    record.put_u8(0x01);
    record.put_u16(handshake.len() as u16);
    record.put_slice(&handshake);
    record.freeze()
}

/// Parse the ALPN extension body of a server message.
///
/// The body is a list of protocol names; a server selects at most one.
fn parse_alpn(data: &[u8]) -> TlsResult<Option<String>> {
    if data.len() < 2 {
        return Err(TlsError::InvalidHandshake(
            "truncated ALPN extension".into(),
        ));
    }
    let length = u16::from_be_bytes([data[0], data[1]]) as usize;
    let body = data.get(2..2 + length).ok_or_else(|| {
        TlsError::InvalidHandshake("the ALPN extension length does not fit".into())
    })?;
    if body.is_empty() {
        return Ok(None);
    }
    let name_len = body[0] as usize;
    let name = body
        .get(1..1 + name_len)
        .ok_or_else(|| TlsError::InvalidHandshake("truncated ALPN protocol name".into()))?;
    let name = std::str::from_utf8(name)
        .map_err(|_| TlsError::InvalidHandshake("the ALPN protocol is not UTF-8".into()))?;
    Ok(Some(name.to_string()))
}

/// `warning` alert level (RFC 8446 §6).
const ALERT_LEVEL_WARNING: u8 = 1;

/// `close_notify` alert description (RFC 8446 §6.1).
const ALERT_CLOSE_NOTIFY: u8 = 0;

/// Plaintext coalesced into one inner-stream write. Four full records: the
/// record count (and so the AEAD work) is unchanged, but the inner write
/// syscall or framing header is paid once per batch.
const TLS_WRITE_BATCH: usize = 4 * MAX_PLAINTEXT_SIZE;

/// Read-side lifecycle of a [`TlsStream`].
///
/// Exactly one variant is live at a time: the peer is either still sending
/// ([`ReadState::Live`]), authenticated its close with `close_notify`
/// ([`ReadState::PeerClosed`]), its transport reached EOF
/// ([`ReadState::Eof`]), or a read failed after bytes were already delivered
/// to the caller in the same `poll_read`, so the saved error is reported by
/// the next read instead of discarding the delivered bytes
/// ([`ReadState::PendingError`]).
enum ReadState {
    /// The peer may still send records.
    Live,
    /// The peer sent an authenticated `close_notify` (RFC 8446 §6.1). Queued
    /// plaintext is still delivered; once it drains every read reports end
    /// of stream. Alerts can no longer be mistaken for application-data
    /// truncation.
    PeerClosed,
    /// The underlying stream reached its end. A leftover partial record
    /// still surfaces as an unexpected-EOF error on the next read.
    Eof,
    /// A read error held back until the bytes delivered in the same call
    /// are consumed; the next read reports it. Taking the error restores
    /// [`ReadState::Live`], so an underlying EOF is re-derived from the
    /// inner stream on a later read.
    PendingError(io::Error),
}

/// A TLS 1.3 encrypted stream.
///
/// The application data is carried in TLS 1.3 application-data records
/// (RFC 8446 §5.1).
pub struct TlsStream<S> {
    /// The underlying stream.
    inner: S,
    /// Encryptor for the outgoing records.
    encryptor: RecordEncryptor,
    /// Decryptor for the incoming records.
    decryptor: RecordDecryptor,
    /// The encrypted bytes read from the underlying stream.
    encrypted: BytesMut,
    /// The decrypted bytes waiting to be read.
    plaintext: BytesMut,
    /// The encrypted record waiting to be written.
    pending: BytesMut,
    /// Read-side lifecycle; see [`ReadState`].
    read_state: ReadState,
    /// The ALPN protocol the server selected.
    alpn: Option<String>,
    /// The server name the client offered in its ClientHello SNI extension
    /// (server role only; `None` for a client-side stream or when the
    /// hello carried no SNI).
    server_name: Option<String>,
}

impl<S> TlsStream<S> {
    /// Wrap `inner` in a TLS 1.3 encrypted stream (client role).
    pub fn new(
        inner: S,
        client_keys: crate::tls13_key_schedule::TrafficKeys,
        server_keys: crate::tls13_key_schedule::TrafficKeys,
        algorithm: xray_crypto::aead::AeadAlgorithm,
        alpn: Option<String>,
    ) -> TlsResult<Self> {
        Self::with_keys(inner, client_keys, server_keys, algorithm, alpn, None, true)
    }

    /// Wrap `inner` in a TLS 1.3 encrypted stream (server role).
    ///
    /// The server writes under the server application traffic keys and reads
    /// under the client ones, the mirror image of [`TlsStream::new`].
    /// `server_name` is the name the client offered in the ClientHello SNI
    /// extension — the dokodemo MITM path re-targets the connection with it
    /// (core `tlsConn.HandshakeContextServerName`).
    pub fn new_server(
        inner: S,
        client_keys: crate::tls13_key_schedule::TrafficKeys,
        server_keys: crate::tls13_key_schedule::TrafficKeys,
        algorithm: xray_crypto::aead::AeadAlgorithm,
        alpn: Option<String>,
        server_name: Option<String>,
    ) -> TlsResult<Self> {
        Self::with_keys(
            inner,
            client_keys,
            server_keys,
            algorithm,
            alpn,
            server_name,
            false,
        )
    }

    fn with_keys(
        inner: S,
        client_keys: crate::tls13_key_schedule::TrafficKeys,
        server_keys: crate::tls13_key_schedule::TrafficKeys,
        algorithm: xray_crypto::aead::AeadAlgorithm,
        alpn: Option<String>,
        server_name: Option<String>,
        client_role: bool,
    ) -> TlsResult<Self> {
        let (write_keys, read_keys) = if client_role {
            (&client_keys, &server_keys)
        } else {
            (&server_keys, &client_keys)
        };
        Ok(Self {
            inner,
            encryptor: RecordEncryptor::new(write_keys, algorithm)?,
            decryptor: RecordDecryptor::new(read_keys, algorithm)?,
            encrypted: BytesMut::new(),
            plaintext: BytesMut::new(),
            pending: BytesMut::new(),
            read_state: ReadState::Live,
            alpn,
            server_name,
        })
    }

    /// The ALPN protocol the server selected.
    pub fn alpn_protocol(&self) -> Option<&str> {
        self.alpn.as_deref()
    }

    /// The server name the client offered in its ClientHello SNI extension
    /// (server role only).
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// The underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// The underlying stream, mutably.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S> AsyncRead for TlsStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // The fast path delivers straight into `buf`, so a wire `Pending`
        // can arrive with bytes already handed over; park the caller only
        // when nothing new was produced this call (the same guard the
        // REALITY transport's read loop applies).
        let start_remaining = buf.remaining();
        loop {
            if !this.plaintext.is_empty() {
                let length = this.plaintext.len().min(buf.remaining());
                buf.put_slice(&this.plaintext[..length]);
                this.plaintext.advance(length);
                return Poll::Ready(Ok(()));
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            match std::mem::replace(&mut this.read_state, ReadState::Live) {
                ReadState::PendingError(error) => return Poll::Ready(Err(error)),
                ReadState::PeerClosed => {
                    this.read_state = ReadState::PeerClosed;
                    return Poll::Ready(Ok(()));
                }
                state @ (ReadState::Live | ReadState::Eof) => {
                    this.read_state = state;
                }
            }
            match this.poll_decrypt_record(cx, Some(buf)) {
                Poll::Ready(Ok(true)) => continue,
                Poll::Ready(Ok(false)) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(error)) => {
                    if buf.remaining() < start_remaining {
                        this.read_state = ReadState::PendingError(error);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    if buf.remaining() < start_remaining {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl<S> AsyncWrite for TlsStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_slices(cx, std::slice::from_ref(&IoSlice::new(buf)))
    }

    /// Scatter write: the slices are encrypted in order into one batch.
    ///
    /// Reported as vectored so a framing layer above TLS (the websocket
    /// server's header + payload pair) can hand both slices down without
    /// concatenating them first: the records are built straight from the
    /// caller's slices, so the payload is never copied outside the AEAD.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_slices(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl<S> TlsStream<S>
where
    S: AsyncWrite + Unpin,
{
    /// Encrypt bytes from `bufs` into one batch, up to
    /// [`TLS_WRITE_BATCH`], and flush it.
    fn poll_write_slices(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.pending.is_empty() {
            match this.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }

        let budget = bufs
            .iter()
            .map(|slice| slice.len())
            .sum::<usize>()
            .min(TLS_WRITE_BATCH);
        if budget == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut written = 0;
        this.pending.clear();
        'slices: for slice in bufs {
            let mut offset = 0;
            while offset < slice.len() && written < budget {
                let length = (slice.len() - offset)
                    .min(budget - written)
                    .min(MAX_PLAINTEXT_SIZE);
                match this.encryptor.encrypt_into(
                    ContentType::ApplicationData,
                    &slice[offset..offset + length],
                    &mut this.pending,
                ) {
                    Ok(()) => {
                        offset += length;
                        written += length;
                    }
                    Err(e) => {
                        if written == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                        break 'slices;
                    }
                }
            }
        }

        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(written)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }

    /// Write out the encrypted batch buffered by the last `poll_write`,
    /// advancing past every byte the inner stream accepted.
    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        ErrorKind::WriteZero,
                        "the underlying stream accepted no bytes",
                    )));
                }
                Poll::Ready(Ok(written)) => self.pending.advance(written),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S> TlsStream<S>
where
    S: AsyncRead + Unpin,
{
    /// Read and decrypt one record.
    ///
    /// Returns `Ok(true)` when a record was decrypted and `Ok(false)` at the
    /// end of the stream. When the caller's buffer is provided and can take
    /// the whole record without queued plaintext ahead of it, the plaintext
    /// is decrypted straight into it instead of being queued.
    fn poll_decrypt_record(
        &mut self,
        cx: &mut Context<'_>,
        mut dst: Option<&mut ReadBuf<'_>>,
    ) -> Poll<io::Result<bool>> {
        loop {
            if self.encrypted.len() >= RECORD_HEADER_SIZE {
                let length = ((self.encrypted[3] as usize) << 8) | (self.encrypted[4] as usize);
                if length > MAX_RECORD_SIZE {
                    return Poll::Ready(Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "TLS record too large",
                    )));
                }
                if self.encrypted.len() >= RECORD_HEADER_SIZE + length {
                    // Fast path: with nothing queued ahead and room for the
                    // ciphertext-sized scratch, decrypt straight into the
                    // caller's buffer — the staging record copy, the queued
                    // plaintext copy, and the delivery copy collapse into
                    // one. Same decision tree as `decrypt_record` (which
                    // the slow path below still serves).
                    if let Some(dst) = dst.as_mut()
                        && self.plaintext.is_empty()
                        && dst.remaining() >= length
                    {
                        let total = RECORD_HEADER_SIZE + length;
                        let header: [u8; RECORD_HEADER_SIZE] =
                            self.encrypted[..RECORD_HEADER_SIZE].try_into().unwrap();
                        let content_type = header[0];
                        if content_type == ContentType::ChangeCipherSpec.to_byte() {
                            // Middlebox compatibility only; nothing to
                            // decrypt and nothing to deliver — the slow
                            // path keeps looping after a consumed CCS.
                            self.encrypted.advance(total);
                            continue;
                        }
                        if content_type != ContentType::ApplicationData.to_byte() {
                            self.encrypted.advance(total);
                            return Poll::Ready(Err(io::Error::new(
                                ErrorKind::InvalidData,
                                format!("unexpected outer record type: {content_type}"),
                            )));
                        }
                        let ciphertext = &self.encrypted[RECORD_HEADER_SIZE..total];
                        return match self
                            .decryptor
                            .decrypt_into_read_buf(ciphertext, &header, dst)
                        {
                            Ok((inner_type, payload)) => {
                                self.encrypted.advance(total);
                                match inner_type {
                                    ContentType::ApplicationData | ContentType::Handshake => {
                                        Poll::Ready(Ok(true))
                                    }
                                    ContentType::Alert => {
                                        let &[level, description] = payload else {
                                            return Poll::Ready(Err(io::Error::new(
                                                ErrorKind::InvalidData,
                                                "malformed TLS alert",
                                            )));
                                        };
                                        if level == ALERT_LEVEL_WARNING
                                            && description == ALERT_CLOSE_NOTIFY
                                        {
                                            self.read_state = ReadState::PeerClosed;
                                            return Poll::Ready(Ok(false));
                                        }
                                        Poll::Ready(Err(io::Error::new(
                                            ErrorKind::InvalidData,
                                            format!(
                                                "the peer sent a TLS alert: level {level}, description {description}"
                                            ),
                                        )))
                                    }
                                    _ => Poll::Ready(Err(io::Error::new(
                                        ErrorKind::InvalidData,
                                        format!("unexpected inner content type: {inner_type:?}"),
                                    ))),
                                }
                            }
                            // The failed record stays buffered; the
                            // connection is over either way, and the
                            // queued bytes remain inspectable.
                            Err(_) => Poll::Ready(Err(io::Error::new(
                                ErrorKind::InvalidData,
                                "TLS record decryption failed",
                            ))),
                        };
                    }
                    let mut record = self.encrypted.split_to(RECORD_HEADER_SIZE + length);
                    return match self.decrypt_record(&mut record) {
                        Ok(true) => Poll::Ready(Ok(true)),
                        // A `close_notify` ends the stream; the caller must not
                        // read past it.
                        Ok(false) if matches!(self.read_state, ReadState::PeerClosed) => {
                            Poll::Ready(Ok(false))
                        }
                        Ok(false) => continue,
                        Err(error) => Poll::Ready(Err(error)),
                    };
                }
            }

            // A bare TCP EOF is only end of stream when no record or record
            // header is left over: anything else truncated the stream.
            if matches!(self.read_state, ReadState::Eof) {
                if self.encrypted.is_empty() {
                    return Poll::Ready(Ok(false));
                }
                return Poll::Ready(Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "incomplete TLS record at the end of the stream",
                )));
            }

            // A maximal record on the wire is 5 + 16384 + 1 + 16 bytes,
            // i.e. larger than the read chunk below: reserving a flat chunk
            // made every full-size record cost two `recv` calls and a buffer
            // grow in between. With the header in hand, reserve the whole
            // missing body up front and read it in one call.
            const READ_CHUNK: usize = 16 * 1024;
            let missing = if self.encrypted.len() >= RECORD_HEADER_SIZE {
                let length = ((self.encrypted[3] as usize) << 8) | (self.encrypted[4] as usize);
                (RECORD_HEADER_SIZE + length).saturating_sub(self.encrypted.len())
            } else {
                0
            };
            self.encrypted.reserve(missing.max(READ_CHUNK));
            // SAFETY: `chunk_mut` exposes the spare capacity; only the prefix
            // the read initializes is exposed below via `advance_mut`.
            let uninit = unsafe { self.encrypted.chunk_mut().as_uninit_slice_mut() };
            let mut read_buf = ReadBuf::uninit(uninit);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled().len();
                    if filled == 0 {
                        self.read_state = ReadState::Eof;
                    } else {
                        // SAFETY: `poll_read` initialized the first `filled`
                        // bytes of the staging buffer.
                        unsafe {
                            self.encrypted.advance_mut(filled);
                        }
                    }
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// Decrypt one record in place and queue its plaintext.
    ///
    /// `record` holds the full wire record (header + ciphertext) taken off
    /// the read buffer. The ciphertext is decrypted where it already sits,
    /// so the record's whole buffer becomes the queued plaintext: the slow
    /// path pays one copy per record instead of a ciphertext allocation, a
    /// second ciphertext copy and a payload copy.
    ///
    /// Returns `Ok(false)` when the record carries nothing the application
    /// reads (a post-handshake message, for instance).
    fn decrypt_record(&mut self, record: &mut BytesMut) -> io::Result<bool> {
        let header: [u8; RECORD_HEADER_SIZE] = record[..RECORD_HEADER_SIZE]
            .try_into()
            .expect("the record header was checked by the caller");
        let content_type = header[0];
        if content_type == ContentType::ChangeCipherSpec.to_byte() {
            // Middlebox compatibility only.
            return Ok(false);
        }
        if content_type != ContentType::ApplicationData.to_byte() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("unexpected outer record type: {content_type}"),
            ));
        }

        record.advance(RECORD_HEADER_SIZE);
        let (inner_type, payload_len) = self
            .decryptor
            .decrypt_in_place(record, &header)
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "TLS record decryption failed"))?;
        record.truncate(payload_len);
        match inner_type {
            ContentType::ApplicationData => {
                if self.plaintext.is_empty() {
                    self.plaintext = record.split();
                } else {
                    self.plaintext.unsplit(record.split());
                }
                Ok(true)
            }
            // Post-handshake messages (a session ticket, for instance) are
            // not part of the application data.
            ContentType::Handshake => Ok(false),
            ContentType::Alert => {
                // RFC 8446 §6: an alert is the two-byte {level, description}
                // pair. A warning `close_notify` ends the peer's write side;
                // every other alert is fatal.
                let [level, description] = record.as_ref() else {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "malformed TLS alert",
                    ));
                };
                if *level == ALERT_LEVEL_WARNING && *description == ALERT_CLOSE_NOTIFY {
                    self.read_state = ReadState::PeerClosed;
                    return Ok(false);
                }
                Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!("the peer sent a TLS alert: level {level}, description {description}"),
                ))
            }
            _ => Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("unexpected inner content type: {inner_type:?}"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use tokio::io::AsyncReadExt;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn server_hello_suite_must_be_one_the_client_offered(suite in any::<u16>()) {
            use crate::handshake::{Random, SessionId};
            use crate::record::TlsRecord;

            let (client_io, mut server_io) = tokio::io::duplex(4096);
            let hello = ServerHello::new(
                Random::from_bytes([0x42; 32]),
                SessionId(Vec::new()),
                CipherSuite(suite),
                vec![Extension::supported_versions_server(TLS_1_3)],
            );
            let record = TlsRecord::handshake(hello.to_bytes()).to_bytes();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let result = runtime.block_on(async {
                server_io.write_all(&record).await.unwrap();
                let mut client = TlsClient::new(
                    client_io,
                    TlsClientConfig::new("example.com"),
                );
                let mut handshake = Tls13ClientHandshake::new();
                client.read_server_hello(&mut handshake).await
            });
            prop_assert_eq!(
                result.is_ok(),
                OFFERED_CIPHER_SUITES.contains(&suite),
                "suite 0x{:04x}",
                suite,
            );
        }
    }

    #[test]
    fn the_client_hello_carries_the_expected_extensions() {
        let config = TlsClientConfig::new("test.example.com").with_alpn_protocols(["h2"]);
        let hello = build_client_hello(&config, &[0x42; 32]);

        // The record header, then the handshake header.
        assert_eq!(hello[0], ContentType::Handshake.to_byte());
        assert_eq!(hello[1], 0x03);
        assert_eq!(hello[2], 0x01);
        assert_eq!(hello[5], HandshakeType::ClientHello.to_byte());

        let mut cursor = &hello[RECORD_HEADER_SIZE + 4..];
        // Legacy version, random, session id.
        cursor.advance(2 + 32);
        let session_id_len = cursor[0] as usize;
        cursor.advance(1 + session_id_len);
        // Cipher suites.
        let suites_len = u16::from_be_bytes([cursor[0], cursor[1]]) as usize;
        assert_eq!(suites_len, OFFERED_CIPHER_SUITES.len() * 2);
        cursor.advance(2 + suites_len);
        // Compression methods.
        let compression_len = cursor[0] as usize;
        cursor.advance(1 + compression_len);

        let extensions_len = u16::from_be_bytes([cursor[0], cursor[1]]) as usize;
        let mut extensions = &cursor[2..2 + extensions_len];
        let mut types = Vec::new();
        while extensions.has_remaining() {
            let extension = Extension::parse(&mut extensions).unwrap();
            types.push(extension.extension_type);
        }
        assert_eq!(
            types,
            vec![
                Extension::SERVER_NAME,
                Extension::SUPPORTED_GROUPS,
                Extension::SIGNATURE_ALGORITHMS,
                Extension::ALPN,
                Extension::SUPPORTED_VERSIONS,
                Extension::KEY_SHARE,
            ]
        );
    }

    #[test]
    fn an_ip_target_is_not_sent_as_a_server_name() {
        let config = TlsClientConfig::new("127.0.0.1");
        let hello = build_client_hello(&config, &[0x42; 32]);
        assert!(
            !hello.windows(9).any(|window| window == b"127.0.0.1"),
            "an IP literal must not appear in the ClientHello"
        );
    }

    #[test]
    fn parses_the_alpn_extension() {
        let mut body = BytesMut::new();
        body.put_u8(2);
        body.put_slice(b"h2");
        let mut data = BytesMut::new();
        data.put_u16(body.len() as u16);
        data.put_slice(&body);
        assert_eq!(parse_alpn(&data).unwrap(), Some("h2".to_string()));

        let mut data = BytesMut::new();
        data.put_u16(0);
        assert_eq!(parse_alpn(&data).unwrap(), None);
    }

    /// A PKI fixture's PEM text.
    fn pki(name: &str) -> String {
        let path = format!("{}/tests/fixtures/pki/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
    }

    fn root_store() -> TrustStore {
        let mut store = TrustStore::empty();
        store
            .add_pem(&pki("root-ca.pem"))
            .expect("the root certificate must load");
        store
    }

    /// One TLS client session against a server accepting with the given
    /// certificate, returning the client's verdict.
    async fn handshake_with_verification(
        server_cert: &str,
        server_key: &str,
        config: TlsClientConfig,
    ) -> TlsResult<()> {
        use tokio::io::AsyncWriteExt;

        let server_config =
            crate::tls_server::TlsServerConfig::from_pem(&pki(server_cert), "", &pki(server_key))
                .expect("the test PKI must load");
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut stream = crate::tls_server::accept(server_io, server_config, None).await?;
            stream.write_all(b"ok").await?;
            stream.flush().await?;
            Ok::<_, TlsError>(())
        });
        let mut client = TlsClient::new(client_io, config)
            .with_timeout(Duration::from_secs(10))
            .connect()
            .await?;
        let mut buffer = [0u8; 2];
        use tokio::io::AsyncReadExt;
        client.read_exact(&mut buffer).await?;
        server_task.await.unwrap()?;
        Ok(())
    }

    #[tokio::test]
    async fn a_certificate_less_server_flight_is_rejected_before_client_finished() {
        use crate::CipherSuite;
        use crate::handshake::{ClientHello, Random};
        use crate::record::TlsRecord;
        use crate::tls13_server::Tls13ServerHandshake;
        use xray_crypto::aead::AeadAlgorithm;

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let client_hello_record = read_record(&mut server_io).await?;
            let client_hello_message = &client_hello_record[RECORD_HEADER_SIZE..];
            let client_hello = ClientHello::parse(&mut &client_hello_message[..])?;
            let peer = client_hello
                .x25519_public_key()
                .expect("the client offers an X25519 key share");

            let secret = EphemeralSecret::random();
            let public_key = secret.public_key().expect("server public key");
            let shared = secret
                .diffie_hellman(&X25519PublicKey::from_bytes(peer))
                .expect("server ECDH");
            let algorithm = AeadAlgorithm::Aes128Gcm;
            let server_hello = ServerHello::new(
                Random::from_bytes([0x42; 32]),
                client_hello.session_id.clone(),
                CipherSuite::for_algorithm(algorithm),
                vec![
                    Extension::supported_versions_server(TLS_1_3),
                    Extension::key_share(NamedGroup::X25519.0, &public_key.to_bytes()),
                ],
            );
            let server_hello_message = server_hello.to_bytes();
            let server_hello_record = TlsRecord::handshake(server_hello_message.clone()).to_bytes();

            let mut handshake = Tls13ServerHandshake::new();
            handshake.update_transcript(client_hello_message)?;
            handshake.update_transcript(&server_hello_message)?;
            handshake.derive_handshake_keys(shared.as_bytes(), algorithm)?;
            // No certificate or signing key: Finished is nevertheless valid
            // over this exact, abbreviated transcript.
            let flight = handshake.generate_encrypted_handshake_with_chain(&[])?;
            server_io.write_all(&server_hello_record).await?;
            server_io.write_all(&flight).await?;
            server_io.flush().await?;

            let mut byte = [0u8; 1];
            let read = tokio::time::timeout(Duration::from_secs(2), server_io.read(&mut byte))
                .await
                .map_err(|_| TlsError::Timeout)??;
            Ok::<_, TlsError>(read)
        });

        let result = TlsClient::new(
            client_io,
            TlsClientConfig::new("direct.example.com").with_trust_store(root_store()),
        )
        .with_timeout(Duration::from_secs(2))
        .connect()
        .await;
        let client_bytes = server_task
            .await
            .expect("server task must not panic")
            .expect("malicious server must complete its flight");
        let error = match result {
            Ok(_) => panic!("a server flight without certificate authentication must fail"),
            Err(error) => error,
        };
        assert!(
            matches!(error, TlsError::InvalidHandshake(_)),
            "unexpected error: {error:?}"
        );
        assert_eq!(
            client_bytes, 0,
            "the client must not send Finished after an unauthenticated flight"
        );
    }

    /// `verifyPeerCertByName`: the chain is accepted when ANY of
    /// the candidate names validates it — core
    /// `RandCarrier.verifyPeerCertByName`.
    #[tokio::test]
    async fn verify_by_name_accepts_any_matching_candidate() {
        let config = TlsClientConfig::new("direct.example.com")
            .with_trust_store(root_store())
            .with_verify_by_names(["wildcard.example.com", "direct.example.com"]);
        handshake_with_verification("leaf-direct.pem", "leaf-direct-key.pem", config)
            .await
            .expect("the second candidate must validate the chain");
    }

    #[tokio::test]
    async fn verify_by_name_rejects_when_no_candidate_matches() {
        let config = TlsClientConfig::new("direct.example.com")
            .with_trust_store(root_store())
            .with_verify_by_names(["wildcard.example.com", "other.example.com"]);
        let error = handshake_with_verification("leaf-direct.pem", "leaf-direct-key.pem", config)
            .await
            .expect_err("no candidate matches the leaf");
        assert!(
            error.to_string().contains("verifyPeerCertByName"),
            "{error}"
        );
    }

    /// Encrypt `records` with the server traffic keys a client decrypts
    /// with, and return a stream over them.
    async fn tls_stream_with_records(
        records: &[(ContentType, &[u8])],
    ) -> TlsStream<tokio::io::DuplexStream> {
        use xray_crypto::aead::AeadAlgorithm;

        let schedule = crate::tls13_key_schedule::Tls13KeySchedule::new();
        let keys = schedule.derive_traffic_keys(&[0x11u8; 32], 16);
        let mut encryptor = RecordEncryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();
        let mut bytes = BytesMut::new();
        for (content_type, payload) in records {
            encryptor
                .encrypt_into(*content_type, payload, &mut bytes)
                .unwrap();
        }
        tls_stream_from_bytes(bytes.freeze(), keys).await
    }

    /// A client-role stream over `bytes`, decrypted with `keys`.
    async fn tls_stream_from_bytes(
        bytes: Bytes,
        keys: crate::tls13_key_schedule::TrafficKeys,
    ) -> TlsStream<tokio::io::DuplexStream> {
        use tokio::io::AsyncWriteExt;
        use xray_crypto::aead::AeadAlgorithm;

        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            writer.write_all(&bytes).await.unwrap();
            writer.shutdown().await.unwrap();
        });
        TlsStream::new(reader, keys.clone(), keys, AeadAlgorithm::Aes128Gcm, None).unwrap()
    }

    #[tokio::test]
    async fn a_close_notify_delivers_queued_plaintext_then_eof() {
        let mut stream = tls_stream_with_records(&[
            (ContentType::ApplicationData, b"hello"),
            (
                ContentType::Alert,
                &[ALERT_LEVEL_WARNING, ALERT_CLOSE_NOTIFY],
            ),
        ])
        .await;

        let mut buffer = [0u8; 32];
        let read = stream.read(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..read], b"hello");

        let read = stream.read(&mut buffer).await.unwrap();
        assert_eq!(read, 0, "a close_notify must end the stream");

        let read = stream.read(&mut buffer).await.unwrap();
        assert_eq!(read, 0, "later reads must keep reporting end of stream");
    }

    #[tokio::test]
    async fn close_notify_ends_reads_while_backpressured_writes_resume_exactly_once() {
        use std::task::Waker;
        use xray_crypto::aead::AeadAlgorithm;

        let schedule = crate::tls13_key_schedule::Tls13KeySchedule::new();
        let client_keys = schedule.derive_traffic_keys(&[0x11; 32], 16);
        let server_keys = schedule.derive_traffic_keys(&[0x22; 32], 16);
        let algorithm = AeadAlgorithm::Aes128Gcm;
        let (client_io, mut peer_io) = tokio::io::duplex(64);
        let mut client = TlsStream::new(
            client_io,
            client_keys.clone(),
            server_keys.clone(),
            algorithm,
            None,
        )
        .unwrap();
        let mut response = BytesMut::new();
        let mut encryptor = RecordEncryptor::new(&server_keys, algorithm).unwrap();
        encryptor
            .encrypt_into(ContentType::ApplicationData, b"hello", &mut response)
            .unwrap();
        encryptor
            .encrypt_into(
                ContentType::Alert,
                &[ALERT_LEVEL_WARNING, ALERT_CLOSE_NOTIFY],
                &mut response,
            )
            .unwrap();
        let first = [0x5a; 128];
        tokio::time::timeout(Duration::from_secs(2), async {
            client.write_all(&first).await.unwrap();
            let mut cx = Context::from_waker(Waker::noop());
            assert!(Pin::new(&mut client).poll_flush(&mut cx).is_pending());
            peer_io.write_all(&response).await.unwrap();

            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"hello");

            let mut peer =
                TlsStream::new_server(peer_io, client_keys, server_keys, algorithm, None, None)
                    .unwrap();
            let mut delivered = Vec::new();
            let ((), _) = tokio::join!(
                async {
                    client.write_all(b"after EOF").await.unwrap();
                    client.shutdown().await.unwrap();
                },
                async { peer.read_to_end(&mut delivered).await.unwrap() }
            );
            assert_eq!(delivered, [&first[..], b"after EOF"].concat());
        })
        .await
        .expect("reads and writes must progress independently");
    }

    #[tokio::test]
    async fn overlong_close_notify_is_not_a_clean_eof() {
        for size in [1, 64] {
            let mut stream = tls_stream_with_records(&[(ContentType::Alert, &[1, 0, 0])]).await;
            let mut buffer = vec![0; size];
            assert_eq!(
                stream.read(&mut buffer).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[tokio::test]
    async fn a_fatal_alert_is_an_error() {
        // level 2 (fatal), description 40 (handshake_failure).
        let mut stream = tls_stream_with_records(&[(ContentType::Alert, &[2, 40])]).await;

        let mut buffer = [0u8; 32];
        let error = stream.read(&mut buffer).await.unwrap_err();
        assert!(error.to_string().contains("alert"), "{error}");
    }

    #[tokio::test]
    async fn a_bare_eof_without_residual_bytes_ends_the_stream() {
        let mut stream = tls_stream_with_records(&[]).await;

        let mut buffer = [0u8; 32];
        let read = stream.read(&mut buffer).await.unwrap();
        assert_eq!(read, 0);

        let read = stream.read(&mut buffer).await.unwrap();
        assert_eq!(read, 0, "later reads must keep reporting end of stream");
    }

    #[tokio::test]
    async fn a_fatal_alert_after_plaintext_is_reported_by_the_next_read() {
        let mut stream = tls_stream_with_records(&[
            (ContentType::ApplicationData, b"hello"),
            (ContentType::Alert, &[2, 40]),
        ])
        .await;

        let mut buffer = [0u8; 32];
        let read = stream.read(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..read], b"hello");

        let error = stream.read(&mut buffer).await.unwrap_err();
        assert!(error.to_string().contains("alert"), "{error}");
    }

    #[tokio::test]
    async fn a_truncated_tail_after_plaintext_is_reported_by_the_next_read() {
        use xray_crypto::aead::AeadAlgorithm;

        let schedule = crate::tls13_key_schedule::Tls13KeySchedule::new();
        let keys = schedule.derive_traffic_keys(&[0x11u8; 32], 16);
        let mut encryptor = RecordEncryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();
        let mut bytes = BytesMut::new();
        encryptor
            .encrypt_into(ContentType::ApplicationData, b"hello", &mut bytes)
            .unwrap();
        bytes.extend_from_slice(&[0x17, 0x03, 0x03]);
        let mut stream = tls_stream_from_bytes(bytes.freeze(), keys).await;

        let mut buffer = [0u8; 32];
        let read = stream.read(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..read], b"hello");

        let error = stream.read(&mut buffer).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof, "{error}");

        let error = stream.read(&mut buffer).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof, "{error}");
    }

    #[tokio::test]
    async fn close_notify_short_circuits_records_after_it_on_an_open_stream() {
        let records: &[(ContentType, &[u8])] = &[
            (ContentType::ApplicationData, b"hello"),
            (
                ContentType::Alert,
                &[ALERT_LEVEL_WARNING, ALERT_CLOSE_NOTIFY],
            ),
            (ContentType::ApplicationData, b"late"),
        ];
        let mut stream = chunked_stream(records, 7).await;

        let mut buffer = [0u8; 32];
        let read = stream.read(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..read], b"hello");

        let read = stream.read(&mut buffer).await.unwrap();
        assert_eq!(read, 0);

        let read = stream.read(&mut buffer).await.unwrap();
        assert_eq!(read, 0);
    }

    #[tokio::test]
    async fn a_truncated_record_header_is_an_unexpected_eof() {
        // Three bytes of a record header, then EOF.
        let schedule = crate::tls13_key_schedule::Tls13KeySchedule::new();
        let keys = schedule.derive_traffic_keys(&[0x11u8; 32], 16);
        let mut stream = tls_stream_from_bytes(Bytes::from_static(&[0x17, 0x03, 0x03]), keys).await;

        let mut buffer = [0u8; 32];
        let error = stream.read(&mut buffer).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof, "{error}");
    }

    #[tokio::test]
    async fn a_truncated_record_payload_is_an_unexpected_eof() {
        // A complete header announcing 5 payload bytes, then two of them.
        let schedule = crate::tls13_key_schedule::Tls13KeySchedule::new();
        let keys = schedule.derive_traffic_keys(&[0x11u8; 32], 16);
        let mut stream = tls_stream_from_bytes(
            Bytes::from_static(&[0x17, 0x03, 0x03, 0x00, 0x05, 0xaa, 0xbb]),
            keys,
        )
        .await;

        let mut buffer = [0u8; 32];
        let error = stream.read(&mut buffer).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof, "{error}");
    }

    /// An [`AsyncRead`] that hands out at most `cap` bytes per poll, so a
    /// record lands in the decrypt buffer across many fragmented reads.
    struct ChunkedRead {
        data: Bytes,
        pos: usize,
        cap: usize,
    }

    impl AsyncRead for ChunkedRead {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let remaining = self.data.len() - self.pos;
            if remaining == 0 || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let n = remaining.min(self.cap).min(buf.remaining());
            buf.put_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    async fn chunked_stream(
        records: &[(ContentType, &[u8])],
        cap: usize,
    ) -> TlsStream<ChunkedRead> {
        use xray_crypto::aead::AeadAlgorithm;

        let schedule = crate::tls13_key_schedule::Tls13KeySchedule::new();
        let keys = schedule.derive_traffic_keys(&[0x11u8; 32], 16);
        let mut encryptor = RecordEncryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();
        let mut bytes = BytesMut::new();
        for (content_type, payload) in records {
            encryptor
                .encrypt_into(*content_type, payload, &mut bytes)
                .unwrap();
        }
        TlsStream::new(
            ChunkedRead {
                data: bytes.freeze(),
                pos: 0,
                cap,
            },
            keys.clone(),
            keys,
            AeadAlgorithm::Aes128Gcm,
            None,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn fragmented_wire_delivery_stays_byte_exact_through_the_fast_path() {
        // Payloads big enough to engage the direct decrypt on every record;
        // the 7-byte cap splits headers, payloads and tags across polls.
        let payloads: Vec<Vec<u8>> = (0..3)
            .map(|i| (0..100u8).map(|b| b.wrapping_add(i * 100)).collect())
            .collect();
        let records: Vec<(ContentType, &[u8])> = payloads
            .iter()
            .map(|p| (ContentType::ApplicationData, p.as_slice()))
            .collect();
        let mut stream = chunked_stream(&records, 7).await;

        let mut seen = Vec::new();
        let mut buffer = [0u8; 64];
        loop {
            let read = stream.read(&mut buffer).await.unwrap();
            if read == 0 {
                break;
            }
            seen.extend_from_slice(&buffer[..read]);
        }
        let expected: Vec<u8> = payloads.iter().flatten().copied().collect();
        assert_eq!(seen, expected);
    }

    #[tokio::test]
    async fn a_record_larger_than_the_caller_buffer_queues_residue() {
        // 100 payload bytes against a 32-byte caller buffer: the record must
        // ride the queued-plaintext path and hand out 32 / 68 / then EOF.
        let payload: Vec<u8> = (0..100u8).collect();
        let records = [(ContentType::ApplicationData, payload.as_slice())];
        let mut stream = tls_stream_with_records(&records).await;

        let mut buffer = [0u8; 32];
        let read = stream.read(&mut buffer).await.unwrap();
        assert_eq!(read, 32);
        assert_eq!(&buffer[..read], &payload[..32]);

        let read = stream.read(&mut buffer).await.unwrap();
        assert_eq!(read, 32);
        assert_eq!(&buffer[..read], &payload[32..64]);

        let mut tail = [0u8; 128];
        let read = stream.read(&mut tail).await.unwrap();
        assert_eq!(read, 36);
        assert_eq!(&tail[..read], &payload[64..]);

        let read = stream.read(&mut tail).await.unwrap();
        assert_eq!(read, 0, "a bare EOF after the record ends the stream");
    }

    /// The established-stream slow path decrypts each record where it
    /// already sits: the ciphertext's own buffer becomes the queued plaintext,
    /// so a record costs no ciphertext clone, no staging allocation and no
    /// payload copy. Caller buffers below the record size select this path.
    /// The read buffer's one-time promotion to shared storage is not a
    /// per-record cost, so the measurement runs after the first record.
    #[tokio::test]
    async fn queued_record_decryption_reuses_the_record_buffer() {
        use xray_crypto::aead::AeadAlgorithm;

        let payload = vec![0x5Au8; 900];
        let schedule = crate::tls13_key_schedule::Tls13KeySchedule::new();
        let keys = schedule.derive_traffic_keys(&[0x11u8; 32], 16);
        let mut encryptor = RecordEncryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();
        let mut wire = BytesMut::new();
        for _ in 0..2 {
            encryptor
                .encrypt_into(ContentType::ApplicationData, &payload, &mut wire)
                .unwrap();
        }
        let mut stream = TlsStream::new(
            tokio::io::empty(),
            keys.clone(),
            keys,
            AeadAlgorithm::Aes128Gcm,
            None,
        )
        .unwrap();
        stream.encrypted.extend_from_slice(&wire);
        let mut buffer = [0u8; 64];

        let read = stream
            .read(&mut buffer)
            .await
            .expect("the first record decrypts");
        assert_eq!(read, 64);
        let mut residue = [0u8; 1024];
        let read = stream
            .read(&mut residue)
            .await
            .expect("the first residue drains");
        assert_eq!(read, 900 - 64);
        let second_record_header = stream.encrypted.as_ptr() as usize;

        let counter = crate::test_alloc::AllocationCounter::start();
        let read = stream
            .read(&mut buffer)
            .await
            .expect("the second record decrypts");
        assert_eq!(read, 64);
        assert_eq!(&buffer[..64], &payload[..64]);
        let (allocations, bytes) = counter.finish();
        assert_eq!(
            (allocations, bytes),
            (0, 0),
            "each queued record must reuse the record buffer"
        );
        assert_eq!(
            stream.plaintext.as_ptr() as usize,
            second_record_header + RECORD_HEADER_SIZE + 64,
            "the residue must stay in the record's own buffer"
        );
        assert_eq!(stream.plaintext.len(), 900 - 64);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn arbitrary_wire_and_caller_fragmentation_preserve_plaintext(
            payloads in prop::collection::vec(
                prop::collection::vec(any::<u8>(), 0..2000),
                0..6,
            ),
            cap in 1usize..64,
            buffers in prop::collection::vec(1usize..512, 1..8),
            cut in prop::option::of(1usize..8192),
            close_notify in any::<bool>(),
        ) {
            use xray_crypto::aead::AeadAlgorithm;

            let schedule = crate::tls13_key_schedule::Tls13KeySchedule::new();
            let keys = schedule.derive_traffic_keys(&[0x11u8; 32], 16);
            let mut encryptor = RecordEncryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();
            let mut wire = BytesMut::new();
            let mut boundaries = Vec::new();
            for payload in &payloads {
                encryptor
                    .encrypt_into(ContentType::ApplicationData, payload, &mut wire)
                    .unwrap();
                boundaries.push(wire.len());
            }
            if close_notify {
                encryptor
                    .encrypt_into(
                        ContentType::Alert,
                        &[ALERT_LEVEL_WARNING, ALERT_CLOSE_NOTIFY],
                        &mut wire,
                    )
                    .unwrap();
            }

            let wire = wire.freeze();
            let cut = cut.map(|cut| cut % (wire.len() + 1)).unwrap_or(0);
            let available = wire.len() - cut;
            let mut expected = Vec::new();
            for (index, payload) in payloads.iter().enumerate() {
                if boundaries[index] <= available {
                    expected.extend_from_slice(payload);
                }
            }
            let ends_at_record_boundary =
                available == 0 || available == wire.len() || boundaries.contains(&available);

            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let (seen, outcome) = runtime.block_on(async {
                let mut stream = TlsStream::new(
                    ChunkedRead {
                        data: wire.slice(..available),
                        pos: 0,
                        cap,
                    },
                    keys.clone(),
                    keys,
                    AeadAlgorithm::Aes128Gcm,
                    None,
                )
                .unwrap();
                let mut seen = Vec::new();
                let mut sizes = buffers.iter().cycle();
                let outcome = loop {
                    let size = *sizes.next().unwrap();
                    let mut buffer = vec![0u8; size];
                    match stream.read(&mut buffer).await {
                        Ok(0) => break Ok(()),
                        Ok(read) => seen.extend_from_slice(&buffer[..read]),
                        Err(error) => break Err(error),
                    }
                };
                (seen, outcome)
            });

            prop_assert_eq!(&seen, &expected, "plaintext must survive every partition");
            match outcome {
                Ok(()) => prop_assert!(
                    ends_at_record_boundary,
                    "only a record boundary may end the stream cleanly",
                ),
                Err(error) => {
                    prop_assert!(
                        !ends_at_record_boundary,
                        "a record boundary must not surface as an error",
                    );
                    prop_assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
                }
            }
        }
    }
}
