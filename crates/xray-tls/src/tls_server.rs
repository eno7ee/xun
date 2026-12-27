//! Standard TLS 1.3 server.
//!
//! The mirror image of [`crate::tls_client`]: a plain TLS server that sends
//! a real certificate chain and signs the `CertificateVerify` with the key
//! of the configured certificate. The ALPN follows the configured list in
//! server preference order, the cipher suite is the CPU-preferred SHA-256
//! suite the client offers, and X25519 is the only key exchange (a client
//! sends a plain X25519 share even when it also offers the hybrid group).
//!
//! The handshake reuses the TLS 1.3 state machine of
//! [`crate::tls13_server`]; this module adds the certificate/key loading and
//! the wire I/O. Unlike REALITY's server, nothing here forges a
//! fingerprint or authenticates through a temporary certificate.
//!
//! See `docs/01a-protocol-details.md` §11.

use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use const_oid::ObjectIdentifier;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use xray_crypto::aead::AeadAlgorithm;
use xray_crypto::ecdh::{EphemeralSecret, X25519PublicKey};
use xray_crypto::sign::Ed25519Keypair;

use crate::CipherSuite;
use crate::error::{TlsError, TlsResult};
use crate::extensions::{Extension, NamedGroup};
use crate::handshake::{ClientHello, HandshakeType, Random, ServerHello};
use crate::record::{ContentType, RECORD_HEADER_SIZE, TlsRecord, read_record};
use crate::tls_client::TlsStream;
use crate::tls13_handshake::Finished;
use crate::tls13_server::{CertificateSigner, Ed25519Signer, Tls13ServerHandshake};
use crate::x509::Certificate;

/// TLS 1.3 version in the `supported_versions` extension.
const TLS_1_3: u16 = 0x0304;

/// The largest ClientHello this server reassembles across records. A
/// ClientHello with a hybrid post-quantum share is about 1.4 KiB; the bound
/// stops a peer from pinning memory with a never-ending handshake message.
const MAX_CLIENT_HELLO: usize = 64 * 1024;

/// `ecdsa_secp256r1_sha256` (RFC 8446 §4.2.3).
pub const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
/// `ecdsa_secp384r1_sha384` (RFC 8446 §4.2.3).
pub const ECDSA_SECP384R1_SHA384: u16 = 0x0503;
/// `rsa_pss_rsae_sha256` (RFC 8446 §4.2.3).
pub const RSA_PSS_RSAE_SHA256: u16 = 0x0804;

/// `rsaEncryption` (RFC 3279 §2.3.1).
const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
/// `id-ecPublicKey` (RFC 5480 §2.1.1).
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// `prime256v1` (RFC 5480 §2.1.1.1).
const OID_PRIME256V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
/// `secp384r1` (RFC 5480 §2.1.1.2).
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
/// `id-Ed25519` (RFC 8410 §3.1).
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// The server-side TLS parameters of one inbound.
///
/// Cloning is cheap: the certificate chain is shared by [`Arc`] through the
/// proxy's per-connection upgrade value and the signer is a shared handle
/// too, so a connection does not re-parse the key material.
#[derive(Clone)]
pub struct TlsServerConfig {
    /// The certificate chain, leaf first (RFC 8446 §4.4.2). Shared so a
    /// clone costs refcount bumps instead of re-copying certificate DER.
    chain: Arc<[Vec<u8>]>,
    /// The key that signs the `CertificateVerify`.
    signer: Arc<dyn CertificateSigner>,
    /// The protocols offered through ALPN, most preferred first. Shared for
    /// the same reason as the chain.
    alpn: Arc<[String]>,
}

impl TlsServerConfig {
    /// A server configuration with `chain` (leaf first) and `signer`.
    pub fn new(chain: Vec<Vec<u8>>, signer: Arc<dyn CertificateSigner>) -> TlsResult<Self> {
        if chain.is_empty() {
            return Err(TlsError::CertificateError(
                "the server certificate chain is empty".into(),
            ));
        }
        Ok(Self {
            chain: chain.into(),
            signer,
            alpn: Arc::from([]),
        })
    }

    /// Load a server configuration from PEM.
    ///
    /// `certificate_pem` holds the leaf certificate, `cert_chain_pem` the
    /// optional intermediates (leaf excluded) and `key_pem` the private key in
    /// PKCS#8, PKCS#1 (`RSA PRIVATE KEY`) or SEC1 (`EC PRIVATE KEY`) form.
    pub fn from_pem(certificate_pem: &str, cert_chain_pem: &str, key_pem: &str) -> TlsResult<Self> {
        let leaf = Certificate::from_pem(certificate_pem)?;
        let mut chain = vec![leaf.der().to_vec()];
        if !cert_chain_pem.trim().is_empty() {
            for certificate in Certificate::bundle_from_pem(cert_chain_pem)? {
                chain.push(certificate.der().to_vec());
            }
        }
        Self::new(chain, signer_from_pem(key_pem)?)
    }

    /// Set the protocols offered through ALPN, most preferred first.
    pub fn with_alpn(mut self, protocols: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.alpn = protocols
            .into_iter()
            .map(Into::into)
            .collect::<Vec<_>>()
            .into();
        self
    }

    /// The certificate chain, leaf first.
    pub fn chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// The protocols offered through ALPN.
    pub fn alpn(&self) -> &[String] {
        &self.alpn
    }

    /// The signature scheme of the configured key.
    pub fn signature_scheme(&self) -> u16 {
        self.signer.signature_scheme()
    }
}

impl std::fmt::Debug for TlsServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServerConfig")
            .field("chain_len", &self.chain.len())
            .field("signature_scheme", &self.signer.signature_scheme())
            .field("alpn", &self.alpn)
            .finish()
    }
}

/// Run a server handshake over `stream` and return the encrypted stream.
///
/// `timeout` bounds the whole handshake (reading the ClientHello, writing
/// the flight and verifying the client Finished).
pub async fn accept<S>(
    stream: S,
    config: TlsServerConfig,
    timeout: Option<Duration>,
) -> TlsResult<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match timeout {
        Some(timeout) => match tokio::time::timeout(timeout, handshake(stream, config)).await {
            Ok(result) => result,
            Err(_) => Err(TlsError::Timeout),
        },
        None => handshake(stream, config).await,
    }
}

/// The handshake itself.
async fn handshake<S>(mut stream: S, config: TlsServerConfig) -> TlsResult<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Phase 1 — the ClientHello (possibly split across records).
    let hello_message = read_client_hello(&mut stream).await?;
    let hello = ClientHello::parse(&mut hello_message.as_slice())?;

    let versions = hello
        .get_extension(Extension::SUPPORTED_VERSIONS)
        .map(|extension| client_supported_versions(&extension.data))
        .unwrap_or_default();
    if !versions.contains(&TLS_1_3) {
        return Err(TlsError::InvalidHandshake(
            "the client did not offer TLS 1.3".into(),
        ));
    }

    // The client must accept the scheme of the key we sign with
    // (RFC 8446 §4.2.3: the server may only use an offered scheme).
    let scheme = config.signer.signature_scheme();
    let offered_schemes = hello
        .get_extension(Extension::SIGNATURE_ALGORITHMS)
        .map(|extension| u16_list(&extension.data))
        .unwrap_or_default();
    if !offered_schemes.contains(&scheme) {
        return Err(TlsError::InvalidHandshake(format!(
            "the client does not accept the certificate signature scheme 0x{scheme:04x}"
        )));
    }

    let (cipher_suite, algorithm) = select_cipher_suite(&hello)?;
    let alpn = select_alpn(&config.alpn, &hello)?;
    // The ClientHello SNI rides the stream for the dokodemo MITM path
    // (core `tlsConn.HandshakeContextServerName` reads
    // `ConnectionState().ServerName`).
    let server_name = hello.server_name();

    // Phase 2 — the X25519 key exchange.
    let peer = hello
        .x25519_key_share()
        .and_then(|entry| entry.x25519_public_key())
        .ok_or_else(|| {
            TlsError::InvalidHandshake("the client offered no X25519 key share".into())
        })?;
    let secret = EphemeralSecret::random();
    let public_key = secret
        .public_key()
        .map_err(|e| TlsError::CryptoError(e.to_string()))?;
    let shared = secret
        .diffie_hellman(&X25519PublicKey::from_bytes(peer))
        .map_err(|e| TlsError::CryptoError(e.to_string()))?;

    let mut handshake = Tls13ServerHandshake::new();
    handshake.set_shared_signer(config.signer.clone());
    if let Some(protocol) = &alpn {
        handshake.set_encrypted_extensions(vec![Extension::alpn(protocol)]);
    }
    handshake.update_transcript(&hello_message)?;

    // Phase 3 — ServerHello (echoing the session id), then the encrypted
    // flight behind a middlebox-compatibility ChangeCipherSpec.
    let mut server_random = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut server_random);
    let server_hello = ServerHello::new(
        Random::from_bytes(server_random),
        hello.session_id.clone(),
        cipher_suite,
        vec![
            Extension::supported_versions_server(TLS_1_3),
            Extension::key_share(NamedGroup::X25519.0, &public_key.to_bytes()),
        ],
    );
    let server_hello_bytes = server_hello.to_bytes();
    let server_hello_record = TlsRecord::handshake(server_hello_bytes.clone()).to_bytes();

    handshake.update_transcript(&server_hello_bytes)?;
    handshake.derive_handshake_keys(shared.as_bytes(), algorithm)?;

    let chain: Vec<&[u8]> = config.chain.iter().map(Vec::as_slice).collect();
    let flight = handshake.generate_encrypted_handshake_with_chain(&chain)?;

    let mut out = BytesMut::with_capacity(server_hello_record.len() + 6 + flight.len());
    out.extend_from_slice(&server_hello_record);
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    out.extend_from_slice(&flight);
    stream.write_all(&out).await?;
    stream.flush().await?;

    // Phase 4 — the client Finished and the application traffic keys.
    read_client_finished(&mut stream, &mut handshake).await?;
    handshake.derive_application_keys()?;

    let client_keys = handshake
        .take_client_app_keys()
        .ok_or_else(|| TlsError::CryptoError("missing client application keys".into()))?;
    let server_keys = handshake
        .take_server_app_keys()
        .ok_or_else(|| TlsError::CryptoError("missing server application keys".into()))?;

    TlsStream::new_server(
        stream,
        client_keys,
        server_keys,
        algorithm,
        alpn,
        server_name,
    )
}

/// Read the ClientHello, reassembling a handshake message that spans records.
async fn read_client_hello<S>(stream: &mut S) -> TlsResult<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut payload = Vec::new();
    loop {
        let record = read_record(stream).await?;
        match ContentType::from_byte(record[0])? {
            // Middlebox compatibility only.
            ContentType::ChangeCipherSpec => continue,
            ContentType::Alert => {
                return Err(TlsError::InvalidHandshake(
                    "the client sent an alert before the ClientHello".into(),
                ));
            }
            ContentType::Handshake => payload.extend_from_slice(&record[RECORD_HEADER_SIZE..]),
            other => {
                return Err(TlsError::InvalidRecord(format!(
                    "unexpected record type {other:?} before the ClientHello"
                )));
            }
        }

        if payload.len() >= 4 {
            let length = ((payload[1] as usize) << 16)
                | ((payload[2] as usize) << 8)
                | (payload[3] as usize);
            if payload.len() >= 4 + length {
                payload.truncate(4 + length);
                return Ok(payload);
            }
        }
        if payload.len() > MAX_CLIENT_HELLO {
            return Err(TlsError::InvalidHandshake(
                "the ClientHello exceeds the size limit".into(),
            ));
        }
    }
}

/// Read and verify the client's encrypted Finished.
async fn read_client_finished<S>(
    stream: &mut S,
    handshake: &mut Tls13ServerHandshake,
) -> TlsResult<()>
where
    S: AsyncRead + Unpin,
{
    let mut decryptor = handshake.client_decryptor()?;
    loop {
        let record = read_record(stream).await?;
        let header: [u8; RECORD_HEADER_SIZE] = record[..RECORD_HEADER_SIZE]
            .try_into()
            .expect("read_record returns a complete record");
        match header[0] {
            // Middlebox compatibility only.
            0x14 => continue,
            0x15 => {
                return Err(TlsError::InvalidHandshake(
                    "the client sent an alert during the handshake".into(),
                ));
            }
            0x17 => {}
            other => {
                return Err(TlsError::InvalidRecord(format!(
                    "unexpected record type 0x{other:02x} instead of the client Finished"
                )));
            }
        }

        let (inner_type, plaintext) = decryptor.decrypt(&record[RECORD_HEADER_SIZE..], &header)?;
        if inner_type != ContentType::Handshake {
            return Err(TlsError::InvalidRecord(format!(
                "unexpected inner content type {inner_type:?} instead of the client Finished"
            )));
        }

        let mut cursor = plaintext.as_ref();
        let Some(&type_byte) = plaintext.first() else {
            return Err(TlsError::InvalidHandshake(
                "the client sent an empty handshake record".into(),
            ));
        };
        let message_type = HandshakeType::from_byte(type_byte)?;
        if message_type != HandshakeType::Finished {
            return Err(TlsError::InvalidHandshake(format!(
                "expected the client Finished, got {message_type:?}"
            )));
        }
        let finished = Finished::parse(&mut cursor)?;
        handshake.verify_client_finished(&finished.verify_data)?;
        return Ok(());
    }
}

/// Select the cipher suite: the CPU-preferred SHA-256 suite the client offers.
fn select_cipher_suite(hello: &ClientHello) -> TlsResult<(CipherSuite, AeadAlgorithm)> {
    let preferred = AeadAlgorithm::preferred_for_cpu();
    let candidates = match preferred {
        AeadAlgorithm::Aes128Gcm => [AeadAlgorithm::Aes128Gcm, AeadAlgorithm::ChaCha20Poly1305],
        // TLS_AES_256_GCM_SHA384 has a SHA-384 transcript/key schedule; this
        // stack is SHA-256 only, so it is never selected.
        AeadAlgorithm::ChaCha20Poly1305 | AeadAlgorithm::Aes256Gcm => {
            [AeadAlgorithm::ChaCha20Poly1305, AeadAlgorithm::Aes128Gcm]
        }
    };
    for algorithm in candidates {
        let suite = CipherSuite::for_algorithm(algorithm);
        if hello.cipher_suites.contains(&suite) {
            return Ok((suite, algorithm));
        }
    }
    Err(TlsError::InvalidHandshake(
        "the client offered no supported TLS 1.3 cipher suite".into(),
    ))
}

/// Select the ALPN protocol in server preference order.
///
/// A client that sends no ALPN extension selects nothing and the handshake
/// continues; a non-empty client offer must intersect the configured list
/// (RFC 7301 §3.2). An empty configured list selects nothing.
fn select_alpn(configured: &[String], hello: &ClientHello) -> TlsResult<Option<String>> {
    if configured.is_empty() {
        return Ok(None);
    }
    let offered = hello.alpn_protocols();
    if offered.is_empty() {
        return Ok(None);
    }
    for protocol in configured {
        if offered.iter().any(|offered| offered == protocol) {
            return Ok(Some(protocol.clone()));
        }
    }
    Err(TlsError::InvalidHandshake(
        "no application protocol in common".into(),
    ))
}

/// The `supported_versions` version list of a client (1-byte length prefix).
fn client_supported_versions(data: &[u8]) -> Vec<u16> {
    if data.is_empty() {
        return Vec::new();
    }
    let length = (data[0] as usize).min(data.len() - 1);
    data[1..1 + length]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_be_bytes(*chunk))
        .collect()
}

/// A `SignatureScheme` list (2-byte length prefix, RFC 8446 §4.2.3).
fn u16_list(data: &[u8]) -> Vec<u16> {
    if data.len() < 2 {
        return Vec::new();
    }
    let length = u16::from_be_bytes([data[0], data[1]]) as usize;
    let body = &data[2..data.len().min(2 + length)];
    body.as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_be_bytes(*chunk))
        .collect()
}

/// Load the `CertificateVerify` signer from a PEM private key.
///
/// The dispatch is by PEM label first (`PRIVATE KEY` → PKCS#8, otherwise
/// PKCS#1/SEC1), then, for PKCS#8, by the key algorithm OID.
pub fn signer_from_pem(pem: &str) -> TlsResult<Arc<dyn CertificateSigner>> {
    let (label, der) = pem_block(pem)?;
    match label.as_str() {
        "PRIVATE KEY" => signer_from_pkcs8(&der),
        "RSA PRIVATE KEY" => rsa_signer_from_pkcs1(&der),
        "EC PRIVATE KEY" => ecdsa_signer_from_sec1(&der),
        other => Err(TlsError::CertificateError(format!(
            "unsupported PEM private key type {other:?}"
        ))),
    }
}

/// Decode the first PEM block: its label and DER body.
fn pem_block(pem: &str) -> TlsResult<(String, Vec<u8>)> {
    let mut label: Option<String> = None;
    let mut body = String::new();
    for line in pem.lines() {
        let line = line.trim();
        if let Some(rest) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|rest| rest.strip_suffix("-----"))
        {
            label = Some(rest.to_string());
        } else if line.starts_with("-----END ") || line.is_empty() {
            continue;
        } else if label.is_some() {
            body.push_str(line);
        }
    }
    let label = label
        .ok_or_else(|| TlsError::CertificateError("the private key has no PEM block".into()))?;

    use base64::Engine as _;
    let der = base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|e| TlsError::CertificateError(format!("invalid private key base64: {e}")))?;
    Ok((label, der))
}

/// Dispatch a PKCS#8 key by its algorithm OID.
fn signer_from_pkcs8(der: &[u8]) -> TlsResult<Arc<dyn CertificateSigner>> {
    use der::Decode;

    let info = pkcs8::PrivateKeyInfo::from_der(der)
        .map_err(|e| TlsError::CertificateError(format!("invalid PKCS#8 private key: {e}")))?;
    match info.algorithm.oid {
        OID_RSA_ENCRYPTION => rsa_signer_from_pkcs8(der),
        OID_EC_PUBLIC_KEY => {
            let parameters = info.algorithm.parameters.ok_or_else(|| {
                TlsError::CertificateError("EC private key without curve parameters".into())
            })?;
            let curve = parameters
                .decode_as::<ObjectIdentifier>()
                .map_err(|e| TlsError::CertificateError(format!("invalid EC curve: {e}")))?;
            match curve {
                OID_PRIME256V1 => ecdsa_p256_signer_from_pkcs8(der),
                OID_SECP384R1 => ecdsa_p384_signer_from_pkcs8(der),
                other => Err(TlsError::CertificateError(format!(
                    "unsupported EC curve {other}"
                ))),
            }
        }
        OID_ED25519 => {
            use der::asn1::OctetStringRef;

            // RFC 8410 §7: the PKCS#8 private key is an OCTET STRING
            // wrapping the 32-byte signing seed.
            let seed = OctetStringRef::from_der(info.private_key).map_err(|e| {
                TlsError::CertificateError(format!("invalid Ed25519 private key: {e}"))
            })?;
            let key = Ed25519Keypair::try_from_slice(seed.as_bytes()).map_err(|e| {
                TlsError::CertificateError(format!("invalid Ed25519 key length: {e}"))
            })?;
            Ok(Arc::new(Ed25519Signer(key)))
        }
        other => Err(TlsError::CertificateError(format!(
            "unsupported private key algorithm {other}"
        ))),
    }
}

/// Load an RSA private key in PKCS#1 (`RSA PRIVATE KEY`) form.
fn rsa_signer_from_pkcs1(der: &[u8]) -> TlsResult<Arc<dyn CertificateSigner>> {
    use rsa::pkcs1::DecodeRsaPrivateKey;

    let key = rsa::RsaPrivateKey::from_pkcs1_der(der)
        .map_err(|e| TlsError::CertificateError(format!("invalid RSA private key: {e}")))?;
    Ok(rsa_pss_signer(key))
}

/// Load an RSA private key in PKCS#8 form.
fn rsa_signer_from_pkcs8(der: &[u8]) -> TlsResult<Arc<dyn CertificateSigner>> {
    use rsa::pkcs8::DecodePrivateKey;

    let key = rsa::RsaPrivateKey::from_pkcs8_der(der)
        .map_err(|e| TlsError::CertificateError(format!("invalid RSA private key: {e}")))?;
    Ok(rsa_pss_signer(key))
}

fn rsa_pss_signer(key: rsa::RsaPrivateKey) -> Arc<dyn CertificateSigner> {
    Arc::new(RsaPssSigner {
        key: rsa::pss::SigningKey::<sha2::Sha256>::new(key),
    })
}

fn ecdsa_p256_signer_from_pkcs8(der: &[u8]) -> TlsResult<Arc<dyn CertificateSigner>> {
    use p256::pkcs8::DecodePrivateKey;

    let key = p256::ecdsa::SigningKey::from_pkcs8_der(der)
        .map_err(|e| TlsError::CertificateError(format!("invalid P-256 private key: {e}")))?;
    Ok(Arc::new(EcdsaP256Signer(key)))
}

fn ecdsa_p384_signer_from_pkcs8(der: &[u8]) -> TlsResult<Arc<dyn CertificateSigner>> {
    use p384::pkcs8::DecodePrivateKey;

    let key = p384::ecdsa::SigningKey::from_pkcs8_der(der)
        .map_err(|e| TlsError::CertificateError(format!("invalid P-384 private key: {e}")))?;
    Ok(Arc::new(EcdsaP384Signer(key)))
}

/// Load an EC private key in SEC1 (`EC PRIVATE KEY`) form.
fn ecdsa_signer_from_sec1(der: &[u8]) -> TlsResult<Arc<dyn CertificateSigner>> {
    if let Ok(key) = p256::SecretKey::from_sec1_der(der) {
        return Ok(Arc::new(EcdsaP256Signer(p256::ecdsa::SigningKey::from(
            key,
        ))));
    }
    if let Ok(key) = p384::SecretKey::from_sec1_der(der) {
        return Ok(Arc::new(EcdsaP384Signer(p384::ecdsa::SigningKey::from(
            key,
        ))));
    }
    Err(TlsError::CertificateError(
        "invalid SEC1 EC private key (expected P-256 or P-384)".into(),
    ))
}

/// An RSA-PSS (`rsa_pss_rsae_sha256`) signer.
struct RsaPssSigner {
    key: rsa::pss::SigningKey<sha2::Sha256>,
}

impl CertificateSigner for RsaPssSigner {
    fn signature_scheme(&self) -> u16 {
        RSA_PSS_RSAE_SHA256
    }

    fn sign(&self, content: &[u8]) -> TlsResult<Vec<u8>> {
        use rsa::signature::{RandomizedSigner, SignatureEncoding};

        let signature = self
            .key
            .try_sign_with_rng(&mut rand::rngs::OsRng, content)
            .map_err(|e| TlsError::CryptoError(format!("RSA-PSS signing failed: {e}")))?;
        Ok(signature.to_vec())
    }
}

/// An ECDSA P-256 (`ecdsa_secp256r1_sha256`) signer.
struct EcdsaP256Signer(p256::ecdsa::SigningKey);

impl CertificateSigner for EcdsaP256Signer {
    fn signature_scheme(&self) -> u16 {
        ECDSA_SECP256R1_SHA256
    }

    fn sign(&self, content: &[u8]) -> TlsResult<Vec<u8>> {
        ecdsa_p256_sign(&self.0, content)
    }
}

/// An ECDSA P-384 (`ecdsa_secp384r1_sha384`) signer.
struct EcdsaP384Signer(p384::ecdsa::SigningKey);

impl CertificateSigner for EcdsaP384Signer {
    fn signature_scheme(&self) -> u16 {
        ECDSA_SECP384R1_SHA384
    }

    fn sign(&self, content: &[u8]) -> TlsResult<Vec<u8>> {
        ecdsa_p384_sign(&self.0, content)
    }
}

/// Sign `content` with an ECDSA P-256 key, DER-encoded (RFC 8446 §4.4.3
/// requires the `DER` form, not the fixed-width `r || s` one).
fn ecdsa_p256_sign(key: &p256::ecdsa::SigningKey, content: &[u8]) -> TlsResult<Vec<u8>> {
    use p256::ecdsa::signature::Signer;

    let signature: p256::ecdsa::Signature = key
        .try_sign(content)
        .map_err(|e| TlsError::CryptoError(format!("ECDSA P-256 signing failed: {e}")))?;
    Ok(signature.to_der().as_bytes().to_vec())
}

/// Sign `content` with an ECDSA P-384 key, DER-encoded.
fn ecdsa_p384_sign(key: &p384::ecdsa::SigningKey, content: &[u8]) -> TlsResult<Vec<u8>> {
    use p384::ecdsa::signature::Signer;

    let signature: p384::ecdsa::Signature = key
        .try_sign(content)
        .map_err(|e| TlsError::CryptoError(format!("ECDSA P-384 signing failed: {e}")))?;
    Ok(signature.to_der().as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::io::AsyncReadExt;

    use crate::tls_client::{TlsClient, TlsClientConfig};
    use crate::x509::TrustStore;

    fn fixture(name: &str) -> String {
        let path = format!("{}/tests/fixtures/pki/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
    }

    fn server_config(certificate: &str, key: &str, alpn: &[&str]) -> TlsServerConfig {
        TlsServerConfig::from_pem(&fixture(certificate), "", &fixture(key))
            .expect("the test PKI must load")
            .with_alpn(alpn.iter().copied())
    }

    fn root_store() -> TrustStore {
        let mut store = TrustStore::empty();
        store
            .add_pem(&fixture("root-ca.pem"))
            .expect("the root certificate must load");
        store
    }

    /// Run a handshake plus one echo and return `(client ALPN, server ALPN,
    /// echoed bytes)`. `size` bounds the echoed payload; anything above one
    /// record's ciphertext (22 bytes) drives the caller-buffer fast path on
    /// both sides.
    async fn handshake_and_echo_sized(
        server: TlsServerConfig,
        server_name: &str,
        client_alpn: &[&str],
        size: usize,
    ) -> TlsResult<(Option<String>, Option<String>, Vec<u8>)> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut stream = accept(server_io, server, Some(Duration::from_secs(10))).await?;
            // A read buffer larger than the payload engages the fast path
            // (the relay's oversized read buffers do the same); plain
            // `read()` hands the whole buffer to poll_read, unlike
            // `read_exact`, whose window is exactly the missing bytes.
            let mut buffer = vec![0u8; size + 64];
            let mut got = 0;
            while got < size {
                let n = stream.read(&mut buffer[got..]).await?;
                if n == 0 {
                    return Err(TlsError::InvalidRecord("peer hung up".into()));
                }
                got += n;
            }
            stream.write_all(&buffer[..size]).await?;
            stream.flush().await?;
            Ok::<_, TlsError>((
                stream.alpn_protocol().map(str::to_string),
                stream.server_name().map(str::to_string),
            ))
        });

        let config = TlsClientConfig::new(server_name)
            .with_trust_store(root_store())
            .with_alpn_protocols(client_alpn.iter().copied());
        let mut stream = TlsClient::new(client_io, config)
            .with_timeout(Duration::from_secs(10))
            .connect()
            .await?;

        let payload: Vec<u8> = (0..size).map(|i| (i * 7 % 251) as u8).collect();
        stream.write_all(&payload).await?;
        stream.flush().await?;
        let mut buffer = vec![0u8; size + 64];
        let mut got = 0;
        while got < size {
            let n = stream.read(&mut buffer[got..]).await?;
            if n == 0 {
                return Err(TlsError::InvalidRecord("peer hung up".into()));
            }
            got += n;
        }

        let server_alpn = server_task.await.unwrap()?;
        Ok((
            stream.alpn_protocol().map(str::to_string),
            server_alpn.0,
            buffer[..size].to_vec(),
        ))
    }

    #[tokio::test]
    async fn a_full_size_echo_stays_byte_exact_through_the_fast_path() {
        // 64 bytes of payload against a 64+64-byte read buffer: the read
        // side has room for the whole ciphertext, so both directions
        // decrypt the caller's buffer directly (the fast path).
        let (_client_alpn, _server_alpn, echoed) = handshake_and_echo_sized(
            server_config("leaf-direct.pem", "leaf-direct-key.pem", &[]),
            "direct.example.com",
            &[],
            64,
        )
        .await
        .expect("the roundtrip must succeed");
        let expected: Vec<u8> = (0..64).map(|i| (i * 7 % 251) as u8).collect();
        assert_eq!(echoed, expected);
    }

    /// Run a handshake plus one echo and return `(client ALPN, server ALPN,
    /// echoed bytes)`.
    async fn handshake_and_echo(
        server: TlsServerConfig,
        server_name: &str,
        client_alpn: &[&str],
    ) -> TlsResult<(Option<String>, Option<String>, Vec<u8>)> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut stream = accept(server_io, server, Some(Duration::from_secs(10))).await?;
            let mut buffer = [0u8; 5];
            stream.read_exact(&mut buffer).await?;
            stream.write_all(&buffer).await?;
            stream.flush().await?;
            Ok::<_, TlsError>((
                stream.alpn_protocol().map(str::to_string),
                stream.server_name().map(str::to_string),
            ))
        });

        let config = TlsClientConfig::new(server_name)
            .with_trust_store(root_store())
            .with_alpn_protocols(client_alpn.iter().copied());
        let mut stream = TlsClient::new(client_io, config)
            .with_timeout(Duration::from_secs(10))
            .connect()
            .await?;

        stream.write_all(b"hello").await?;
        stream.flush().await?;
        let mut buffer = [0u8; 5];
        stream.read_exact(&mut buffer).await?;

        let server_alpn = server_task.await.unwrap()?;
        Ok((
            stream.alpn_protocol().map(str::to_string),
            server_alpn.0,
            buffer.to_vec(),
        ))
    }

    /// The server-side stream exposes the ClientHello SNI — the dokodemo
    /// MITM rewrite reads it. The existing ALPN round-trip is
    /// kept as the echo target.
    #[tokio::test]
    async fn the_server_stream_carries_the_client_hello_server_name() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = server_config("leaf-direct.pem", "leaf-direct-key.pem", &["http/1.1"]);
        let server_task = tokio::spawn(async move {
            let stream = accept(server_io, server, Some(Duration::from_secs(10))).await?;
            Ok::<_, TlsError>((
                stream.server_name().map(str::to_string),
                stream.alpn_protocol().map(str::to_string),
            ))
        });
        let config = TlsClientConfig::new("direct.example.com")
            .with_trust_store(root_store())
            .with_alpn_protocols(["http/1.1"]);
        let mut client = TlsClient::new(client_io, config)
            .with_timeout(Duration::from_secs(10))
            .connect()
            .await
            .expect("the handshake must succeed");
        client.write_all(b"x").await.expect("write must flush");
        let (server_name, server_alpn) = server_task.await.unwrap().expect("server ok");
        assert_eq!(server_name.as_deref(), Some("direct.example.com"));
        assert_eq!(server_alpn.as_deref(), Some("http/1.1"));
    }

    #[tokio::test]
    async fn the_server_completes_a_handshake_and_carries_application_data() {
        let (client_alpn, server_alpn, echoed) = handshake_and_echo(
            server_config("leaf-direct.pem", "leaf-direct-key.pem", &[]),
            "direct.example.com",
            &[],
        )
        .await
        .expect("the handshake must succeed");

        assert_eq!(client_alpn, None);
        assert_eq!(server_alpn, None);
        assert_eq!(echoed, b"hello");
    }

    #[tokio::test]
    async fn the_server_selects_the_alpn_protocol_in_its_own_preference_order() {
        let server = server_config(
            "leaf-direct.pem",
            "leaf-direct-key.pem",
            &["h2", "http/1.1"],
        );
        let (client_alpn, server_alpn, echoed) =
            handshake_and_echo(server, "direct.example.com", &["http/1.1", "h2"])
                .await
                .expect("the ALPN must negotiate");

        assert_eq!(client_alpn.as_deref(), Some("h2"));
        assert_eq!(server_alpn.as_deref(), Some("h2"));
        assert_eq!(echoed, b"hello");
    }

    #[tokio::test]
    async fn the_server_continues_when_the_client_offers_no_alpn() {
        // Negotiation is skipped when the client sends no extension, even
        // with a configured list; only an offer without a common protocol
        // fails.
        let server = server_config("leaf-direct.pem", "leaf-direct-key.pem", &["h2"]);
        let (client_alpn, server_alpn, echoed) =
            handshake_and_echo(server, "direct.example.com", &[])
                .await
                .expect("a client without ALPN must be accepted");

        assert_eq!(client_alpn, None);
        assert_eq!(server_alpn, None);
        assert_eq!(echoed, b"hello");
    }

    #[tokio::test]
    async fn the_server_rejects_a_client_without_a_common_alpn_protocol() {
        let server = server_config("leaf-direct.pem", "leaf-direct-key.pem", &["h2"]);
        let result = handshake_and_echo(server, "direct.example.com", &["http/1.1"]).await;
        assert!(result.is_err(), "no common ALPN protocol must fail");
    }

    #[tokio::test]
    async fn the_server_signs_with_an_ecdsa_p256_key() {
        // The ECDSA leaf is issued by the intermediate, so the server sends
        // the whole chain; the client only holds the root.
        let server = TlsServerConfig::from_pem(
            &fixture("leaf-ecdsa.pem"),
            &fixture("intermediate-ca.pem"),
            &fixture("leaf-ecdsa-key.pem"),
        )
        .expect("the test PKI must load");

        let (_, _, echoed) = handshake_and_echo(server, "ecdsa.example.com", &[])
            .await
            .expect("an ECDSA certificate must work");
        assert_eq!(echoed, b"hello");
    }

    #[tokio::test]
    async fn an_empty_encrypted_client_handshake_errors_not_panics() {
        use crate::tls13_client::Tls13ClientHandshake;
        use std::io::Cursor;
        use xray_crypto::aead::AeadAlgorithm;

        // Both sides derive the same client handshake keys from an identical
        // transcript prefix. The server then generates a (certificate-less)
        // flight solely to enter SentEncryptedHandshake.
        let client_hello = [0x01, 0x00, 0x00, 0x00];
        let server_hello = [0x02, 0x00, 0x00, 0x00];
        let shared = [0x42u8; 32];
        let algorithm = AeadAlgorithm::Aes128Gcm;

        let mut handshake = Tls13ServerHandshake::new();
        handshake
            .update_transcript(&client_hello)
            .expect("update client hello transcript");
        handshake
            .update_transcript(&server_hello)
            .expect("update server hello transcript");
        handshake
            .derive_handshake_keys(&shared, algorithm)
            .expect("handshake keys derive");
        handshake
            .generate_encrypted_handshake_with_chain(&[])
            .expect("the server state enters SentEncryptedHandshake");

        let mut client = Tls13ClientHandshake::new();
        client
            .update_transcript(&client_hello)
            .expect("update client hello transcript");
        client
            .update_transcript(&server_hello)
            .expect("update server hello transcript");
        client
            .derive_handshake_keys(&shared, algorithm)
            .expect("client handshake keys derive");
        let empty_record = client
            .client_encryptor()
            .expect("client encryptor")
            .encrypt(ContentType::Handshake, &[])
            .expect("an authenticated empty handshake record");

        let mut stream = Cursor::new(empty_record);
        let error = read_client_finished(&mut stream, &mut handshake)
            .await
            .expect_err("an empty client handshake must be rejected");
        assert!(
            matches!(error, TlsError::InvalidHandshake(_)),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn the_signer_scheme_follows_the_key_algorithm() {
        let rsa = signer_from_pem(&fixture("leaf-direct-key.pem")).unwrap();
        assert_eq!(rsa.signature_scheme(), RSA_PSS_RSAE_SHA256);

        let ecdsa = signer_from_pem(&fixture("leaf-ecdsa-key.pem")).unwrap();
        assert_eq!(ecdsa.signature_scheme(), ECDSA_SECP256R1_SHA256);
    }

    /// The accepted-connection path clones the server config; that clone
    /// must only bump refcounts over the certificate chain and ALPN.
    #[test]
    fn cloning_the_server_config_shares_the_chain_and_alpn() {
        let config = server_config("leaf-direct.pem", "leaf-direct-key.pem", &["h2"]);
        let (clone, allocations) = crate::test_alloc::allocations_during(|| config.clone());
        assert_eq!(allocations, 0, "the config clone must not copy DER");
        assert_eq!(clone.chain()[0].as_ptr(), config.chain()[0].as_ptr());
        assert_eq!(clone.alpn()[0].as_ptr(), config.alpn()[0].as_ptr());
    }

    #[test]
    fn a_config_without_a_certificate_is_rejected() {
        let signer = signer_from_pem(&fixture("leaf-direct-key.pem")).unwrap();
        assert!(TlsServerConfig::new(Vec::new(), signer).is_err());
        assert!(TlsServerConfig::from_pem("", "", &fixture("leaf-direct-key.pem")).is_err());
    }
}
