//! REALITY protocol client implementation.
//!
//! This module provides the client-side implementation of the REALITY protocol.

use crate::REALITY_B64;
use crate::auth::{AuthKey, ENCRYPTED_SESSION_ID_SIZE, SessionIdPlaintext};
use crate::config::RealityClientConfig;
use crate::error::{RealityError, RealityResult};
use xray_crypto::ecdh::SharedSecret;
use xray_crypto::ecdh::{EphemeralSecret, X25519PublicKey};
use xray_crypto::mlkem::{
    Mlkem768Ciphertext, Mlkem768Keypair, MlkemSharedSecret, mlkem768_decapsulate, mlkem768_keypair,
};
use xray_tls::hybrid::{
    ClientHybridShare, MLKEM768_ENCAPS_KEY_SIZE, X25519_MLKEM768_SHARED_SECRET_LEN,
    hybrid_shared_secret, parse_server_share,
};
use zeroize::Zeroizing;

/// REALITY client for establishing connections.
pub struct RealityClient {
    /// Client configuration.
    config: RealityClientConfig,
    /// Server public key.
    server_public: X25519PublicKey,
    /// Parsed short ID.
    short_id: Vec<u8>,
    /// Whether this fingerprint preset reuses the TLS ephemeral key for the
    /// hybrid share instead of drawing a second one. Resolved once here:
    /// the fingerprint name is immutable config, so matching it per
    /// handshake was an allocation on every dial.
    reuse_hybrid_ephemeral: bool,
}

impl RealityClient {
    /// Create a new REALITY client.
    pub fn new(config: RealityClientConfig) -> RealityResult<Self> {
        config.validate().map_err(RealityError::Config)?;

        // Decode server public key (base64url, no padding)
        let public_bytes = base64::Engine::decode(&REALITY_B64, &config.public_key)
            .map_err(|_| RealityError::InvalidPublicKey)?;

        let server_public = X25519PublicKey::try_from_slice(&public_bytes)
            .map_err(|_| RealityError::InvalidPublicKey)?;

        let short_id = hex::decode(&config.short_id).map_err(|_| RealityError::InvalidShortId)?;
        let reuse_hybrid_ephemeral = matches!(
            config.fingerprint.to_ascii_lowercase().as_str(),
            "firefox" | "firefox148" | "firefox120" | "safari" | "safari26"
        );

        Ok(Self {
            config,
            server_public,
            short_id,
            reuse_hybrid_ephemeral,
        })
    }

    /// Get the server name for SNI.
    pub fn server_name(&self) -> &str {
        &self.config.server_name
    }

    /// Get the short ID.
    pub fn short_id(&self) -> &[u8] {
        &self.short_id
    }

    /// Start a new handshake session.
    ///
    /// This generates an ephemeral key pair. The AuthKey is derived later
    /// when the ClientHello random is available, and the ephemeral secret is
    /// kept so it can also agree with the server's per-connection ephemeral
    /// key (TLS 1.3 key schedule).
    ///
    /// # Errors
    ///
    /// Returns an error if key generation or ECDH computation fails.
    pub fn start_handshake(&self) -> RealityResult<ClientHandshake> {
        let ephemeral = EphemeralSecret::random();
        let client_public = ephemeral.public_key()?;

        // Compute shared secret with the server's STATIC key (AuthKey material).
        // The secret is not consumed: REALITY needs a second agreement with
        // the server's ephemeral key from ServerHello.
        let shared_secret = ephemeral.diffie_hellman_ref(&self.server_public)?;

        let session_plaintext = SessionIdPlaintext::now(&self.short_id);

        // Post-quantum hybrid: always generate an ML-KEM-768 keypair so the
        // ClientHello offers an X25519MLKEM768 share. Servers that require
        // such a share treat a handshake without one as a spider probe;
        // servers that do not require it simply ignore it. The peer may
        // still negotiate plain X25519.
        let mlkem = Some(mlkem768_keypair());
        let hybrid_ephemeral = if self.reuse_hybrid_ephemeral {
            None
        } else {
            Some(EphemeralSecret::random())
        };
        let hybrid_public = match &hybrid_ephemeral {
            Some(secret) => secret.public_key()?.to_bytes(),
            None => client_public.to_bytes(),
        };

        Ok(ClientHandshake {
            ephemeral,
            hybrid_ephemeral,
            hybrid_public,
            client_public,
            shared_secret,
            session_plaintext,
            server_name: self.config.server_name.clone(),
            mlkem,
        })
    }
}

/// Active client handshake session.
///
/// This holds the state needed to complete a REALITY handshake.
pub struct ClientHandshake {
    /// Client ephemeral secret (kept for the TLS 1.3 key agreement with the
    /// server's per-connection ephemeral key).
    ephemeral: EphemeralSecret,
    /// Independent hybrid secret for Chrome; other presets reuse `ephemeral`.
    hybrid_ephemeral: Option<EphemeralSecret>,
    /// X25519 public key for the hybrid share.
    hybrid_public: [u8; 32],
    /// Client ephemeral public key (sent in the key_share extension).
    pub client_public: X25519PublicKey,
    /// ECDH shared secret with the server's static key (AuthKey material).
    shared_secret: SharedSecret,
    /// Session ID plaintext.
    session_plaintext: SessionIdPlaintext,
    /// Server name for SNI.
    pub server_name: String,
    /// ML-KEM-768 keypair backing the X25519MLKEM768 share (always present;
    /// the server may still negotiate plain X25519).
    mlkem: Option<Mlkem768Keypair>,
}

impl ClientHandshake {
    /// Get the client's ephemeral public key bytes.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.client_public.to_bytes()
    }

    /// Get the ML-KEM-768 encapsulation key for the hybrid key share.
    pub fn mlkem_encaps_key(&self) -> Option<[u8; MLKEM768_ENCAPS_KEY_SIZE]> {
        self.mlkem
            .as_ref()
            .map(|k| k.encaps_key.as_bytes().to_owned())
    }

    /// Derive AuthKey using random as salt and encrypt the session ID.
    ///
    /// AuthKey is derived using HKDF with random\[:20\] as salt.
    ///
    /// # Arguments
    /// * `random` - The 32-byte random field from ClientHello
    /// * `client_hello_raw` - The ClientHello bytes (with zero session_id for AAD)
    ///
    /// # Returns
    /// * (AuthKey, encrypted session ID)
    pub fn encrypt_session_id(
        &self,
        random: &[u8; 32],
        client_hello_raw: &[u8],
    ) -> RealityResult<(AuthKey, [u8; ENCRYPTED_SESSION_ID_SIZE])> {
        let auth_key = AuthKey::derive_with_salt(&self.shared_secret, random);

        let encrypted = crate::auth::encrypt_session_id(
            &auth_key,
            random,
            client_hello_raw,
            &self.session_plaintext,
        )?;

        Ok((auth_key, encrypted))
    }

    /// Perform the TLS 1.3 key agreement with the server's per-connection
    /// ephemeral public key from ServerHello's key_share extension.
    ///
    /// The result feeds the TLS 1.3 key schedule as the ECDHE shared secret
    /// (RFC 8446 §7.1); it is independent of the AuthKey.
    pub fn tls_key_agreement(
        &self,
        server_ephemeral_public: &X25519PublicKey,
    ) -> RealityResult<SharedSecret> {
        Ok(self.ephemeral.diffie_hellman_ref(server_ephemeral_public)?)
    }

    /// Complete the X25519MLKEM768 hybrid key agreement against a server
    /// key share (1120 bytes: ML-KEM-768 ciphertext || X25519 public key).
    ///
    /// Returns the 64-byte shared secret (ML-KEM || X25519) for the TLS 1.3
    /// key schedule, per draft-ietf-tls-ecdhe-mlkem §3.1.3.
    pub fn tls_key_agreement_mlkem768(
        &self,
        server_share: &[u8],
    ) -> RealityResult<[u8; X25519_MLKEM768_SHARED_SECRET_LEN]> {
        Ok(*self.hybrid_handshake_secret(server_share)?)
    }

    pub(crate) fn hybrid_handshake_secret(
        &self,
        server_share: &[u8],
    ) -> RealityResult<Zeroizing<[u8; X25519_MLKEM768_SHARED_SECRET_LEN]>> {
        let decaps_key = self.mlkem.as_ref().ok_or_else(|| {
            RealityError::HandshakeFailed(
                "server selected X25519MLKEM768 but no ML-KEM keypair is available".into(),
            )
        })?;
        let (ciphertext, server_x25519) = parse_server_share(server_share).map_err(|e| {
            RealityError::HandshakeFailed(format!("invalid hybrid server share: {e}"))
        })?;
        let ss_mlkem: MlkemSharedSecret = mlkem768_decapsulate(
            &Mlkem768Ciphertext::from_bytes(ciphertext),
            &decaps_key.decaps_key,
        )
        .map_err(|e| RealityError::HandshakeFailed(format!("ML-KEM decapsulation failed: {e}")))?;
        let server_public = X25519PublicKey::from_bytes(server_x25519);
        let ss_x25519 = self
            .hybrid_ephemeral
            .as_ref()
            .unwrap_or(&self.ephemeral)
            .diffie_hellman_ref(&server_public)?;
        Ok(Zeroizing::new(hybrid_shared_secret(
            ss_mlkem.as_bytes(),
            ss_x25519.as_bytes(),
        )))
    }

    /// Return the hybrid (ML-KEM + X25519) client key share held by this client.
    pub fn hybrid_client_share(&self) -> Option<ClientHybridShare> {
        self.mlkem.as_ref().map(|k| ClientHybridShare {
            encaps_key: k.encaps_key.as_bytes().to_owned(),
            x25519_public: self.hybrid_public,
        })
    }
}

impl std::fmt::Debug for RealityClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityClient")
            .field("server_name", &self.config.server_name)
            .finish()
    }
}

impl std::fmt::Debug for ClientHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientHandshake")
            .field("server_name", &self.server_name)
            .field("client_public", &"[redacted]")
            .finish()
    }
}
