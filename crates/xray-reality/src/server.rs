//! REALITY protocol server implementation.
//!
//! This module provides the server-side implementation of the REALITY protocol.

use bytes::Bytes;

use crate::REALITY_B64;
use crate::auth::{self, AuthKey, ENCRYPTED_SESSION_ID_SIZE};
use crate::config::{RealityConfig, parse_short_id};
use crate::error::{RealityError, RealityResult};
use crate::fallback::FallbackLimits;
use xray_crypto::aead::AeadAlgorithm;
use xray_crypto::ecdh::{X25519PublicKey, X25519StaticSecret};
use xray_crypto::mldsa::Mldsa65SigningKey;
use xray_tls::CipherSuite;
use xray_tls::extensions::{Extension, KeyShareEntry};
use xray_tls::handshake::{ClientHello, Random, ServerHello, SessionId};
use xray_tls::hybrid::{MLKEM768_ENCAPS_KEY_SIZE, X25519_MLKEM768_CLIENT_SHARE_LEN};
use xray_tls::record::TlsRecord;
use zeroize::Zeroizing;

/// REALITY server for handling incoming connections.
pub struct RealityServer {
    /// Server configuration.
    config: RealityConfig,
    /// Server private key.
    private_key: X25519StaticSecret,
    /// Allowed short IDs (decoded).
    short_ids: Vec<Vec<u8>>,
    /// ML-DSA-65 signing key when `mldsa65Seed` is configured; the temporary
    /// certificate then carries the post-quantum signature extension.
    mldsa65_signing_key: Option<Mldsa65SigningKey>,
    /// Explicit cipher preference for the TLS 1.3 record suite; `None` (the
    /// default) picks by CPU capability (AES-GCM when hardware accelerated,
    /// else ChaCha20-Poly1305), always within the client's offered set.
    cipher_preference: Option<AeadAlgorithm>,
}

impl RealityServer {
    /// Create a new REALITY server.
    pub fn new(config: RealityConfig) -> RealityResult<Self> {
        config.validate().map_err(RealityError::Config)?;

        // Decode private key (URL-safe base64); the decoded bytes are wiped
        // on drop like the config string they came from.
        let private_bytes = Zeroizing::new(
            base64::Engine::decode(&REALITY_B64, config.private_key.as_bytes())
                .map_err(|_| RealityError::InvalidPrivateKey)?,
        );

        let private_key = X25519StaticSecret::try_from_slice(&private_bytes)
            .map_err(|_| RealityError::InvalidPrivateKey)?;

        // Decode short IDs. An invalid hex entry is a configuration error and
        // must fail loudly: silently dropping it would leave the client's
        // shortId unmatched with no hint. The 8-byte bound and hex syntax
        // come from the shared parse_short_id; an empty entry stays valid and
        // means "accept an empty (all-zero) shortId".
        let short_ids: Vec<Vec<u8>> = config
            .short_ids
            .iter()
            .map(|s| parse_short_id(s).map_err(RealityError::Config))
            .collect::<RealityResult<Vec<Vec<u8>>>>()?;

        // ML-DSA-65 keypair derived once from the configured seed
        // (deterministic, so the derived public key is what clients must
        // configure as mldsa65Verify).
        let mldsa65_signing_key = match config.decoded_mldsa65_seed() {
            Some(Ok(seed)) => Some(Mldsa65SigningKey::from_seed(&seed)),
            Some(Err(e)) => return Err(RealityError::Config(e)),
            None => None,
        };

        Ok(Self {
            config,
            private_key,
            short_ids,
            mldsa65_signing_key,
            cipher_preference: None,
        })
    }

    /// Set an explicit TLS 1.3 record cipher preference, overriding the
    /// CPU-capability default. The suite is still only selected when the
    /// client offers it (RFC 8446 §4.1.3); otherwise the CPU order decides.
    /// In strict target mode, session establishment rejects this combination.
    ///
    /// Fails for `Aes256Gcm`: its suite (`TLS_AES_256_GCM_SHA384`) prescribes
    /// a SHA-384 key schedule this stack does not implement, so accepting the
    /// preference would produce a handshake no RFC 8446 peer can complete
    /// (docs/01a-protocol-details.md §11.9).
    pub fn with_cipher_preference(mut self, algorithm: AeadAlgorithm) -> RealityResult<Self> {
        if !CipherSuite::for_algorithm(algorithm).is_sha256_transcript() {
            return Err(RealityError::Config(aes256_unsupported_message().into()));
        }
        self.cipher_preference = Some(algorithm);
        Ok(self)
    }

    /// Select the TLS 1.3 cipher suite for a connection (RFC 8446 §4.1.3):
    /// the explicit preference if the client offers it, then the
    /// CPU-preferred algorithm, then any remaining supported suite. Fails
    /// only when the client offers no suite this stack implements.
    ///
    /// Suites whose transcript hash this stack does not implement are never
    /// negotiated, even when the client offers nothing else.
    pub fn select_cipher_suite(
        &self,
        client_hello: &ClientHello,
    ) -> RealityResult<(CipherSuite, AeadAlgorithm)> {
        let offered: Vec<AeadAlgorithm> = client_hello
            .cipher_suites
            .iter()
            .filter(|s| s.is_sha256_transcript())
            .filter_map(|s| s.algorithm())
            .collect();
        let mut candidates = Vec::with_capacity(4);
        if let Some(pref) = self.cipher_preference {
            candidates.push(pref);
        }
        candidates.push(AeadAlgorithm::preferred_for_cpu());
        for a in [AeadAlgorithm::Aes128Gcm, AeadAlgorithm::ChaCha20Poly1305] {
            candidates.push(a);
        }
        candidates
            .into_iter()
            .find(|a| offered.contains(a))
            .map(|a| (CipherSuite::for_algorithm(a), a))
            .ok_or_else(|| {
                RealityError::HandshakeFailed(
                    "client offers no supported TLS 1.3 cipher suite".into(),
                )
            })
    }

    pub(crate) fn strict_target_handshake(&self) -> bool {
        self.config.strict_target_handshake
    }

    pub(crate) fn has_cipher_preference(&self) -> bool {
        self.cipher_preference.is_some()
    }

    #[cfg(test)]
    pub(crate) fn enable_strict_target_handshake_for_test(&mut self) {
        self.config.strict_target_handshake = true;
    }

    /// The ML-DSA-65 signing key when `mldsa65Seed` is configured.
    pub fn mldsa65_signing_key(&self) -> Option<&Mldsa65SigningKey> {
        self.mldsa65_signing_key.as_ref()
    }

    /// Get the server's public key.
    pub fn public_key(&self) -> X25519PublicKey {
        self.private_key.public_key()
    }

    /// Validate a ClientHello message.
    ///
    /// # Arguments
    /// * `client_hello` - Parsed ClientHello structure
    /// * `random` - The 32-byte random field from ClientHello
    /// * `client_hello_raw` - The complete raw ClientHello handshake message
    ///   with the **session_id field (bytes 39..71) zeroed** — the caller
    ///   must zero it before calling. These are the AES-GCM AAD bytes and
    ///   must match what the client encrypted with (docs/
    ///   01a-protocol-details.md §1.5).
    pub fn validate_client_hello(
        &self,
        client_hello: &ClientHello,
        random: &[u8; 32],
        client_hello_raw: &[u8],
    ) -> RealityResult<ValidatedClient> {
        let server_name = client_hello
            .server_name_str()
            .ok_or_else(|| RealityError::HandshakeFailed("missing SNI".into()))?;

        if !self
            .config
            .server_names
            .iter()
            .any(|name| name == server_name)
        {
            return Err(RealityError::ServerNameMismatch {
                expected: self.config.server_names.clone(),
                actual: server_name.to_owned(),
            });
        }
        let server_name = server_name.to_owned();

        let key_share = client_hello.get_extension(0x0033);
        let entries = key_share
            .and_then(|extension| KeyShareEntry::parse_client_shares(extension.data.as_ref()).ok())
            .unwrap_or_default();
        let client_public = Self::client_public_key(&entries)
            .ok_or_else(|| RealityError::HandshakeFailed("missing key_share".into()))?;
        let hybrid = Self::hybrid_share(&entries);

        // A low-order client key (e.g. all-zero) yields a non-contributory
        // exchange; failing here sends the attacker to fallback.
        let shared_secret = self.private_key.diffie_hellman(&client_public)?;
        let auth_key = AuthKey::derive_with_salt(&shared_secret, random);

        let session_id_bytes = client_hello.session_id.as_bytes();
        if session_id_bytes.len() != ENCRYPTED_SESSION_ID_SIZE {
            return Err(RealityError::InvalidSessionId);
        }

        let mut encrypted_sid = [0u8; ENCRYPTED_SESSION_ID_SIZE];
        encrypted_sid.copy_from_slice(session_id_bytes);

        let session_plaintext =
            auth::decrypt_session_id(&auth_key, random, client_hello_raw, &encrypted_sid)?;

        auth::validate_timestamp_window(session_plaintext.timestamp, self.config.max_time_diff)?;

        auth::validate_short_id(&session_plaintext.short_id, &self.short_ids)?;

        // Validate client version range (minClientVer/maxClientVer).
        // An out-of-range client fails validation here and the caller falls
        // back to the target server.
        auth::validate_version_range(
            session_plaintext.version,
            self.config.min_client_ver.as_deref(),
            self.config.max_client_ver.as_deref(),
        )?;

        Ok(ValidatedClient {
            server_name,
            auth_key,
            client_public,
            mlkem_encaps_key: hybrid.map(|(encaps_key, _)| encaps_key),
            hybrid_x25519_public: hybrid.map(|(_, x25519_public)| x25519_public),
        })
    }

    /// The REALITY authentication key from parsed key_share entries; the
    /// pure X25519 entry wins regardless of wire order. Browser-shaped
    /// clients carry the REALITY authentication key there even when they also
    /// offer an X25519MLKEM768 share (whose X25519 tail belongs to the TLS
    /// stack, not to REALITY). Clients offering only the hybrid group fall
    /// back to its X25519 tail.
    fn client_public_key(entries: &[KeyShareEntry]) -> Option<X25519PublicKey> {
        let pick = |want: u16, len: usize| -> Option<&[u8]> {
            entries
                .iter()
                .find(|entry| entry.group.0 == want && entry.public_key.len() == len)
                .map(|entry| &entry.public_key[..])
        };
        let key_bytes: &[u8] = match pick(0x001d, 32) {
            Some(key) => key,
            None => {
                let share = pick(0x11ec, X25519_MLKEM768_CLIENT_SHARE_LEN)?;
                &share[MLKEM768_ENCAPS_KEY_SIZE..]
            }
        };
        X25519PublicKey::try_from_slice(key_bytes).ok()
    }

    /// Extract the offered X25519MLKEM768 key share: the ML-KEM-768
    /// encapsulation key and the share's own X25519 public key.
    ///
    /// The X25519 tail, not the authentication key, is the TLS peer key
    /// when the hybrid group is negotiated.
    fn hybrid_share(
        entries: &[KeyShareEntry],
    ) -> Option<([u8; MLKEM768_ENCAPS_KEY_SIZE], [u8; 32])> {
        let share: &[u8] = &entries
            .iter()
            .find(|entry| {
                entry.group.0 == 0x11ec
                    && entry.public_key.len() == X25519_MLKEM768_CLIENT_SHARE_LEN
            })?
            .public_key[..];
        let mut encaps_key = [0u8; MLKEM768_ENCAPS_KEY_SIZE];
        encaps_key.copy_from_slice(&share[..MLKEM768_ENCAPS_KEY_SIZE]);
        let mut x25519_public = [0u8; 32];
        x25519_public.copy_from_slice(&share[MLKEM768_ENCAPS_KEY_SIZE..]);
        Some((encaps_key, x25519_public))
    }

    /// Get the fallback destination.
    pub fn fallback_dest(&self) -> &str {
        &self.config.dest
    }

    /// Session timestamp window rounded up to seconds; zero disables the check.
    pub fn max_time_diff_secs(&self) -> u64 {
        let window = self.config.max_time_diff;
        window
            .as_secs()
            .saturating_add(u64::from(window.subsec_nanos() != 0))
    }

    /// Per-direction rate limits for unauthenticated fallback traffic.
    pub fn fallback_limits(&self) -> FallbackLimits {
        self.config.fallback_limits()
    }
}

/// Validated client information.
#[derive(Debug)]
pub struct ValidatedClient {
    /// Server name from SNI.
    pub server_name: String,
    /// Derived authentication key.
    pub auth_key: AuthKey,
    /// Client's REALITY authentication public key (pure X25519 entry, or the
    /// hybrid share tail when only a hybrid share is offered).
    pub client_public: X25519PublicKey,
    /// Client's ML-KEM-768 encapsulation key when an X25519MLKEM768 (0x11ec)
    /// key share was offered.
    pub mlkem_encaps_key: Option<[u8; MLKEM768_ENCAPS_KEY_SIZE]>,
    /// X25519 component of the offered hybrid share. This, not
    /// `client_public`, is the TLS peer key when the hybrid group is
    /// negotiated: browser-shaped clients fill the hybrid entry with their own
    /// TLS ephemeral key, distinct from the REALITY authentication key.
    pub hybrid_x25519_public: Option<[u8; 32]>,
}

/// Message for `Aes256Gcm` cipher-preference rejection, shared by the
/// preference setter and the suite selector.
fn aes256_unsupported_message() -> &'static str {
    "cipherPreference \"aes256gcm\" requires TLS_AES_256_GCM_SHA384 (SHA-384), \
     which this stack does not implement; use \"aes128gcm\" or \"chacha20poly1305\""
}

impl std::fmt::Debug for RealityServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityServer")
            .field("server_names", &self.config.server_names)
            .field("dest", &self.config.dest)
            .finish()
    }
}

impl RealityServer {
    /// Generate a TLS 1.3 ServerHello record for a validated REALITY client.
    ///
    /// The server random is pure randomness; server authentication happens
    /// through the temporary certificate's HMAC tail, not through the
    /// ServerHello random. `key_share_group` and `key_share_data` describe the
    /// negotiated key_share entry: 0x001d with a 32-byte X25519 public key, or
    /// 0x11ec with a 1120-byte X25519MLKEM768 server share (docs/
    /// 01a-protocol-details.md §3.1).
    pub fn generate_server_hello(
        &self,
        client_session_id: &[u8],
        key_share_group: u16,
        key_share_data: &[u8],
        cipher_suite: CipherSuite,
    ) -> RealityResult<Bytes> {
        let mut server_random = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut server_random);

        let random = Random::from_bytes(server_random);
        let session_id = SessionId::from_bytes(client_session_id.to_vec())
            .map_err(|_| RealityError::InvalidSessionId)?;

        let key_share = Extension::key_share(key_share_group, key_share_data);

        // TLS 1.3 = 0x0304
        let supported_versions = Extension::supported_versions_server(0x0304);

        let server_hello = ServerHello::new(
            random,
            session_id,
            cipher_suite,
            vec![key_share, supported_versions],
        );

        let handshake_bytes = server_hello.to_bytes();
        let record = TlsRecord::handshake(handshake_bytes);

        Ok(record.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    /// A config that passes `validate()` and private-key decoding, so tests
    /// reach the shortId hex decoding step in `RealityServer::new`.
    fn valid_config() -> RealityConfig {
        RealityConfig {
            private_key: REALITY_B64.encode([0xABu8; 32]).into(),
            server_names: vec!["example.com".to_string()],
            short_ids: Vec::new(),
            dest: "example.com:443".to_string(),
            ..RealityConfig::default()
        }
    }

    #[test]
    fn invalid_hex_short_id_is_rejected_at_startup() {
        let mut config = valid_config();
        config.short_ids = vec!["abcd".to_string(), "zzzz".to_string()];

        match RealityServer::new(config) {
            Err(RealityError::Config(msg)) => {
                assert!(
                    msg.contains("not a hex string"),
                    "unexpected error message: {msg}"
                );
            }
            Err(_) => panic!("expected RealityError::Config for invalid hex shortId"),
            Ok(_) => panic!("invalid hex shortId must be rejected at startup"),
        }
    }

    #[test]
    fn empty_short_id_entry_stays_valid() {
        // An empty shortId entry means "accept an empty shortId" and must not
        // fail startup.
        let mut config = valid_config();
        config.short_ids = vec!["".to_string(), "abcd".to_string()];

        if RealityServer::new(config).is_err() {
            panic!("empty shortId entry must remain valid");
        }
    }

    /// Regression test: a ClientHello whose X25519 key share is an all-zero
    /// (low-order) point must fail validation — otherwise an attacker could
    /// derive the AuthKey without the server private key.
    #[test]
    fn zero_key_share_is_rejected_as_non_contributory() {
        let server = RealityServer::new(valid_config()).unwrap();

        // Client key_share extension data carries a 2-byte list length
        // before the entry (RFC 8446 §4.2.8), which is the wire shape
        // `KeyShareEntry::parse_client_shares` accepts (`Extension::key_share`
        // emits a bare single entry, as in a ServerHello).
        let mut key_share_data = Vec::with_capacity(2 + 4 + 32);
        key_share_data.extend_from_slice(&36u16.to_be_bytes());
        key_share_data.extend_from_slice(&0x001du16.to_be_bytes());
        key_share_data.extend_from_slice(&32u16.to_be_bytes());
        key_share_data.extend_from_slice(&[0u8; 32]);

        let hello = ClientHello {
            legacy_version: xray_tls::TlsVersion::TLS_1_2,
            random: Random::from_bytes([0x33; 32]),
            session_id: SessionId::from_bytes(vec![0u8; 32]).unwrap(),
            cipher_suites: vec![CipherSuite::for_algorithm(AeadAlgorithm::Aes256Gcm)],
            compression_methods: vec![0],
            extensions: vec![
                Extension::server_name("example.com"),
                Extension::new(Extension::KEY_SHARE, Bytes::from(key_share_data)),
            ],
            raw_extensions: None,
        };

        let err = server
            .validate_client_hello(&hello, &[0x33; 32], &[0u8; 64])
            .unwrap_err();
        assert!(
            matches!(
                err,
                RealityError::Crypto(xray_crypto::CryptoError::LowOrderPoint)
            ),
            "expected LowOrderPoint, got {err:?}"
        );
    }

    /// Build a minimal ClientHello carrying `cipher_suites`, for the
    /// suite-selection tests (no validation is involved there).
    fn hello_with_suites(cipher_suites: Vec<CipherSuite>) -> ClientHello {
        ClientHello {
            legacy_version: xray_tls::TlsVersion::TLS_1_2,
            random: Random::from_bytes([0x11; 32]),
            session_id: SessionId::from_bytes(vec![0u8; 32]).unwrap(),
            cipher_suites,
            compression_methods: vec![0],
            extensions: vec![Extension::server_name("example.com")],
            raw_extensions: None,
        }
    }

    #[test]
    fn cipher_preference_rejects_aes256gcm() {
        // The suite prescribes SHA-384, which this stack does not implement;
        // accepting the preference would produce an uncompletable handshake.
        let err = RealityServer::new(valid_config())
            .unwrap()
            .with_cipher_preference(AeadAlgorithm::Aes256Gcm)
            .unwrap_err();
        assert!(err.to_string().contains("SHA-384"), "{err}");
    }

    #[test]
    fn select_cipher_suite_never_picks_sha384() {
        let server = RealityServer::new(valid_config()).unwrap();
        // Even when the client offers nothing else, 0x1302 is not an option.
        let hello = hello_with_suites(vec![CipherSuite::TLS_AES_256_GCM_SHA384]);
        let err = server.select_cipher_suite(&hello).unwrap_err();
        assert!(
            err.to_string()
                .contains("no supported TLS 1.3 cipher suite"),
            "{err}"
        );
    }

    #[test]
    fn select_cipher_suite_skips_sha384_offers() {
        let server = RealityServer::new(valid_config()).unwrap();
        // 0x1302 is skipped; the first usable offer (0x1303) wins.
        let hello = hello_with_suites(vec![
            CipherSuite::TLS_AES_256_GCM_SHA384,
            CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
        ]);
        let (suite, algorithm) = server.select_cipher_suite(&hello).unwrap();
        assert_eq!(suite, CipherSuite::TLS_CHACHA20_POLY1305_SHA256);
        assert_eq!(algorithm, AeadAlgorithm::ChaCha20Poly1305);

        // An AES-128-only offer selects AES-128 regardless of CPU preference.
        let hello = hello_with_suites(vec![
            CipherSuite::TLS_AES_256_GCM_SHA384,
            CipherSuite::TLS_AES_128_GCM_SHA256,
        ]);
        let (suite, algorithm) = server.select_cipher_suite(&hello).unwrap();
        assert_eq!(suite, CipherSuite::TLS_AES_128_GCM_SHA256);
        assert_eq!(algorithm, AeadAlgorithm::Aes128Gcm);
    }
}
