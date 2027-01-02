//! REALITY authentication module.
//!
//! This module handles the core authentication logic for the REALITY protocol:
//! - AuthKey derivation from shared secret
//! - Session ID encryption and decryption
//! - HMAC-based message authentication

use crate::error::{RealityError, RealityResult};
use subtle::{Choice, ConstantTimeEq};
use xray_crypto::aead::{AeadAlgorithm, AeadCipher, AeadKey, Nonce};
use xray_crypto::ecdh::{SharedSecret, X25519PublicKey, X25519StaticSecret};
use xray_crypto::hkdf::HkdfSha256;

use zeroize::Zeroize;

/// Authentication key size (32 bytes).
pub const AUTH_KEY_SIZE: usize = 32;

/// Session ID plaintext size (16 bytes).
pub const SESSION_ID_PLAINTEXT_SIZE: usize = 16;

/// Encrypted session ID size (32 bytes = 16 ciphertext + 16 tag).
pub const ENCRYPTED_SESSION_ID_SIZE: usize = 32;

/// AES-GCM nonce size (12 bytes).
pub use xray_crypto::aead::NONCE_SIZE;

/// Authentication key derived from ECDH shared secret.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct AuthKey([u8; AUTH_KEY_SIZE]);

impl AuthKey {
    /// Derive AuthKey from shared secret using HKDF (legacy, no salt).
    ///
    /// Formula: AuthKey = HKDF-SHA256(shared_secret, "REALITY")
    pub fn derive(shared_secret: &SharedSecret) -> Self {
        let hkdf = HkdfSha256::new(None, shared_secret.as_bytes());
        let key: [u8; AUTH_KEY_SIZE] = hkdf
            .expand_fixed(b"REALITY")
            .expect("HKDF expand should not fail for 32 bytes");
        Self(key)
    }

    /// Derive AuthKey from shared secret using HKDF with salt.
    ///
    /// AuthKey = HKDF-SHA256(ikm=shared_secret, salt=random\[:20\], info="REALITY")
    ///
    /// # Arguments
    /// * `shared_secret` - The ECDH shared secret
    /// * `random` - The 32-byte random field from ClientHello (uses first 20 bytes as salt)
    pub fn derive_with_salt(shared_secret: &SharedSecret, random: &[u8; 32]) -> Self {
        let salt = &random[..20];
        let hkdf = HkdfSha256::new(Some(salt), shared_secret.as_bytes());
        let key: [u8; AUTH_KEY_SIZE] = hkdf
            .expand_fixed(b"REALITY")
            .expect("HKDF expand should not fail for 32 bytes");
        Self(key)
    }

    /// Derive AuthKey from server private key and client public key.
    ///
    /// # Errors
    ///
    /// Returns `RealityError::Crypto` when the peer public key is
    /// non-contributory (low-order point); the caller must treat this as
    /// authentication failure and fall back.
    pub fn from_key_exchange(
        server_private: &X25519StaticSecret,
        client_public: &X25519PublicKey,
    ) -> RealityResult<Self> {
        let shared = server_private.diffie_hellman(client_public)?;
        Ok(Self::derive(&shared))
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8; AUTH_KEY_SIZE] {
        &self.0
    }

    /// Create from raw bytes.
    pub fn from_bytes(bytes: [u8; AUTH_KEY_SIZE]) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Debug for AuthKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AuthKey([redacted])")
    }
}

/// Session ID plaintext structure.
///
/// Layout (16 bytes):
/// - \[0\]: V_x (major version)
/// - \[1\]: V_y (minor version)
/// - \[2\]: V_z (patch version)
/// - \[3\]: reserved (0x00)
/// - \[4-7\]: timestamp (big-endian u32)
/// - \[8-15\]: short_id (zero-padded)
#[derive(Clone, Debug)]
pub struct SessionIdPlaintext {
    /// Xray version (major, minor, patch).
    pub version: (u8, u8, u8),
    /// Unix timestamp (4 bytes, big-endian).
    pub timestamp: u32,
    /// Short ID (8 bytes, zero-padded).
    pub short_id: [u8; 8],
}

/// Default version to use.
pub const DEFAULT_VERSION: (u8, u8, u8) = (1, 8, 24);

impl SessionIdPlaintext {
    /// Create a new session ID plaintext.
    pub fn new(timestamp: u32, short_id: &[u8]) -> Self {
        Self::with_version(DEFAULT_VERSION, timestamp, short_id)
    }

    /// Create with specific version.
    pub fn with_version(version: (u8, u8, u8), timestamp: u32, short_id: &[u8]) -> Self {
        let mut sid = [0u8; 8];
        let len = short_id.len().min(8);
        sid[..len].copy_from_slice(&short_id[..len]);

        Self {
            version,
            timestamp,
            short_id: sid,
        }
    }

    /// Create with current timestamp.
    pub fn now(short_id: &[u8]) -> Self {
        let timestamp = chrono::Utc::now().timestamp() as u32;
        Self::new(timestamp, short_id)
    }

    /// Serialize to bytes.
    pub fn to_bytes(&self) -> [u8; SESSION_ID_PLAINTEXT_SIZE] {
        let mut buf = [0u8; SESSION_ID_PLAINTEXT_SIZE];
        buf[0] = self.version.0; // V_x
        buf[1] = self.version.1; // V_y
        buf[2] = self.version.2; // V_z
        buf[3] = 0x00; // reserved
        buf[4..8].copy_from_slice(&self.timestamp.to_be_bytes());
        buf[8..16].copy_from_slice(&self.short_id);
        buf
    }

    /// Deserialize from bytes.
    pub fn from_bytes(bytes: &[u8; SESSION_ID_PLAINTEXT_SIZE]) -> Self {
        let version = (bytes[0], bytes[1], bytes[2]);
        let timestamp = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let mut short_id = [0u8; 8];
        short_id.copy_from_slice(&bytes[8..16]);

        Self {
            version,
            timestamp,
            short_id,
        }
    }
}

/// Encrypt session ID using AES-256-GCM.
///
/// The encryption uses:
/// - Key: Full 32 bytes of AuthKey (AES-256)
/// - Nonce: `random[20:32]` (12 bytes from ClientHello random field)
/// - AAD: the ClientHello handshake message with the **session_id field
///   zeroed**
///
/// # Arguments
/// * `auth_key` - The derived authentication key (32 bytes)
/// * `random` - The 32-byte random field from ClientHello
/// * `client_hello_raw_with_zero_session_id` - The complete ClientHello
///   handshake message with the session_id field (bytes 39..71) zeroed.
///   **The caller must zero the field before calling**; the same zeroed
///   bytes are the AAD on the decrypt side, which is what binds a session
///   id to its handshake (docs/01a-protocol-details.md §1.5).
/// * `plaintext` - The session ID plaintext to encrypt
///
/// # Returns
/// * 32 bytes:16 bytes ciphertext + 16 bytes authentication tag
pub fn encrypt_session_id(
    auth_key: &AuthKey,
    random: &[u8; 32],
    client_hello_raw_with_zero_session_id: &[u8],
    plaintext: &SessionIdPlaintext,
) -> RealityResult<[u8; ENCRYPTED_SESSION_ID_SIZE]> {
    let key = AeadKey::new_256(*auth_key.as_bytes());

    let mut nonce_bytes = [0u8; NONCE_SIZE];
    nonce_bytes.copy_from_slice(&random[20..32]);
    let nonce = Nonce::from_bytes(nonce_bytes);

    let cipher = AeadCipher::new(AeadAlgorithm::Aes256Gcm, &key)?;
    let ciphertext = cipher.encrypt(
        &nonce,
        &plaintext.to_bytes(),
        client_hello_raw_with_zero_session_id,
    )?;

    if ciphertext.len() != ENCRYPTED_SESSION_ID_SIZE {
        return Err(RealityError::AuthenticationFailed(
            "unexpected ciphertext length".into(),
        ));
    }

    let mut result = [0u8; ENCRYPTED_SESSION_ID_SIZE];
    result.copy_from_slice(&ciphertext);
    Ok(result)
}

/// Decrypt session ID using AES-256-GCM.
///
/// # Arguments
/// * `auth_key` - The derived authentication key (32 bytes)
/// * `random` - The 32-byte random field from ClientHello
/// * `client_hello_raw_with_zero_session_id` - The complete ClientHello
///   handshake message with the session_id field (bytes 39..71) zeroed.
///   **The caller must zero the field before calling**; this must be the
///   exact bytes the client used as AAD when encrypting (docs/
///   01a-protocol-details.md §1.5), otherwise GCM authentication fails.
/// * `encrypted` - The encrypted session ID (32 bytes)
///
/// # Returns
/// * SessionIdPlaintext on success
pub fn decrypt_session_id(
    auth_key: &AuthKey,
    random: &[u8; 32],
    client_hello_raw_with_zero_session_id: &[u8],
    encrypted: &[u8; ENCRYPTED_SESSION_ID_SIZE],
) -> RealityResult<SessionIdPlaintext> {
    let key = AeadKey::new_256(*auth_key.as_bytes());

    let mut nonce_bytes = [0u8; NONCE_SIZE];
    nonce_bytes.copy_from_slice(&random[20..32]);
    let nonce = Nonce::from_bytes(nonce_bytes);

    let cipher = AeadCipher::new(AeadAlgorithm::Aes256Gcm, &key)?;
    let plaintext = cipher
        .decrypt(&nonce, encrypted, client_hello_raw_with_zero_session_id)
        .map_err(|_| RealityError::AuthenticationFailed("session ID decryption failed".into()))?;

    if plaintext.len() != SESSION_ID_PLAINTEXT_SIZE {
        return Err(RealityError::InvalidSessionId);
    }

    let mut bytes = [0u8; SESSION_ID_PLAINTEXT_SIZE];
    bytes.copy_from_slice(&plaintext);
    Ok(SessionIdPlaintext::from_bytes(&bytes))
}

/// Validate session timestamp against current time.
///
/// # Arguments
/// * `timestamp` - Unix timestamp in seconds (valid range: 1970-2106)
/// * `max_diff_seconds` - Maximum allowed time difference in seconds;
///   `0` disables the check
///
/// # Returns
/// * `Ok(())` if the timestamp is within the allowed range
/// * `Err(SessionExpired)` if the time difference exceeds the limit
pub fn validate_timestamp(timestamp: u32, max_diff_seconds: u64) -> RealityResult<()> {
    validate_timestamp_window(timestamp, std::time::Duration::from_secs(max_diff_seconds))
}

pub(crate) fn validate_timestamp_window(
    timestamp: u32,
    limit: std::time::Duration,
) -> RealityResult<()> {
    if limit.is_zero() {
        return Ok(());
    }
    validate_at(timestamp, limit, chrono::Utc::now())
}

fn validate_at(
    timestamp: u32,
    limit: std::time::Duration,
    now: chrono::DateTime<chrono::Utc>,
) -> RealityResult<()> {
    let sent = chrono::DateTime::from_timestamp(i64::from(timestamp), 0)
        .expect("u32 Unix seconds fit DateTime");
    let diff = (now - sent).abs().to_std().expect("absolute duration");
    if diff > limit {
        return Err(RealityError::SessionExpired { diff, limit });
    }
    Ok(())
}

/// Validate short ID against allowed list.
///
/// The full 8-byte wire value is compared against each configured entry
/// zero-padded to 8 bytes. Zero-padding makes configured `"aa"` and `"aa00"`
/// the same key, and the wire value must equal the padded entry exactly.
/// Entries longer than 8 bytes can never match (rejected at config parse;
/// `RealityServer::new` does the same).
pub fn validate_short_id(short_id: &[u8; 8], allowed: &[Vec<u8>]) -> RealityResult<()> {
    // Constant-time over the allowed list: no early return on match, so the
    // response timing does not reveal which entry (if any) matched.
    let matched = allowed.iter().fold(Choice::from(0u8), |acc, allowed_id| {
        // Zero-pad the configured entry to the 8-byte wire width.
        let mut padded = [0u8; 8];
        if allowed_id.len() <= 8 {
            padded[..allowed_id.len()].copy_from_slice(allowed_id);
        }
        acc | short_id.ct_eq(&padded)
    });

    if bool::from(matched) {
        Ok(())
    } else {
        Err(RealityError::InvalidShortId)
    }
}

/// Parse an "x.y.z" version string into a comparable triple.
///
/// Omitted trailing components default to 0 (e.g. "1.8" means (1, 8, 0)).
/// Returns `None` on malformed input.
pub fn parse_version(s: &str) -> Option<(u8, u8, u8)> {
    let mut parts = s.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Validate a client version against the configured
/// [minClientVer, maxClientVer] range.
///
/// A client outside the range is rejected; the caller is expected to fall
/// back to the target server, exactly like an authentication failure.
pub fn validate_version_range(
    version: (u8, u8, u8),
    min: Option<&str>,
    max: Option<&str>,
) -> RealityResult<()> {
    let format = |v: (u8, u8, u8)| format!("{}.{}.{}", v.0, v.1, v.2);

    if let Some(min) = min.filter(|s| !s.is_empty()) {
        let min_v = parse_version(min)
            .ok_or_else(|| RealityError::Config(format!("invalid minClientVer: {:?}", min)))?;
        if version < min_v {
            return Err(RealityError::ClientVersionOutOfRange {
                client: format(version),
                min: Some(min.to_string()),
                max: max.map(str::to_string),
            });
        }
    }

    if let Some(max) = max.filter(|s| !s.is_empty()) {
        let max_v = parse_version(max)
            .ok_or_else(|| RealityError::Config(format!("invalid maxClientVer: {:?}", max)))?;
        if version > max_v {
            return Err(RealityError::ClientVersionOutOfRange {
                client: format(version),
                min: min.map(str::to_string),
                max: Some(max.to_string()),
            });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_session_id_plaintext_roundtrip() {
        let plaintext = SessionIdPlaintext::new(1234567890, &[0x01, 0x02, 0x03]);
        let bytes = plaintext.to_bytes();
        let restored = SessionIdPlaintext::from_bytes(&bytes);

        assert_eq!(plaintext.version, restored.version);
        assert_eq!(plaintext.timestamp, restored.timestamp);
        assert_eq!(plaintext.short_id, restored.short_id);
    }

    #[test]
    fn test_session_id_encrypt_decrypt_roundtrip() {
        let server_secret = X25519StaticSecret::random();
        let _server_public = server_secret.public_key();

        let client_secret = X25519StaticSecret::random();
        let client_public = client_secret.public_key();

        let auth_key = AuthKey::from_key_exchange(&server_secret, &client_public).unwrap();

        let mut random = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut random);

        let client_hello_raw = b"simulated ClientHello data for AAD";

        let plaintext = SessionIdPlaintext::new(1234567890, &[0xab, 0xcd, 0x12, 0x34]);

        let encrypted = encrypt_session_id(&auth_key, &random, client_hello_raw, &plaintext)
            .expect("encryption should succeed");
        assert_eq!(encrypted.len(), ENCRYPTED_SESSION_ID_SIZE);

        let decrypted = decrypt_session_id(&auth_key, &random, client_hello_raw, &encrypted)
            .expect("decryption should succeed");

        assert_eq!(plaintext.timestamp, decrypted.timestamp);
        assert_eq!(plaintext.short_id, decrypted.short_id);
    }

    #[test]
    fn session_id_aes256_gcm_known_answer_rejects_modified_bytes() {
        let key = AuthKey::from_bytes([0; 32]);
        let random = [0; 32];
        let expected: [u8; 32] =
            hex::decode("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
                .unwrap()
                .try_into()
                .unwrap();
        let plain = decrypt_session_id(&key, &random, &[], &expected).unwrap();
        assert_eq!(plain.to_bytes(), [0; 16]);
        for index in [0, 31] {
            let mut changed = expected;
            changed[index] ^= 1;
            assert!(decrypt_session_id(&key, &random, &[], &changed).is_err());
        }
    }

    #[test]
    fn test_session_id_wrong_aad_fails() {
        let server_secret = X25519StaticSecret::random();
        let client_secret = X25519StaticSecret::random();
        let client_public = client_secret.public_key();

        let auth_key = AuthKey::from_key_exchange(&server_secret, &client_public).unwrap();

        let mut random = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut random);

        let plaintext = SessionIdPlaintext::now(&[0x11, 0x22]);

        let encrypted = encrypt_session_id(&auth_key, &random, b"correct AAD", &plaintext)
            .expect("encryption should succeed");

        let result = decrypt_session_id(&auth_key, &random, b"wrong AAD", &encrypted);
        assert!(result.is_err());
    }

    #[test]
    fn timestamp_window_has_subsecond_precision() {
        use std::time::Duration;
        let now = chrono::DateTime::from_timestamp(101, 900_000_001).unwrap();
        assert!(validate_at(100, Duration::from_secs(1), now).is_err());
        assert!(validate_at(100, Duration::from_millis(1900), now).is_err());
        assert!(validate_at(102, Duration::from_millis(100), now).is_ok());
        assert!(validate_at(102, Duration::from_millis(99), now).is_err());
        assert!(validate_timestamp_window(0, Duration::ZERO).is_ok());
        assert!(
            validate_at(
                100,
                Duration::from_secs(1),
                chrono::DateTime::from_timestamp(101, 0).unwrap()
            )
            .is_ok()
        );
    }

    #[test]
    fn test_validate_timestamp() {
        let now = chrono::Utc::now().timestamp() as u32;

        assert!(validate_timestamp(now, 60).is_ok());

        let old = now - 120;
        assert!(validate_timestamp(old, 60).is_err());
    }

    #[test]
    fn test_validate_short_id() {
        let mut short_id = [0u8; 8];
        short_id[0..4].copy_from_slice(&[0xab, 0xcd, 0x12, 0x34]);

        let allowed = vec![vec![0xab, 0xcd, 0x12, 0x34], vec![0x11, 0x22]];

        assert!(validate_short_id(&short_id, &allowed).is_ok());

        let mut invalid = [0u8; 8];
        invalid[0..2].copy_from_slice(&[0xff, 0xff]);
        assert!(validate_short_id(&invalid, &allowed).is_err());
    }

    /// Regression: configured entries are zero-padded to the 8-byte wire width
    /// before comparison. An earlier implementation trimmed trailing zero
    /// bytes from the received value instead, so a configured entry ending in
    /// 0x00 (e.g. "aa00") mis-rejected its own clients.
    #[test]
    fn test_validate_short_id_trailing_zeros_are_significant() {
        // A client configured "aa00" sends aa 00 00 ...; it must match the
        // "aa00" entry.
        let allowed = vec![vec![0xaa, 0x00]];
        let client = [0xaa, 0, 0, 0, 0, 0, 0, 0];
        assert!(validate_short_id(&client, &allowed).is_ok());

        // Zero-padding makes "aa" and "aa00" the same 8-byte key.
        let allowed = vec![vec![0xaa]];
        assert!(validate_short_id(&client, &allowed).is_ok());

        // A different second byte still fails.
        let client = [0xaa, 0x11, 0, 0, 0, 0, 0, 0];
        assert!(validate_short_id(&client, &allowed).is_err());
    }

    #[test]
    fn test_validate_short_id_edge_entries() {
        // Empty entry zero-pads to 8 zero bytes and accepts an all-zero
        // client short_id.
        let allowed = vec![Vec::new()];
        assert!(validate_short_id(&[0u8; 8], &allowed).is_ok());

        // Entries longer than 8 bytes can never match (rejected at config
        // time by RealityServer::new; kept harmless here).
        let allowed = vec![vec![0xaa; 9]];
        assert!(validate_short_id(&[0xaa; 8], &allowed).is_err());
    }

    #[test]
    fn test_parse_version() {
        assert_eq!(parse_version("1.8.24"), Some((1, 8, 24)));
        assert_eq!(parse_version("1.8"), Some((1, 8, 0)));
        assert_eq!(parse_version("2"), Some((2, 0, 0)));
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version("bad"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
        assert_eq!(parse_version("1.2."), None);
        assert_eq!(parse_version("256.0.0"), None);
    }

    #[test]
    fn test_validate_version_range() {
        assert!(validate_version_range((1, 8, 10), Some("1.8.0"), Some("1.8.24")).is_ok());
        // Boundary values are inclusive
        assert!(validate_version_range((1, 8, 0), Some("1.8.0"), Some("1.8.24")).is_ok());
        assert!(validate_version_range((1, 8, 24), Some("1.8.0"), Some("1.8.24")).is_ok());
        assert!(validate_version_range((1, 7, 9), Some("1.8.0"), Some("1.8.24")).is_err());
        assert!(validate_version_range((1, 9, 0), Some("1.8.0"), Some("1.8.24")).is_err());
        assert!(validate_version_range((0, 0, 0), None, None).is_ok());
        assert!(validate_version_range((255, 255, 255), None, None).is_ok());
        assert!(validate_version_range((1, 7, 9), Some(""), Some("")).is_ok());
        assert!(validate_version_range((1, 7, 9), Some("1.8.0"), None).is_err());
        assert!(validate_version_range((1, 9, 0), None, Some("1.8.24")).is_err());
        // Malformed config strings surface as Config errors, not silent allow
        assert!(matches!(
            validate_version_range((1, 8, 0), Some("bogus"), None),
            Err(RealityError::Config(_))
        ));
        assert!(matches!(
            validate_version_range((1, 8, 0), None, Some("1.2.x")),
            Err(RealityError::Config(_))
        ));
    }
}
