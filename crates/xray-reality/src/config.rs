//! REALITY protocol configuration.

use crate::REALITY_B64;
use crate::fallback::{FallbackLimit, FallbackLimits};
use crate::secret::SecretString;
use xray_crypto::aead::AeadAlgorithm;
use xray_crypto::mldsa::{MLDSA65_PUBLIC_KEY_SIZE, MLDSA65_SEED_SIZE, Mldsa65PublicKey};

/// REALITY server configuration.
///
/// This type is internal and is not a config-file schema: the JSON keys
/// (`privateKey`, `serverNames`, …) live in `xray-proxy`'s `RealitySettings`,
/// which builds this value field by field.
///
/// `Debug` is manual: `private_key` and `mldsa65_seed` are long-term
/// secrets and must never reach a log line through `{:?}`.
#[derive(Clone, Default)]
pub struct RealityConfig {
    /// Server private key (X25519, base64 encoded).
    pub private_key: SecretString,

    /// Allowed server names for SNI.
    pub server_names: Vec<String>,

    /// Allowed short IDs (hex encoded).
    pub short_ids: Vec<String>,

    /// Target server for fallback (e.g., "example.com:443").
    pub dest: String,

    /// Require the authenticated handshake to reproduce a supported target flight.
    ///
    /// Supports the large-record merged-flight heuristic and four separate
    /// records. The target's encrypted messages cannot be authenticated from a
    /// mirrored ClientHello; record boundaries are inferred, not verified.
    pub strict_target_handshake: bool,

    /// Upload limit for unauthenticated fallback traffic (`limitFallbackUpload`).
    /// `bytes_per_sec == 0` disables throttling.
    pub limit_fallback_upload: FallbackLimit,

    /// Download limit for unauthenticated fallback traffic
    /// (`limitFallbackDownload`). `bytes_per_sec == 0` disables throttling.
    pub limit_fallback_download: FallbackLimit,

    /// Maximum clock difference; zero disables the timestamp check.
    pub max_time_diff: std::time::Duration,

    /// Minimum allowed client version ("x.y.z", xray `minClientVer`).
    ///
    /// Empty or unset disables the lower bound. Clients below this version
    /// are rejected and fall back to the target server.
    pub min_client_ver: Option<String>,

    /// Maximum allowed client version ("x.y.z", xray `maxClientVer`).
    ///
    /// Empty or unset disables the upper bound. Clients above this version
    /// are rejected and fall back to the target server.
    pub max_client_ver: Option<String>,

    /// Legacy `spiderX` configuration field, kept so configs load unchanged.
    /// The fallback target is not spider-crawled on the real-certificate path;
    /// XUN deliberately does not implement it — a registered behavior
    /// difference (docs/06-compatibility.md §2.1). A real certificate path
    /// always aborts the connection.
    pub spider_x: bool,

    /// Optional ML-DSA-65 seed (xray `mldsa65Seed`, base64url, 32 bytes
    /// decoded). When set, the temporary certificate carries the
    /// post-quantum signature extension (docs/01a-protocol-details.md §2.3).
    pub mldsa65_seed: Option<SecretString>,

    /// Explicit TLS 1.3 record cipher preference (XUN extension,
    /// server-side). Values: "aes128gcm", "chacha20poly1305"
    /// (case-insensitive). Absent or empty picks by CPU capability
    /// (AES-GCM when hardware accelerated, else ChaCha20-Poly1305). The
    /// choice is always constrained to suites the client offers (RFC 8446
    /// §4.1.3). "aes256gcm" is rejected: its suite prescribes a SHA-384 key
    /// schedule this stack does not implement (docs/01a-protocol-details.md
    /// §11.9).
    pub cipher_preference: Option<String>,
}

impl std::fmt::Debug for RealityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityConfig")
            .field("private_key", &"[redacted]")
            .field("server_names", &self.server_names)
            .field("short_ids", &self.short_ids)
            .field("dest", &self.dest)
            .field("strict_target_handshake", &self.strict_target_handshake)
            .field("limit_fallback_upload", &self.limit_fallback_upload)
            .field("limit_fallback_download", &self.limit_fallback_download)
            .field("max_time_diff", &self.max_time_diff)
            .field("min_client_ver", &self.min_client_ver)
            .field("max_client_ver", &self.max_client_ver)
            .field("spider_x", &self.spider_x)
            .field(
                "mldsa65_seed",
                &self.mldsa65_seed.as_ref().map(|_| "[redacted]"),
            )
            .field("cipher_preference", &self.cipher_preference)
            .finish()
    }
}

impl RealityConfig {
    /// Create a new configuration builder.
    pub fn builder() -> RealityConfigBuilder {
        RealityConfigBuilder::default()
    }

    /// Per-direction limits for unauthenticated fallback traffic.
    pub fn fallback_limits(&self) -> FallbackLimits {
        FallbackLimits {
            upload: self.limit_fallback_upload,
            download: self.limit_fallback_download,
        }
    }

    /// Validate the configuration.
    pub fn validate(&self) -> Result<(), String> {
        if self.private_key.is_empty() {
            return Err("private_key is required".into());
        }
        if self.server_names.is_empty() {
            return Err("at least one server_name is required".into());
        }
        if self.dest.is_empty() {
            return Err("dest is required".into());
        }
        let min_version = self.min_client_ver.as_deref().filter(|s| !s.is_empty());
        let max_version = self.max_client_ver.as_deref().filter(|s| !s.is_empty());
        let parsed_min = min_version
            .map(|v| {
                crate::auth::parse_version(v)
                    .ok_or_else(|| format!("minClientVer has invalid version format: {v:?}"))
            })
            .transpose()?;
        let parsed_max = max_version
            .map(|v| {
                crate::auth::parse_version(v)
                    .ok_or_else(|| format!("maxClientVer has invalid version format: {v:?}"))
            })
            .transpose()?;
        if let (Some(min), Some(max), Some(min_v), Some(max_v)) =
            (min_version, max_version, parsed_min, parsed_max)
            && min_v > max_v
        {
            return Err(format!(
                "minClientVer {min:?} must not be greater than maxClientVer {max:?}"
            ));
        }
        if let Some(seed) = self.mldsa65_seed.as_deref().filter(|s| !s.is_empty()) {
            // The seed must differ from the privateKey string and decode to
            // exactly 32 bytes.
            if seed == self.private_key.as_str() {
                return Err("\"mldsa65Seed\" and \"privateKey\" can not be the same value".into());
            }
            decoded_mldsa65_seed(seed)?;
        }
        if let Some(value) = self.cipher_preference.as_deref().filter(|s| !s.is_empty()) {
            if self.strict_target_handshake {
                return Err(
                    "strict_target_handshake cannot be combined with cipherPreference".into(),
                );
            }
            parse_cipher_preference(value)?;
        }
        Ok(())
    }

    /// Decode `mldsa65_seed` into raw seed bytes; `None` when unset or empty.
    ///
    /// Callers must run [`RealityConfig::validate`] first; invalid values are
    /// reported as errors there.
    pub fn decoded_mldsa65_seed(&self) -> Option<Result<[u8; MLDSA65_SEED_SIZE], String>> {
        self.mldsa65_seed
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(decoded_mldsa65_seed)
    }

    /// Parse the explicit cipher preference; `None` when unset or empty.
    ///
    /// Callers must run [`RealityConfig::validate`] first; invalid values are
    /// reported as errors there.
    pub fn decoded_cipher_preference(&self) -> Option<Result<AeadAlgorithm, String>> {
        self.cipher_preference
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(parse_cipher_preference)
    }
}

/// Parse a `cipherPreference` value (case-insensitive).
///
/// Single authority for the cipher-preference vocabulary; used by
/// [`RealityConfig::validate`], the server startup path and the CLI
/// generator.
pub fn parse_cipher_preference(value: &str) -> Result<AeadAlgorithm, String> {
    match value.to_ascii_lowercase().as_str() {
        "aes128gcm" => Ok(AeadAlgorithm::Aes128Gcm),
        "chacha20poly1305" | "chacha20" => Ok(AeadAlgorithm::ChaCha20Poly1305),
        // Explicitly named so the error explains why this spelling is
        // unavailable rather than listing it as merely unknown.
        "aes256gcm" => Err("invalid \"cipherPreference\": \"aes256gcm\" requires \
                            TLS_AES_256_GCM_SHA384 (SHA-384), which this stack does not \
                            implement; use \"aes128gcm\" or \"chacha20poly1305\""
            .into()),
        other => Err(format!(
            "invalid \"cipherPreference\": {other:?} (expected \"aes128gcm\" or \
             \"chacha20poly1305\")"
        )),
    }
}

/// Parse one REALITY shortId entry: hex text decoding to at most 8 bytes.
///
/// Single authority for the shortId syntax (server `shortIds[]`, client
/// `shortId`, CLI validation). The empty string is valid and means "accept
/// the all-zero shortId". The 8-byte bound is a config-parse rule (`too long
/// "shortIds[i]"`): matching compares 8-byte zero-padded values, so an
/// over-long entry would otherwise be truncated downstream and match the
/// all-zero short id.
pub fn parse_short_id(id: &str) -> Result<Vec<u8>, String> {
    let decoded =
        hex::decode(id).map_err(|_| format!("invalid shortId {id:?}: not a hex string"))?;
    if decoded.len() > 8 {
        return Err(format!(
            "too long shortId {id:?}: more than 8 decoded bytes (got {})",
            decoded.len()
        ));
    }
    Ok(decoded)
}

/// Decode a base64url `mldsa65Seed` value to its 32 raw bytes.
fn decoded_mldsa65_seed(value: &str) -> Result<[u8; MLDSA65_SEED_SIZE], String> {
    // The error strings below do not include `value`: this text is the seed
    // itself and would surface it in startup error logs.
    let decoded = base64::Engine::decode(&REALITY_B64, value)
        .map_err(|_| "invalid \"mldsa65Seed\": not valid base64url".to_string())?;
    if decoded.len() != MLDSA65_SEED_SIZE {
        return Err(format!(
            "invalid \"mldsa65Seed\": expected {MLDSA65_SEED_SIZE} bytes, got {}",
            decoded.len()
        ));
    }
    let mut seed = [0u8; MLDSA65_SEED_SIZE];
    seed.copy_from_slice(&decoded);
    Ok(seed)
}

/// Builder for RealityConfig.
#[derive(Default)]
pub struct RealityConfigBuilder {
    config: RealityConfig,
}

impl RealityConfigBuilder {
    /// Set the private key.
    pub fn private_key(mut self, key: impl Into<String>) -> Self {
        self.config.private_key = SecretString::new(key);
        self
    }

    /// Add a server name.
    pub fn server_name(mut self, name: impl Into<String>) -> Self {
        self.config.server_names.push(name.into());
        self
    }

    /// Set server names.
    pub fn server_names(mut self, names: Vec<String>) -> Self {
        self.config.server_names = names;
        self
    }

    /// Add a short ID.
    pub fn short_id(mut self, id: impl Into<String>) -> Self {
        self.config.short_ids.push(id.into());
        self
    }

    /// Set the destination.
    pub fn dest(mut self, dest: impl Into<String>) -> Self {
        self.config.dest = dest.into();
        self
    }

    /// Set the upload limit for unauthenticated fallback traffic.
    pub fn limit_fallback_upload(mut self, limit: FallbackLimit) -> Self {
        self.config.limit_fallback_upload = limit;
        self
    }

    /// Set the download limit for unauthenticated fallback traffic.
    pub fn limit_fallback_download(mut self, limit: FallbackLimit) -> Self {
        self.config.limit_fallback_download = limit;
        self
    }

    /// Set max time difference.
    pub fn max_time_diff(mut self, seconds: u64) -> Self {
        self.config.max_time_diff = std::time::Duration::from_secs(seconds);
        self
    }

    /// Set minimum allowed client version (xray `minClientVer`).
    pub fn min_client_ver(mut self, version: impl Into<String>) -> Self {
        self.config.min_client_ver = Some(version.into());
        self
    }

    /// Set maximum allowed client version (xray `maxClientVer`).
    pub fn max_client_ver(mut self, version: impl Into<String>) -> Self {
        self.config.max_client_ver = Some(version.into());
        self
    }

    /// Build the configuration.
    pub fn build(self) -> Result<RealityConfig, String> {
        self.config.validate()?;
        Ok(self.config)
    }
}

/// REALITY client configuration.
///
/// Internal like [`RealityConfig`]: the JSON keys (`publicKey`, `shortId`, …)
/// are parsed by `xray-proxy` and by the share-link parser, both of which build
/// this value field by field.
#[derive(Clone)]
pub struct RealityClientConfig {
    /// Server public key (X25519, base64 encoded).
    pub public_key: String,

    /// Server name for SNI.
    pub server_name: String,

    /// Short ID (hex encoded).
    pub short_id: String,

    /// Fingerprint type (e.g., "chrome", "firefox").
    pub fingerprint: String,

    /// Deprecated: kept for config compatibility. The REALITY ClientHello
    /// always offers an X25519MLKEM768 (post-quantum hybrid) key share,
    /// because current servers reject handshakes without one; the peer may
    /// still select plain X25519.
    pub post_quantum: bool,

    /// Optional ML-DSA-65 verification key (xray `mldsa65Verify`, base64url,
    /// 1952 bytes decoded). When set, the server certificate must carry a
    /// valid post-quantum signature extension (docs/01a-protocol-details.md
    /// §2.3).
    pub mldsa65_verify: Option<String>,
}

impl std::fmt::Debug for RealityClientConfig {
    /// Redacts credential-bearing fields (`public_key`, `short_id`,
    /// `mldsa65_verify`), matching the redacted `Debug` of the server-side
    /// config types.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityClientConfig")
            .field("public_key", &"[redacted]")
            .field("server_name", &self.server_name)
            .field("short_id", &"[redacted]")
            .field("fingerprint", &self.fingerprint)
            .field("post_quantum", &self.post_quantum)
            .field(
                "mldsa65_verify",
                &self.mldsa65_verify.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// Validate an `mldsa65Verify` value: unpadded base64url decoding to exactly
/// [`MLDSA65_PUBLIC_KEY_SIZE`] bytes.
///
/// Shared by runtime config validation and by anything that carries the key
/// outside a config file (share links), so the accepted encoding has a single
/// definition.
pub fn validate_mldsa65_verify(value: &str) -> Result<(), String> {
    let decoded = base64::Engine::decode(&REALITY_B64, value)
        .map_err(|_| format!("invalid \"mldsa65Verify\": {value}"))?;
    if decoded.len() != MLDSA65_PUBLIC_KEY_SIZE {
        return Err(format!(
            "invalid \"mldsa65Verify\": expected {MLDSA65_PUBLIC_KEY_SIZE} bytes, got {}",
            decoded.len()
        ));
    }
    Ok(())
}

impl RealityClientConfig {
    /// Validate the client configuration.
    pub fn validate(&self) -> Result<(), String> {
        if self.public_key.is_empty() {
            return Err("public_key is required".into());
        }
        if self.server_name.is_empty() {
            return Err("server_name is required".into());
        }
        // Same 8-byte wire bound the server side enforces (docs/01a §3);
        // without this check an over-long value would be silently truncated
        // to 8 bytes downstream and match the all-zero short id instead.
        parse_short_id(&self.short_id)?;
        if let Some(verify) = self.mldsa65_verify.as_deref().filter(|s| !s.is_empty()) {
            validate_mldsa65_verify(verify)?;
        }
        Ok(())
    }

    /// Decode `mldsa65_verify` into a verification key; `None` when unset or
    /// empty.
    ///
    /// Callers must run [`RealityClientConfig::validate`] first; invalid
    /// values are reported as errors there.
    pub fn decoded_mldsa65_verify(&self) -> Option<Result<Mldsa65PublicKey, String>> {
        self.mldsa65_verify
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|value| {
                base64::Engine::decode(&REALITY_B64, value)
                    .map_err(|_| format!("invalid \"mldsa65Verify\": {value}"))
                    .and_then(|decoded| {
                        let bytes: [u8; MLDSA65_PUBLIC_KEY_SIZE] = decoded
                            .try_into()
                            .map_err(|_| format!("invalid \"mldsa65Verify\": {value}"))?;
                        Ok(Mldsa65PublicKey::from_bytes(bytes))
                    })
            })
    }
}

#[cfg(test)]
mod tests {
    use super::RealityConfig;

    fn config_with_range(min: Option<&str>, max: Option<&str>) -> RealityConfig {
        let mut config = RealityConfig::builder()
            .private_key("fixture")
            .server_name("example.com")
            .dest("example.com:443")
            .build()
            .unwrap();
        config.min_client_ver = min.map(str::to_string);
        config.max_client_ver = max.map(str::to_string);
        config
    }

    #[test]
    fn client_version_range_accepts_ordered_and_equal_parsed_versions() {
        for (min, max) in [
            (None, None),
            (Some(""), Some("")),
            (Some(""), None),
            (None, Some("")),
            (Some("1.8"), Some("1.8.0")),
            (Some("1.8.24"), Some("1.8.24")),
            (Some("1.8"), None),
            (None, Some("1.8")),
            (Some("1.2"), Some("1.10")),
            (Some("1.0.0"), Some("1.0.1")),
        ] {
            assert!(
                config_with_range(min, max).validate().is_ok(),
                "min={min:?} max={max:?}"
            );
        }
    }

    #[test]
    fn client_version_range_rejects_inverted_parsed_versions() {
        for (min, max) in [
            (Some("1.10"), Some("1.9")),
            (Some("2.0.0"), Some("1.99.99")),
            (Some("1.8.25"), Some("1.8.24")),
        ] {
            let error = config_with_range(min, max).validate().unwrap_err();
            assert!(error.contains("minClientVer"), "{error}");
            assert!(error.contains("maxClientVer"), "{error}");
        }
    }

    #[test]
    fn client_version_range_preserves_upstream_parse_semantics() {
        let min = config_with_range(Some("256.0.0"), None)
            .validate()
            .unwrap_err();
        assert!(min.contains("minClientVer"), "{min}");
        let max = config_with_range(None, Some("1.2.x"))
            .validate()
            .unwrap_err();
        assert!(max.contains("maxClientVer"), "{max}");
        let extra = config_with_range(Some("1.2.3.4"), Some("1.2.3"))
            .validate()
            .unwrap_err();
        assert!(extra.contains("minClientVer"), "{extra}");
        assert!(
            config_with_range(Some("1.8"), Some("1.8.0"))
                .validate()
                .is_ok()
        );
        assert!(
            config_with_range(Some("1.8"), Some("1.8"))
                .validate()
                .is_ok()
        );
    }
}
