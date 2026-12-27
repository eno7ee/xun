//! TLS fingerprint simulation module.
//!
//! This module provides browser TLS fingerprint simulation for:
//! - Chrome/Chromium
//! - Firefox
//! - Safari
//! - Edge
//!
//! ## Usage
//!
//! ```
//! use xray_tls::builder::ClientHelloBuilder;
//! use xray_tls::fingerprint::ChromeFingerprint;
//!
//! let chrome = ChromeFingerprint::chrome_120();
//! let client_hello = ClientHelloBuilder::from_browser(&chrome)
//!     .server_name("example.com")
//!     .public_key([0xab; 32])
//!     .build();
//! ```
//!
//! ## Design note: literals are data, not logic
//!
//! Every per-version constructor repeats the full [`Fingerprint`] literal
//! (~19 fields) on purpose. The values are independently observed from real
//! browsers, not one rule executed N times, so a shared `base() + override`
//! layer would risk silently mis-factoring a field that does differ per
//! version into a systematic drift across all of them, and make each
//! preset's actual wire shape read as base-plus-diff. Wire fidelity is
//! locked by the golden tests in `tests/fingerprint_golden.rs`; this storage
//! shape keeps each preset's fields spelled out per version. The accepted
//! costs: a new [`Fingerprint`] field is edited in every constructor, and a
//! new preset copies ~80 lines. Revisit only when a real new-preset axis
//! appears.

mod chrome;
mod firefox;
mod safari;

pub use chrome::ChromeFingerprint;
pub use firefox::FirefoxFingerprint;
pub use safari::SafariFingerprint;

/// GREASE (Generate Random Extensions And Sustain Extensibility) values.
/// These are placeholder values used to test server compatibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GreaseValue(pub u16);

impl GreaseValue {
    /// All valid GREASE values.
    pub const VALUES: [u16; 16] = [
        0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa,
        0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
    ];

    /// Generate a random GREASE value.
    pub fn random() -> Self {
        use rand::Rng;
        let idx = rand::thread_rng().gen_range(0..Self::VALUES.len());
        Self(Self::VALUES[idx])
    }

    /// Check if a value is a GREASE value.
    pub fn is_grease(value: u16) -> bool {
        Self::VALUES.contains(&value)
    }
}

/// Signature algorithm identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureScheme(pub u16);

impl SignatureScheme {
    /// ECDSA with P-256 and SHA-256.
    pub const ECDSA_SECP256R1_SHA256: Self = Self(0x0403);
    /// ECDSA with P-384 and SHA-384.
    pub const ECDSA_SECP384R1_SHA384: Self = Self(0x0503);
    /// ECDSA with P-521 and SHA-512.
    pub const ECDSA_SECP521R1_SHA512: Self = Self(0x0603);

    /// RSA-PSS with SHA-256.
    pub const RSA_PSS_RSAE_SHA256: Self = Self(0x0804);
    /// RSA-PSS with SHA-384.
    pub const RSA_PSS_RSAE_SHA384: Self = Self(0x0805);
    /// RSA-PSS with SHA-512.
    pub const RSA_PSS_RSAE_SHA512: Self = Self(0x0806);

    /// RSA PKCS#1 with SHA-256.
    pub const RSA_PKCS1_SHA256: Self = Self(0x0401);
    /// RSA PKCS#1 with SHA-384.
    pub const RSA_PKCS1_SHA384: Self = Self(0x0501);
    /// RSA PKCS#1 with SHA-512.
    pub const RSA_PKCS1_SHA512: Self = Self(0x0601);

    /// Ed25519 signature algorithm.
    pub const ED25519: Self = Self(0x0807);
}

/// TLS fingerprint configuration.
#[derive(Clone, Debug)]
pub struct Fingerprint {
    /// Browser/client name.
    pub name: String,
    /// Cipher suites in order.
    pub cipher_suites: Vec<u16>,
    /// Compression methods.
    pub compression_methods: Vec<u8>,
    /// Extension types in order. GREASE-valued entries (see
    /// [`GreaseValue::is_grease`], conventionally `0x0a0a`) mark GREASE
    /// extension slots; the builder substitutes a random GREASE type on the
    /// wire.
    pub extension_order: Vec<u16>,
    /// Supported groups (curves), verbatim wire order (including any
    /// X25519MLKEM768 entry — no implicit reordering).
    pub supported_groups: Vec<u16>,
    /// Signature algorithms.
    pub signature_algorithms: Vec<u16>,
    /// EC point formats.
    pub ec_point_formats: Vec<u8>,
    /// ALPN protocols.
    pub alpn_protocols: Vec<String>,
    /// Supported TLS versions.
    pub supported_versions: Vec<u16>,
    /// Use GREASE values.
    pub use_grease: bool,
    /// PSK key exchange modes.
    pub psk_key_exchange_modes: Vec<u8>,
    /// Certificate compression algorithms.
    pub cert_compression_algos: Vec<u16>,
    /// Record size limit.
    pub record_size_limit: Option<u16>,
    /// Delegated-credentials (`0x0022`) signature algorithms; `None` omits
    /// the extension.
    pub delegated_credentials: Option<Vec<u16>>,
    /// Groups for which a key-share entry is emitted, in order. Empty means
    /// the legacy implicit list (X25519MLKEM768 when an encapsulation key is
    /// set, then X25519). Entries for unsupported groups (neither X25519 nor
    /// X25519MLKEM768) are skipped — no share can be generated for them, and
    /// the group is dropped from `supported_groups` as well: advertising a
    /// group without a share makes HelloRetryRequest-preferring servers answer
    /// a retry request for it, which the REALITY handshake cannot follow.
    pub key_shares: Vec<u16>,
    /// ALPS `application settings` (extension `0x44cd`, new format) protocol
    /// list; `None` omits the extension.
    pub application_settings: Option<Vec<String>>,
    /// GREASE encrypted_client_hello (`0xfe0d`) parameters; `None` omits the
    /// extension.
    pub ech_grease: Option<EchGrease>,
    /// Body byte-lengths for GREASE-type entries in `extension_order`, in
    /// order of appearance. Real Chrome fills the second slot with one zero
    /// byte (`[0, 1]`, mirrored here); the Chrome_133 parrot sends it empty
    /// (`[0, 0]`) — both forms were accepted by a fingerprint-strict frontend
    /// (Akamai/www.cisco.com) when replayed.
    pub grease_ext_bodies: Vec<u8>,
}

/// GREASE encrypted_client_hello extension parameters: the builder picks one
/// cipher suite and one payload length at random per handshake, like real
/// clients.
#[derive(Clone, Debug)]
pub struct EchGrease {
    /// Candidate `(kdf_id, aead_id)` symmetric suites (HPKE IDs).
    pub cipher_suites: Vec<(u16, u16)>,
    /// Candidate inner-hello lengths; the wire payload is `len + 16` (AEAD
    /// tag).
    pub candidate_payload_lens: Vec<u16>,
}

impl Default for Fingerprint {
    fn default() -> Self {
        Self {
            name: "default".to_string(),
            cipher_suites: Vec::new(),
            compression_methods: vec![0x00], // null compression
            extension_order: Vec::new(),
            supported_groups: Vec::new(),
            signature_algorithms: Vec::new(),
            ec_point_formats: vec![0x00], // uncompressed
            alpn_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
            supported_versions: vec![0x0304, 0x0303], // TLS 1.3, TLS 1.2
            use_grease: true,
            psk_key_exchange_modes: vec![0x01], // psk_dhe_ke
            cert_compression_algos: Vec::new(),
            record_size_limit: None,
            delegated_credentials: None,
            key_shares: Vec::new(),
            application_settings: None,
            ech_grease: None,
            grease_ext_bodies: Vec::new(),
        }
    }
}

/// Browser fingerprint trait.
pub trait BrowserFingerprint {
    /// Get the fingerprint configuration.
    fn fingerprint(&self) -> &Fingerprint;

    /// Get the browser name.
    fn name(&self) -> &str {
        &self.fingerprint().name
    }
}
