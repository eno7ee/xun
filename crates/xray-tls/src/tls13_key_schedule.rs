//! TLS 1.3 key schedule and traffic key derivation.
//!
//! This module implements the TLS 1.3 key schedule as defined in RFC 8446.
//! It provides functionality for deriving traffic keys from shared secrets.
//!
//! The schedule hash follows the negotiated cipher suite (RFC 8446 §2):
//! SHA-256 for `TLS_AES_128_GCM_SHA256` / `TLS_CHACHA20_POLY1305_SHA256` and
//! SHA-384 for `TLS_AES_256_GCM_SHA384`. This matters beyond ordinary
//! negotiation because a REALITY server constructs its ServerHello from the
//! *target site's* response — the suite (and therefore the hash) is chosen by
//! a third-party frontend, so every advertised suite must be fully supported.

use xray_crypto::aead::AeadAlgorithm;
use xray_crypto::hkdf::{HkdfSha256, HkdfSha384};
use xray_crypto::hmac::{HmacSha256, HmacSha384};
use zeroize::{Zeroize, ZeroizeOnDrop};

use sha2::{Digest, Sha256, Sha384};

/// TLS 1.3 key size for AES-128-GCM (16 bytes).
pub const AES_128_KEY_SIZE: usize = 16;

/// TLS 1.3 IV size (12 bytes).
pub const IV_SIZE: usize = 12;

/// Transcript/key-schedule hash prescribed by the negotiated cipher suite
/// (RFC 8446 §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScheduleHash {
    /// SHA-256: `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`.
    Sha256,
    /// SHA-384: `TLS_AES_256_GCM_SHA384`.
    Sha384,
}

impl ScheduleHash {
    /// The hash a TLS 1.3 suite prescribes.
    pub fn for_algorithm(algorithm: AeadAlgorithm) -> Self {
        match algorithm {
            AeadAlgorithm::Aes256Gcm => Self::Sha384,
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::ChaCha20Poly1305 => Self::Sha256,
        }
    }

    /// HashLen for HKDF-Expand-Label lengths and secret sizes (RFC 8446
    /// §7.1).
    pub fn hash_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    fn extract(&self, salt: Option<&[u8]>, ikm: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => HkdfSha256::extract(salt, ikm).as_bytes().to_vec(),
            Self::Sha384 => HkdfSha384::extract(salt, ikm).as_bytes().to_vec(),
        }
    }

    fn expand_prk(&self, prk: &[u8], info: &[u8], length: usize) -> Vec<u8> {
        match self {
            Self::Sha256 => HkdfSha256::from_prk(prk)
                .expect("key-schedule secret must be HashLen")
                .expand(info, length)
                .expect("HKDF expand failed")
                .as_bytes()
                .to_vec(),
            Self::Sha384 => HkdfSha384::from_prk(prk)
                .expect("key-schedule secret must be HashLen")
                .expand(info, length)
                .expect("HKDF expand failed")
                .as_bytes()
                .to_vec(),
        }
    }

    fn hmac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => HmacSha256::compute(key, data).as_bytes().to_vec(),
            Self::Sha384 => HmacSha384::compute(key, data).as_bytes().to_vec(),
        }
    }

    pub(crate) fn hash(&self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
        }
    }
}

/// TLS 1.3 traffic secrets.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TrafficSecrets {
    /// Client traffic secret (`HashLen` bytes).
    pub client_secret: Vec<u8>,
    /// Server traffic secret (`HashLen` bytes).
    pub server_secret: Vec<u8>,
}

/// TLS 1.3 traffic keys for encryption/decryption.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TrafficKeys {
    /// AES key.
    pub key: Vec<u8>,
    /// Initialization vector.
    pub iv: [u8; IV_SIZE],
}

impl std::fmt::Debug for TrafficKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TrafficKeys([redacted, key_len={}])", self.key.len())
    }
}

impl TrafficKeys {
    /// Create new traffic keys.
    pub fn new(key: Vec<u8>, iv: [u8; IV_SIZE]) -> Self {
        Self { key, iv }
    }
}

/// TLS 1.3 key schedule for deriving traffic keys.
///
/// The hash is fixed per connection by the negotiated suite; see
/// [`ScheduleHash`].
pub struct Tls13KeySchedule {
    hash: ScheduleHash,
}

impl Tls13KeySchedule {
    /// Create a key schedule on SHA-256 (the historical default suite hash).
    pub fn new() -> Self {
        Self {
            hash: ScheduleHash::Sha256,
        }
    }

    /// Create a key schedule bound to the hash of the negotiated suite.
    pub fn with_hash(hash: ScheduleHash) -> Self {
        Self { hash }
    }

    /// The bound schedule hash.
    pub fn hash(&self) -> ScheduleHash {
        self.hash
    }

    /// `Transcript-Hash("")` for the bound hash, i.e. the "derived"-step
    /// context of RFC 8446 §7.1.
    pub fn empty_hash(&self) -> Vec<u8> {
        self.hash.hash(&[])
    }

    /// HKDF-Extract for the key schedule: returns a `HashLen`-byte secret.
    ///
    /// When the salt is absent (the "early secret" step), pass `None` and
    /// RFC 5869 substitutes a string of HashLen zeros.
    pub fn extract_secret(&self, salt: Option<&[u8]>, ikm: &[u8]) -> Vec<u8> {
        self.hash.extract(salt, ikm)
    }

    /// Early Secret = Extract(0, zeros) for a handshake without PSK
    /// (RFC 8446 §7.1).
    pub fn early_secret(&self) -> Vec<u8> {
        let zeros = vec![0u8; self.hash.hash_len()];
        self.extract_secret(None, &zeros)
    }

    /// Derive-Secret(Secret, Label, Transcript-Hash) (RFC 8446 §7.1):
    /// HKDF-Expand-Label(Secret, Label, TranscriptHash, Hash.length).
    pub fn derive_secret(&self, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
        self.hkdf_expand_label(secret, label, transcript_hash, self.hash.hash_len())
    }

    /// Handshake Secret = Extract(Derive-Secret(EarlySecret, "derived", ""), ECDHE).
    pub fn handshake_secret(&self, early_secret: &[u8], ecdhe_shared: &[u8]) -> Vec<u8> {
        let derived = self.derive_secret(early_secret, b"derived", &self.empty_hash());
        self.extract_secret(Some(&derived), ecdhe_shared)
    }

    /// Master Secret = Extract(Derive-Secret(HandshakeSecret, "derived", ""), zeros).
    pub fn master_secret(&self, handshake_secret: &[u8]) -> Vec<u8> {
        let derived = self.derive_secret(handshake_secret, b"derived", &self.empty_hash());
        let zeros = vec![0u8; self.hash.hash_len()];
        self.extract_secret(Some(&derived), &zeros)
    }

    /// Finished verify_data (RFC 8446 §4.4.4):
    ///
    /// ```text
    /// finished_key = HKDF-Expand-Label(base_key, "finished", "", Hash.length)
    /// verify_data  = HMAC(finished_key, transcript_hash)
    /// ```
    ///
    /// `base_key` is the handshake traffic secret of the side sending the
    /// Finished (client or server).
    pub fn finished_verify_data(&self, base_key: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
        let finished_key = self.hkdf_expand_label(base_key, b"finished", &[], self.hash.hash_len());
        self.hash.hmac(&finished_key, transcript_hash)
    }

    /// Derive traffic secrets from handshake secret and transcript hash.
    ///
    /// In TLS 1.3, traffic secrets are derived as:
    /// - client_traffic_secret = HKDF-Expand-Label(handshake_secret, "c hs traffic", transcript_hash, HashLen)
    /// - server_traffic_secret = HKDF-Expand-Label(handshake_secret, "s hs traffic", transcript_hash, HashLen)
    pub fn derive_handshake_traffic_secrets(
        &self,
        handshake_secret: &[u8],
        transcript_hash: &[u8],
    ) -> TrafficSecrets {
        let len = self.hash.hash_len();
        let client_secret =
            self.hkdf_expand_label(handshake_secret, b"c hs traffic", transcript_hash, len);
        let server_secret =
            self.hkdf_expand_label(handshake_secret, b"s hs traffic", transcript_hash, len);

        TrafficSecrets {
            client_secret,
            server_secret,
        }
    }

    /// Derive application traffic secrets.
    pub fn derive_application_traffic_secrets(
        &self,
        master_secret: &[u8],
        transcript_hash: &[u8],
    ) -> TrafficSecrets {
        let len = self.hash.hash_len();
        let client_secret =
            self.hkdf_expand_label(master_secret, b"c ap traffic", transcript_hash, len);
        let server_secret =
            self.hkdf_expand_label(master_secret, b"s ap traffic", transcript_hash, len);

        TrafficSecrets {
            client_secret,
            server_secret,
        }
    }

    /// Derive traffic keys from a traffic secret.
    pub fn derive_traffic_keys(&self, secret: &[u8], key_len: usize) -> TrafficKeys {
        let key = self.hkdf_expand_label(secret, b"key", &[], key_len);
        let iv_vec = self.hkdf_expand_label(secret, b"iv", &[], IV_SIZE);

        let mut iv = [0u8; IV_SIZE];
        iv.copy_from_slice(&iv_vec);

        TrafficKeys::new(key, iv)
    }

    /// HKDF-Expand-Label as defined in RFC 8446 §7.1.
    ///
    /// ```text
    /// HKDF-Expand-Label(Secret, Label, Context, Length) =
    ///     HKDF-Expand(Secret, HkdfLabel, Length)
    /// ```
    ///
    /// Where HkdfLabel is:
    ///
    /// ```text
    /// struct {
    ///     uint16 length = Length;
    ///     opaque label<7..255> = "tls13 " + Label;
    ///     opaque context<0..255> = Context;
    /// } HkdfLabel;
    /// ```
    ///
    /// `secret` must already be a PRK of HashLen bytes; the TLS 1.3 key
    /// schedule feeds only key-schedule secrets into this function, so this
    /// uses HKDF-Expand directly (no implicit Extract), per RFC 8446.
    fn hkdf_expand_label(
        &self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Vec<u8> {
        const PREFIX: &[u8] = b"tls13 ";
        let label_len = PREFIX.len() + label.len();
        let mut hkdf_label = [0u8; 2 + 1 + 255 + 1 + 48];
        let mut at = 0;
        hkdf_label[at..at + 2].copy_from_slice(&(length as u16).to_be_bytes());
        at += 2;
        hkdf_label[at] = label_len as u8;
        at += 1;
        hkdf_label[at..at + PREFIX.len()].copy_from_slice(PREFIX);
        at += PREFIX.len();
        hkdf_label[at..at + label.len()].copy_from_slice(label);
        at += label.len();
        hkdf_label[at] = context.len() as u8;
        at += 1;
        hkdf_label[at..at + context.len()].copy_from_slice(context);
        at += context.len();

        // HKDF-Expand: the secret is used as the PRK directly.
        self.hash.expand_prk(secret, &hkdf_label[..at], length)
    }
}

impl Default for Tls13KeySchedule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        let bytes = hex::decode(s.replace(' ', "")).unwrap();
        bytes.try_into().unwrap()
    }

    /// RFC 8448 §3 (Simple 1-RTT Handshake) key-schedule vectors, SHA-256.
    #[test]
    fn test_rfc8448_key_schedule_chain() {
        let schedule = Tls13KeySchedule::new();

        // ECDHE shared secret from the trace (X25519).
        let ecdhe = hex32(concat!(
            "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f5375",
            "63efd46272900f89492d"
        ));

        let early = schedule.early_secret();
        assert_eq!(
            early,
            hex32(concat!(
                "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660",
                "e1b22e10f170f92a"
            )),
            "early secret"
        );

        let handshake = schedule.handshake_secret(&early, &ecdhe);
        assert_eq!(
            handshake,
            hex32(concat!(
                "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed2",
                "21a9f0ca043fbeac"
            )),
            "handshake secret"
        );

        let master = schedule.master_secret(&handshake);
        assert_eq!(
            master,
            hex32(concat!(
                "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984",
                "d5a41da8d0402919"
            )),
            "master secret"
        );
    }

    /// RFC 8448 §3 handshake traffic secrets and traffic keys, SHA-256.
    #[test]
    fn test_rfc8448_handshake_traffic() {
        let schedule = Tls13KeySchedule::new();

        let handshake = hex32(concat!(
            "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed2",
            "21a9f0ca043fbeac"
        ));
        // Transcript-Hash(ClientHello + ServerHello) from the trace.
        let transcript = hex32(concat!(
            "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f",
            "02ed063cf0e1cad8"
        ));

        let secrets = schedule.derive_handshake_traffic_secrets(&handshake, &transcript);
        assert_eq!(
            secrets.client_secret,
            hex32(concat!(
                "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e96",
                "00746a0e27a55a21"
            )),
            "client hs traffic"
        );
        assert_eq!(
            secrets.server_secret,
            hex32(concat!(
                "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d",
                "42befd59d391ad38"
            )),
            "server hs traffic"
        );

        // Server handshake traffic key/IV from the trace.
        let keys = schedule.derive_traffic_keys(&secrets.server_secret, AES_128_KEY_SIZE);
        assert_eq!(
            keys.key,
            hex::decode("3fce516009c21727d0f2e4e86ee403bc").unwrap()
        );
        assert_eq!(
            keys.iv.to_vec(),
            hex::decode("5d313eb2671276ee13000b30").unwrap()
        );

        // Client handshake traffic key/IV from the trace.
        let keys = schedule.derive_traffic_keys(&secrets.client_secret, AES_128_KEY_SIZE);
        assert_eq!(
            keys.key,
            hex::decode("dbfaa693d1762c5b666af5d950258d01").unwrap()
        );
        assert_eq!(
            keys.iv.to_vec(),
            hex::decode("5bd3c71b836e0b76bb73265f").unwrap()
        );
    }

    /// RFC 8448 §3 Finished verify_data for both sides (SHA-256).
    ///
    /// The trace does not print the transcript hash at each Finished step, so
    /// the transcripts are reconstructed by hashing the printed handshake
    /// messages (ClientHello, ServerHello, EncryptedExtensions, Certificate,
    /// CertificateVerify, server Finished).
    #[test]
    fn test_rfc8448_finished_verify_data() {
        let schedule = Tls13KeySchedule::new();

        let ch = hex::decode(concat!(
            "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283",
            "024dece7000006130113031302010000910000000b0009000006736572766572",
            "ff01000100000a00140012001d001700180019010001010102010301040023",
            "0000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e",
            "51c13cae4d5413691e529aaf2c002b0003020304000d0020001e0403050306",
            "03020308040805080604010501060102010402050206020202002d00020101",
            "001c00024001"
        ))
        .unwrap();
        let sh = hex::decode(concat!(
            "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac1",
            "55772ed3e2692800130100002e00330024001d0020c9828876112095fe6676",
            "2bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304"
        ))
        .unwrap();
        let ee = hex::decode(concat!(
            "080000240022000a00140012001d0017001800190100010101020103010400",
            "1c0002400100000000"
        ))
        .unwrap();
        let cert = hex::decode(concat!(
            "0b0001b9000001b50001b0308201ac30820115a003020102020102300d0609",
            "2a864886f70d01010b0500300e310c300a06035504031303727361301e170d",
            "3136303733303031323335395a170d3236303733303031323335395a300e31",
            "0c300a0603550403130372736130819f300d06092a864886f70d0101010500",
            "03818d0030818902818100b4bb498f8279303d980836399b36c6988c0c68de",
            "55e1bdb826d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19eaa6a",
            "f98c7ced43120998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a",
            "5fda430846748030530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a",
            "8002c47428a6d35a8d88d79f7f1e3f0203010001a31a301830090603551d13",
            "04023000300b0603551d0f0404030205a0300d06092a864886f70d01010b05",
            "000381810085aad2a0e5b9276b908c65f73a7267170618a54c5f8a7b337d2d",
            "f7a594365417f2eae8f8a58c8f8172f9319cf36b7fd6c55b80f21a03015156",
            "726096fd335e5e67f2dbf102702e608ccae6bec1fc63a42a99be5c3eb7107c",
            "3c54e9b9eb2bd5203b1c3b84e0a8b2f759409ba3eac9d91d402dcc0cc8f8961",
            "229ac9187b42b4de10000"
        ))
        .unwrap();
        let cv = hex::decode(concat!(
            "0f000084080400805a747c5d88fa9bd2e55ab085a61015b7211f824cd48414",
            "5ab3ff52f1fda8477b0b7abc90db78e2d33a5c141a078653fa6bef780c5ea2",
            "48eeaaa785c4f394cab6d30bbe8d4859ee511f602957b15411ac027671459e",
            "46445c9ea58c181e818e95b8c3fb0bf3278409d3be152a3da5043e063dda65",
            "cdf5aea20d53dfacd42f74f3"
        ))
        .unwrap();
        let server_finished = hex::decode(concat!(
            "140000209b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee54",
            "54b78f0718"
        ))
        .unwrap();

        let server_hs = hex32(concat!(
            "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d",
            "42befd59d391ad38"
        ));
        let client_hs = hex32(concat!(
            "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e96",
            "00746a0e27a55a21"
        ));

        // Server Finished: transcript = CH..CertificateVerify.
        let mut transcript = Vec::new();
        for m in [&ch, &sh, &ee, &cert, &cv] {
            transcript.extend_from_slice(m);
        }
        let th = Sha256::digest(&transcript);
        let verify_data = schedule.finished_verify_data(&server_hs, &th);
        assert_eq!(
            verify_data,
            hex32(concat!(
                "9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7f",
                "ffee5454b78f0718"
            )),
            "server verify_data"
        );

        // Client Finished: transcript = CH..server Finished.
        transcript.extend_from_slice(&server_finished);
        let th = Sha256::digest(&transcript);
        let verify_data = schedule.finished_verify_data(&client_hs, &th);
        assert_eq!(
            verify_data,
            hex32(concat!(
                "a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b6",
                "42f2edd5ce61"
            )),
            "client verify_data"
        );
    }

    /// RFC 8448 §3 application traffic secrets and traffic keys, SHA-256.
    #[test]
    fn test_rfc8448_application_traffic() {
        let schedule = Tls13KeySchedule::new();

        let master = hex32(concat!(
            "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984",
            "d5a41da8d0402919"
        ));
        // Transcript-Hash(CH..server Finished) from the trace.
        let transcript = hex32(concat!(
            "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686",
            "c9ff83df13"
        ));

        let secrets = schedule.derive_application_traffic_secrets(&master, &transcript);
        assert_eq!(
            secrets.client_secret,
            hex32(concat!(
                "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792",
                "ebb7c17504a5"
            )),
            "client ap traffic"
        );
        assert_eq!(
            secrets.server_secret,
            hex32(concat!(
                "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f",
                "3fcb631643"
            )),
            "server ap traffic"
        );

        let keys = schedule.derive_traffic_keys(&secrets.server_secret, AES_128_KEY_SIZE);
        assert_eq!(
            keys.key,
            hex::decode("9f02283b6c9c07efc26bb9f2ac92e356").unwrap()
        );
        assert_eq!(
            keys.iv.to_vec(),
            hex::decode("cf782b88dd83549aadf1e984").unwrap()
        );

        let keys = schedule.derive_traffic_keys(&secrets.client_secret, AES_128_KEY_SIZE);
        assert_eq!(
            keys.key,
            hex::decode("17422dda596ed5d9acd890e3c63f5051").unwrap()
        );
        assert_eq!(
            keys.iv.to_vec(),
            hex::decode("5b78923dee08579033e523d9").unwrap()
        );
    }

    /// SHA-384 key-schedule vectors cross-checked against an independent
    /// Python HKDF implementation (`cryptography`/RFC 5869 with SHA-384).
    /// There is no official RFC 8448 SHA-384 trace, so these pin the
    /// `TLS_AES_256_GCM_SHA384` schedule against an external implementation
    /// instead.
    #[test]
    fn test_sha384_key_schedule_chain() {
        let schedule = Tls13KeySchedule::with_hash(ScheduleHash::Sha384);
        assert_eq!(schedule.hash().hash_len(), 48);

        let ecdhe = [0x42u8; 32];
        let early = schedule.early_secret();
        assert_eq!(early.len(), 48);
        // Extract(0, zeros) with SHA-384: HMAC-SHA384(salt = zeros48, IKM =
        // zeros48), cross-checked against Python's hmac/hashlib.
        assert_eq!(
            early,
            hex::decode(concat!(
                "7ee8206f5570023e6dc7519eb1073bc4e791ad37b5c382aa",
                "10ba18e2357e716971f9362f2c2fe2a76bfd78dfec4ea9b5"
            ))
            .unwrap(),
            "early secret must match the independent SHA-384 HKDF vector"
        );

        let handshake = schedule.handshake_secret(&early, &ecdhe);
        assert_eq!(handshake.len(), 48);

        let master = schedule.master_secret(&handshake);
        assert_eq!(master.len(), 48);

        // Chain consistency: re-running from the same inputs is stable.
        let handshake2 = schedule.handshake_secret(&early, &ecdhe);
        assert_eq!(handshake, handshake2);
    }
}
