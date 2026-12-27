//! Role-independent core of the TLS 1.3 client and server handshake state
//! machines.
//!
//! Owns everything RFC 8446 makes role-independent: the handshake transcript,
//! the §7.1 key-schedule chain (handshake- and application-traffic secrets
//! and keys for both directions) and Finished verify_data. `tls13_client` and
//! `tls13_server` add their roles, states and message flows on top, so a fix
//! to the schedule or transcript rules has exactly one home.

use crate::error::{TlsError, TlsResult};
use crate::tls13_key_schedule::{ScheduleHash, Tls13KeySchedule, TrafficKeys};

use xray_crypto::aead::AeadAlgorithm;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Handshake-stage key material derived by
/// [`HandshakeCore::derive_handshake_keys`], carried by every later
/// [`CorePhase`] variant: the handshake traffic secrets and keys stay in
/// use after the application keys exist (client Finished generation and
/// verification, handshake-record decryptors). Wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct HandshakeMaterial {
    /// Client handshake traffic secret (client Finished on the client side,
    /// client Finished verification on the server side).
    client_hs_secret: Vec<u8>,
    /// Server handshake traffic secret (server Finished verification on the
    /// client side, server Finished computation on the server side).
    server_hs_secret: Vec<u8>,
    /// Client handshake traffic keys.
    client_hs_keys: TrafficKeys,
    /// Server handshake traffic keys.
    server_hs_keys: TrafficKeys,
}

/// Application traffic keys not yet handed off to the caller. Carried by
/// the `AppDerived` and half-drained phase variants.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct AppKeys {
    /// Client application traffic keys.
    client: Option<TrafficKeys>,
    /// Server application traffic keys.
    server: Option<TrafficKeys>,
}

/// Key-schedule phase of [`HandshakeCore`] (RFC 8446 §7.1 progress),
/// carrying exactly the key material that phase owns.
///
/// The only legal path is `Fresh` → `HandshakeDerived`
/// ([`HandshakeCore::derive_handshake_keys`]) → `ServerFinishedCaptured`
/// ([`HandshakeCore::capture_app_transcript_hash`]) → `AppDerived`
/// ([`HandshakeCore::derive_application_keys`]) → `ClientDrained` or
/// `ServerDrained` (one [`HandshakeCore::take_client_app_keys`] /
/// [`HandshakeCore::take_server_app_keys`] call) → `Drained`
/// (the second take). Variants deliberately carry no `Debug`: the
/// payloads are key material. Every mutating method matches the phase
/// and errors on a wrong-order call, instead of leaving the failure to
/// a misleading `None`-field error downstream.
pub(crate) enum CorePhase {
    /// Nothing derived yet.
    Fresh,
    /// Handshake secrets/keys exist; the server Finished transcript is
    /// not captured yet. The intermediate handshake secret lives in the
    /// owning [`HandshakeCore`] field beside this variant.
    HandshakeDerived(Box<HandshakeMaterial>),
    /// The server Finished transcript hash was captured; application
    /// keys are not derived yet.
    ServerFinishedCaptured {
        /// Handshake-stage material.
        material: Box<HandshakeMaterial>,
        /// Transcript hash through the server Finished message: RFC 8446
        /// §7.1 binds the application traffic secrets to it.
        hash: Vec<u8>,
    },
    /// Application traffic secrets/keys exist; the handshake secret was
    /// wiped (RFC 8446 §7.1).
    AppDerived {
        /// Handshake-stage material.
        material: Box<HandshakeMaterial>,
        /// Both application traffic keys, not yet handed off.
        keys: AppKeys,
    },
    /// Client application keys handed off; only the server ones remain.
    ClientDrained {
        /// Handshake-stage material.
        material: Box<HandshakeMaterial>,
        /// Remaining application keys (server side only).
        keys: AppKeys,
    },
    /// Server application keys handed off; only the client ones remain.
    ServerDrained {
        /// Handshake-stage material.
        material: Box<HandshakeMaterial>,
        /// Remaining application keys (client side only).
        keys: AppKeys,
    },
    /// Both application keys were handed off to the caller.
    Drained(Box<HandshakeMaterial>),
}

impl CorePhase {
    fn name(&self) -> &'static str {
        match self {
            Self::Fresh => "Fresh",
            Self::HandshakeDerived(_) => "HandshakeDerived",
            Self::ServerFinishedCaptured { .. } => "ServerFinishedCaptured",
            Self::AppDerived { .. } => "AppDerived",
            Self::ClientDrained { .. } => "ClientDrained",
            Self::ServerDrained { .. } => "ServerDrained",
            Self::Drained(_) => "Drained",
        }
    }

    fn material(&self) -> Option<&HandshakeMaterial> {
        match self {
            Self::HandshakeDerived(material)
            | Self::ServerFinishedCaptured { material, .. }
            | Self::AppDerived { material, .. }
            | Self::ClientDrained { material, .. }
            | Self::ServerDrained { material, .. }
            | Self::Drained(material) => Some(material),
            Self::Fresh => None,
        }
    }

    fn app_keys(&self) -> Option<&AppKeys> {
        match self {
            Self::AppDerived { keys, .. }
            | Self::ClientDrained { keys, .. }
            | Self::ServerDrained { keys, .. } => Some(keys),
            _ => None,
        }
    }
}

/// Role-independent TLS 1.3 handshake state (RFC 8446 §7.1).
pub(crate) struct HandshakeCore {
    /// Key-schedule phase; see [`CorePhase`].
    phase: CorePhase,
    /// Handshake transcript (all handshake messages so far).
    pub(crate) transcript: Vec<u8>,
    /// Key schedule.
    key_schedule: Tls13KeySchedule,
    /// Transcript/key-schedule hash prescribed by the negotiated suite.
    /// Fixed when handshake keys are derived; every hash-dependent step
    /// after that reads this field.
    hash: ScheduleHash,
    /// Intermediate handshake secret, held beside the phase only until
    /// the application keys are derived, then explicitly discarded on the
    /// transition (RFC 8446 §7.1). Zeroed on drop.
    handshake_secret: Option<Zeroizing<Vec<u8>>>,
    /// Negotiated AEAD (RFC 8446 §4.1.3: the announced suite). Defaults to
    /// AES-128-GCM so pre-negotiation use keeps the historical behavior.
    algorithm: AeadAlgorithm,
}

impl HandshakeCore {
    /// Create fresh core state.
    pub(crate) fn new() -> Self {
        Self {
            phase: CorePhase::Fresh,
            transcript: Vec::new(),
            key_schedule: Tls13KeySchedule::new(),
            hash: ScheduleHash::Sha256,
            handshake_secret: None,
            algorithm: AeadAlgorithm::Aes128Gcm,
        }
    }

    /// Update transcript with a handshake message. Public appends are
    /// allowed only before the server Finished transcript is captured:
    /// in `Fresh`, or in `HandshakeDerived` with no app hash yet. Later
    /// appends are refused without mutating the transcript.
    pub(crate) fn update_transcript(&mut self, data: &[u8]) -> TlsResult<()> {
        let allowed = matches!(
            self.phase,
            CorePhase::Fresh | CorePhase::HandshakeDerived(_)
        );
        if !allowed {
            return Err(TlsError::CryptoError(format!(
                "cannot update the transcript in phase {}",
                self.phase.name()
            )));
        }
        self.transcript.extend_from_slice(data);
        Ok(())
    }

    /// Append to the transcript without the phase guard. Reserved for the
    /// client Finished byte string, which RFC 8446 binds after the
    /// captured app hash and therefore cannot go through the guard.
    pub(crate) fn update_transcript_privileged(&mut self, data: &[u8]) {
        self.transcript.extend_from_slice(data);
    }

    /// Hash of the transcript as currently accumulated (used for the
    /// CertificateVerify binding, RFC 8446 §4.4.3).
    ///
    /// The hash algorithm follows the negotiated suite; call only after
    /// [`Self::derive_handshake_keys`] fixed it (every current call site
    /// does — RFC 8446 orders the first transcript-hash use after the
    /// ServerHello).
    pub(crate) fn current_transcript_hash(&self) -> Vec<u8> {
        self.hash.hash(&self.transcript)
    }

    /// Get the negotiated AEAD algorithm.
    pub(crate) fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    /// Derive handshake keys from the ECDHE shared secret.
    ///
    /// Runs the RFC 8446 §7.1 chain: Early Secret -> Handshake Secret ->
    /// handshake traffic secrets bound to the current transcript.
    /// `algorithm` is the announced suite (RFC 8446 §4.1.3); it fixes the
    /// traffic-key length and record AEAD for the rest of the handshake and
    /// connection. The derivation is one-shot: a second call errors instead
    /// of silently overwriting the handshake secrets and keys.
    pub(crate) fn derive_handshake_keys(
        &mut self,
        shared_secret: &[u8],
        algorithm: AeadAlgorithm,
    ) -> TlsResult<()> {
        if !matches!(self.phase, CorePhase::Fresh) {
            return Err(TlsError::CryptoError(format!(
                "cannot derive handshake keys in phase {}",
                self.phase.name()
            )));
        }
        self.algorithm = algorithm;
        let schedule_hash = ScheduleHash::for_algorithm(algorithm);
        self.hash = schedule_hash;
        self.key_schedule = Tls13KeySchedule::with_hash(schedule_hash);
        let key_size = algorithm.key_size();
        let transcript_hash = self.current_transcript_hash();

        let early = self.key_schedule.early_secret();
        let handshake_secret = self.key_schedule.handshake_secret(&early, shared_secret);
        let mut secrets = self
            .key_schedule
            .derive_handshake_traffic_secrets(&handshake_secret, &transcript_hash);

        let client_hs_keys = self
            .key_schedule
            .derive_traffic_keys(&secrets.client_secret, key_size);
        let server_hs_keys = self
            .key_schedule
            .derive_traffic_keys(&secrets.server_secret, key_size);
        self.handshake_secret = Some(Zeroizing::new(handshake_secret));
        self.phase = CorePhase::HandshakeDerived(Box::new(HandshakeMaterial {
            client_hs_secret: std::mem::take(&mut secrets.client_secret),
            server_hs_secret: std::mem::take(&mut secrets.server_secret),
            client_hs_keys,
            server_hs_keys,
        }));
        Ok(())
    }

    /// Capture the application-traffic transcript hash
    /// (`ClientHello...server Finished`); call right after the server
    /// Finished bytes are produced or consumed. Requires handshake keys
    /// (phase `HandshakeDerived`) and is one-shot: the hash binds the
    /// application secrets, so a silent overwrite or an early capture would
    /// desynchronize the two peers instead of failing loudly.
    pub(crate) fn capture_app_transcript_hash(&mut self) -> TlsResult<()> {
        let material = match std::mem::replace(&mut self.phase, CorePhase::Fresh) {
            CorePhase::HandshakeDerived(material) => material,
            other @ CorePhase::ServerFinishedCaptured { .. } => {
                self.phase = other;
                return Err(TlsError::CryptoError(
                    "the server Finished transcript was already captured".into(),
                ));
            }
            other => {
                self.phase = other;
                return Err(TlsError::CryptoError(format!(
                    "cannot capture the server Finished transcript in phase {}; \
                     handshake keys must be derived first",
                    self.phase.name()
                )));
            }
        };
        let hash = self.current_transcript_hash();
        self.phase = CorePhase::ServerFinishedCaptured { material, hash };
        Ok(())
    }

    fn material(&self) -> TlsResult<&HandshakeMaterial> {
        self.phase
            .material()
            .ok_or_else(|| TlsError::CryptoError("handshake keys not derived".into()))
    }

    /// Client handshake traffic secret.
    pub(crate) fn client_hs_secret(&self) -> TlsResult<&[u8]> {
        Ok(&self.material()?.client_hs_secret)
    }

    /// Server handshake traffic secret.
    pub(crate) fn server_hs_secret(&self) -> TlsResult<&[u8]> {
        Ok(&self.material()?.server_hs_secret)
    }

    /// Client handshake traffic keys.
    pub(crate) fn client_hs_keys(&self) -> TlsResult<&TrafficKeys> {
        Ok(&self.material()?.client_hs_keys)
    }

    /// Server handshake traffic keys.
    pub(crate) fn server_hs_keys(&self) -> TlsResult<&TrafficKeys> {
        Ok(&self.material()?.server_hs_keys)
    }

    /// Finished verify_data for a handshake traffic secret (RFC 8446 §4.4.4),
    /// bound to the current transcript.
    pub(crate) fn finished_verify_data(&self, secret: &[u8]) -> Vec<u8> {
        self.key_schedule
            .finished_verify_data(secret, &self.current_transcript_hash())
    }

    /// Derive application traffic keys from the key schedule.
    ///
    /// Per RFC 8446 §7.1 the application traffic secrets are bound to the
    /// transcript `ClientHello...server Finished`, captured by
    /// [`Self::capture_app_transcript_hash`].
    pub(crate) fn derive_application_keys(&mut self) -> TlsResult<()> {
        let (material, transcript_hash) = match std::mem::replace(&mut self.phase, CorePhase::Fresh)
        {
            CorePhase::ServerFinishedCaptured { material, hash } => (material, hash),
            other => {
                let name = other.name();
                self.phase = other;
                return Err(TlsError::CryptoError(format!(
                    "cannot derive application keys in phase {}",
                    name
                )));
            }
        };
        let handshake_secret = match self.handshake_secret.take() {
            Some(s) => s,
            None => {
                self.phase = CorePhase::ServerFinishedCaptured {
                    material,
                    hash: transcript_hash,
                };
                return Err(TlsError::CryptoError("handshake keys not derived".into()));
            }
        };
        let mut master = self.key_schedule.master_secret(&handshake_secret);
        let secrets = self
            .key_schedule
            .derive_application_traffic_secrets(&master, &transcript_hash);
        master.zeroize();
        let key_size = self.algorithm.key_size();
        let client = self
            .key_schedule
            .derive_traffic_keys(&secrets.client_secret, key_size);
        let server = self
            .key_schedule
            .derive_traffic_keys(&secrets.server_secret, key_size);
        self.phase = CorePhase::AppDerived {
            material,
            keys: AppKeys {
                client: Some(client),
                server: Some(server),
            },
        };
        Ok(())
    }

    /// Get client application traffic keys.
    pub(crate) fn client_app_keys(&self) -> Option<&TrafficKeys> {
        self.phase.app_keys().and_then(|keys| keys.client.as_ref())
    }

    /// Get server application traffic keys.
    pub(crate) fn server_app_keys(&self) -> Option<&TrafficKeys> {
        self.phase.app_keys().and_then(|keys| keys.server.as_ref())
    }

    /// Take ownership of client application traffic keys.
    ///
    /// Handing one direction off advances the phase to the matching
    /// half-drained state while the other direction remains; the phase
    /// reaches `Drained` only once both directions are gone.
    pub(crate) fn take_client_app_keys(&mut self) -> Option<TrafficKeys> {
        match std::mem::replace(&mut self.phase, CorePhase::Fresh) {
            CorePhase::AppDerived { material, mut keys } => {
                let taken = keys.client.take();
                if taken.is_none() {
                    self.phase = CorePhase::AppDerived { material, keys };
                    return None;
                }
                self.phase = if keys.server.is_some() {
                    CorePhase::ClientDrained { material, keys }
                } else {
                    CorePhase::Drained(material)
                };
                taken
            }
            CorePhase::ServerDrained { material, mut keys } => {
                let taken = keys.client.take();
                if taken.is_none() {
                    self.phase = CorePhase::ServerDrained { material, keys };
                    return None;
                }
                self.phase = CorePhase::Drained(material);
                taken
            }
            other => {
                self.phase = other;
                None
            }
        }
    }

    /// Take ownership of server application traffic keys.
    ///
    /// See [`Self::take_client_app_keys`] for the drain semantics.
    pub(crate) fn take_server_app_keys(&mut self) -> Option<TrafficKeys> {
        match std::mem::replace(&mut self.phase, CorePhase::Fresh) {
            CorePhase::AppDerived { material, mut keys } => {
                let taken = keys.server.take();
                if taken.is_none() {
                    self.phase = CorePhase::AppDerived { material, keys };
                    return None;
                }
                self.phase = if keys.client.is_some() {
                    CorePhase::ServerDrained { material, keys }
                } else {
                    CorePhase::Drained(material)
                };
                taken
            }
            CorePhase::ClientDrained { material, mut keys } => {
                let taken = keys.server.take();
                if taken.is_none() {
                    self.phase = CorePhase::ClientDrained { material, keys };
                    return None;
                }
                self.phase = CorePhase::Drained(material);
                taken
            }
            other => {
                self.phase = other;
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_handshake_keys_cannot_be_derived_twice() {
        let mut core = HandshakeCore::new();
        core.update_transcript(b"client hello")
            .expect("update transcript");
        core.update_transcript(b"server hello")
            .expect("update transcript");
        core.derive_handshake_keys(&[0x42u8; 32], AeadAlgorithm::Aes128Gcm)
            .expect("the first derivation must succeed");
        let client_keys_before = core.client_hs_keys().unwrap().clone();
        let server_keys_before = core.server_hs_keys().unwrap().clone();
        let client_secret_before = core.client_hs_secret().unwrap().to_vec();
        let server_secret_before = core.server_hs_secret().unwrap().to_vec();

        assert!(
            core.derive_handshake_keys(&[0x43u8; 32], AeadAlgorithm::ChaCha20Poly1305)
                .is_err(),
            "a second derivation must error instead of silently overwriting the keys"
        );
        assert_eq!(core.algorithm(), AeadAlgorithm::Aes128Gcm);
        assert_eq!(
            core.client_hs_secret().unwrap(),
            client_secret_before.as_slice()
        );
        assert_eq!(
            core.server_hs_secret().unwrap(),
            server_secret_before.as_slice()
        );
        assert_eq!(core.client_hs_keys().unwrap().key, client_keys_before.key);
        assert_eq!(core.client_hs_keys().unwrap().iv, client_keys_before.iv);
        assert_eq!(core.server_hs_keys().unwrap().key, server_keys_before.key);
        assert_eq!(core.server_hs_keys().unwrap().iv, server_keys_before.iv);
    }

    #[test]
    fn contract_take_one_app_key_side_leaves_other_side_borrowable_and_takeable() {
        let mut core = HandshakeCore::new();
        core.update_transcript(b"client hello")
            .expect("update transcript");
        core.update_transcript(b"server hello")
            .expect("update transcript");
        core.derive_handshake_keys(&[0x42u8; 32], AeadAlgorithm::Aes128Gcm)
            .unwrap();
        core.capture_app_transcript_hash().unwrap();
        core.derive_application_keys().unwrap();
        assert!(matches!(core.phase, CorePhase::AppDerived { .. }));
        assert!(core.take_client_app_keys().is_some());
        assert!(matches!(core.phase, CorePhase::ClientDrained { .. }));
        assert!(core.client_app_keys().is_none());
        assert!(core.server_app_keys().is_some());
        assert!(core.take_server_app_keys().is_some());
        assert!(matches!(core.phase, CorePhase::Drained(_)));
        assert!(core.server_app_keys().is_none());
    }

    #[test]
    fn contract_take_server_first_leaves_client_side_borrowable_and_takeable() {
        let mut core = HandshakeCore::new();
        core.update_transcript(b"client hello")
            .expect("update transcript");
        core.update_transcript(b"server hello")
            .expect("update transcript");
        core.derive_handshake_keys(&[0x42u8; 32], AeadAlgorithm::Aes128Gcm)
            .unwrap();
        core.capture_app_transcript_hash().unwrap();
        core.derive_application_keys().unwrap();
        assert!(core.take_server_app_keys().is_some());
        assert!(matches!(core.phase, CorePhase::ServerDrained { .. }));
        assert!(core.server_app_keys().is_none());
        assert!(core.client_app_keys().is_some());
        assert!(core.take_client_app_keys().is_some());
        assert!(matches!(core.phase, CorePhase::Drained(_)));
    }

    #[test]
    fn negative_update_transcript_after_app_derivation_is_rejected() {
        let mut core = HandshakeCore::new();
        core.update_transcript(b"client hello")
            .expect("update transcript");
        core.update_transcript(b"server hello")
            .expect("update transcript");
        core.derive_handshake_keys(&[0x42u8; 32], AeadAlgorithm::Aes128Gcm)
            .unwrap();
        core.capture_app_transcript_hash().unwrap();
        let transcript_before = core.transcript.clone();
        assert!(core.update_transcript(b"late").is_err());
        assert_eq!(core.transcript, transcript_before);
        core.derive_application_keys().unwrap();
        let transcript_before = core.transcript.clone();
        assert!(core.update_transcript(b"late").is_err());
        assert_eq!(core.transcript, transcript_before);
        assert!(core.take_client_app_keys().is_some());
        assert!(core.take_server_app_keys().is_some());
        let transcript_before = core.transcript.clone();
        assert!(core.update_transcript(b"late").is_err());
        assert_eq!(core.transcript, transcript_before);
    }

    #[test]
    fn contract_update_transcript_allowed_in_fresh_and_pre_capture() {
        let mut core = HandshakeCore::new();
        core.update_transcript(b"client hello")
            .expect("Fresh accepts");
        core.update_transcript(b"server hello")
            .expect("Fresh accepts");
        core.derive_handshake_keys(&[0x42u8; 32], AeadAlgorithm::Aes128Gcm)
            .unwrap();
        core.update_transcript(b"encrypted extensions")
            .expect("HandshakeDerived pre-capture accepts");
        core.capture_app_transcript_hash().unwrap();
        let transcript_before = core.transcript.clone();
        assert!(core.update_transcript(b"late").is_err());
        assert_eq!(core.transcript, transcript_before);
    }

    #[test]
    fn contract_second_capture_rejected_and_phase_restored() {
        let mut core = HandshakeCore::new();
        core.update_transcript(b"client hello")
            .expect("update transcript");
        core.update_transcript(b"server hello")
            .expect("update transcript");
        core.derive_handshake_keys(&[0x42u8; 32], AeadAlgorithm::Aes128Gcm)
            .unwrap();
        core.capture_app_transcript_hash().unwrap();
        assert!(core.capture_app_transcript_hash().is_err());
        core.derive_application_keys()
            .expect("a rejected second capture must leave derive reachable");
        assert!(core.handshake_secret.is_none());
    }

    #[test]
    fn contract_takes_in_fresh_return_none_and_leave_state_intact() {
        let mut core = HandshakeCore::new();
        assert!(core.take_client_app_keys().is_none());
        assert!(core.take_server_app_keys().is_none());
        core.update_transcript(b"client hello")
            .expect("update transcript");
        core.update_transcript(b"server hello")
            .expect("update transcript");
        core.derive_handshake_keys(&[0x42u8; 32], AeadAlgorithm::Aes128Gcm)
            .unwrap();
        core.capture_app_transcript_hash().unwrap();
        core.derive_application_keys().unwrap();
        assert!(core.take_client_app_keys().is_some());
        assert!(core.take_server_app_keys().is_some());
    }
}
