//! Trust anchors.
//!
//! The built-in store holds the Mozilla root certificate set compiled into
//! the binary (`webpki-roots`): no runtime I/O, and the same trust set on
//! every platform. User-supplied certificates (`tlsSettings.certificates`)
//! are added as extra anchors; `disableSystemRoot` switches to a store that
//! holds only those.

use std::sync::{Arc, OnceLock};
use std::time::SystemTime;

use crate::error::TlsResult;

use super::certificate::{Certificate, SubjectPublicKey};
use super::name_constraints::NameConstraints;

/// A trust anchor: a subject name and the public key that may certify it.
#[derive(Clone, Debug)]
pub struct Anchor {
    subject_der: Vec<u8>,
    public_key: SubjectPublicKey,
    not_after: Option<SystemTime>,
    may_sign: bool,
    name_constraints: Option<NameConstraints>,
}

impl Anchor {
    /// The raw subject name encoding of the anchor.
    pub fn subject_der(&self) -> &[u8] {
        &self.subject_der
    }

    /// The public key of the anchor.
    pub fn public_key(&self) -> &SubjectPublicKey {
        &self.public_key
    }

    /// End of the anchor's validity period, when known.
    pub fn not_after(&self) -> Option<SystemTime> {
        self.not_after
    }

    /// Whether the anchor may sign certificates.
    pub fn may_sign(&self) -> bool {
        self.may_sign
    }

    /// The anchor's `nameConstraints`, if it carries any.
    pub(crate) fn name_constraints(&self) -> Option<&NameConstraints> {
        self.name_constraints.as_ref()
    }
}

/// A set of trust anchors.
///
/// Cloning is cheap: the anchor vector is shared behind an `Arc` and a clone
/// only bumps the refcount. The first mutation of a clone copies the vector
/// (COW), so sibling clones — and the shared built-in store behind
/// [`TrustStore::builtin`] — never observe another clone's additions. This
/// keeps the per-dial `trust_store.clone()` in the TLS client settings at
/// refcount cost instead of a deep copy of the ~150-anchor root set.
#[derive(Clone, Debug, Default)]
pub struct TrustStore {
    anchors: Arc<Vec<Anchor>>,
}

impl TrustStore {
    /// A store holding the built-in Mozilla root certificates.
    pub fn new() -> Self {
        Self::builtin().clone()
    }

    /// The shared built-in Mozilla root certificates.
    ///
    /// The set is parsed once and shared: every outbound connection would
    /// otherwise parse the same hundred-odd anchors again.
    pub fn builtin() -> &'static TrustStore {
        static STORE: OnceLock<TrustStore> = OnceLock::new();
        STORE.get_or_init(|| {
            let mut store = Self {
                anchors: Arc::new(Vec::new()),
            };
            for anchor in webpki_roots::TLS_SERVER_ROOTS {
                // The built-in set stores the contents of the subject name
                // and of the `subjectPublicKeyInfo`, without the SEQUENCE
                // header that DER requires around them.
                let subject: &[u8] = anchor.subject.as_ref();
                let spki: &[u8] = anchor.subject_public_key_info.as_ref();
                let subject = super::tlv::der_sequence(subject);
                let spki = super::tlv::der_sequence(spki);
                let Ok(public_key) = SubjectPublicKey::from_spki_der(&spki) else {
                    // A root whose key algorithm this crate does not
                    // implement cannot verify anything; it is simply not
                    // usable.
                    continue;
                };
                let name_constraints = match anchor.name_constraints.as_ref() {
                    // The built-in set stores the contents of the
                    // `NameConstraints` value, without its SEQUENCE header.
                    Some(value) => match NameConstraints::parse(value.as_ref()) {
                        Ok(constraints) => Some(constraints),
                        // A root whose constraints cannot be parsed cannot be
                        // applied safely; drop it like an unusable key.
                        Err(_) => continue,
                    },
                    None => None,
                };
                Arc::make_mut(&mut store.anchors).push(Anchor {
                    subject_der: subject,
                    public_key,
                    // The built-in set exposes subjects and public keys only,
                    // so the anchors' own validity period is not checked.
                    not_after: None,
                    may_sign: true,
                    name_constraints,
                });
            }
            store
        })
    }

    /// A store without any anchor.
    pub fn empty() -> Self {
        Self {
            anchors: Arc::new(Vec::new()),
        }
    }

    /// The anchors of the store.
    pub fn anchors(&self) -> &[Anchor] {
        self.anchors.as_slice()
    }

    /// Whether the store holds no anchor.
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// Add a certificate as an anchor.
    ///
    /// The first mutation copies a shared anchor vector (COW); the shared
    /// built-in store and sibling clones are never affected.
    pub fn add_certificate(&mut self, certificate: &Certificate) -> TlsResult<()> {
        let public_key = certificate.public_key()?;
        Arc::make_mut(&mut self.anchors).push(Anchor {
            subject_der: certificate.subject_der().to_vec(),
            public_key,
            not_after: Some(certificate.not_after()),
            may_sign: certificate.may_sign_certificates(),
            name_constraints: certificate.name_constraints().cloned(),
        });
        Ok(())
    }

    /// Add every `CERTIFICATE` block of a PEM bundle as an anchor.
    ///
    /// Returns the number of certificates added.
    pub fn add_pem(&mut self, pem: &str) -> TlsResult<usize> {
        let certificates = Certificate::bundle_from_pem(pem)?;
        let count = certificates.len();
        for certificate in &certificates {
            self.add_certificate(certificate)?;
        }
        Ok(count)
    }
}
