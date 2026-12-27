//! Certificate path validation.
//!
//! Roots are tried before intermediates, an issuer must be allowed to sign
//! certificates, the chain is limited to a bounded number of signature checks,
//! and the leaf must be valid for the requested host name.

use std::time::SystemTime;

use crate::error::{TlsError, TlsResult};

use super::certificate::{Certificate, OID_EKU_ANY, OID_EKU_SERVER_AUTH};
use super::hostname::verify_hostname;
use super::store::TrustStore;

/// Maximum number of signature checks per validation.
const MAX_SIGNATURE_CHECKS: u32 = 100;

/// A validated certificate path.
#[derive(Clone, Debug)]
pub struct VerifiedChain {
    certificates: Vec<Certificate>,
}

impl VerifiedChain {
    /// The end-entity certificate.
    pub fn leaf(&self) -> &Certificate {
        &self.certificates[0]
    }

    /// The certificates of the path, leaf first.
    ///
    /// The trust anchor itself is not part of the list: the built-in root
    /// set only exposes subjects and public keys, not full certificates.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// Number of certificates in the path.
    pub fn len(&self) -> usize {
        self.certificates.len()
    }

    /// Whether the path is empty.
    pub fn is_empty(&self) -> bool {
        self.certificates.is_empty()
    }
}

/// Validate the path from `leaf` to a trust anchor.
///
/// `hostname` is matched against the leaf's `subjectAltName` entries.
pub fn verify_chain(
    leaf: &Certificate,
    intermediates: &[Certificate],
    store: &TrustStore,
    hostname: &str,
    now: SystemTime,
) -> TlsResult<VerifiedChain> {
    if leaf.has_unhandled_critical_extension() {
        return Err(TlsError::CertificateError(
            "certificate has an unhandled critical extension".into(),
        ));
    }
    check_validity(leaf, now)?;
    verify_hostname(leaf, hostname)?;

    let mut builder = ChainBuilder {
        intermediates,
        store,
        now,
        signature_checks: 0,
        chains: Vec::new(),
        constraint_error: None,
    };
    let mut path = vec![leaf.clone()];
    builder.build(leaf, &mut path)?;
    let ChainBuilder {
        chains,
        constraint_error,
        ..
    } = builder;

    // The first path whose certificates allow the server-auth usage wins.
    // When every path fails the check, the reason of the first failure is
    // reported.
    let mut eku_error = None;
    for chain in chains {
        match check_extended_key_usage(&chain) {
            Ok(()) => {
                return Ok(VerifiedChain {
                    certificates: chain,
                });
            }
            Err(error) => {
                eku_error.get_or_insert(error);
            }
        }
    }

    Err(eku_error.or(constraint_error).unwrap_or_else(|| {
        TlsError::CertificateError("no valid certificate chain to a trusted root".into())
    }))
}

/// The state of one path search, shared across the recursion.
struct ChainBuilder<'a> {
    intermediates: &'a [Certificate],
    store: &'a TrustStore,
    now: SystemTime,
    signature_checks: u32,
    chains: Vec<Vec<Certificate>>,
    constraint_error: Option<TlsError>,
}

impl ChainBuilder<'_> {
    /// Build the candidate paths, roots first and intermediates second.
    ///
    /// A CA whose name constraints reject a certificate below it prunes that
    /// candidate path; the first such failure is kept in `constraint_error` so
    /// it can be reported when no path is left.
    fn build(&mut self, current: &Certificate, path: &mut Vec<Certificate>) -> TlsResult<()> {
        for anchor in self.store.anchors() {
            if anchor.subject_der() != current.issuer_der() {
                continue;
            }
            self.signature_checks += 1;
            if self.signature_checks > MAX_SIGNATURE_CHECKS {
                return Err(TlsError::CertificateError(
                    "too many signature checks while building the certificate path".into(),
                ));
            }
            if !anchor.may_sign() {
                continue;
            }
            if let Some(not_after) = anchor.not_after()
                && self.now > not_after
            {
                continue;
            }
            if current.verify_signed_by(anchor.public_key()).is_err() {
                continue;
            }
            // The anchor's constraints apply to every certificate below it.
            if let Some(constraints) = anchor.name_constraints()
                && let Err(error) = constraints.check(path)
            {
                self.constraint_error.get_or_insert(error);
                continue;
            }
            self.chains.push(path.clone());
        }

        for candidate in self.intermediates {
            if candidate.subject_der() != current.issuer_der() {
                continue;
            }
            self.signature_checks += 1;
            if self.signature_checks > MAX_SIGNATURE_CHECKS {
                return Err(TlsError::CertificateError(
                    "too many signature checks while building the certificate path".into(),
                ));
            }
            if already_in_chain(candidate, path) {
                continue;
            }
            // An intermediate must be a CA and must be allowed to sign.
            if !candidate.basic_constraints_valid() || !candidate.is_ca() {
                continue;
            }
            if !candidate.may_sign_certificates() {
                continue;
            }
            // pathLenConstraint counts the intermediates below the CA.
            if let Some(max_path_len) = candidate.path_len_constraint() {
                let intermediates_below = path.len() - 1;
                if intermediates_below as u32 > max_path_len {
                    continue;
                }
            }
            if candidate.has_unhandled_critical_extension() {
                continue;
            }
            if self.now < candidate.not_before() || self.now > candidate.not_after() {
                continue;
            }
            let public_key = candidate.public_key()?;
            if current.verify_signed_by(&public_key).is_err() {
                continue;
            }
            // The candidate's constraints apply to every certificate below
            // it.
            if let Some(constraints) = candidate.name_constraints()
                && let Err(error) = constraints.check(path)
            {
                self.constraint_error.get_or_insert(error);
                continue;
            }

            path.push(candidate.clone());
            self.build(candidate, path)?;
            path.pop();
        }

        Ok(())
    }
}

/// Whether the certificate is already part of the path.
///
/// Compares the subject and the public key, so that cross-signed certificates
/// cannot loop the path builder.
fn already_in_chain(candidate: &Certificate, path: &[Certificate]) -> bool {
    let candidate_spki = candidate.spki_der();
    path.iter().any(|cert| {
        cert.subject_der() == candidate.subject_der() && cert.spki_der() == candidate_spki
    })
}

/// Check that `now` falls inside the certificate's validity period.
fn check_validity(certificate: &Certificate, now: SystemTime) -> TlsResult<()> {
    if now < certificate.not_before() {
        return Err(TlsError::CertificateError(
            "certificate is not valid yet".into(),
        ));
    }
    if now > certificate.not_after() {
        return Err(TlsError::CertificateError("certificate has expired".into()));
    }
    Ok(())
}

/// Check that every certificate of the path allows the server-auth usage.
///
/// A certificate without an `extendedKeyUsage` extension allows any usage.
fn check_extended_key_usage(chain: &[Certificate]) -> TlsResult<()> {
    for certificate in chain {
        let Some(usages) = certificate.extended_key_usages() else {
            continue;
        };
        if usages.is_empty() {
            continue;
        }
        if usages
            .iter()
            .any(|usage| *usage == OID_EKU_SERVER_AUTH || *usage == OID_EKU_ANY)
        {
            continue;
        }
        return Err(TlsError::CertificateError(
            "certificate does not allow the server-auth usage".into(),
        ));
    }
    Ok(())
}
