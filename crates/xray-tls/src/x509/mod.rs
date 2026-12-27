//! X.509 certificate parsing and path validation.
//!
//! The checks implemented here are the ones a standard TLS client needs:
//! building a path from the peer's certificate chain to a trust anchor,
//! matching the host name against the `subjectAltName` extension, and
//! verifying the signatures along the path.
//!
//! Host names match the `dNSName` SANs only (the legacy Common Name is
//! ignored), IP targets match the `iPAddress` SANs only, the server must send
//! the full chain (no AIA fetching), an issuer must be allowed to sign
//! certificates, and a CA's `nameConstraints` apply to every certificate below
//! it. See `docs/01a-protocol-details.md` §11.

mod certificate;
mod chain;
mod hostname;
mod name_constraints;
mod store;
mod tlv;

pub use certificate::{Certificate, SignatureAlgorithm, SubjectPublicKey};
pub use chain::{VerifiedChain, verify_chain};
pub use hostname::verify_hostname;
pub use store::{Anchor, TrustStore};
