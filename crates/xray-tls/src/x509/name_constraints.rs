//! RFC 5280 `nameConstraints` parsing and matching.
//!
//! A CA's constraints are applied to every certificate below it, an empty
//! `permittedSubtrees` list imposes no restriction, `excludedSubtrees` is
//! always enforced, a leading period in a DNS constraint requires at least
//! one further label, and the `minimum`/`maximum` fields of a `GeneralSubtree`
//! are ignored.
//!
//! Only the `dNSName` and `iPAddress` name forms are enforced. A constraint
//! that uses another form marks the certificate as carrying an unsupported
//! name form; when the extension is critical that makes the certificate
//! unusable, so a CA boundary is never silently ignored (fail closed).

use std::net::IpAddr;

use crate::error::{TlsError, TlsResult};

use super::certificate::Certificate;
use super::tlv::{children, read_tlv};

/// Maximum number of name/constraint comparisons per constrained CA.
///
/// Bounds the CPU a pathological certificate can demand.
const MAX_CONSTRAINT_COMPARISONS: usize = 250_000;

/// One subtree of a `nameConstraints` extension, restricted to the name
/// forms this crate enforces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NameConstraint {
    /// `dNSName`, with a leading period preserved.
    Dns(String),
    /// `iPAddress`: the network address and the number of leading mask bits.
    Ip {
        /// Network address of the constraint.
        address: IpAddr,
        /// Prefix length of the constraint's mask.
        prefix_len: u8,
    },
}

/// A parsed `nameConstraints` extension.
#[derive(Clone, Debug, Default)]
pub(crate) struct NameConstraints {
    /// `permittedSubtrees`, by name form.
    permitted: Vec<NameConstraint>,
    /// `excludedSubtrees`, by name form.
    excluded: Vec<NameConstraint>,
    /// Whether a subtree used a name form this crate does not enforce
    /// (`rfc822Name`, `uniformResourceIdentifier`, `directoryName`, ...).
    pub(crate) has_unsupported_name_form: bool,
}

impl NameConstraints {
    /// Parse the *contents* of the `NameConstraints` SEQUENCE.
    ///
    /// The contents are what the built-in root set stores; the extension
    /// value of a certificate is the complete SEQUENCE, whose header the
    /// caller strips first.
    pub(crate) fn parse(contents: &[u8]) -> TlsResult<Self> {
        let malformed = || TlsError::CertificateError("invalid name constraints extension".into());

        let mut rest = contents;
        let mut permitted_raw = &[][..];
        let mut excluded_raw = &[][..];

        if !rest.is_empty() {
            let field = read_tlv(rest).map_err(|_| malformed())?;
            if field.tag == 0xa0 {
                permitted_raw = field.content;
                rest = &rest[field.full.len()..];
            }
        }
        if !rest.is_empty() {
            let field = read_tlv(rest).map_err(|_| malformed())?;
            if field.tag == 0xa1 {
                excluded_raw = field.content;
                rest = &rest[field.full.len()..];
            }
        }
        if !rest.is_empty() {
            return Err(malformed());
        }

        // RFC 5280 §4.2.1.10: at least one of the two fields must be
        // present, and an empty `GeneralSubtrees` is a size violation.
        if permitted_raw.is_empty() && excluded_raw.is_empty() {
            return Err(TlsError::CertificateError(
                "empty name constraints extension".into(),
            ));
        }

        let (permitted, permitted_unsupported) = parse_subtrees(permitted_raw)?;
        let (excluded, excluded_unsupported) = parse_subtrees(excluded_raw)?;

        Ok(Self {
            permitted,
            excluded,
            has_unsupported_name_form: permitted_unsupported || excluded_unsupported,
        })
    }

    /// Check every name of the certificates below the constrained CA.
    ///
    /// `below` is the path from the leaf down to (excluding) the CA that
    /// carries these constraints. Certificates without a `subjectAltName`
    /// extension are not constrained.
    pub(crate) fn check(&self, below: &[Certificate]) -> TlsResult<()> {
        let mut comparisons = 0usize;
        for certificate in below {
            if !certificate.has_subject_alt_name() {
                continue;
            }
            for name in certificate.dns_names() {
                // The syntax of every constrained name is validated before
                // comparing it, even when no DNS constraint is present.
                if domain_to_reverse_labels(&name).is_none() {
                    return Err(TlsError::CertificateError(format!(
                        "cannot parse dnsName {name:?}"
                    )));
                }
                self.check_dns(&name, &mut comparisons)?;
            }
            for address in certificate.ip_addresses() {
                self.check_ip(address, &mut comparisons)?;
            }
        }
        Ok(())
    }

    /// Check one DNS name against the DNS constraints.
    fn check_dns(&self, name: &str, comparisons: &mut usize) -> TlsResult<()> {
        let excluded = dns_constraints(&self.excluded);
        count_comparisons(comparisons, excluded.len())?;
        for constraint in excluded {
            if match_domain_constraint(name, constraint)? {
                return Err(TlsError::CertificateError(format!(
                    "name constraints: DNS name {name:?} is excluded by constraint {constraint:?}"
                )));
            }
        }

        let permitted = dns_constraints(&self.permitted);
        count_comparisons(comparisons, permitted.len())?;
        if permitted.is_empty() {
            // An empty permitted list imposes no restriction.
            return Ok(());
        }
        for constraint in permitted {
            if match_domain_constraint(name, constraint)? {
                return Ok(());
            }
        }
        Err(TlsError::CertificateError(format!(
            "name constraints: DNS name {name:?} is not permitted by any constraint"
        )))
    }

    /// Check one IP address against the IP constraints.
    fn check_ip(&self, address: IpAddr, comparisons: &mut usize) -> TlsResult<()> {
        let excluded = ip_constraints(&self.excluded);
        count_comparisons(comparisons, excluded.len())?;
        for (network, prefix_len) in excluded {
            if ip_constraint_matches(address, network, prefix_len) {
                return Err(TlsError::CertificateError(format!(
                    "name constraints: IP address {address} is excluded by constraint {network}/{prefix_len}"
                )));
            }
        }

        let permitted = ip_constraints(&self.permitted);
        count_comparisons(comparisons, permitted.len())?;
        if permitted.is_empty() {
            return Ok(());
        }
        for (network, prefix_len) in permitted {
            if ip_constraint_matches(address, network, prefix_len) {
                return Ok(());
            }
        }
        Err(TlsError::CertificateError(format!(
            "name constraints: IP address {address} is not permitted by any constraint"
        )))
    }
}

/// The DNS constraints of a subtree list.
fn dns_constraints(constraints: &[NameConstraint]) -> Vec<&str> {
    constraints
        .iter()
        .filter_map(|constraint| match constraint {
            NameConstraint::Dns(name) => Some(name.as_str()),
            NameConstraint::Ip { .. } => None,
        })
        .collect()
}

/// The IP constraints of a subtree list, as address and prefix length.
fn ip_constraints(constraints: &[NameConstraint]) -> Vec<(IpAddr, u8)> {
    constraints
        .iter()
        .filter_map(|constraint| match constraint {
            NameConstraint::Ip {
                address,
                prefix_len,
            } => Some((*address, *prefix_len)),
            NameConstraint::Dns(_) => None,
        })
        .collect()
}

/// Account for one more batch of comparisons, failing past the budget.
fn count_comparisons(comparisons: &mut usize, added: usize) -> TlsResult<()> {
    *comparisons = comparisons.saturating_add(added);
    if *comparisons > MAX_CONSTRAINT_COMPARISONS {
        return Err(TlsError::CertificateError(
            "too many name constraint comparisons".into(),
        ));
    }
    Ok(())
}

/// Parse the `GeneralSubtree` entries of one `[0]`/`[1]` field.
///
/// Returns the enforced constraints and whether an unsupported name form was
/// seen.
fn parse_subtrees(content: &[u8]) -> TlsResult<(Vec<NameConstraint>, bool)> {
    let malformed = || TlsError::CertificateError("invalid name constraints extension".into());

    let mut constraints = Vec::new();
    let mut has_unsupported = false;
    for subtree in children(content).map_err(|_| malformed())? {
        if subtree.tag != 0x30 {
            return Err(malformed());
        }
        // The base `GeneralName` is the first child; `minimum` and `maximum`,
        // when present, follow and are ignored.
        let base = children(subtree.content)
            .map_err(|_| malformed())?
            .into_iter()
            .next()
            .ok_or_else(malformed)?;
        match base.tag {
            // dNSName [2] IA5String
            0x82 => {
                let name = std::str::from_utf8(base.content).map_err(|_| {
                    TlsError::CertificateError(
                        "invalid name constraints extension: dNSName is not IA5".into(),
                    )
                })?;
                if !name.is_ascii() {
                    return Err(TlsError::CertificateError(
                        "invalid name constraints extension: dNSName is not IA5".into(),
                    ));
                }
                let trimmed = name.strip_prefix('.').unwrap_or(name);
                if domain_to_reverse_labels(trimmed).is_none() {
                    return Err(TlsError::CertificateError(format!(
                        "failed to parse dnsName constraint {name:?}"
                    )));
                }
                constraints.push(NameConstraint::Dns(name.to_string()));
            }
            // iPAddress [7] OCTET STRING: address followed by mask.
            0x87 => constraints.push(parse_ip_constraint(base.content)?),
            // rfc822Name [1], uniformResourceIdentifier [6] and every other
            // form are understood but not enforced here.
            _ => has_unsupported = true,
        }
    }
    Ok((constraints, has_unsupported))
}

/// Parse one `iPAddress` constraint (address bytes followed by mask bytes).
fn parse_ip_constraint(value: &[u8]) -> TlsResult<NameConstraint> {
    let (address, mask): (IpAddr, &[u8]) = match value.len() {
        8 => (
            IpAddr::from(<[u8; 4]>::try_from(&value[..4]).expect("length was checked")),
            &value[4..],
        ),
        32 => (
            IpAddr::from(<[u8; 16]>::try_from(&value[..16]).expect("length was checked")),
            &value[16..],
        ),
        length => {
            return Err(TlsError::CertificateError(format!(
                "IP name constraint contained value of length {length}"
            )));
        }
    };
    if !is_valid_ip_mask(mask) {
        return Err(TlsError::CertificateError(format!(
            "IP name constraint contained invalid mask {mask:02x?}"
        )));
    }
    let prefix_len = mask.iter().map(|byte| byte.count_ones() as u8).sum();
    Ok(NameConstraint::Ip {
        address,
        prefix_len,
    })
}

/// Whether `mask` is zero or more one bits followed by zero bits.
fn is_valid_ip_mask(mask: &[u8]) -> bool {
    let mut seen_zero = false;
    for byte in mask {
        if seen_zero {
            if *byte != 0 {
                return false;
            }
            continue;
        }
        match byte {
            0x00 | 0x80 | 0xc0 | 0xe0 | 0xf0 | 0xf8 | 0xfc | 0xfe => seen_zero = true,
            0xff => {}
            _ => return false,
        }
    }
    true
}

/// Whether `address` lies inside the constraint `network/prefix_len`.
fn ip_constraint_matches(address: IpAddr, network: IpAddr, prefix_len: u8) -> bool {
    match (address, network) {
        (IpAddr::V4(address), IpAddr::V4(network)) => {
            prefix_matches(&address.octets(), &network.octets(), prefix_len)
        }
        (IpAddr::V6(address), IpAddr::V6(network)) => {
            prefix_matches(&address.octets(), &network.octets(), prefix_len)
        }
        // A constraint of one address family never matches the other.
        _ => false,
    }
}

/// Whether the first `prefix_len` bits of two octet strings are equal.
fn prefix_matches(address: &[u8], network: &[u8], prefix_len: u8) -> bool {
    let whole_bytes = prefix_len as usize / 8;
    if address[..whole_bytes] != network[..whole_bytes] {
        return false;
    }
    let remaining_bits = prefix_len % 8;
    if remaining_bits == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - remaining_bits);
    address[whole_bytes] & mask == network[whole_bytes] & mask
}

/// Split a domain name into labels in reverse order (the top-level label
/// first).
///
/// Rejects empty labels, a trailing period (an absolute name) and
/// characters outside the printable ASCII range.
fn domain_to_reverse_labels(domain: &str) -> Option<Vec<String>> {
    if domain.is_empty() {
        return Some(Vec::new());
    }
    let labels: Vec<String> = domain.rsplit('.').map(str::to_string).collect();
    for label in &labels {
        if label.is_empty() {
            return None;
        }
        if label.chars().any(|c| !('!'..='~').contains(&c)) {
            return None;
        }
    }
    Some(labels)
}

/// Whether a DNS name matches a `dNSName` constraint.
fn match_domain_constraint(domain: &str, constraint: &str) -> TlsResult<bool> {
    // The empty constraint matches everything.
    if constraint.is_empty() {
        return Ok(true);
    }

    let domain_labels = domain_to_reverse_labels(domain)
        .ok_or_else(|| TlsError::CertificateError(format!("cannot parse dnsName {domain:?}")))?;

    // A leading period means at least one more label must be present.
    let (constraint, must_have_subdomains) = match constraint.strip_prefix('.') {
        Some(rest) => (rest, true),
        None => (constraint, false),
    };
    let constraint_labels = domain_to_reverse_labels(constraint).ok_or_else(|| {
        TlsError::CertificateError(format!("cannot parse dnsName constraint {constraint:?}"))
    })?;

    if domain_labels.len() < constraint_labels.len()
        || (must_have_subdomains && domain_labels.len() == constraint_labels.len())
    {
        return Ok(false);
    }

    Ok(constraint_labels
        .iter()
        .zip(&domain_labels)
        .all(|(constraint_label, domain_label)| {
            constraint_label.eq_ignore_ascii_case(domain_label)
        }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn arbitrary(labels: &[String]) -> String {
        labels.join(".")
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn domain_constraint_matching_is_a_case_insensitive_label_suffix(
            domain_labels in prop::collection::vec("[A-Za-z0-9-]{1,8}", 1..5),
            constraint_labels in prop::collection::vec("[A-Za-z0-9-]{1,8}", 1..5),
            leading_period in any::<bool>(),
        ) {
            let domain = arbitrary(&domain_labels);
            let constraint = if leading_period {
                format!(".{}", arbitrary(&constraint_labels))
            } else {
                arbitrary(&constraint_labels)
            };
            let expected = domain_labels.len() > constraint_labels.len()
                || (domain_labels.len() == constraint_labels.len() && !leading_period);
            let expected = expected
                && domain_labels[domain_labels.len() - constraint_labels.len()..]
                    .iter()
                    .zip(&constraint_labels)
                    .all(|(domain_label, constraint_label)| {
                        domain_label.eq_ignore_ascii_case(constraint_label)
                    });
            prop_assert_eq!(
                match_domain_constraint(&domain, &constraint).unwrap(),
                expected,
                "domain {:?}, constraint {:?}",
                domain,
                constraint,
            );
        }

        #[test]
        fn an_ip_mask_is_valid_exactly_when_its_bits_are_a_one_prefix(
            mask in prop::collection::vec(any::<u8>(), 0..20),
        ) {
            let mut seen_zero = false;
            let expected = mask.iter().all(|byte| {
                (0..8).rev().all(|bit| {
                    if byte >> bit & 1 == 1 {
                        !seen_zero
                    } else {
                        seen_zero = true;
                        true
                    }
                })
            });
            prop_assert_eq!(is_valid_ip_mask(&mask), expected, "mask {:02x?}", mask);
        }

        #[test]
        fn prefix_matching_compares_exactly_the_first_bits(
            address in prop_oneof![
                any::<[u8; 4]>().prop_map(|bytes| bytes.to_vec()),
                any::<[u8; 16]>().prop_map(|bytes| bytes.to_vec()),
            ],
            network in prop_oneof![
                any::<[u8; 4]>().prop_map(|bytes| bytes.to_vec()),
                any::<[u8; 16]>().prop_map(|bytes| bytes.to_vec()),
            ],
            prefix in any::<u8>(),
        ) {
            prop_assume!(address.len() == network.len());
            let prefix_len = prefix % (address.len() as u8 * 8 + 1);
            let expected = (0..prefix_len).all(|bit| {
                let byte = usize::from(bit / 8);
                let mask = 0x80u8 >> (bit % 8);
                address[byte] & mask == network[byte] & mask
            });
            prop_assert_eq!(
                prefix_matches(&address, &network, prefix_len),
                expected,
                "address {:02x?}, network {:02x?}, prefix {}",
                address,
                network,
                prefix_len,
            );
        }
    }

    #[test]
    fn parses_permitted_and_excluded_subtrees() {
        // SEQUENCE { [0] { SEQUENCE { [2] "example.com" } },
        //            [1] { SEQUENCE { [2] "bad.example.com" } } }
        let contents = [
            0xa0, 0x0f, 0x30, 0x0d, 0x82, 0x0b, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.',
            b'c', b'o', b'm', 0xa1, 0x13, 0x30, 0x11, 0x82, 0x0f, b'b', b'a', b'd', b'.', b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm',
        ];
        let constraints = NameConstraints::parse(&contents).unwrap();
        assert_eq!(
            constraints.permitted,
            vec![NameConstraint::Dns("example.com".to_string())]
        );
        assert_eq!(
            constraints.excluded,
            vec![NameConstraint::Dns("bad.example.com".to_string())]
        );
        assert!(!constraints.has_unsupported_name_form);
    }

    #[test]
    fn parses_an_ip_constraint_with_its_prefix_length() {
        // SEQUENCE { [0] { SEQUENCE { [7] 192.0.2.0 255.255.255.0 } } }
        let contents = [
            0xa0, 0x0c, 0x30, 0x0a, 0x87, 0x08, 192, 0, 2, 0, 255, 255, 255, 0,
        ];
        let constraints = NameConstraints::parse(&contents).unwrap();
        assert_eq!(
            constraints.permitted,
            vec![NameConstraint::Ip {
                address: "192.0.2.0".parse().unwrap(),
                prefix_len: 24,
            }]
        );
    }

    #[test]
    fn rejects_an_empty_extension() {
        // No field at all.
        assert!(NameConstraints::parse(&[]).is_err());
        // SEQUENCE { [0] {} }
        assert!(NameConstraints::parse(&[0xa0, 0x00]).is_err());
    }

    #[test]
    fn rejects_an_invalid_ip_mask() {
        // 255.0.255.0 is not a contiguous prefix.
        let contents = [
            0xa0, 0x0c, 0x30, 0x0a, 0x87, 0x08, 192, 0, 2, 0, 255, 0, 255, 0,
        ];
        let error = NameConstraints::parse(&contents).unwrap_err();
        assert!(error.to_string().contains("mask"), "{error}");
    }

    #[test]
    fn rejects_an_ip_constraint_of_the_wrong_length() {
        // SEQUENCE { [0] { SEQUENCE { [7] 192.0.2.0 } } }
        let contents = [0xa0, 0x0a, 0x30, 0x08, 0x87, 0x06, 192, 0, 2, 0, 255, 255];
        assert!(NameConstraints::parse(&contents).is_err());
    }

    #[test]
    fn rejects_trailing_data_after_the_subtree_fields() {
        let mut contents = vec![
            0xa0, 0x0a, 0x30, 0x08, 0x82, 0x06, b'a', b'.', b'b', b'.', b'c', b'c',
        ];
        contents.extend_from_slice(&[0x30, 0x00]);
        assert!(NameConstraints::parse(&contents).is_err());
    }

    #[test]
    fn flags_an_unsupported_name_form() {
        // SEQUENCE { [0] { SEQUENCE { [1] "user@example.com" } } }
        let contents = [
            0xa0, 0x14, 0x30, 0x12, 0x81, 0x10, b'u', b's', b'e', b'r', b'@', b'e', b'x', b'a',
            b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm',
        ];
        let constraints = NameConstraints::parse(&contents).unwrap();
        assert!(constraints.has_unsupported_name_form);
        assert!(constraints.permitted.is_empty());
    }

    #[test]
    fn ignores_the_minimum_and_maximum_fields() {
        // SEQUENCE { [0] { SEQUENCE { [2] "example.com", [0] 1, [1] 2 } } }
        let contents = [
            0xa0, 0x15, 0x30, 0x13, 0x82, 0x0b, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.',
            b'c', b'o', b'm', 0x80, 0x01, 0x01, 0x81, 0x01, 0x02,
        ];
        let constraints = NameConstraints::parse(&contents).unwrap();
        assert_eq!(
            constraints.permitted,
            vec![NameConstraint::Dns("example.com".to_string())]
        );
    }

    #[test]
    fn domain_matching_follows_go() {
        assert!(match_domain_constraint("example.com", "example.com").unwrap());
        assert!(match_domain_constraint("a.example.com", "example.com").unwrap());
        assert!(match_domain_constraint("a.b.example.com", "example.com").unwrap());
        assert!(match_domain_constraint("A.Example.COM", "example.com").unwrap());
        assert!(!match_domain_constraint("example.org", "example.com").unwrap());
        assert!(!match_domain_constraint("anexample.com", "example.com").unwrap());

        // A leading period requires a further label.
        assert!(match_domain_constraint("a.example.com", ".example.com").unwrap());
        assert!(match_domain_constraint("a.b.example.com", ".example.com").unwrap());
        assert!(!match_domain_constraint("example.com", ".example.com").unwrap());

        // The empty constraint matches everything.
        assert!(match_domain_constraint("example.com", "").unwrap());

        // A name with a trailing period is not a valid domain.
        assert!(match_domain_constraint("example.com.", "example.com").is_err());
    }

    #[test]
    fn ip_matching_compares_the_masked_prefix() {
        let network = "192.0.2.0".parse().unwrap();
        assert!(ip_constraint_matches(
            "192.0.2.5".parse().unwrap(),
            network,
            24
        ));
        assert!(!ip_constraint_matches(
            "192.0.3.5".parse().unwrap(),
            network,
            24
        ));
        // A zero-length prefix matches every address of its family and no
        // address of the other one.
        assert!(ip_constraint_matches(
            "203.0.113.1".parse().unwrap(),
            network,
            0
        ));
        assert!(!ip_constraint_matches(
            "2001:db8::1".parse().unwrap(),
            network,
            0
        ));

        let network = "2001:db8::".parse().unwrap();
        assert!(ip_constraint_matches(
            "2001:db8::1".parse().unwrap(),
            network,
            32
        ));
        assert!(!ip_constraint_matches(
            "2001:db9::1".parse().unwrap(),
            network,
            32
        ));
        // A prefix that does not fall on a byte boundary.
        assert!(ip_constraint_matches(
            "192.0.2.129".parse().unwrap(),
            "192.0.2.128".parse().unwrap(),
            25
        ));
        assert!(!ip_constraint_matches(
            "192.0.2.64".parse().unwrap(),
            "192.0.2.128".parse().unwrap(),
            25
        ));
    }
}
