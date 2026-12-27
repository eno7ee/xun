//! Hostname verification.
//!
//! IP targets are matched against the `iPAddress` SANs only, names are matched
//! against the `dNSName` SANs only — the legacy Common Name is ignored — and a
//! wildcard is accepted only as the complete left-most label of a valid
//! hostname pattern.

use std::net::IpAddr;

use crate::error::{TlsError, TlsResult};

use super::certificate::Certificate;

/// Verify that `certificate` is valid for `hostname`.
pub fn verify_hostname(certificate: &Certificate, hostname: &str) -> TlsResult<()> {
    // IP addresses may be written in brackets.
    let candidate_ip = hostname
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(hostname);

    if let Ok(ip) = candidate_ip.parse::<IpAddr>() {
        // Only IP SANs match IP targets (RFC 6125 Appendix B.2).
        if certificate.ip_addresses().contains(&ip) {
            return Ok(());
        }
        return Err(TlsError::CertificateError(format!(
            "certificate is not valid for IP {candidate_ip}"
        )));
    }

    let candidate_name = to_lower_case_ascii(hostname);
    let valid_candidate = valid_hostname(&candidate_name, false);
    let host_parts = split_hostname(&candidate_name);

    for pattern in certificate.dns_names() {
        if valid_candidate && valid_hostname(&pattern, true) {
            if match_hostnames(&pattern, &host_parts) {
                return Ok(());
            }
        } else if match_exactly(&pattern, &candidate_name) {
            return Ok(());
        }
    }

    Err(TlsError::CertificateError(format!(
        "certificate is not valid for host {hostname}"
    )))
}

/// Lower-case the ASCII letters of `input` (RFC 6125 §6.4.1).
fn to_lower_case_ascii(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if c.is_ascii_uppercase() {
                c.to_ascii_lowercase()
            } else {
                c
            }
        })
        .collect()
}

/// Whether `host` is a hostname that may be matched, per RFC 6125 §2.2.
fn valid_hostname(host: &str, is_pattern: bool) -> bool {
    let host = if is_pattern {
        host
    } else {
        host.strip_suffix('.').unwrap_or(host)
    };
    if host.is_empty() {
        return false;
    }
    if host == "*" {
        // A bare wildcard is not a valid DNS name.
        return false;
    }

    for (index, part) in host.split('.').enumerate() {
        if part.is_empty() {
            return false;
        }
        if is_pattern && index == 0 && part == "*" {
            // Only full left-most wildcards are matched.
            continue;
        }
        for (position, c) in part.chars().enumerate() {
            if c.is_ascii_alphabetic() || c.is_ascii_digit() {
                continue;
            }
            if c == '-' && position != 0 {
                continue;
            }
            if c == '_' {
                // Not valid in hostnames, but common outside the WebPKI.
                continue;
            }
            return false;
        }
    }
    true
}

/// Compare two host names for equality, ignoring ASCII case.
fn match_exactly(host_a: &str, host_b: &str) -> bool {
    if host_a.is_empty() || host_a == "." || host_b.is_empty() || host_b == "." {
        return false;
    }
    to_lower_case_ascii(host_a) == to_lower_case_ascii(host_b)
}

/// Match a wildcard pattern against the parts of a host name.
fn match_hostnames(pattern: &str, host_parts: &[String]) -> bool {
    if pattern.is_empty() || host_parts.is_empty() {
        return false;
    }
    let pattern = to_lower_case_ascii(pattern);
    let pattern_parts: Vec<&str> = pattern.split('.').collect();
    if pattern_parts.len() != host_parts.len() {
        return false;
    }
    for (index, pattern_part) in pattern_parts.iter().enumerate() {
        if index == 0 && *pattern_part == "*" {
            continue;
        }
        if *pattern_part != host_parts[index] {
            return false;
        }
    }
    true
}

/// Split a host name into its lower-case labels, without a trailing dot.
fn split_hostname(host: &str) -> Vec<String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    to_lower_case_ascii(host)
        .split('.')
        .map(|label| label.to_string())
        .collect()
}
