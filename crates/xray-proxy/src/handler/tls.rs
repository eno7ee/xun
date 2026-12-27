//! The client side of `security: tls`.
//!
//! The TLS layer is the outermost one: the handshake runs on the TCP
//! connection and the transport upgrade (WebSocket, HTTPUpgrade, XHTTP)
//! rides on top of the encrypted stream.
//!
//! The parameters follow the standard TLS client: the server name is the
//! `serverName` of `tlsSettings` or, when it is empty, the host part of the
//! dial address; the ALPN is the configured `alpn` or, when it is empty, the
//! protocol the transport needs; the trust anchors are the built-in root set
//! plus the certificates of `tlsSettings.certificates`.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

use xray_tls::tls_client::{TlsClient, TlsClientConfig, TlsStream};
use xray_tls::x509::TrustStore;

use crate::config::{DEFAULT_ALPN, TlsSettings};
use crate::error::{ProxyError, ProxyResult};

/// The handshake timeout of the TLS client.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The TLS parameters of one outbound connection.
#[derive(Clone, Debug)]
pub(crate) struct TlsClientSettings {
    /// The name the server certificate is verified against; also the SNI.
    server_name: String,
    /// The ALPN protocols offered, most preferred first.
    alpn: Vec<String>,
    /// The trust anchors.
    trust_store: TrustStore,
}

impl TlsClientSettings {
    /// Resolve the TLS parameters of a connection to `server_addr`.
    ///
    /// `default_alpn` is the protocol the transport needs; it applies only
    /// when the configuration does not set `alpn`.
    pub fn resolve(
        settings: Option<&TlsSettings>,
        server_addr: &str,
        default_alpn: &[&str],
    ) -> ProxyResult<Self> {
        let settings = match settings {
            Some(settings) => settings,
            None => {
                return Ok(Self {
                    server_name: dial_host(server_addr).to_string(),
                    alpn: default_alpn.iter().map(|p| p.to_string()).collect(),
                    trust_store: TrustStore::builtin().clone(),
                });
            }
        };

        // The server name: the configured one, else the dial host (the
        // host without the port).
        let server_name = if settings.server_name.is_empty() {
            dial_host(server_addr).to_string()
        } else {
            settings.server_name.clone()
        };

        // The ALPN: the configured one, else the protocol the transport needs.
        let alpn = if settings.alpn.is_empty() {
            default_alpn.iter().map(|p| p.to_string()).collect()
        } else {
            settings.alpn.clone()
        };

        // The trust anchors: the built-in root set unless it is disabled,
        // plus the configured certificates.
        let mut trust_store = if settings.disable_system_root {
            TrustStore::empty()
        } else {
            TrustStore::builtin().clone()
        };
        for certificate in &settings.certificates {
            if certificate.certificate.is_empty() {
                continue;
            }
            trust_store
                .add_pem(certificate.certificate.as_str())
                .map_err(|e| ProxyError::Config(format!("tlsSettings.certificates: {e}")))?;
        }

        Ok(Self {
            server_name,
            alpn,
            trust_store,
        })
    }

    /// The name the server certificate is verified against.
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// The ALPN protocols offered.
    pub fn alpn(&self) -> &[String] {
        &self.alpn
    }

    /// Run the TLS handshake over `stream`.
    pub async fn connect<S>(&self, stream: S) -> ProxyResult<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let config = TlsClientConfig::new(self.server_name.clone())
            .with_trust_store(self.trust_store.clone())
            .with_alpn_protocols(self.alpn.clone());
        let client = TlsClient::new(stream, config).with_timeout(TLS_HANDSHAKE_TIMEOUT);
        client
            .connect()
            .await
            .map_err(|e| ProxyError::Connection(format!("TLS handshake failed: {e}")))
    }
}

/// The host part of a dial address, without the port; an
/// IPv6 literal loses its brackets.
fn dial_host(addr: &str) -> &str {
    if let Some(rest) = addr.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match addr.rsplit_once(':') {
        Some((host, _port)) if !host.contains(':') => host,
        _ => addr,
    }
}

/// Whether a tlsSettings marker value is the frommitm literal
/// (case-insensitive).
pub(crate) fn is_from_mitm(value: &str) -> bool {
    value.eq_ignore_ascii_case("frommitm")
}

/// The frommitm-expanded `verifyPeerCertByName` candidates.
///
/// With a `frommitm` entry present: it (and everything before it —
/// moved to the front and truncated) is replaced by the mitm server name
/// and each parent domain, shortest last after the final reverse — so the
/// verification tries the parent domains first, then the full name, then
/// any remaining non-frommitm entries. Without a `frommitm` entry the list
/// passes through unchanged.
pub(crate) fn expand_mitm_verify_names(raw: &[String], mitm_server_name: &str) -> Vec<String> {
    let mut names = raw.to_vec();
    for index in 0..names.len() {
        if is_from_mitm(&names[index]) {
            names.swap(0, index);
            names.drain(..1);
            let mut after = mitm_server_name.to_string();
            loop {
                if !after.is_empty() {
                    names.push(after.clone());
                }
                match after.split_once('.') {
                    Some((_, rest)) => after = rest.to_string(),
                    None => break,
                }
                // The loop continues only while the remainder still
                // contains a dot, so the TLD itself is never appended twice.
                if !after.contains('.') {
                    break;
                }
            }
            names.reverse();
            break;
        }
    }
    names
}

/// The effective ALPN protocols of a freedom TLS dial.
///
/// A single `frommitm` entry expands to `http/1.1` when the inbound
/// negotiated anything but `h2` (`mitm_alpn11`), else to the standard
/// `h2` + `http/1.1` pair; an empty configuration defaults to that pair;
/// any other configuration passes through.
pub(crate) fn expand_mitm_alpn(alpn: &[String], mitm_alpn11: bool) -> Vec<String> {
    if alpn.len() == 1 && is_from_mitm(&alpn[0]) {
        return if mitm_alpn11 {
            vec!["http/1.1".to_string()]
        } else {
            DEFAULT_ALPN.map(str::to_string).to_vec()
        };
    }
    if alpn.is_empty() {
        return DEFAULT_ALPN.map(str::to_string).to_vec();
    }
    alpn.to_vec()
}
