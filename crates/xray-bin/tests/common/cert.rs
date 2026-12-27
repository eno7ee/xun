//! Certificates minted through the reference `xray tls cert` CLI, the
//! plain-TLS camouflage-target config, and the standalone TLS target the
//! REALITY interop tests borrow their ServerHello flight from.

#![allow(dead_code)]

use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::guard::ProcessGuard;
use super::net::{loopback_addr, wait_listening};
use super::spawn_logged::logged;
use super::tmpdir::temp_scope_dir;
use super::tmpfile::temp_file_path;
use super::xray_core_bin::xray_core_bin;

/// Short-lived self-signed certificate minted by xray-core itself (no
/// openssl in this environment); returns the raw `xray tls cert` JSON.
pub fn xray_core_tls_cert(server_name: &str) -> serde_json::Value {
    let out = Command::new(xray_core_bin())
        .args(["tls", "cert", "--domain", server_name, "--expire", "2h"])
        .output()
        .expect("run xray tls cert");
    assert!(
        out.status.success(),
        "xray tls cert failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse xray tls cert output")
}

/// A plain VLESS+TLS inbound used as the camouflage target: xray-core's
/// REALITY server borrows its ServerHello/certificate flight from `target`,
/// so that target must speak TLS (a plain echo would make every handshake
/// fall through to the target).
pub fn camo_tls_target_config(cert: &serde_json::Value, port: u16, uuid: &str) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": uuid, "flow": ""}],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [
                            {"certificate": cert["certificate"], "key": cert["key"]}
                        ]
                    }
                },
                "tag": "camouflage-target"
            }
        ],
        "outbounds": [{"protocol": "freedom"}]
    })
    .to_string()
}

/// `xray tls cert` wraps its key in a legacy "RSA PRIVATE KEY" armor even
/// though the DER inside is PKCS#8 (or SEC1 EC). OpenSSL (python ssl)
/// trusts the armor and rejects the key with `PEM lib`; relabel the armor
/// from the DER version byte and the element that follows it.
pub fn relabel_key_armor(key_pem: &str) -> String {
    use base64::Engine as _;
    let body: String = key_pem
        .lines()
        .skip(1)
        .take_while(|line| !line.starts_with("-----END"))
        .collect();
    let label = base64::engine::general_purpose::STANDARD
        .decode(body.trim().as_bytes())
        .ok()
        .filter(|der| der.len() > 6 && der[0] == 0x30 && der[3] == 0x02 && der[4] == 0x01)
        .and_then(|der| match (der[5], der[6]) {
            (0x00, 0x30) => Some("PRIVATE KEY"),    // PKCS#8 PrivateKeyInfo
            (0x01, 0x04) => Some("EC PRIVATE KEY"), // SEC1 EC key
            _ => None,                              // genuine RSA PKCS#1: keep armor
        });
    let Some(label) = label else {
        return key_pem.to_string();
    };
    key_pem
        .lines()
        .map(|line| match line {
            l if l.starts_with("-----BEGIN") => format!("-----BEGIN {label}-----"),
            l if l.starts_with("-----END") => format!("-----END {label}-----"),
            l => l.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

/// Fresh self-signed cert/key pair for the python TLS endpoint and the
/// xray-core camouflage target; returns the two PEM file paths. Parallel
/// scenarios share one temp dir, so every call writes uniquely named files
/// namespaced by `scope`.
pub fn mint_tls_cert(server_name: &str, scope: &str) -> (String, String) {
    static CERT_SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = CERT_SEQ.fetch_add(1, Ordering::Relaxed);
    let out = Command::new(xray_core_bin())
        .args(["tls", "cert", "--domain", server_name, "--expire", "2h"])
        .output()
        .expect("run xray tls cert");
    assert!(
        out.status.success(),
        "xray tls cert failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cert: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse cert json");
    // `xray tls cert` emits PEM line arrays, not single strings.
    let cert_pem = cert["certificate"]
        .as_array()
        .expect("certificate array")
        .iter()
        .filter_map(|l| l.as_str())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let key_pem = cert["key"]
        .as_array()
        .expect("key array")
        .iter()
        .filter_map(|l| l.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let cert_path = temp_file_path(scope, &format!("cert-{n}.pem"), &cert_pem)
        .to_string_lossy()
        .into_owned();
    let key_path = temp_file_path(
        scope,
        &format!("key-{n}.pem"),
        &relabel_key_armor(&(key_pem + "\n")),
    )
    .to_string_lossy()
    .into_owned();
    (cert_path, key_path)
}

/// Spawn a standalone xray-core TLS camouflage target on `tls_port` and wait
/// for it to listen. `scope` namespaces the config/log file names.
pub fn spawn_xray_core_tls_target(
    core: &Path,
    tls_port: u16,
    server_name: &str,
    uuid: &str,
    scope: &str,
) -> ProcessGuard {
    let (cert, key) = mint_tls_cert(server_name, scope);
    let cert_json = serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": tls_port,
            "protocol": "vless",
            "settings": {"clients": [{"id": uuid, "flow": ""}], "decryption": "none"},
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "certificates": [{
                        "certificate": std::fs::read_to_string(&cert).expect("read cert").lines().map(str::to_string).collect::<Vec<_>>(),
                        "key": std::fs::read_to_string(&key).expect("read key").lines().map(str::to_string).collect::<Vec<_>>()
                    }]
                }
            },
            "tag": "camouflage-target"
        }],
        "outbounds": [{"protocol": "freedom"}]
    })
    .to_string();
    let config = temp_file_path(scope, &format!("tls-target-{tls_port}.json"), &cert_json);
    let guard = logged(
        {
            let mut c = Command::new(core);
            c.args(["run", "-c", &config.to_string_lossy()]);
            c
        },
        temp_scope_dir(scope).join(format!("{scope}-tls-target.log")),
    );
    wait_listening(loopback_addr(tls_port), "xray-core TLS target");
    guard
}
