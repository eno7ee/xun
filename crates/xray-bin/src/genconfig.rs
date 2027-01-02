//! Server configuration generator module.
//!
//! This module provides one-click server configuration generation
//! with support for both interactive and non-interactive modes.

use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use clap::Args;
use console::style;
use dialoguer::{Confirm, Input, Password, Select};

use serde_json::json;

use crate::config::{
    Config, InboundConfig, LogConfig, OutboundConfig, RealitySettings, StreamSettings,
};
use crate::output::{OutputFile, write_files};
use crate::share::VlessLink;
use xray_crypto::ecdh::X25519StaticSecret;
use xray_crypto::mldsa::{MLDSA65_SEED_SIZE, mldsa65_public_key_from_seed};
use xray_proxy::config::{OutboundProtocol, Security, Transport};
use xray_reality::REALITY_B64;
use xray_reality::config::{parse_cipher_preference, parse_short_id};

/// Known-good REALITY dest candidates (TLS 1.3 + HTTP/2, widely reachable).
/// The `--dest` default and the interactive "Random" entry pick from here.
/// A fixed, auditable list by design — add entries sparingly.
const DEST_POOL: [&str; 7] = [
    xray_reality::DEFAULT_REALITY_DEST,
    "www.apple.com:443",
    "www.samsung.com:443",
    "addons.mozilla.org:443",
    "www.cloudflare.com:443",
    "www.bing.com:443",
    "www.amazon.com:443",
];

/// Command-line options for config generation.
#[derive(Args, Debug, Clone)]
pub struct GenConfigOptions {
    /// Listen port
    #[arg(short, long)]
    pub port: Option<u16>,

    /// Listen address
    #[arg(long, default_value = "0.0.0.0")]
    pub listen: String,

    /// Client UUID (auto-generated if not provided)
    #[arg(long)]
    pub uuid: Option<String>,

    /// Existing REALITY X25519 private key to reuse (any base64 variant);
    /// the public key is derived from it. A new keypair is generated when
    /// absent. Passing the key on the command line leaves it in the shell
    /// history and the process list; prefer `--private-key-file`.
    #[arg(long)]
    pub private_key: Option<String>,

    /// Read the existing REALITY private key from a file (`-` for stdin)
    #[arg(long, value_name = "PATH", conflicts_with = "private_key")]
    pub private_key_file: Option<PathBuf>,

    /// REALITY destination host:port; a random site from the built-in
    /// known-good pool is used when omitted
    #[arg(long)]
    pub dest: Option<String>,

    /// Server names for SNI (comma-separated)
    #[arg(long)]
    pub server_names: Option<String>,

    /// Short IDs (comma-separated, auto-generated if not provided)
    #[arg(long)]
    pub short_ids: Option<String>,

    /// uTLS fingerprint for client-facing outputs (share link, client config)
    #[arg(long, default_value = "chrome")]
    pub fingerprint: String,

    /// spiderX path for client-facing outputs
    #[arg(long, default_value = "/")]
    pub spider_x: String,

    /// Explicit TLS 1.3 record cipher preference (rs extension):
    /// aes128gcm, chacha20poly1305
    #[arg(long)]
    pub cipher_preference: Option<String>,

    /// Generate an ML-DSA-65 seed for post-quantum REALITY
    /// (server mldsa65Seed + client mldsa65Verify, xray-core >= v25)
    #[arg(long)]
    pub post_quantum: bool,

    /// Reuse an existing ML-DSA-65 seed and derive the verification key from
    /// it, so the share link matches an already-deployed `mldsa65Seed`.
    /// Passing the seed on the command line leaves it in the shell history and
    /// the process list; prefer `--mldsa65-seed-file`.
    #[arg(long, conflicts_with_all = ["post_quantum", "mldsa65_seed_file"])]
    pub mldsa65_seed: Option<String>,

    /// Read an existing ML-DSA-65 seed from a file (`-` for stdin)
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with_all = ["post_quantum", "mldsa65_seed"]
    )]
    pub mldsa65_seed_file: Option<PathBuf>,

    /// Log level inherited from the global `--log-level` (defaults to warning)
    #[arg(skip)]
    pub log_level: Option<String>,

    /// Output file path (stdout if not specified)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Replace existing output files
    #[arg(long)]
    pub force: bool,

    /// Public port advertised in the share link and client config (defaults
    /// to `--port`)
    #[arg(long)]
    pub public_port: Option<u16>,

    /// Print only the share link (one line, no decoration) and exit
    #[arg(long)]
    pub share_only: bool,

    /// Interactive mode
    #[arg(short, long)]
    pub interactive: bool,

    /// Also generate and display client config
    #[arg(long)]
    pub with_client: bool,

    /// Server address for share link (your server's IP or domain)
    #[arg(long)]
    pub server_addr: Option<String>,
}

/// Configuration generator with all necessary parameters.
#[derive(Debug, Clone)]
pub struct ConfigGenerator {
    pub port: u16,
    pub listen: String,
    pub uuid: String,
    pub dest: String,
    pub server_names: Vec<String>,
    pub private_key: String,
    pub public_key: String,
    pub short_ids: Vec<String>,
    pub fingerprint: String,
    pub spider_x: String,
    pub cipher_preference: Option<String>,
    pub mldsa65_seed: Option<String>,
    pub mldsa65_verify: Option<String>,
    pub log_level: String,
    pub server_addr: Option<String>,
    pub public_port: Option<u16>,
}

impl Default for ConfigGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfigGenerator {
    /// Create a new ConfigGenerator with auto-generated credentials.
    pub fn new() -> Self {
        let (private_key, public_key) = generate_keypair();

        Self {
            port: 443,
            listen: "0.0.0.0".to_string(),
            uuid: uuid::Uuid::new_v4().to_string(),
            dest: String::new(),
            server_names: Vec::new(),
            private_key,
            public_key,
            short_ids: vec!["".to_string(), generate_short_id()],
            fingerprint: "chrome".to_string(),
            spider_x: "/".to_string(),
            cipher_preference: None,
            mldsa65_seed: None,
            mldsa65_verify: None,
            log_level: xray_proxy::config::DEFAULT_LOG_LEVEL.to_string(),
            server_addr: None,
            public_port: None,
        }
    }

    /// Port advertised to clients. `--public-port` overrides the listen port
    /// when the server is reachable through a different external port.
    fn advertised_port(&self) -> u16 {
        self.public_port.unwrap_or(self.port)
    }

    /// Create ConfigGenerator from command-line options.
    ///
    /// Validates every user-provided input here so errors surface at
    /// generation time instead of at server startup.
    pub fn from_options(options: &GenConfigOptions) -> Result<Self> {
        validate_common_options(options)?;
        let (private_key, public_key) = resolve_keypair(options)?;

        let dest = match options.dest.as_deref() {
            Some(dest) => {
                let (dest_host, dest_port) = parse_dest(dest)?;
                format!("{dest_host}:{dest_port}")
            }
            None => random_dest(),
        };
        let (dest_host, _) = parse_dest(&dest)?;

        let server_names = match options.server_names.as_deref() {
            Some(names) => parse_server_names(names)?,
            None => vec![dest_host],
        };

        let short_ids = match options.short_ids.as_deref() {
            Some(ids) => parse_short_ids(ids)?,
            None => vec!["".to_string(), generate_short_id()],
        };

        let uuid = match options.uuid.as_deref() {
            Some(uuid) => {
                validate_uuid(uuid)?;
                uuid.to_string()
            }
            None => uuid::Uuid::new_v4().to_string(),
        };

        let (mldsa65_seed, mldsa65_verify) = resolve_mldsa65(options)?;

        Ok(Self {
            port: options.port.unwrap_or(443),
            listen: options.listen.clone(),
            uuid,
            dest,
            server_names,
            private_key,
            public_key,
            short_ids,
            fingerprint: options.fingerprint.clone(),
            spider_x: options.spider_x.clone(),
            cipher_preference: options.cipher_preference.clone(),
            mldsa65_seed,
            mldsa65_verify,
            log_level: requested_log_level(options),
            server_addr: options.server_addr.clone(),
            public_port: options.public_port,
        })
    }

    /// Generate server configuration.
    pub fn generate_server_config(&self) -> Config {
        Config {
            log: LogConfig {
                loglevel: self.log_level.clone(),
            },
            inbounds: vec![self.build_vless_reality_inbound()],
            outbounds: vec![
                self.build_freedom_outbound(),
                self.build_blackhole_outbound(),
            ],
            routing: None,
            dns: None,
            fake_dns: None,
            api: None,
            shutdown_grace_period: None,
        }
    }

    /// Build VLESS + REALITY inbound configuration.
    fn build_vless_reality_inbound(&self) -> InboundConfig {
        InboundConfig {
            listen: self.listen.clone(),
            port: self.port,
            protocol: "vless".to_string(),
            settings: json!({
                "clients": [{
                    "id": self.uuid,
                    "flow": ""
                }],
                "decryption": "none"
            }),
            stream_settings: Some(StreamSettings {
                sockopt: None,
                network: Transport::Tcp,
                security: Security::Reality.as_str().to_string(),
                reality_settings: Some(RealitySettings {
                    show: false,
                    dest: Some(self.dest.clone()),
                    server_names: Some(self.server_names.clone()),
                    private_key: Some(self.private_key.clone().into()),
                    password: None,
                    public_key: None,
                    short_ids: Some(self.short_ids.clone()),
                    short_id: None,
                    server_name: None,
                    fingerprint: None,
                    spider_x: None,
                    post_quantum: None,
                    min_client_ver: None,
                    max_client_ver: None,
                    max_time_diff: None,
                    mldsa65_seed: self.mldsa65_seed.clone().map(Into::into),
                    mldsa65_verify: None,
                    cipher_preference: self.cipher_preference.clone(),
                    strict_target_handshake: false,
                    limit_fallback_upload: None,
                    limit_fallback_download: None,
                }),
                tls_settings: None,
                tcp_settings: None,
                ws_settings: None,
                httpupgrade_settings: None,
                xhttp_settings: None,
                address: None,
                port: None,
            }),
            sniffing: None,
            tag: "vless-reality-in".to_string(),
        }
    }

    fn build_freedom_outbound(&self) -> OutboundConfig {
        OutboundConfig {
            protocol: OutboundProtocol::Freedom.as_str().to_string(),
            settings: json!({}),
            stream_settings: None,
            mux: None,
            tag: "direct".to_string(),
        }
    }

    fn build_blackhole_outbound(&self) -> OutboundConfig {
        OutboundConfig {
            protocol: OutboundProtocol::Blackhole.as_str().to_string(),
            settings: json!({}),
            stream_settings: None,
            mux: None,
            tag: "block".to_string(),
        }
    }

    /// Collect the inputs required by client-facing output (share link and
    /// client config), failing with actionable guidance instead of silently
    /// embedding unusable placeholder values.
    fn share_inputs(&self) -> Result<(&str, &str, &str)> {
        let server_addr = self
            .server_addr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context(
                "no server address: pass --server-addr <ip-or-domain> so the share link/client config points at your server",
            )?;
        let sni = self
            .server_names
            .first()
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .context("no SNI server name: pass --server-names <name,...> or --dest <host:port>")?;
        let short_id = self
            .short_ids
            .iter()
            .map(String::as_str)
            .find(|s| !s.is_empty())
            .context("no usable shortId: pass --short-ids <hex,...>")?;
        Ok((server_addr, sni, short_id))
    }

    /// Generate VLESS share link.
    ///
    /// Fails when required client-facing inputs are missing (server address,
    /// SNI server name, or a non-empty short ID) instead of producing a link
    /// with placeholder values.
    pub fn generate_share_link(&self) -> Result<String> {
        Ok(self.share_link()?.to_uri())
    }

    /// The client-facing connection description shared by the URI and the
    /// client config.
    fn share_link(&self) -> Result<VlessLink> {
        let (server_addr, sni, short_id) = self.share_inputs()?;
        let link = VlessLink {
            id: self.uuid.clone(),
            address: server_addr.to_string(),
            port: self.advertised_port(),
            remark: format!("XUN-{}", self.uuid.get(..8).unwrap_or(&self.uuid)),
            network: Transport::Tcp,
            security: Security::Reality,
            // `encryption=none` mirrors the outbound JSON requirement that
            // the field be explicit.
            encryption: "none".to_string(),
            flow: String::new(),
            server_name: Some(sni.to_string()),
            fingerprint: Some(self.fingerprint.clone()),
            alpn: Vec::new(),
            public_key: Some(self.public_key.clone()),
            short_id: Some(short_id.to_string()),
            spider_x: Some(self.spider_x.clone()),
            mldsa65_verify: self.mldsa65_verify.clone(),
            path: None,
            host: None,
            mode: None,
        };
        // Validates the REALITY requirements and the ML-DSA-65 verification
        // key, so an unusable link fails here instead of at the client.
        link.validate()?;
        Ok(link)
    }

    /// Generate client configuration JSON.
    ///
    /// Fails under the same missing-input conditions as [`Self::generate_share_link`].
    pub fn generate_client_config(&self) -> Result<serde_json::Value> {
        let (server_addr, sni, short_id) = self.share_inputs()?;

        let mut reality_settings = json!({
            "serverName": sni,
            "publicKey": self.public_key,
            "shortId": short_id,
            "fingerprint": self.fingerprint
        });
        if self.spider_x != "/" {
            reality_settings["spiderX"] = json!(self.spider_x);
        }
        if let Some(verify) = &self.mldsa65_verify {
            reality_settings["mldsa65Verify"] = json!(verify);
        }

        Ok(json!({
            "log": {
                "loglevel": self.log_level
            },
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {
                    "udp": true
                },
                "tag": "socks-in"
            }],
            "outbounds": [{
                "protocol": OutboundProtocol::Vless.as_str(),
                "settings": {
                    "vnext": [{
                        "address": server_addr,
                        "port": self.advertised_port(),
                        "users": [{
                            "id": self.uuid,
                            "encryption": "none",
                            "flow": ""
                        }]
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": Security::Reality.as_str(),
                    "realitySettings": reality_settings
                },
                "tag": "vless-reality-out"
            }, {
                "protocol": OutboundProtocol::Freedom.as_str(),
                "tag": "direct"
            }]
        }))
    }

    pub(crate) fn checked_client_json(&self) -> Result<String> {
        let client_config = self.generate_client_config()?;
        let parsed: Config = serde_json::from_value(client_config.clone())
            .context("Failed to parse generated client config")?;
        parsed
            .compile()
            .map_err(|e| anyhow!("generated client configuration is invalid: {e}"))?;
        serde_json::to_string_pretty(&client_config).context("Failed to serialize client config")
    }

    /// Print a redacted preview of the configuration before an interactive
    /// save. Credentials stay hidden because the user has not confirmed the
    /// destination yet.
    pub fn print_redacted_preview(&self) {
        println!();
        println!("{}", style("📋 Configuration Summary:").yellow().bold());
        let mut rows: Vec<(&str, String)> = vec![
            ("Listen", format!("{}:{}", self.listen, self.port)),
            ("Public Port", self.advertised_port().to_string()),
            ("Dest", self.dest.clone()),
            ("SNI", self.server_names.join(", ")),
            ("UUID", "[hidden]".to_string()),
            ("Private Key", "[hidden]".to_string()),
            ("Public Key", "[hidden]".to_string()),
            (
                "Short IDs",
                if self.short_ids.iter().any(|id| !id.is_empty()) {
                    "[hidden]".to_string()
                } else {
                    "(none)".to_string()
                },
            ),
            (
                "Client",
                format!("fp={}; spx={}", self.fingerprint, self.spider_x),
            ),
            (
                "Server Addr",
                self.server_addr
                    .clone()
                    .unwrap_or_else(|| "(not set; share link skipped)".to_string()),
            ),
            (
                "mldsa65",
                if self.mldsa65_seed.is_some() {
                    "ML-DSA-65 enabled"
                } else {
                    "off"
                }
                .to_string(),
            ),
            ("Log Level", self.log_level.clone()),
        ];
        if let Some(pref) = &self.cipher_preference {
            rows.push(("Cipher Pref", pref.clone()));
        }
        print_kv(&rows);
        println!();
    }

    /// Print credentials summary.
    ///
    /// `hide_private_key` masks the REALITY private key: when the key was
    /// already written to a config file, echoing it to the terminal (and
    /// whatever collects that output) is an avoidable exposure.
    pub fn print_summary(&self, hide_private_key: bool) {
        println!();
        print_banner("🎉 Server Configuration Generated Successfully!");
        println!();

        println!("{}", style("📋 Server Settings:").yellow().bold());
        print_kv(&[
            ("Listen", format!("{}:{}", self.listen, self.port)),
            ("Protocol", "VLESS + REALITY".to_string()),
            ("Log Level", self.log_level.clone()),
        ]);
        println!();

        let short_id_display = self
            .short_ids
            .iter()
            .filter(|s| !s.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        println!("{}", style("🔑 Credentials:").yellow().bold());
        let private_key = if hide_private_key {
            style("[hidden; see the generated config]")
                .dim()
                .to_string()
        } else {
            style(&self.private_key).red().to_string()
        };
        let mut credentials: Vec<(&str, String)> = vec![
            ("UUID", style(&self.uuid).green().to_string()),
            ("Private Key", private_key),
            ("Public Key", style(&self.public_key).green().to_string()),
            ("Short IDs", style(&short_id_display).green().to_string()),
        ];
        if let Some(verify) = &self.mldsa65_verify {
            // The key is ~2600 base64 characters; echoing it in full floods
            // the terminal. The link and the client config keep the real
            // value, so the summary only needs to show that it is set.
            credentials.push((
                "mldsa65Verify",
                style(truncate_for_display(verify, 40)).green().to_string(),
            ));
        }
        print_kv(&credentials);
        println!();

        println!("{}", style("🎭 REALITY Settings:").yellow().bold());
        let mut reality: Vec<(&str, String)> = vec![
            ("Dest", self.dest.clone()),
            ("SNI", self.server_names.join(", ")),
            (
                "Client",
                format!("fp={}; spx={}", self.fingerprint, self.spider_x),
            ),
        ];
        if let Some(pref) = &self.cipher_preference {
            reality.push(("Cipher Pref", pref.clone()));
        }
        reality.push((
            "Post-Quantum",
            if self.mldsa65_seed.is_some() {
                "ML-DSA-65 (mldsa65Seed)"
            } else {
                "off"
            }
            .to_string(),
        ));
        print_kv(&reality);
        println!();

        println!("{}", style("🔗 Share Link (VLESS):").yellow().bold());
        match self.generate_share_link() {
            Ok(link) => {
                // One line, never hard-wrapped: a URL split across lines does
                // not survive a copy. Terminals soft-wrap it visually.
                println!("  {}", style(&link).cyan());
                if link.len() > SHARE_LINK_QR_INFEASIBLE_LEN {
                    // A post-quantum key alone is ~2.6 kB, well past what a QR
                    // code can carry; say so instead of letting the length
                    // look like a glitch.
                    println!(
                        "  {}",
                        style(format!(
                            "({} characters: too long for a QR code — distribute the client \
                             config JSON (--with-client) where QR codes are needed)",
                            link.len()
                        ))
                        .dim()
                    );
                }
            }
            Err(err) => println!(
                "  {}",
                style(format!("(share link not generated: {})", err)).yellow()
            ),
        }
        println!();

        println!(
            "{}",
            style("───────────────────────────────────────────────────────────").dim()
        );
        println!(
            "  {}",
            style("⚠️  Keep your Private Key secure! Only share the Public Key.").red()
        );
        println!(
            "{}",
            style("───────────────────────────────────────────────────────────").dim()
        );
    }
}

/// Supported uTLS preset names across the runtime and client outputs.
const SUPPORTED_FINGERPRINTS: &[&str] = &[
    "chrome",
    "chrome133",
    "chrome120",
    "chrome110",
    "chrome100",
    "firefox",
    "firefox148",
    "firefox120",
    "safari",
    "safari26",
];

/// Reject fingerprint names the runtime would silently replace with Chrome.
pub(crate) fn validate_fingerprint(value: &str) -> Result<()> {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.is_empty() || !SUPPORTED_FINGERPRINTS.contains(&normalized.as_str()) {
        bail!(
            "invalid fingerprint {value:?}: supported values are {}",
            SUPPORTED_FINGERPRINTS.join(", ")
        );
    }
    Ok(())
}

fn requested_log_level(options: &GenConfigOptions) -> String {
    options
        .log_level
        .as_deref()
        .map(str::trim)
        .filter(|level| !level.is_empty())
        .unwrap_or(xray_proxy::config::DEFAULT_LOG_LEVEL)
        .to_string()
}

fn parse_server_names(names: &str) -> Result<Vec<String>> {
    let parsed: Vec<String> = names
        .split(',')
        .map(|name| name.trim().to_string())
        .collect();
    if parsed.iter().any(String::is_empty) {
        bail!("--server-names entries must be non-empty");
    }
    Ok(parsed)
}

fn parse_short_ids(ids: &str) -> Result<Vec<String>> {
    let mut result: Vec<String> = ids.split(',').map(|id| id.trim().to_string()).collect();
    for id in &result {
        parse_short_id(id).map_err(anyhow::Error::msg)?;
    }
    if !result.contains(&String::new()) {
        result.insert(0, String::new());
    }
    Ok(result)
}

fn resolve_keypair(options: &GenConfigOptions) -> Result<(String, String)> {
    let supplied_key = secret_from_cli_or_file(
        options.private_key.as_deref(),
        options.private_key_file.as_deref(),
        "--private-key",
        "--private-key-file",
        "key",
    )?;
    match supplied_key.as_deref() {
        Some(key) => import_keypair(key),
        None => Ok(generate_keypair()),
    }
}

fn resolve_mldsa65(options: &GenConfigOptions) -> Result<(Option<String>, Option<String>)> {
    let supplied_seed = secret_from_cli_or_file(
        options.mldsa65_seed.as_deref(),
        options.mldsa65_seed_file.as_deref(),
        "--mldsa65-seed",
        "--mldsa65-seed-file",
        "seed",
    )?;
    if supplied_seed.is_some() && options.post_quantum {
        bail!("pass either --post-quantum or an ML-DSA-65 seed, not both");
    }
    match supplied_seed {
        Some(seed) => {
            let (seed, verify) = import_mldsa65_seed(&seed)?;
            Ok((Some(seed), Some(verify)))
        }
        None if options.post_quantum => {
            let (seed, verify) = generate_mldsa65();
            Ok((Some(seed), Some(verify)))
        }
        None => Ok((None, None)),
    }
}

fn validate_secret_sources(options: &GenConfigOptions, interactive: bool) -> Result<()> {
    let key_from_stdin = options.private_key_file.as_deref() == Some(Path::new("-"));
    let seed_from_stdin = options.mldsa65_seed_file.as_deref() == Some(Path::new("-"));
    if key_from_stdin && seed_from_stdin {
        bail!(
            "--private-key-file - and --mldsa65-seed-file - both read stdin; pass at most one \
             secret on stdin"
        );
    }
    if interactive && (key_from_stdin || seed_from_stdin) {
        bail!(
            "interactive mode cannot read a key or seed from stdin; pass a file path or an \
             inline value"
        );
    }
    Ok(())
}

fn validate_common_options(options: &GenConfigOptions) -> Result<()> {
    validate_secret_sources(options, false)?;
    options
        .listen
        .trim()
        .parse::<std::net::IpAddr>()
        .map_err(|_| anyhow!("--listen must be an IP literal, got {:?}", options.listen))?;
    if options.port == Some(0) {
        bail!("--port must be between 1 and 65535");
    }
    if options.public_port == Some(0) {
        bail!("--public-port must be between 1 and 65535");
    }
    validate_fingerprint(&options.fingerprint)?;
    if let Some(uuid) = options.uuid.as_deref() {
        validate_uuid(uuid)?;
    }
    if let Some(names) = options.server_names.as_deref() {
        parse_server_names(names)?;
    }
    if let Some(ids) = options.short_ids.as_deref() {
        parse_short_ids(ids)?;
    }
    if let Some(preference) = &options.cipher_preference {
        parse_cipher_preference(preference).map_err(anyhow::Error::msg)?;
    }
    Ok(())
}

pub(crate) fn interactive_terminal() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

fn validate_option_combinations(options: &GenConfigOptions) -> Result<()> {
    validate_secret_sources(options, options.interactive)?;
    if options.share_only {
        if options.output.is_some() {
            bail!("--share-only cannot be combined with --output");
        }
        if options.with_client {
            bail!("--share-only cannot be combined with --with-client");
        }
        if options.interactive {
            bail!("--share-only cannot be combined with --interactive");
        }
        if options.force {
            bail!("--force cannot be combined with --share-only");
        }
    }
    if options.force && options.output.is_none() && !options.interactive {
        bail!("--force requires --output or --interactive");
    }
    Ok(())
}

pub(crate) fn client_config_path(output_path: &Path) -> PathBuf {
    output_path.with_file_name(format!(
        "{}-client.json",
        output_path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("config")
    ))
}

/// Run the interactive configuration wizard, prefilled from explicit options.
/// Returns `Ok(None)` when the user cancels without writing anything.
pub fn run_interactive(
    options: &GenConfigOptions,
) -> Result<Option<(ConfigGenerator, PathBuf, bool)>> {
    validate_secret_sources(options, true)?;
    if !interactive_terminal() {
        bail!(
            "interactive mode requires a terminal (stdin and stderr must be a TTY); \
             pass at least one of --port or --dest for non-interactive generation"
        );
    }
    validate_common_options(options)?;

    let (private_key, public_key) = resolve_keypair(options)?;
    let (mldsa65_seed, mldsa65_verify) = resolve_mldsa65(options)?;
    let dest_explicit = match options.dest.as_deref() {
        Some(dest) => {
            let (host, port) = parse_dest(dest)?;
            Some(format!("{host}:{port}"))
        }
        None => None,
    };
    let server_names = match options.server_names.as_deref() {
        Some(names) => parse_server_names(names)?,
        None => Vec::new(),
    };
    let short_ids = match options.short_ids.as_deref() {
        Some(ids) => parse_short_ids(ids)?,
        None => vec!["".to_string(), generate_short_id()],
    };
    let mut generator = ConfigGenerator {
        port: options.port.unwrap_or(443),
        listen: options.listen.clone(),
        uuid: options
            .uuid
            .clone()
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
        dest: dest_explicit.unwrap_or_default(),
        server_names,
        private_key,
        public_key,
        short_ids,
        fingerprint: options.fingerprint.clone(),
        spider_x: options.spider_x.clone(),
        cipher_preference: options.cipher_preference.clone(),
        mldsa65_seed,
        mldsa65_verify,
        log_level: requested_log_level(options),
        server_addr: options.server_addr.clone(),
        public_port: options.public_port,
    };

    println!();
    print_banner("🚀 XUN Server Configuration Generator");
    println!();

    let port: u16 = Input::new()
        .with_prompt(format!("{}", style("Listen port").green()))
        .default(generator.port)
        .validate_with(|value: &u16| -> std::result::Result<(), &'static str> {
            if *value == 0 {
                Err("port must be between 1 and 65535")
            } else {
                Ok(())
            }
        })
        .interact()?;
    generator.port = port;

    let mut listen_labels = vec![
        "0.0.0.0(all interfaces)".to_string(),
        "127.0.0.1(localhost only)".to_string(),
    ];
    let mut listen_values = vec!["0.0.0.0".to_string(), "127.0.0.1".to_string()];
    let default_listen = match generator.listen.as_str() {
        "0.0.0.0" => 0,
        "127.0.0.1" => 1,
        explicit => {
            let index = listen_values.len();
            listen_labels.push(format!("{explicit} (explicit)"));
            listen_values.push(explicit.to_string());
            index
        }
    };
    let listen_idx = Select::new()
        .with_prompt(format!("{}", style("Listen address").green()))
        .items(&listen_labels)
        .default(default_listen)
        .interact()?;
    generator.listen = listen_values[listen_idx].clone();

    let mut dest_labels: Vec<String> = vec!["Random (recommended)".to_string()];
    dest_labels.extend(DEST_POOL.iter().map(|dest| dest.to_string()));
    let custom_position = dest_labels.len();
    dest_labels.push("Custom...".to_string());
    let default_dest = if generator.dest.is_empty() {
        0
    } else if let Some(position) = dest_labels.iter().position(|item| item == &generator.dest) {
        position
    } else {
        dest_labels.insert(custom_position, generator.dest.clone());
        custom_position
    };
    let dest_idx = Select::new()
        .with_prompt(format!(
            "{}",
            style("REALITY destination (camouflage target)").green()
        ))
        .items(&dest_labels)
        .default(default_dest)
        .interact()?;
    generator.dest = match dest_idx {
        0 => random_dest(),
        index if index == dest_labels.len() - 1 => Input::new()
            .with_prompt(format!(
                "{}",
                style("Enter custom destination (host:port or [ipv6]:port)").green()
            ))
            .validate_with(|value: &String| parse_dest(value).map(|_| ()))
            .interact()?,
        index => dest_labels[index].clone(),
    };
    if dest_idx == 0 {
        println!("🎲 Random destination: {}", style(&generator.dest).cyan());
    }
    let (dest_host, dest_port) = parse_dest(&generator.dest)?;
    generator.dest = format!("{dest_host}:{dest_port}");
    if generator.server_names.is_empty() {
        generator.server_names = vec![dest_host];
    }

    let explicit_key = options.private_key.is_some() || options.private_key_file.is_some();
    if !explicit_key {
        let auto_key = Confirm::new()
            .with_prompt(format!(
                "{}",
                style("Auto-generate REALITY keypair?").green()
            ))
            .default(true)
            .interact()?;
        if !auto_key {
            let key: String = Password::new()
                .with_prompt(format!(
                    "{}",
                    style("Existing private key (base64)").green()
                ))
                .validate_with(|value: &String| import_keypair(value).map(|_| ()))
                .interact()?;
            let (private_key, public_key) = import_keypair(&key)?;
            generator.private_key = private_key;
            generator.public_key = public_key;
        }
    }

    let explicit_uuid = options.uuid.is_some();
    if !explicit_uuid {
        let auto_uuid = Confirm::new()
            .with_prompt(format!(
                "{} (current: {})",
                style("Auto-generate UUID?").green(),
                generator.uuid.get(..8).unwrap_or(&generator.uuid)
            ))
            .default(true)
            .interact()?;
        if !auto_uuid {
            let uuid: String = Input::new()
                .with_prompt(format!("{}", style("Enter UUID").green()))
                .default(generator.uuid.clone())
                .validate_with(|value: &String| validate_uuid(value))
                .interact()?;
            generator.uuid = uuid;
        }
    }

    let explicit_short_id = options.short_ids.is_some();
    if !explicit_short_id {
        let current_short_id = generator
            .short_ids
            .iter()
            .find(|id| !id.is_empty())
            .cloned()
            .unwrap_or_default();
        let auto_short_id = Confirm::new()
            .with_prompt(format!(
                "{} (current: {})",
                style("Auto-generate Short ID?").green(),
                current_short_id
            ))
            .default(true)
            .interact()?;
        if !auto_short_id {
            let default_short_id = if current_short_id.is_empty() {
                generate_short_id()
            } else {
                current_short_id
            };
            let short_id: String = Input::new()
                .with_prompt(format!(
                    "{}",
                    style("Enter Short ID (hex, 1-16 chars)").green()
                ))
                .default(default_short_id)
                .validate_with(|value: &String| {
                    if value.trim().is_empty() {
                        bail!("short ID must not be empty");
                    }
                    parse_short_id(value)
                        .map(|_| ())
                        .map_err(anyhow::Error::msg)
                })
                .interact()?;
            generator.short_ids = vec!["".to_string(), short_id.trim().to_string()];
        }
    }

    let explicit_seed = options.mldsa65_seed.is_some()
        || options.mldsa65_seed_file.is_some()
        || options.post_quantum;
    if !explicit_seed {
        let post_quantum = Confirm::new()
            .with_prompt(format!(
                "{}",
                style("Enable ML-DSA-65 post-quantum (mldsa65Seed)?").green()
            ))
            .default(false)
            .interact()?;
        if post_quantum {
            let (seed, verify) = generate_mldsa65();
            generator.mldsa65_seed = Some(seed);
            generator.mldsa65_verify = Some(verify);
        }
    }

    let cipher_options = vec!["auto (by CPU capability)", "aes128gcm", "chacha20poly1305"];
    let default_cipher = generator
        .cipher_preference
        .as_deref()
        .and_then(|preference| {
            cipher_options
                .iter()
                .position(|option| *option == preference)
        })
        .unwrap_or(0);
    let cipher_idx = Select::new()
        .with_prompt(format!("{}", style("TLS 1.3 cipher preference").green()))
        .items(&cipher_options)
        .default(default_cipher)
        .interact()?;
    generator.cipher_preference = if cipher_idx > 0 {
        Some(cipher_options[cipher_idx].to_string())
    } else {
        None
    };

    let server_addr: String = Input::new()
        .with_prompt(format!(
            "{}",
            style("Your server IP/domain (for share link, empty to skip)").green()
        ))
        .default(generator.server_addr.clone().unwrap_or_default())
        .allow_empty(true)
        .interact()?;
    if server_addr.trim().is_empty() {
        generator.server_addr = None;
    } else {
        generator.server_addr = Some(server_addr);
    }

    let log_levels = crate::LOG_LEVELS;
    let default_log = log_levels
        .iter()
        .position(|level| *level == generator.log_level)
        .unwrap_or(2);
    let log_idx = Select::new()
        .with_prompt(format!("{}", style("Log level").green()))
        .items(log_levels)
        .default(default_log)
        .interact()?;
    generator.log_level = log_levels[log_idx].to_string();

    println!();
    println!(
        "{}",
        style("✅ Configuration parameters collected!")
            .green()
            .bold()
    );
    generator.print_redacted_preview();

    let save = Confirm::new()
        .with_prompt(format!(
            "{}",
            style("Save configuration to a file?").green()
        ))
        .default(true)
        .interact_opt()?;
    if save != Some(true) {
        return Ok(None);
    }

    let default_path = options
        .output
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "config.json".to_string());
    let path: String = Input::new()
        .with_prompt(format!("{}", style("Output file path").green()))
        .default(default_path)
        .validate_with(|value: &String| {
            if value.trim().is_empty() {
                Err("output path must not be empty")
            } else {
                Ok(())
            }
        })
        .interact()?;
    let output_path = PathBuf::from(path);

    let mut existing = Vec::new();
    if fs::symlink_metadata(&output_path).is_ok() {
        existing.push(output_path.clone());
    }
    if options.with_client {
        let companion = client_config_path(&output_path);
        if fs::symlink_metadata(&companion).is_ok() {
            existing.push(companion);
        }
    }
    let mut overwrite = false;
    if !existing.is_empty() {
        let paths = existing
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let confirmed = Confirm::new()
            .with_prompt(format!(
                "{} already exists; overwrite? ({})",
                style("Output").yellow(),
                paths
            ))
            .default(false)
            .interact_opt()?;
        if confirmed != Some(true) {
            return Ok(None);
        }
        overwrite = true;
    }

    Ok(Some((generator, output_path, overwrite)))
}

/// Whether any flag beyond the bare `genconfig` invocation was passed.
fn has_explicit_options(options: &GenConfigOptions) -> bool {
    options.uuid.is_some()
        || options.private_key.is_some()
        || options.private_key_file.is_some()
        || options.server_names.is_some()
        || options.short_ids.is_some()
        || options.cipher_preference.is_some()
        || options.post_quantum
        || options.mldsa65_seed.is_some()
        || options.mldsa65_seed_file.is_some()
        || options.output.is_some()
        || options.force
        || options.public_port.is_some()
        || options.share_only
        || options.with_client
        || options.server_addr.is_some()
        || options.log_level.is_some()
        || options.listen != "0.0.0.0"
        || options.fingerprint != "chrome"
        || options.spider_x != "/"
}

fn cancelled() -> Result<()> {
    println!("{}", style("Cancelled; no files were written.").yellow());
    Ok(())
}

/// Main entry point for genconfig command.
pub fn run(options: GenConfigOptions) -> Result<()> {
    validate_option_combinations(&options)?;
    let (generator, output_path, force) = if options.interactive {
        match run_interactive(&options)? {
            Some((generator, output_path, overwrite)) => {
                (generator, Some(output_path), options.force || overwrite)
            }
            None => return cancelled(),
        }
    } else if options.port.is_none() && options.dest.is_none() {
        if has_explicit_options(&options) {
            bail!(
                "options were passed without --port or --dest; non-interactive generation \
                 needs at least one of --port or --dest. Pass --port or --dest (use -o to \
                 choose an output file), or use -i for the interactive wizard"
            );
        }
        if !interactive_terminal() {
            bail!(
                "no options were provided and no terminal is attached; pass at least one \
                 of --port or --dest (use -o to choose an output file), or run -i in a \
                 terminal"
            );
        }
        println!(
            "{}",
            style("No options provided, starting interactive mode...").yellow()
        );
        match run_interactive(&options)? {
            Some((generator, output_path, overwrite)) => {
                (generator, Some(output_path), options.force || overwrite)
            }
            None => return cancelled(),
        }
    } else {
        (
            ConfigGenerator::from_options(&options)?,
            options.output.clone(),
            options.force,
        )
    };

    if options.share_only {
        println!("{}", generator.generate_share_link()?);
        return Ok(());
    }

    let server_config = generator.generate_server_config();
    server_config
        .compile()
        .map_err(|e| anyhow!("generated configuration is invalid: {e}"))?;
    let server_json =
        serde_json::to_string_pretty(&server_config).context("Failed to serialize config")?;

    let client_json = if options.with_client {
        Some(generator.checked_client_json()?)
    } else {
        None
    };

    let mut files = Vec::new();
    if let Some(output_path) = output_path.as_ref() {
        let mut output_files = vec![OutputFile::new(output_path.clone(), server_json.clone())];
        files.push(output_path.clone());
        if let Some(ref client_json) = client_json {
            let client_path = client_config_path(output_path);
            output_files.push(OutputFile::new(client_path.clone(), client_json.clone()));
            files.push(client_path);
        }
        write_files(output_files, force)?;
    }

    if output_path.is_none() {
        println!("{}", style("📄 Server Configuration:").yellow().bold());
        println!("{}", server_json);
    }

    generator.print_summary(output_path.is_some());

    if output_path.is_none()
        && let Some(ref client_json) = client_json
    {
        println!();
        println!("{}", style("📱 Client Configuration:").yellow().bold());
        println!("{}", client_json);
    }

    if output_path.is_some() {
        println!();
        println!("{}", style("📁 Files:").yellow().bold());
        for path in &files {
            println!("  {}", style(path.display().to_string()).green());
        }
    }

    println!();
    println!("{}", style("🚀 Start server with:").yellow().bold());
    if let Some(ref output_path) = output_path {
        println!(
            "  {}",
            style(format!("xun -c {}", output_path.display())).cyan()
        );
    } else {
        println!("  {}", style("xun -c <config-file.json>").cyan());
    }
    println!();

    Ok(())
}

/// Resolve a secret supplied either inline or via a file, with the shared
/// flag spellings: exactly one source wins, the inline form warns about the
/// shell history and the process list, and `None` means "generate fresh".
/// Empty inline or file input is rejected. `read_private_key_source` handles
/// the file (including `-` for stdin).
pub(crate) fn secret_from_cli_or_file(
    inline: Option<&str>,
    file: Option<&Path>,
    flag: &str,
    file_flag: &str,
    noun: &str,
) -> Result<Option<String>> {
    match (inline, file) {
        (Some(_), Some(_)) => bail!("pass either {flag} or {file_flag}, not both"),
        (Some(key), None) => {
            if key.trim().is_empty() {
                bail!("{flag} must not be empty");
            }
            eprintln!(
                "warning: {flag} leaves the {noun} in the shell history and the process \
                 list; use {file_flag} or {file_flag} - (stdin)"
            );
            Ok(Some(key.to_string()))
        }
        (None, Some(path)) => {
            let value = read_private_key_source(path)?;
            if value.trim().is_empty() {
                if path == Path::new("-") {
                    bail!("{file_flag} stdin is empty");
                }
                bail!("{file_flag} {} is empty", path.display());
            }
            Ok(Some(value))
        }
        (None, None) => Ok(None),
    }
}

/// Read private key material from a file, or from stdin for `-`.
pub(crate) fn read_private_key_source(path: &Path) -> Result<String> {
    if path == Path::new("-") {
        let mut key = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut key)
            .context("Failed to read the private key from stdin")?;
        Ok(key)
    } else {
        fs::read_to_string(path)
            .with_context(|| format!("Failed to read the private key from {}", path.display()))
    }
}

/// Print a bordered title. Used for the credentials summary and the
/// interactive wizard header; the title is indented rather than centered so
/// the layout never depends on emoji display width.
fn print_banner(title: &str) {
    const WIDTH: usize = 59;
    let rule = "═".repeat(WIDTH);
    println!("{}", style(&rule).cyan());
    println!("  {}", style(title).green().bold());
    println!("{}", style(&rule).cyan());
}

/// Print a section's key/value rows with a shared, dynamically sized label
/// column so values line up regardless of label length.
fn print_kv(rows: &[(&str, String)]) {
    let width = rows
        .iter()
        .map(|(key, _)| key.chars().count())
        .max()
        .unwrap_or(0);
    for (key, value) in rows {
        println!("  {:width$}  {}", key, value, width = width);
    }
}

/// Link length above which a QR code cannot carry it (a REALITY link with a
/// post-quantum key is ~2.85 kB).
const SHARE_LINK_QR_INFEASIBLE_LEN: usize = 512;

/// Shorten a long credential value for the summary. The full value stays in
/// the share link and the generated client config.
fn truncate_for_display(value: &str, max: usize) -> String {
    let total = value.chars().count();
    if total <= max {
        value.to_string()
    } else {
        format!(
            "{}… ({total} chars)",
            value.chars().take(max).collect::<String>()
        )
    }
}

/// Generate X25519 keypair and return (private_key, public_key) as base64 strings.
///
/// REALITY keys are base64 with the `URL_SAFE_NO_PAD` alphabet:
/// `RealityServer::new` decodes them that way, and padded STANDARD base64
/// (with `+`/`/`/`=`) fails to decode and rejects the generated config at
/// startup. Shared with the `genkey` command's fresh-keypair path.
pub(crate) fn generate_keypair() -> (String, String) {
    let secret = X25519StaticSecret::random();
    let public = secret.public_key();

    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let private_key = engine.encode(secret.as_bytes());
    let public_key = engine.encode(public.as_bytes());

    (private_key, public_key)
}

/// Generate a random short ID (8 hex characters).
fn generate_short_id() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let bytes: [u8; 4] = rng.r#gen();
    hex::encode(bytes)
}

/// Pick a random dest from [`DEST_POOL`]. Only used on the default path; an
/// explicit `--dest` always wins.
fn random_dest() -> String {
    use rand::Rng;
    let idx = rand::thread_rng().gen_range(0..DEST_POOL.len());
    DEST_POOL[idx].to_string()
}

/// Decode base64 trying the REALITY-native URL-safe no-pad alphabet first,
/// then padded URL-safe and standard (accepts keys from other tooling).
pub(crate) fn decode_base64_any(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    for engine in [
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::STANDARD,
    ] {
        if let Ok(bytes) = engine.decode(trimmed) {
            return Ok(bytes);
        }
    }
    bail!("not decodable as base64 (tried URL-safe padded/unpadded and standard)")
}

/// Import an existing X25519 private key: decode from any base64 variant,
/// clamp it so the emitted key is the real scalar, and derive the public
/// key. Both returned as URL_SAFE_NO_PAD.
pub(crate) fn import_keypair(input: &str) -> Result<(String, String)> {
    let bytes = decode_base64_any(input).context("invalid private key")?;
    if bytes.len() != 32 {
        bail!(
            "invalid private key: expected 32 bytes, got {}",
            bytes.len()
        );
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&bytes);
    // Clamping lives in xray-crypto (`from_imported`) so the emitted key is
    // the real scalar.
    let secret = X25519StaticSecret::from_imported(raw);
    Ok((
        REALITY_B64.encode(secret.as_bytes()),
        REALITY_B64.encode(secret.public_key().as_bytes()),
    ))
}

/// Generate a random 32-byte ML-DSA-65 seed and derive the verification key;
/// both as URL-safe base64.
fn generate_mldsa65() -> (String, String) {
    use rand::RngCore;
    let mut seed = [0u8; MLDSA65_SEED_SIZE];
    rand::thread_rng().fill_bytes(&mut seed);
    let verify = mldsa65_public_key_from_seed(&seed);
    (
        REALITY_B64.encode(seed),
        REALITY_B64.encode(verify.as_bytes()),
    )
}

/// Validate a VLESS client UUID with the parser the runtime uses, so the
/// generator cannot accept a spelling that [`Config::compile`] rejects at
/// startup.
///
/// The runtime additionally derives UUIDs from 1-30 byte custom strings,
/// but such an id cannot ride a `vless://` share link or mainstream
/// clients, so the generator accepts only the structural forms: canonical
/// 8-4-4-4-12 or the hyphen-less 32-hex-digit spelling.
fn validate_uuid(uuid: &str) -> Result<()> {
    if uuid.len() != 32 && uuid.len() != 36 {
        return Err(anyhow!(
            "invalid client UUID {uuid:?}: expected 32 hex digits with optional hyphens"
        ));
    }
    xray_vless::protocol::Uuid::parse(uuid)
        .map(|_| ())
        .map_err(|_| {
            anyhow!("invalid client UUID {uuid:?}: expected 32 hex digits with optional hyphens")
        })
}

/// Parse a REALITY dest of the form `host:port` or `[ipv6]:port`; the port
/// defaults to 443 when absent.
fn parse_dest(dest: &str) -> Result<(String, u16)> {
    let trimmed = dest.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("invalid dest {dest:?}: unterminated IPv6 brackets"))?;
        let port = match after.strip_prefix(':') {
            Some(port) => port
                .parse::<u16>()
                .map_err(|_| anyhow!("invalid dest {dest:?}: bad port"))?,
            None => 443,
        };
        return Ok((host.to_string(), port));
    }
    match trimmed.rsplit_once(':') {
        Some((host, port)) => {
            let port = port
                .parse::<u16>()
                .map_err(|_| anyhow!("invalid dest {dest:?}: bad port {port:?}"))?;
            Ok((host.to_string(), port))
        }
        None => Ok((trimmed.to_string(), 443)),
    }
}

/// Import an existing ML-DSA-65 seed: decode any base64 variant, require the
/// 32-byte seed size, normalize to base64url, and derive the verification key
/// (a server's `mldsa65Seed` and the client's `mldsa65Verify` must come from
/// one seed).
fn import_mldsa65_seed(input: &str) -> Result<(String, String)> {
    let bytes = decode_base64_any(input).context("invalid ML-DSA-65 seed")?;
    if bytes.len() != MLDSA65_SEED_SIZE {
        bail!(
            "invalid ML-DSA-65 seed: expected {MLDSA65_SEED_SIZE} bytes, got {}",
            bytes.len()
        );
    }
    let mut seed = [0u8; MLDSA65_SEED_SIZE];
    seed.copy_from_slice(&bytes);
    let verify = mldsa65_public_key_from_seed(&seed);
    Ok((
        REALITY_B64.encode(seed),
        REALITY_B64.encode(verify.as_bytes()),
    ))
}
