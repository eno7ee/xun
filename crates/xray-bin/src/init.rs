//! Guided first-time configuration without starting a service.

use std::path::Path;

use anyhow::{Result, anyhow, bail};
use dialoguer::{Confirm, Input, Password, Select};
use xray_proxy::config::ApiConfig;
use xray_reality::{DEFAULT_REALITY_DEST, DEFAULT_REALITY_SNI};

use crate::config::Config;
use crate::genconfig::{ConfigGenerator, client_config_path, interactive_terminal};
use crate::import;
use crate::output::{OutputFile, write_files};

const SOCKS_PORT: u16 = 10808;
const API_PORT: u16 = 9527;

fn port(prompt: &str, default: u16) -> Result<u16> {
    Ok(Input::new()
        .with_prompt(prompt)
        .default(default)
        .validate_with(|value: &u16| match value {
            0 => Err("port must be between 1 and 65535"),
            _ => Ok(()),
        })
        .interact()?)
}

fn checked_file(path: &Path, config: &Config) -> Result<OutputFile> {
    config
        .compile()
        .map_err(|e| anyhow!("invalid configuration for {}: {e}", path.display()))?;
    Ok(OutputFile::new(path, serde_json::to_string_pretty(config)?))
}

fn server_address(value: &str) -> Result<(), &'static str> {
    let domain = value.len() <= 253
        && value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if domain || value.parse::<std::net::IpAddr>().is_ok() {
        Ok(())
    } else {
        Err("enter an IP address or domain without scheme or port")
    }
}

/// Create a validated configuration at the global `-c` path, never replacing files.
pub fn run(path: &Path, log_level: Option<&str>) -> Result<()> {
    if !interactive_terminal() {
        bail!("xun init requires a terminal; use xun genconfig or xun import for scripted setup");
    }
    if path.try_exists()? {
        bail!(
            "{} already exists; choose a new path with xun -c <path> init",
            path.display()
        );
    }
    let scenario = Select::new()
        .with_prompt("Choose a setup")
        .items(&[
            "Local SOCKS client from a VLESS link",
            "New REALITY server and matching client file",
        ])
        .default(0)
        .interact_opt()?;
    let mut files = Vec::new();
    let mut config = match scenario {
        None => return Ok(()),
        Some(0) => {
            let link = Password::new()
                .with_prompt("VLESS share link (hidden)")
                .interact()?;
            let socks = port("Local SOCKS port", SOCKS_PORT)?;
            import::client_config(&link, socks).map_err(|_| {
                anyhow!("invalid VLESS link; check the link or use xun import - for details")
            })?
        }
        Some(_) => {
            let address: String = Input::new()
                .with_prompt("Public server IP or domain (without port)")
                .validate_with(|value: &String| server_address(value))
                .interact_text()?;
            let generator = ConfigGenerator {
                port: port("Server port (all interfaces)", 443)?,
                dest: DEFAULT_REALITY_DEST.into(),
                server_names: vec![DEFAULT_REALITY_SNI.into()],
                server_addr: Some(address),
                ..ConfigGenerator::new()
            };
            files.push(OutputFile::new(
                client_config_path(path),
                generator.checked_client_json()?,
            ));
            eprintln!("REALITY destination: {DEFAULT_REALITY_DEST}");
            generator.generate_server_config()
        }
    };
    if let Some(level) = log_level {
        config.log.loglevel = level.into();
    }
    let inbound = &config.inbounds[0];
    eprintln!(
        "{} listener: {}:{}",
        inbound.protocol, inbound.listen, inbound.port
    );
    let Some(manage) = Confirm::new()
        .with_prompt("Enable local management API for xun status (loopback only)?")
        .default(false)
        .interact_opt()?
    else {
        return Ok(());
    };
    if manage {
        let api_port = port("Management port", API_PORT)?;
        if api_port == inbound.port {
            bail!("management port must differ from the proxy port");
        }
        config.api = Some(ApiConfig {
            listen: format!("127.0.0.1:{api_port}"),
            token: Some(uuid::Uuid::new_v4().to_string()),
        });
    }
    files.push(checked_file(path, &config)?);
    for file in &files {
        eprintln!("Configuration check passed: {}", file.path.display());
    }
    if Confirm::new()
        .with_prompt("Save configuration?")
        .default(true)
        .interact_opt()?
        != Some(true)
    {
        eprintln!("Cancelled; no files were written.");
        return Ok(());
    }
    write_files(files, false)?;
    eprintln!("Saved. No service started. Next:");
    let command = format!(
        "xun -c '{}'",
        path.display().to_string().replace('\'', "'\\''")
    );
    eprintln!("  {command} doctor");
    eprintln!("  {command} run");
    if manage {
        eprintln!("  {command} status  (in another terminal)");
    }
    if scenario == Some(0) {
        eprintln!(
            "Set your application's SOCKS5 proxy to 127.0.0.1:{}.",
            inbound.port
        );
    } else {
        eprintln!(
            "Transfer only {:?} securely to the client. Keep the server file private.",
            client_config_path(path)
        );
    }
    Ok(())
}
