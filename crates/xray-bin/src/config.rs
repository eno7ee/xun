//! Configuration module for XUN.
//!
//! The schema data model lives in `xray_proxy::config` and is shared with the
//! proxy runtime; this module adds file loading for the CLI.

use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;

use anyhow::{Context, Result};

pub use xray_proxy::config::{
    Config, InboundConfig, LogConfig, OutboundConfig, RealitySettings, StreamSettings,
};

fn read_config(path: &Path) -> Result<String> {
    match fs::read_to_string(path) {
        Ok(content) => Ok(content),
        Err(error) if error.kind() == ErrorKind::NotFound => Err(not_found_error(path)),
        Err(error) => Err(error)
            .with_context(|| format!("failed to read configuration file: {}", path.display())),
    }
}

fn parse_config(content: &str, path: &Path) -> Result<Config> {
    serde_json::from_str(content)
        .with_context(|| format!("failed to parse configuration JSON: {}", path.display()))
}

fn parse_snapshot(content: &str, path: &Path) -> Result<serde_json::Value> {
    serde_json::from_str(content)
        .with_context(|| format!("failed to parse configuration JSON: {}", path.display()))
}

fn parse_config_with_snapshot(content: &str, path: &Path) -> Result<(Config, serde_json::Value)> {
    let config = parse_config(content, path)?;
    let snapshot = parse_snapshot(content, path)?;
    Ok((config, snapshot))
}

/// Load the configuration from a file.
///
/// Validation is not duplicated here: [`Config::compile`] is the single
/// authority, and both the `validate` subcommand and startup call it.
pub fn load<P: AsRef<Path>>(path: P) -> Result<Config> {
    let path = path.as_ref();
    let content = read_config(path)?;
    parse_config(&content, path)
}

/// Load the configuration and, when routing reload or status needs it, the raw
/// JSON snapshot parsed from the same file contents.
pub(crate) fn load_server<P: AsRef<Path>>(
    path: P,
    reload: bool,
) -> Result<(Config, Option<serde_json::Value>)> {
    let path = path.as_ref();
    let content = read_config(path)?;
    let config = parse_config(&content, path)?;
    let snapshot = if reload || config.api.is_some() {
        Some(parse_snapshot(&content, path)?)
    } else {
        None
    };
    Ok((config, snapshot))
}

/// Load a configuration snapshot from a regular file only; non-regular paths
/// such as FIFOs return an error instead of blocking.
pub(crate) fn load_snapshot_regular<P: AsRef<Path>>(
    path: P,
) -> Result<(Config, serde_json::Value)> {
    let path = path.as_ref();
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Err(not_found_error(path)),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read configuration file: {}", path.display()));
        }
    };
    if !metadata.is_file() {
        anyhow::bail!(
            "configuration path is not a regular file: {}",
            path.display()
        );
    }
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Err(not_found_error(path)),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read configuration file: {}", path.display()));
        }
    };
    if !file
        .metadata()
        .with_context(|| format!("failed to read configuration file: {}", path.display()))?
        .is_file()
    {
        anyhow::bail!(
            "configuration path is not a regular file: {}",
            path.display()
        );
    }
    let mut content = String::new();
    file.read_to_string(&mut content)
        .with_context(|| format!("failed to read configuration file: {}", path.display()))?;
    parse_config_with_snapshot(&content, path)
}

/// Load the configuration together with the raw JSON snapshot it was parsed
/// from, used by the routing reload worker.
#[cfg(unix)]
pub(crate) fn load_snapshot<P: AsRef<Path>>(path: P) -> Result<(Config, serde_json::Value)> {
    let path = path.as_ref();
    let content = read_config(path)?;
    parse_config_with_snapshot(&content, path)
}

pub(crate) fn missing_hint() -> &'static str {
    use std::io::{IsTerminal, stderr, stdin};
    setup_hint(stdin().is_terminal() && stderr().is_terminal())
}

fn setup_hint(interactive: bool) -> &'static str {
    if interactive {
        "Select an existing file with `-c <path>` or create one with `xun -c <path> init`"
    } else {
        "Select an existing file with `-c <path>`; for scripted setup see `xun genconfig --help` or `xun import --help`"
    }
}

pub(crate) fn not_found_error(path: &Path) -> anyhow::Error {
    std::io::Error::new(
        ErrorKind::NotFound,
        format!(
            "configuration file not found: \"{}\"\nhint: {}",
            path.display(),
            missing_hint()
        ),
    )
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn setup_guidance_matches_terminal_availability() {
        assert!(setup_hint(true).contains("xun -c <path> init"));
        assert!(!setup_hint(false).contains(" init"));
        assert!(setup_hint(false).contains("xun import --help"));
    }

    fn temp_config(name: &str, content: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "xun-config-test-{}-{name}-{nonce}.json",
            std::process::id()
        ));
        std::fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn server_snapshot_is_kept_only_when_reload_or_api_needs_it() {
        let plain = temp_config(
            "plain",
            r#"{"inbounds":[{"port":1080,"protocol":"socks"}],"outbounds":[{"protocol":"freedom"}]}"#,
        );
        let with_api = temp_config(
            "api",
            r#"{"inbounds":[{"port":1080,"protocol":"socks"}],"outbounds":[{"protocol":"freedom"}],"api":{"listen":"127.0.0.1:10920"}}"#,
        );

        assert!(load_server(&plain, false).unwrap().1.is_none());
        assert!(load_server(&with_api, false).unwrap().1.is_some());
        assert!(load_server(&plain, true).unwrap().1.is_some());
        assert!(load(&plain).is_ok());

        let _ = std::fs::remove_file(plain);
        let _ = std::fs::remove_file(with_api);
    }
}
