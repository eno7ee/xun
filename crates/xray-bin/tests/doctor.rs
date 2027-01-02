//! Doctor CLI failure-path and structured diagnostic coverage.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("xun-doctor-{name}-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let path = self.path.join(name);
        fs::write(&path, content).expect("write temp file");
        path
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xun"))
        .args(args)
        .env_remove("XUN_LOCATION_ASSET")
        .env_remove("XRAY_LOCATION_ASSET")
        .env_remove("NO_COLOR")
        .stdin(Stdio::null())
        .output()
        .expect("run xun")
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf8 path")
}

fn json_output(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not JSON ({error}): {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn valid_config() -> &'static str {
    r#"{
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": 18080,
    "protocol": "socks",
    "settings": {},
    "tag": "socks-in"
  }],
  "outbounds": [{"protocol": "freedom", "settings": {}, "tag": "direct"}]
}"#
}

#[test]
fn doctor_missing_config_has_stable_code_location_and_repair_hint() {
    let dir = TempDir::new("missing");
    let missing = dir.join("absent config.json");
    let output = run(&["-c", path_str(&missing), "doctor", "--json"]);
    assert!(!output.status.success());
    let report = json_output(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["valid"], false);
    let checks = report["checks"].as_array().expect("checks");
    let failure = checks
        .iter()
        .find(|check| check["id"] == "file.config")
        .expect("file.config check");
    assert_eq!(failure["status"], "error");
    assert_eq!(failure["code"], "config_read");
    assert_eq!(failure["path"], path_str(&missing));
    let hint = failure["hint"].as_str().unwrap_or_default();
    assert!(
        hint.contains("genconfig --help") && hint.contains("import --help"),
        "{hint}"
    );

    let versioned = run(&["-c", path_str(&missing), "doctor", "--json-v1"]);
    assert_eq!(versioned.status.code(), Some(1));
    let report = json_output(&versioned);
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["command"], "doctor");
    assert_eq!(report["ok"], false);
    assert_eq!(report["error_code"], "config_read");
}

#[test]
fn doctor_non_regular_and_malformed_config_are_distinct_failures() {
    let dir = TempDir::new("shapes");
    let directory = dir.join("config-dir");
    fs::create_dir_all(&directory).expect("create config dir");
    let output = run(&["-c", path_str(&directory), "doctor", "--json"]);
    assert!(!output.status.success());
    let report = json_output(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["valid"], false);
    let checks = report["checks"].as_array().expect("checks");
    let failure = checks
        .iter()
        .find(|check| check["id"] == "file.config")
        .expect("file.config check");
    assert_eq!(failure["code"], "config_not_regular_file");
    assert_eq!(failure["path"], path_str(&directory));
    assert_eq!(report["config"]["readable"], false);

    let malformed = dir.write("broken.json", "{ not json");
    let output = run(&["-c", path_str(&malformed), "doctor", "--json"]);
    assert!(!output.status.success());
    let report = json_output(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["valid"], false);
    let checks = report["checks"].as_array().expect("checks");
    let validity = checks
        .iter()
        .find(|check| check["id"] == "config.valid")
        .expect("config.valid check");
    assert_eq!(validity["status"], "error");
    assert_eq!(validity["code"], "config_parse");
    assert_eq!(validity["path"], path_str(&malformed));
    let finding = checks
        .iter()
        .find(|check| check["id"] == "config.config")
        .expect("parse finding");
    assert_eq!(finding["status"], "error");
    assert_eq!(finding["code"], "config_parse");
    assert!(
        finding["hint"]
            .as_str()
            .is_some_and(|hint| !hint.is_empty())
    );
    assert!(finding["line"].is_u64(), "{finding}");
    assert!(finding["column"].is_u64(), "{finding}");

    let versioned = run(&["-c", path_str(&malformed), "doctor", "--json-v1"]);
    assert_eq!(versioned.status.code(), Some(1));
    let report = json_output(&versioned);
    assert_eq!(report["command"], "doctor");
    assert_eq!(report["error_code"], "config_parse");
}

#[test]
fn doctor_invalid_config_reports_structured_codes_and_redacts_secrets() {
    let dir = TempDir::new("invalid");
    let config = json!({
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "tag": "socks-in",
            "settings": {
                "auth": "password",
                "accounts": [
                    {"user": "alice", "pass": "leak-pass-one"},
                    {"user": "alice", "pass": "leak-pass-two"},
                ],
            },
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let path = dir.write("invalid.json", &config.to_string());
    let output = run(&["-c", path_str(&path), "doctor", "--json"]);
    assert!(!output.status.success());
    let report = json_output(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["valid"], false);
    let checks = report["checks"].as_array().expect("checks");
    let validity = checks
        .iter()
        .find(|check| check["id"] == "config.valid")
        .expect("config.valid check");
    assert_eq!(validity["status"], "error");
    assert_eq!(validity["code"], "config_invalid");
    assert_eq!(validity["path"], path_str(&path));
    assert!(
        checks.iter().any(|check| {
            check["id"] != "config.valid"
                && check["status"] == "error"
                && check["code"].as_str().is_some_and(|code| !code.is_empty())
                && check["path"]
                    .as_str()
                    .is_some_and(|value| !value.is_empty())
                && check["hint"].as_str().is_some_and(|hint| !hint.is_empty())
        }),
        "{checks:?}"
    );
    let rendered = report.to_string();
    for secret in ["alice", "leak-pass-one", "leak-pass-two"] {
        assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
    }
    assert!(rendered.contains("[redacted]"), "{rendered}");

    let unsupported = json!({
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "vmess",
            "settings": {},
            "tag": "vmess-in",
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let unsupported_path = dir.write("unsupported.json", &unsupported.to_string());
    let output = run(&["-c", path_str(&unsupported_path), "doctor", "--json"]);
    assert!(!output.status.success());
    let report = json_output(&output);
    let checks = report["checks"].as_array().expect("checks");
    assert!(
        checks.iter().any(|check| {
            check["code"] == "unsupported_inbound_protocol"
                && check["status"] == "error"
                && check["hint"]
                    .as_str()
                    .is_some_and(|hint| hint.contains("vless"))
        }),
        "{checks:?}"
    );
}

#[cfg(unix)]
#[test]
fn doctor_permission_warning_carries_code_location_and_fix_hint() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("permissions");
    let path = dir.write("config.json", valid_config());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("set mode");
    let output = run(&["-c", path_str(&path), "doctor", "--json"]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json_output(&output);
    assert_eq!(report["ok"], true);
    let checks = report["checks"].as_array().expect("checks");
    let validity = checks
        .iter()
        .find(|check| check["id"] == "config.valid")
        .expect("config.valid check");
    assert_eq!(validity["status"], "ok");
    assert_eq!(validity["code"], "config_valid");
    assert_eq!(validity["path"], path_str(&path));
    let warning = checks
        .iter()
        .find(|check| check["id"] == "permission.config")
        .expect("permission.config check");
    assert_eq!(warning["status"], "warning");
    assert_eq!(warning["code"], "config_permissions");
    assert_eq!(warning["path"], path_str(&path));
    assert!(
        warning["hint"]
            .as_str()
            .is_some_and(|hint| hint.contains("chmod 600")),
        "{warning}"
    );
    let suggestions = report["suggestions"].as_array().expect("suggestions");
    assert!(
        suggestions
            .iter()
            .any(|item| item.as_str().is_some_and(|text| text.contains("chmod 600"))),
        "{suggestions:?}"
    );
}

#[test]
fn doctor_missing_asset_directory_is_a_located_warning() {
    let dir = TempDir::new("assets");
    let path = dir.write("config.json", valid_config());
    let missing = dir.join("missing-assets");
    let output = Command::new(env!("CARGO_BIN_EXE_xun"))
        .args(["-c", path_str(&path), "doctor", "--json"])
        .env("XUN_LOCATION_ASSET", missing.as_os_str())
        .env_remove("XRAY_LOCATION_ASSET")
        .env_remove("NO_COLOR")
        .stdin(Stdio::null())
        .output()
        .expect("run xun");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json_output(&output);
    assert_eq!(report["ok"], true);
    let checks = report["checks"].as_array().expect("checks");
    let validity = checks
        .iter()
        .find(|check| check["id"] == "config.valid")
        .expect("config.valid check");
    assert_eq!(validity["status"], "ok");
    assert_eq!(validity["code"], "config_valid");
    assert_eq!(validity["path"], path_str(&path));
    let warning = checks
        .iter()
        .find(|check| check["id"] == "dependency.asset_dir")
        .expect("asset dir check");
    assert_eq!(warning["status"], "warning");
    assert_eq!(warning["code"], "asset_dir_missing");
    assert_eq!(warning["path"], "env.XUN_LOCATION_ASSET");
    let hint = warning["hint"].as_str().unwrap_or_default();
    assert!(
        hint.contains("geoip.dat") && hint.contains("geosite.dat"),
        "{hint}"
    );
}
