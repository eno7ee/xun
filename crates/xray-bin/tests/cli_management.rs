use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("xun-cli-{name}-{}-{id}", std::process::id()));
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

#[test]
fn discovery_and_schema_do_not_require_a_configuration() {
    for command in ["version", "capabilities"] {
        let out = run(&["-c", "absent.json", command, "--json-v1"]);
        assert!(out.status.success());
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(report["command"], command);
        assert_eq!(report["schema_version"], 1);
        if command == "capabilities" {
            assert_eq!(report["features"]["routing_reload_on_hup"], cfg!(unix));
            assert!(
                report["commands"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|name| name == "init")
            );
        }
    }
    let out = run(&["-c", "absent.json", "config", "schema"]);
    assert!(out.status.success());
    let schema: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(schema["properties"]["routing"].is_object());
    assert!(schema["$schema"].is_string());
}

#[test]
fn capabilities_json_preserves_fields_and_lists_protocol_vocabularies() {
    let out = run(&["capabilities", "--json"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("capabilities JSON");
    assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(report["platform"]["os"], std::env::consts::OS);
    assert_eq!(report["platform"]["arch"], std::env::consts::ARCH);
    let commands = report["commands"].as_array().expect("commands array");
    for name in ["init", "validate", "capabilities", "config"] {
        assert!(
            commands.iter().any(|cmd| cmd == name),
            "missing {name}: {commands:?}"
        );
    }
    let outbounds = report["outbounds"].as_array().expect("outbounds array");
    for name in ["freedom", "blackhole", "vless", "dns", "socks", "http"] {
        assert!(
            outbounds.iter().any(|value| value == name),
            "missing {name}: {outbounds:?}"
        );
    }
    let inbounds = report["inbounds"].as_array().expect("inbounds array");
    for name in ["vless", "socks", "http", "dokodemo-door"] {
        assert!(
            inbounds.iter().any(|value| value == name),
            "missing {name}: {inbounds:?}"
        );
    }
    assert_eq!(inbounds.len(), 4);
    let transports = report["transports"].as_array().expect("transports array");
    for name in ["tcp", "ws", "httpupgrade", "xhttp"] {
        assert!(
            transports.iter().any(|value| value == name),
            "missing {name}: {transports:?}"
        );
    }
    assert_eq!(transports.len(), 4);
    assert_eq!(report["features"]["routing_reload_on_hup"], cfg!(unix));
    assert_eq!(report["features"]["runtime_status"], true);
    assert_eq!(report["features"]["config_schema"], true);
    assert_eq!(report["machine_versions"][0], 1);
}

#[test]
fn capabilities_command_introspects_arguments_and_nested_subcommands() {
    let out = run(&[
        "-c",
        "absent.json",
        "capabilities",
        "--command",
        "validate",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("validate definition JSON");
    assert_eq!(report["name"], "validate");
    assert_eq!(report["path"], "validate");
    assert_eq!(report["supports_json_v1"], true);
    let about = report["about"].as_str().expect("about");
    assert!(about.contains("Validate"), "{about}");
    let arguments = report["arguments"].as_array().expect("arguments array");
    let strict = arguments
        .iter()
        .find(|arg| arg["id"] == "strict")
        .expect("--strict definition");
    assert_eq!(strict["long"], "--strict");
    assert_eq!(strict["short"], Value::Null);
    assert_eq!(strict["type"], "boolean");
    assert_eq!(strict["default"], false);
    assert_eq!(strict["required"], false);
    assert_eq!(strict["global"], false);
    assert_eq!(strict["positional"], false);
    assert_eq!(strict["possible_values"], serde_json::json!([]));

    let config = arguments
        .iter()
        .find(|arg| arg["id"] == "config")
        .expect("--config definition");
    assert_eq!(config["long"], "--config");
    assert_eq!(config["short"], "-c");
    assert_eq!(config["type"], "path");
    assert_eq!(config["default"], "config.json");
    assert_eq!(config["required"], false);
    assert_eq!(config["global"], true);

    let log_level = arguments
        .iter()
        .find(|arg| arg["id"] == "log_level")
        .expect("--log-level definition");
    assert_eq!(log_level["long"], "--log-level");
    assert_eq!(log_level["type"], "string");
    assert_eq!(log_level["global"], true);
    let choices = log_level["possible_values"]
        .as_array()
        .expect("log level candidates");
    for candidate in ["trace", "debug", "info", "warning", "error", "none", "warn"] {
        assert!(
            choices.iter().any(|choice| choice == candidate),
            "missing {candidate}: {choices:?}"
        );
    }
    assert_eq!(choices.len(), 7, "{choices:?}");

    let json_v1 = arguments
        .iter()
        .find(|arg| arg["id"] == "json_v1")
        .expect("--json-v1 definition");
    assert_eq!(json_v1["long"], "--json-v1");
    assert_eq!(json_v1["type"], "boolean");
    assert_eq!(json_v1["default"], false);
    assert_eq!(json_v1["global"], true);

    let versioned = run(&["capabilities", "--command", "validate", "--json-v1"]);
    assert!(
        versioned.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&versioned.stderr)
    );
    let report: Value = serde_json::from_slice(&versioned.stdout).expect("versioned command JSON");
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["command"], "capabilities");
    assert_eq!(report["ok"], true);
    assert_eq!(report["name"], "validate");
    assert_eq!(report["path"], "validate");
    assert_eq!(report["supports_json_v1"], true);
    assert!(report["arguments"].is_array());

    let nested = run(&["capabilities", "--command", "config diff", "--json"]);
    assert!(
        nested.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&nested.stderr)
    );
    let report: Value = serde_json::from_slice(&nested.stdout).expect("nested command JSON");
    assert_eq!(report["name"], "diff");
    assert_eq!(report["path"], "config diff");
    assert_eq!(report["supports_json_v1"], true);
    let arguments = report["arguments"].as_array().expect("arguments array");
    for name in ["old", "new"] {
        let positional = arguments
            .iter()
            .find(|arg| arg["id"] == name)
            .unwrap_or_else(|| panic!("{name} definition"));
        assert_eq!(positional["type"], "path");
        assert_eq!(positional["required"], true);
        assert_eq!(positional["global"], false);
        assert_eq!(positional["positional"], true);
    }
    let json_arg = arguments
        .iter()
        .find(|arg| arg["id"] == "json")
        .expect("--json definition");
    assert_eq!(json_arg["long"], "--json");
    assert_eq!(json_arg["type"], "boolean");

    let parent = run(&["capabilities", "--command", "config", "--json"]);
    assert!(
        parent.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&parent.stderr)
    );
    let report: Value = serde_json::from_slice(&parent.stdout).expect("config definition JSON");
    assert_eq!(report["name"], "config");
    assert_eq!(report["path"], "config");
    let subcommands = report["subcommands"].as_array().expect("subcommands array");
    let diff = subcommands
        .iter()
        .find(|sub| sub["name"] == "diff")
        .expect("diff subcommand definition");
    assert_eq!(diff["path"], "config diff");
    assert_eq!(diff["supports_json_v1"], true);
    assert!(diff["arguments"].is_array());
}

#[test]
fn capabilities_command_keeps_default_types_and_versioned_support_truthful() {
    let import = run(&["capabilities", "--command", "import", "--json"]);
    assert!(
        import.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&import.stderr)
    );
    let report: Value = serde_json::from_slice(&import.stdout).expect("import definition JSON");
    assert_eq!(report["supports_json_v1"], false);
    let arguments = report["arguments"].as_array().expect("arguments array");
    let socks_port = arguments
        .iter()
        .find(|arg| arg["id"] == "socks_port")
        .expect("--socks-port definition");
    assert_eq!(socks_port["type"], "integer");
    assert_eq!(socks_port["default"], 10808);
    let force = arguments
        .iter()
        .find(|arg| arg["id"] == "force")
        .expect("--force definition");
    assert_eq!(force["type"], "boolean");
    assert_eq!(force["default"], false);
    assert!(
        !arguments.iter().any(|arg| arg["id"] == "json_v1"),
        "{arguments:?}"
    );

    for command in ["run", "init"] {
        let out = run(&["capabilities", "--command", command, "--json"]);
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).expect("command definition JSON");
        assert_eq!(report["supports_json_v1"], false, "{command}");
        let arguments = report["arguments"].as_array().expect("arguments array");
        assert!(
            !arguments.iter().any(|arg| arg["id"] == "json_v1"),
            "{command}: {arguments:?}"
        );
    }

    let help = run(&["capabilities", "--command", "validate"]);
    assert!(
        help.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&help.stderr)
    );
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("--strict"), "{text}");
    assert!(text.contains("--compat"), "{text}");
}

#[test]
fn capabilities_command_unknown_reports_structured_error() {
    let plain = run(&["capabilities", "--command", "missing", "--json"]);
    assert_eq!(plain.status.code(), Some(2));
    let value: Value = serde_json::from_slice(&plain.stdout).expect("capabilities error JSON");
    let error = value["error"].as_str().expect("error field");
    assert!(error.contains("missing"), "{error}");

    let versioned = run(&["capabilities", "--command", "config nope", "--json-v1"]);
    assert_eq!(versioned.status.code(), Some(2));
    let report: Value =
        serde_json::from_slice(&versioned.stdout).expect("versioned capabilities error JSON");
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["command"], "capabilities");
    assert_eq!(report["ok"], false);
    assert_eq!(report["error_code"], "unknown_command");
    let error = report["error"].as_str().expect("error field");
    assert!(error.contains("nope"), "{error}");

    let empty = run(&["capabilities", "--command", "  ", "--json-v1"]);
    assert_eq!(empty.status.code(), Some(2));
    let report: Value =
        serde_json::from_slice(&empty.stdout).expect("empty capabilities error JSON");
    assert_eq!(report["ok"], false);
    assert_eq!(report["error_code"], "unknown_command");

    let text = run(&["capabilities", "--command", "missing"]);
    assert_eq!(text.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&text.stderr);
    assert!(stderr.contains("missing"), "{stderr}");
}

#[test]
fn versioned_mode_rejects_invalid_arguments_and_side_effecting_commands() {
    for (cmd, code) in [
        ("explain", "invalid_arguments"),
        ("run", "unsupported_output"),
    ] {
        let out = run(&[cmd, "--json-v1"]);
        assert_eq!(out.status.code(), Some(2));
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["error_code"], code);
        assert_eq!(report["ok"], false);
    }
}

fn valid_config() -> &'static str {
    r#"{
  "log": {"loglevel": "warning"},
  "inbounds": [
    {"listen": "127.0.0.1", "port": 18080, "protocol": "socks", "settings": {}, "tag": "socks-in"}
  ],
  "outbounds": [
    {"protocol": "freedom", "settings": {}, "tag": "direct"}
  ]
}"#
}

#[test]
fn genkey_rejects_empty_key_input() {
    let empty = run(&["genkey", "--input", ""]);
    assert!(!empty.status.success());
    assert!(!String::from_utf8_lossy(&empty.stdout).contains("Private Key"));
    let stderr = String::from_utf8_lossy(&empty.stderr);
    assert!(stderr.to_ascii_lowercase().contains("empty"), "{stderr}");

    let whitespace = run(&["genkey", "--input", "   "]);
    assert!(!whitespace.status.success());
    let stderr = String::from_utf8_lossy(&whitespace.stderr);
    assert!(stderr.to_ascii_lowercase().contains("empty"), "{stderr}");

    let dir = TempDir::new("genkey-empty-file");
    let path = dir.write("empty.txt", "  \n");
    let from_file = run(&["genkey", "--input-file", path_str(&path)]);
    assert!(!from_file.status.success());
    assert!(!String::from_utf8_lossy(&from_file.stdout).contains("Private Key"));
    let stderr = String::from_utf8_lossy(&from_file.stderr);
    assert!(stderr.to_ascii_lowercase().contains("empty"), "{stderr}");
}

#[test]
fn global_log_level_accepts_all_levels_including_none_and_rejects_invalid() {
    for level in ["trace", "debug", "info", "warn", "warning", "error", "none"] {
        let output = run(&["--log-level", level, "version"]);
        assert!(
            output.status.success(),
            "level {level} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("XUN v"));
    }

    let after_subcommand = run(&["version", "--log-level", "trace"]);
    assert!(after_subcommand.status.success());

    let invalid = run(&["--log-level", "verbose", "version"]);
    assert!(!invalid.status.success());
    assert_eq!(invalid.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&invalid.stderr);
    assert!(
        stderr.contains("invalid") || stderr.contains("possible values"),
        "{stderr}"
    );
}

#[test]
fn help_lists_management_commands_and_flags() {
    let help = run(&["--help"]);
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout);
    for word in ["validate", "config", "doctor", "status"] {
        assert!(text.contains(word), "missing {word} in help: {text}");
    }

    let validate = run(&["validate", "--help"]);
    assert!(validate.status.success());
    let text = String::from_utf8_lossy(&validate.stdout);
    for flag in ["--json", "--strict", "--compat"] {
        assert!(
            text.contains(flag),
            "missing {flag} in validate help: {text}"
        );
    }

    let config = run(&["config", "--help"]);
    assert!(config.status.success());
    let text = String::from_utf8_lossy(&config.stdout);
    assert!(text.contains("show") && text.contains("diff"), "{text}");

    for command in [
        &["config", "show", "--help"][..],
        &["config", "diff", "--help"][..],
        &["doctor", "--help"][..],
        &["status", "--help"][..],
    ] {
        let output = run(command);
        assert!(output.status.success());
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("--json"), "{command:?}: {text}");
    }
}

#[test]
fn validate_json_contract_and_strict_compat_flags() {
    let dir = TempDir::new("validate");
    let good = dir.write("good.json", valid_config());
    let output = run(&["-c", path_str(&good), "validate", "--json"]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("valid JSON verdict");
    assert_eq!(value["valid"], true);
    assert_eq!(value["inbounds"], 1);
    assert_eq!(value["outbounds"], 1);

    let strict = run(&[
        "-c",
        path_str(&good),
        "validate",
        "--strict",
        "--compat",
        "--json",
    ]);
    let stderr = String::from_utf8_lossy(&strict.stderr);
    assert!(!stderr.contains("unexpected argument"), "{stderr}");
    let value: Value = serde_json::from_slice(&strict.stdout).expect("strict/compat JSON verdict");
    assert_eq!(
        strict.status.success(),
        value["valid"].as_bool().unwrap_or(false)
    );

    let bad = dir.write("bad.json", r#"{"inbounds": [], "outbounds": []}"#);
    let output = run(&["-c", path_str(&bad), "validate", "--json"]);
    assert!(!output.status.success());
    let value: Value = serde_json::from_slice(&output.stdout).expect("invalid JSON verdict");
    assert_eq!(value["valid"], false);
    let issues = value["issues"].as_array().expect("issues array");
    assert!(!issues.is_empty());
    assert!(issues[0].get("path").is_some());
    assert!(issues[0].get("message").is_some());
}

#[test]
fn missing_config_error_includes_generation_hint() {
    let dir = TempDir::new("missing-config");
    let missing = dir.join("absent config.json");
    let output = run(&["-c", path_str(&missing), "run"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("absent config.json"), "{stderr}");
    assert!(
        stderr.to_ascii_lowercase().contains("not found"),
        "{stderr}"
    );
    assert!(stderr.contains("genconfig --help"), "{stderr}");
    assert!(stderr.contains("--help"), "{stderr}");
    let quoted = format!("\"{}\"", path_str(&missing));
    assert!(stderr.contains(&quoted), "{stderr}");

    let json = run(&["-c", path_str(&missing), "validate", "--json"]);
    assert!(!json.status.success());
    let verdict: Value = serde_json::from_slice(&json.stdout).expect("validate JSON");
    assert_eq!(verdict["valid"], false);
    let message = verdict["issues"][0]["message"].as_str().unwrap_or("");
    assert!(message.contains("genconfig --help"), "{message}");
    assert!(message.contains("--help"), "{message}");
    assert!(message.contains(&quoted), "{message}");
    for command in ["genconfig", "import"] {
        assert!(message.contains(&format!("xun {command} --help")));
        assert!(run(&[command, "--help"]).status.success());
    }
    let valid = dir.write("existing.json", valid_config());
    assert!(run(&["-c", path_str(&valid), "validate"]).status.success());
}

#[test]
fn versioned_argument_hint_suggests_only_the_public_flag() {
    let output = run(&["--json-v1", "validate", "--strcit=private-value"]);
    assert_eq!(output.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["hint"], "Try --strict");
    assert_eq!(report["help_command"], "xun validate --help");
    assert!(!report.to_string().contains("private-value"));
}

#[test]
fn config_show_and_diff_emit_json() {
    let dir = TempDir::new("config-show-diff");
    let first = dir.write("first.json", valid_config());
    let second = dir.write("second.json", &valid_config().replace("18080", "18081"));

    let show = run(&["-c", path_str(&first), "config", "show", "--json"]);
    assert!(
        show.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&show.stderr)
    );
    let shown: Value = serde_json::from_slice(&show.stdout).expect("config show JSON");
    assert!(shown.is_object() || shown.is_array());

    let diff = run(&[
        "-c",
        path_str(&first),
        "config",
        "diff",
        path_str(&first),
        path_str(&second),
        "--json",
    ]);
    assert_eq!(
        diff.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&diff.stderr)
    );
    let changed: Value = serde_json::from_slice(&diff.stdout).expect("config diff JSON");
    assert_eq!(changed["equal"], false);
    assert!(
        !changed["changes"]
            .as_array()
            .expect("changes array")
            .is_empty(),
        "{changed:?}"
    );

    let same = run(&[
        "-c",
        path_str(&first),
        "config",
        "diff",
        path_str(&first),
        path_str(&first),
        "--json",
    ]);
    assert!(
        same.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&same.stderr)
    );
    assert_eq!(same.status.code(), Some(0));
    let identical: Value = serde_json::from_slice(&same.stdout).expect("config diff JSON");
    assert_eq!(identical["equal"], true);
    assert!(
        identical["changes"].as_array().is_none_or(Vec::is_empty),
        "{identical:?}"
    );
}

#[test]
fn config_diff_missing_old_or_new_exits_2_for_json_and_text() {
    let dir = TempDir::new("config-diff-missing");
    let valid = dir.write("valid.json", valid_config());
    let missing = dir.join("no such config.json");
    for (old, new) in [
        (path_str(&missing), path_str(&valid)),
        (path_str(&valid), path_str(&missing)),
    ] {
        let text = run(&["config", "diff", old, new]);
        assert_eq!(
            text.status.code(),
            Some(2),
            "stderr: {}",
            String::from_utf8_lossy(&text.stderr)
        );
        let stderr = String::from_utf8_lossy(&text.stderr);
        assert!(stderr.contains("no such config.json"), "{stderr}");

        let json = run(&["config", "diff", old, new, "--json"]);
        assert_eq!(
            json.status.code(),
            Some(2),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&json.stdout),
            String::from_utf8_lossy(&json.stderr)
        );
        let value: Value = serde_json::from_slice(&json.stdout).expect("diff error JSON");
        let message = value["error"].as_str().expect("error field");
        assert!(message.contains("no such config.json"), "{message}");
    }
}

#[test]
fn config_show_missing_file_json_fails_with_parseable_error() {
    let dir = TempDir::new("config-show-missing");
    let missing = dir.join("no such config.json");
    let output = run(&["-c", path_str(&missing), "config", "show", "--json"]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("show error JSON");
    let message = value["error"].as_str().expect("error field");
    assert!(message.contains("no such config.json"), "{message}");
    assert!(message.contains("genconfig --help"), "{message}");
    assert!(message.contains("--help"), "{message}");
}

#[test]
fn doctor_json_missing_config_reports_guidance() {
    let dir = TempDir::new("doctor-missing");
    let missing = dir.join("absent config.json");
    let output = run(&["-c", path_str(&missing), "doctor", "--json"]);
    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).expect("doctor JSON");
    assert_eq!(report["ok"], false);
    assert_eq!(report["valid"], false);
    assert!(report["environment"].is_object());
    assert_eq!(report["config"]["exists"], false);
    let checks = report["checks"].as_array().expect("checks array");
    assert!(
        checks
            .iter()
            .any(|check| check["id"] == "file.config" && check["status"] == "error")
    );
    assert_eq!(
        checks
            .iter()
            .filter(|check| check["status"] == "error")
            .count(),
        1,
        "{checks:?}"
    );
    let suggestions = report["suggestions"].as_array().expect("suggestions array");
    assert!(
        suggestions.iter().any(|item| {
            let text = item.as_str().unwrap_or("");
            text.contains("genconfig --help") && text.contains("import --help")
        }),
        "{suggestions:?}"
    );
    let quoted = format!("\"{}\"", path_str(&missing));
    assert!(
        suggestions
            .iter()
            .any(|item| item.as_str().unwrap_or("").contains(&quoted)),
        "{suggestions:?}"
    );
}

#[test]
fn doctor_json_valid_config_is_read_only_and_structured() {
    let dir = TempDir::new("doctor-valid");
    let path = dir.write("config.json", valid_config());
    let before = fs::read(&path).expect("read config before doctor");
    let output = run(&["-c", path_str(&path), "doctor", "--json"]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(&path).expect("read config after doctor"), before);
    let report: Value = serde_json::from_slice(&output.stdout).expect("doctor JSON");
    assert_eq!(report["ok"], true);
    assert_eq!(report["valid"], true);
    assert_eq!(report["config"]["exists"], true);
    assert_eq!(report["config"]["readable"], true);
    assert_eq!(report["config"]["valid"], true);
    assert!(report["environment"].is_object());
    assert!(report["suggestions"].is_array());
    let checks = report["checks"].as_array().expect("checks array");
    assert!(
        checks.iter().any(|check| {
            check["id"] == "config.valid"
                && check["status"] == "ok"
                && check["code"] == "config_valid"
                && check["path"].as_str() == Some(path_str(&path))
        }),
        "{checks:?}"
    );
}

#[test]
fn doctor_json_includes_inspect_warnings() {
    let dir = TempDir::new("doctor-warnings");
    let config = valid_config().replace("\"log\"", "\"shutdownGraceperiod\": 5, \"log\"");
    let path = dir.write("warn.json", &config);
    let output = run(&["-c", path_str(&path), "doctor", "--json"]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("doctor JSON");
    assert_eq!(report["ok"], true);
    assert_eq!(report["valid"], true);
    let checks = report["checks"].as_array().expect("checks array");
    assert!(
        checks.iter().any(|check| {
            check["status"] == "warning"
                && check["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("shutdownGraceperiod")
        }),
        "{checks:?}"
    );
    let suggestions = report["suggestions"].as_array().expect("suggestions array");
    assert!(
        suggestions
            .iter()
            .any(|item| item.as_str().unwrap_or("").contains("shutdownGracePeriod")),
        "{suggestions:?}"
    );
}

#[test]
fn genconfig_uses_global_log_level() {
    let dir = TempDir::new("genconfig-log-level");
    let output_path = dir.join("generated.json");
    let output = run(&[
        "--log-level",
        "trace",
        "genconfig",
        "--port",
        "18443",
        "--dest",
        "www.apple.com:443",
        "--server-names",
        "www.apple.com",
        "--output",
        path_str(&output_path),
    ]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let generated: Value =
        serde_json::from_str(&fs::read_to_string(&output_path).expect("read generated config"))
            .expect("generated JSON");
    assert_eq!(generated["log"]["loglevel"], "trace");

    let warn_path = dir.join("generated-warn.json");
    let warn = run(&[
        "--log-level",
        "warn",
        "genconfig",
        "--port",
        "18444",
        "--dest",
        "www.apple.com:443",
        "--server-names",
        "www.apple.com",
        "--output",
        path_str(&warn_path),
    ]);
    assert!(
        warn.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&warn.stderr)
    );
    let generated: Value =
        serde_json::from_str(&fs::read_to_string(&warn_path).expect("read generated config"))
            .expect("generated JSON");
    assert_eq!(generated["log"]["loglevel"], "warning");

    let none_path = dir.join("generated-none.json");
    let none = run(&[
        "--log-level",
        "none",
        "genconfig",
        "--port",
        "18445",
        "--dest",
        "www.apple.com:443",
        "--server-names",
        "www.apple.com",
        "--output",
        path_str(&none_path),
    ]);
    assert!(
        none.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&none.stderr)
    );
    let generated: Value =
        serde_json::from_str(&fs::read_to_string(&none_path).expect("read generated config"))
            .expect("generated JSON");
    assert_eq!(generated["log"]["loglevel"], "none");
}

#[test]
fn log_level_config_values_share_validation_and_defaults() {
    let dir = TempDir::new("config-log-level");
    for value in ["debug", "warn", "none", "NONE", "verbose"] {
        let config = valid_config().replace("\"warning\"", &format!("\"{value}\""));
        let path = dir.write("config.json", &config);
        let validate = run(&["-c", path_str(&path), "validate", "--json"]);
        let verdict: Value =
            serde_json::from_slice(&validate.stdout).expect("validate JSON verdict");
        assert_eq!(
            validate.status.success(),
            value != "verbose",
            "{value}: {verdict}"
        );
        assert_eq!(verdict["valid"], value != "verbose", "{value}: {verdict}");
        if value == "verbose" {
            assert!(
                verdict["issues"]
                    .as_array()
                    .expect("issues")
                    .iter()
                    .any(|issue| issue["path"] == "log.loglevel"),
                "{value}: {verdict}"
            );
            let strict_validate = run(&["-c", path_str(&path), "validate", "--strict", "--json"]);
            assert!(!strict_validate.status.success(), "{value}");
            let strict_verdict: Value =
                serde_json::from_slice(&strict_validate.stdout).expect("strict JSON verdict");
            assert_eq!(strict_verdict["valid"], false, "{value}: {strict_verdict}");
            let doctor = run(&["-c", path_str(&path), "doctor", "--json"]);
            assert!(!doctor.status.success(), "{value}");
            let doctor_report: Value = serde_json::from_slice(&doctor.stdout).expect("doctor JSON");
            assert_eq!(doctor_report["valid"], false, "{value}");
        } else {
            let strict_validate = run(&["-c", path_str(&path), "validate", "--strict", "--json"]);
            assert!(
                strict_validate.status.success(),
                "{value}: {}",
                String::from_utf8_lossy(&strict_validate.stderr)
            );
            let show = run(&["-c", path_str(&path), "config", "show", "--json"]);
            assert!(
                show.status.success(),
                "{value}: {}",
                String::from_utf8_lossy(&show.stderr)
            );
            let shown: Value = serde_json::from_slice(&show.stdout).expect("show JSON");
            assert_eq!(shown["valid"], true, "{value}: {shown}");
            let lowered = value.to_ascii_lowercase();
            let normalized = match lowered.as_str() {
                "warn" => "warning",
                _ => lowered.as_str(),
            };
            assert_eq!(
                shown["config"]["log"]["loglevel"], normalized,
                "{value}: {shown}"
            );
        }
    }

    let missing_log = valid_config().replace("\"log\": {\"loglevel\": \"warning\"},", "");
    let missing_path = dir.write("missing-log.json", &missing_log);
    let validate = run(&[
        "-c",
        path_str(&missing_path),
        "validate",
        "--strict",
        "--json",
    ]);
    assert!(
        validate.status.success(),
        "{}",
        String::from_utf8_lossy(&validate.stderr)
    );
    let show = run(&["-c", path_str(&missing_path), "config", "show", "--json"]);
    let shown: Value = serde_json::from_slice(&show.stdout).expect("default show JSON");
    assert_eq!(shown["config"]["log"]["loglevel"], "warning");
    assert_eq!(shown["sources"]["log.loglevel"], "default");

    let warn_config = valid_config().replace("\"warning\"", "\"warn\"");
    let warn_path = dir.write("warn-log.json", &warn_config);
    let validate = run(&[
        "-c",
        path_str(&warn_path),
        "validate",
        "--strict",
        "--compat",
        "--json",
    ]);
    assert!(validate.status.success());
    let verdict: Value = serde_json::from_slice(&validate.stdout).expect("warn validate JSON");
    assert_eq!(verdict["valid"], true);

    for invalid in [
        "{\"log\":{\"loglevel\":\"\"},\"inbounds\":[{\"protocol\":\"socks\",\"port\":0}],\"outbounds\":[{\"protocol\":\"freedom\"}]}",
        "{\"log\":{\"loglevel\":\" verbose \"},\"inbounds\":[{\"protocol\":\"socks\",\"port\":0}],\"outbounds\":[{\"protocol\":\"freedom\"}]}",
        "{\"log\":{\"loglevel\":42},\"inbounds\":[{\"protocol\":\"socks\",\"port\":0}],\"outbounds\":[{\"protocol\":\"freedom\"}]}",
    ] {
        let path = dir.write("invalid-log.json", invalid);
        let validate = run(&["-c", path_str(&path), "validate", "--strict", "--json"]);
        assert!(!validate.status.success(), "{invalid}");
        let verdict: Value =
            serde_json::from_slice(&validate.stdout).expect("invalid validate JSON");
        assert_eq!(verdict["valid"], false, "{invalid}");
    }
}

#[test]
fn doctor_json_high_port_skips_low_port_privilege_warning() {
    let dir = TempDir::new("doctor-high-port");
    let path = dir.write("config.json", valid_config());
    let output = run(&["-c", path_str(&path), "doctor", "--json"]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("doctor JSON");
    let checks = report["checks"].as_array().expect("checks array");
    assert!(
        !checks
            .iter()
            .any(|check| check["id"] == "permission.low_port"),
        "{checks:?}"
    );
}

#[test]
fn capabilities_self_describes_reload_effects_and_exit_codes() {
    let out = run(&["capabilities", "--json"]);
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).expect("capabilities JSON");
    let reload = &report["reload"];
    assert_eq!(reload["supported"], cfg!(unix));
    assert_eq!(
        reload["mechanism"],
        if cfg!(unix) { "sighup" } else { "none" }
    );
    assert_eq!(reload["requires_opt_in"], true);
    assert!(
        reload["reloadable_sections"]
            .as_array()
            .expect("reloadable sections")
            .iter()
            .any(|section| section == "routing")
    );
    assert!(
        reload["restart_required_paths"]
            .as_array()
            .expect("restart required paths")
            .iter()
            .any(|path| path == "routing.geoAssetDir")
    );
    assert_eq!(reload["preserves_existing_connections"], true);

    let run_definition = run(&["capabilities", "--command", "run", "--json"]);
    assert!(run_definition.status.success());
    let run_report: Value = serde_json::from_slice(&run_definition.stdout).expect("run definition");
    let effects = run_report["effects"].as_object().expect("effects object");
    for key in [
        "reads_config",
        "writes_files",
        "requires_running_instance",
        "long_running",
        "interactive",
        "sensitive_output",
    ] {
        assert!(effects[key].is_boolean(), "missing boolean {key}");
    }
    assert_eq!(effects["reads_config"], true);
    assert_eq!(effects["writes_files"], false);
    assert_eq!(effects["requires_running_instance"], false);
    assert_eq!(effects["long_running"], true);
    assert_eq!(effects["interactive"], false);
    assert_eq!(effects["sensitive_output"], false);
    assert!(run_report["exit_codes"].is_object());
    for code in ["0", "1", "2"] {
        assert!(
            run_report["exit_codes"][code].is_string(),
            "missing run exit code {code}"
        );
    }

    let diff_definition = run(&["capabilities", "--command", "config diff", "--json"]);
    assert!(diff_definition.status.success());
    let diff_report: Value =
        serde_json::from_slice(&diff_definition.stdout).expect("diff definition");
    assert_eq!(diff_report["effects"]["reads_config"], true);
    assert_eq!(diff_report["effects"]["writes_files"], false);
    assert_eq!(diff_report["effects"]["sensitive_output"], false);
    for code in ["0", "1", "2"] {
        assert!(
            diff_report["exit_codes"][code].is_string(),
            "missing diff exit code {code}"
        );
    }

    let status_definition = run(&["capabilities", "--command", "status", "--json"]);
    assert!(status_definition.status.success());
    let status_report: Value =
        serde_json::from_slice(&status_definition.stdout).expect("status definition");
    assert_eq!(status_report["effects"]["requires_running_instance"], true);

    let genkey_definition = run(&["capabilities", "--command", "genkey", "--json"]);
    assert!(genkey_definition.status.success());
    let genkey_report: Value =
        serde_json::from_slice(&genkey_definition.stdout).expect("genkey definition");
    assert_eq!(genkey_report["effects"]["sensitive_output"], true);

    let schema_definition = run(&["capabilities", "--command", "config schema", "--json"]);
    assert!(schema_definition.status.success());
    let schema_report: Value =
        serde_json::from_slice(&schema_definition.stdout).expect("schema definition");
    for (key, value) in schema_report["effects"]
        .as_object()
        .expect("schema effects")
    {
        assert_eq!(value, false, "schema effect {key} should be false");
    }

    let show_definition = run(&["capabilities", "--command", "config show", "--json"]);
    assert!(show_definition.status.success());
    let show_report: Value =
        serde_json::from_slice(&show_definition.stdout).expect("show definition");
    assert!(
        show_report["exit_codes"]["0"]
            .as_str()
            .is_some_and(|text| text.contains("preview")),
        "{show_report}"
    );
    assert!(
        show_report["exit_codes"]["1"]
            .as_str()
            .is_some_and(|text| text.contains("read")),
        "{show_report}"
    );
}

#[test]
fn versioned_errors_keep_command_and_safe_classified_root_cause() {
    let missing_explain = run(&["explain", "--json-v1"]);
    assert_eq!(missing_explain.status.code(), Some(2));
    let report: Value =
        serde_json::from_slice(&missing_explain.stdout).expect("explain error JSON");
    assert_eq!(report["command"], "cli");
    assert_eq!(report["error_code"], "invalid_arguments");
    assert_eq!(report["help_command"], "xun explain --help");
    let message = report["error"].as_str().unwrap_or_default();
    assert!(message.contains("invalid arguments"), "{message}");
    assert!(!message.contains("\nCaused by"), "{message}");

    let schema = run(&["config", "schema", "--json-v1"]);
    assert_eq!(schema.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&schema.stdout).expect("schema error JSON");
    assert_eq!(report["command"], "config schema");
    assert_eq!(report["error_code"], "unsupported_output");

    let secret = "SUPERSECRET-FALLBACK-TOKEN";
    let dir = TempDir::new("fallback-secret");
    let malformed = dir.write(
        "broken.json",
        &format!(
            "{{\"api\":{{\"listen\":\"127.0.0.1:9527\",\"token\":\"{secret}\"}},\"inbounds\":["
        ),
    );
    let text = run(&[
        "-c",
        path_str(&malformed),
        "explain",
        "--to",
        "example.com:443",
    ]);
    assert!(!text.status.success());
    let stderr = String::from_utf8_lossy(&text.stderr);
    assert!(stderr.contains("Failed to load configuration"), "{stderr}");
    assert!(!stderr.contains(secret), "{stderr}");
    assert!(!stderr.contains("Caused by"), "{stderr}");

    let versioned = run(&[
        "-c",
        path_str(&malformed),
        "explain",
        "--to",
        "example.com:443",
        "--json-v1",
    ]);
    assert_eq!(versioned.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&versioned.stdout).expect("explain failure JSON");
    assert_eq!(report["command"], "explain");
    assert_eq!(report["error_code"], "config_parse");
    let rendered = report.to_string();
    assert!(!rendered.contains(secret), "{rendered}");
    assert!(rendered.contains("line"), "{rendered}");
    assert!(rendered.contains("column"), "{rendered}");
}

#[test]
fn doctor_json_low_port_warning_is_actionable_when_denied() {
    let dir = TempDir::new("doctor-low-port");
    let path = dir.write("config.json", &valid_config().replace("18080", "80"));
    let output = run(&["-c", path_str(&path), "doctor", "--json"]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("doctor JSON");
    assert_eq!(report["valid"], true);
    let checks = report["checks"].as_array().expect("checks array");
    if let Some(check) = checks
        .iter()
        .find(|check| check["id"] == "permission.low_port")
    {
        assert_eq!(check["status"], "warning");
        let message = check["message"].as_str().unwrap_or("");
        assert!(message.contains("80"), "{message}");
        assert!(message.contains("CAP_NET_BIND_SERVICE"), "{message}");
        let hint = check["hint"].as_str().unwrap_or("");
        assert!(hint.contains("CAP_NET_BIND_SERVICE"), "{hint}");
    }
}
