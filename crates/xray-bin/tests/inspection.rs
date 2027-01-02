//! Configuration diagnostics CLI tests: validation, show, diff, doctor
//! redaction and compatibility counterexamples.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("xun-inspection-{name}-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn write_json(&self, name: &str, value: &Value) -> PathBuf {
        let path = self.path.join(format!("{name}.json"));
        fs::write(&path, serde_json::to_string_pretty(value).unwrap()).unwrap();
        path
    }

    fn write_text(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path.join(name);
        fs::write(&path, text).unwrap();
        path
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

fn base_config() -> Value {
    json!({
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    })
}

fn validate_json(path: &Path, extra: &[&str]) -> (Output, Value) {
    let mut args = vec!["-c", path_str(path), "validate", "--json"];
    args.extend_from_slice(extra);
    let output = run(&args);
    let value = json_output(&output);
    (output, value)
}

fn versioned(path: &Path, args: &[&str], command: &str, exit: i32, code: Option<&str>) -> Value {
    let mut flags = vec!["--json-v1", "-c", path_str(path)];
    flags.extend_from_slice(args);
    let output = run(&flags);
    let value = json_output(&output);
    assert_eq!(output.status.code(), Some(exit), "{value}");
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["command"], command);
    assert_eq!(value["ok"], code.is_none(), "{value}");
    assert_eq!(
        value.get("error_code"),
        code.map(|s| json!(s)).as_ref(),
        "{value}"
    );
    value
}

#[test]
fn strict_validation_rejects_wildcard_overlap_in_either_order() {
    let dir = TempDir::new("listen-overlap");
    let mut config = base_config();
    config["inbounds"].as_array_mut().unwrap().push(json!({
        "listen":"0.0.0.0", "port":1080, "protocol":"http", "tag":"wildcard"
    }));
    for _ in 0..2 {
        let path = dir.write_json("listen.json", &config);
        let (output, report) = validate_json(&path, &["--strict"]);
        assert!(!output.status.success());
        let issues = report["issues"].to_string();
        for expected in ["inbounds[0]", "inbounds[1]", "TCP"] {
            assert!(issues.contains(expected), "{report}");
        }
        config["inbounds"].as_array_mut().unwrap().reverse();
    }
    config["inbounds"][1]["port"] = json!(1081);
    let path = dir.write_json("distinct.json", &config);
    assert!(validate_json(&path, &["--strict"]).0.status.success());
}

#[test]
fn explain_defaults_to_the_first_even_when_its_tag_is_empty() {
    let dir = TempDir::new("first-inbound");
    let mut config = base_config();
    config["inbounds"][0]["tag"] = json!("");
    config["inbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"listen":"127.0.0.1","port":1081,"protocol":"socks","tag":"second"}));
    config["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"protocol":"blackhole","tag":"other"}));
    config["routing"] = json!({"rules":[{"inboundTag":["second"],"outboundTag":"other"}]});
    let path = dir.write_json("test.json", &config);
    let replay = |extra: &[&str]| {
        let mut args = vec!["explain", "--to", "example.test:443"];
        args.extend_from_slice(extra);
        versioned(&path, &args, "explain", 0, None)
    };
    let default = replay(&[]);
    assert_eq!(default, replay(&["--inbound", ""]));
    assert_eq!(default["decision"]["outbound"], "direct");
    assert_eq!(
        replay(&["--inbound", "second"])["decision"]["outbound"],
        "other"
    );
}

#[test]
fn static_dns_explain_is_stable_across_processes_and_reports_actual_resolution() {
    let dir = TempDir::new("hosts-order");
    let mut config = base_config();
    config["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"protocol":"blackhole","tag":"other"}));
    let replay = |config: &Value| {
        let path = dir.write_json("test.json", config);
        versioned(
            &path,
            &["explain", "--to", "app.example.test:443", "--resolve"],
            "explain",
            0,
            None,
        )
    };
    let unused = replay(&config);
    assert!(unused["premises"]["dns"].get("resolved").is_none());
    assert!(unused["premises"]["dns"]["error"].is_null());
    for strategy in ["IPOnDemand", "IPIfNonMatch"] {
        config["routing"] =
            json!({"domainStrategy":strategy,"rules":[{"ip":["192.0.2.2"],"outboundTag":"other"}]});
        config.as_object_mut().unwrap().remove("dns");
        let missing = replay(&config);
        assert_eq!(
            missing["premises"]["dns"]["error"],
            "resolver_not_configured"
        );
        assert!(missing["premises"]["dns"].get("resolved").is_none());
        assert!(
            !missing
                .to_string()
                .contains("lookup performed and returned")
        );
        config["dns"] = json!({"hosts":{"other.test":"192.0.2.1"}});
        let empty = replay(&config);
        assert_eq!(empty["premises"]["dns"]["resolved"], json!([]));
        assert!(empty["premises"]["dns"]["error"].is_null());
        config["dns"] =
            json!({"hosts":{"domain:example.test":"192.0.2.1","app.example.test":"192.0.2.2"}});
        for _ in 0..6 {
            let hit = replay(&config);
            assert_eq!(hit["premises"]["dns"]["resolved"], json!(["192.0.2.2"]));
            assert_eq!(hit["decision"]["outbound"], "other");
        }
    }
}

#[test]
fn explain_marks_only_reached_unknown_source_ports_as_assumed() {
    let dir = TempDir::new("source-port");
    let mut config = base_config();
    config["routing"] =
        json!({"rules":[{"port":"443","sourcePort":"12345","outboundTag":"other"}]});
    config["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"protocol":"blackhole","tag":"other"}));
    let path = dir.write_json("test.json", &config);
    let replay = |args: &[&str]| versioned(&path, args, "explain", 0, None);
    let unknown = replay(&["explain", "--to", "example.test:443"]);
    assert_eq!(unknown["certainty"], "assumption");
    assert!(unknown["notes"].to_string().contains("--source"));
    assert_eq!(unknown["decision"]["outbound"], "direct");
    let known = replay(&[
        "explain",
        "--to",
        "example.test:443",
        "--source",
        "127.0.0.1:12345",
    ]);
    assert_eq!(known["certainty"], "definitive");
    assert_eq!(known["decision"]["outbound"], "other");
    assert_eq!(
        replay(&["explain", "--to", "example.test:80"])["certainty"],
        "definitive"
    );
}

#[test]
fn management_v1_distinguishes_input_failures_across_commands() {
    let dir = TempDir::new("v1-errors");
    let missing = dir.path.join("absent.json");
    let malformed = dir.write_text("broken.json", "{");
    for (path, code) in [(&missing, "config_read"), (&malformed, "config_parse")] {
        for (args, command) in [
            (&["validate"][..], "validate"),
            (&["doctor"], "doctor"),
            (&["config", "show"], "config show"),
            (&["status"], "status"),
            (&["explain", "--to", "example.com:443"], "explain"),
        ] {
            versioned(path, args, command, 1, Some(code));
        }
        versioned(
            path,
            &["config", "diff", path_str(path), path_str(path)],
            "config diff",
            2,
            Some(code),
        );
    }
}

#[test]
fn management_v1_keeps_command_data_and_diff_exit_semantics() {
    let dir = TempDir::new("v1-data");
    let path = dir.write_json("base", &base_config());
    for (args, command, field) in [
        (&["validate"][..], "validate", "inbounds"),
        (&["doctor"], "doctor", "checks"),
        (&["config", "show"], "config show", "sources"),
        (
            &["explain", "--to", "example.com:443"],
            "explain",
            "decision",
        ),
    ] {
        let value = versioned(&path, args, command, 0, None);
        assert!(value.get(field).is_some(), "{value}");
    }
    let mut changed = base_config();
    changed["inbounds"][0]["port"] = json!(1081);
    let other = dir.write_json("other", &changed);
    let diff = versioned(
        &path,
        &["config", "diff", path_str(&path), path_str(&other)],
        "config diff",
        1,
        None,
    );
    assert_eq!(diff["equal"], false);
    assert!(!diff["changes"].as_array().unwrap().is_empty());
    versioned(&path, &["status"], "status", 1, Some("api_not_configured"));
    changed["unexpectedField"] = json!(true);
    let warning = dir.write_json("warning", &changed);
    versioned(
        &warning,
        &["validate", "--strict"],
        "validate",
        1,
        Some("config_strict"),
    );
}

#[test]
fn explain_returns_one_json_error_for_invalid_inputs() {
    let dir = TempDir::new("explain-input");
    let path = dir.write_json("base", &base_config());
    for (args, code) in [
        (&["explain", "--to", "bad"][..], "invalid_argument"),
        (
            &["explain", "--to", "example.com:443", "--network", "bad"],
            "invalid_argument",
        ),
        (
            &["explain", "--to", "example.com:443", "--source", "bad"],
            "invalid_argument",
        ),
        (
            &["explain", "--to", "example.com:443", "--inbound", "absent"],
            "explain_failed",
        ),
    ] {
        let value = versioned(&path, args, "explain", 1, Some(code));
        let mut flags = vec!["-c", path_str(&path)];
        flags.extend_from_slice(args);
        flags.push("--json");
        let legacy = run(&flags);
        assert!(!legacy.status.success());
        assert_eq!(json_output(&legacy), json!({"error": value["error"]}));
    }
}

#[test]
fn diagnose_clean_config_keeps_the_validate_json_shape() {
    let dir = TempDir::new("valid");
    let path = dir.write_json("config", &base_config());
    let (output, value) = validate_json(&path, &[]);
    assert!(output.status.success());
    assert_eq!(value.as_object().unwrap().len(), 3);
    assert_eq!(value["valid"], true);
    assert_eq!(value["inbounds"], 1);
    assert_eq!(value["outbounds"], 1);
    assert!(value.get("issues").is_none());
    assert!(value.get("warnings").is_none());
}

#[test]
fn unknown_keys_warn_in_normal_mode_and_fail_in_strict_mode() {
    let dir = TempDir::new("unknown-root");
    let mut config = base_config();
    config["shutdownGraceperiod"] = json!(5);
    let path = dir.write_json("config", &config);

    let (normal_output, normal) = validate_json(&path, &[]);
    assert!(normal_output.status.success());
    assert_eq!(normal["valid"], true);
    let warnings = normal["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0]["path"], "shutdownGraceperiod");
    assert!(
        warnings[0]["hint"]
            .as_str()
            .unwrap()
            .contains("shutdownGracePeriod")
    );

    let (strict_output, strict) = validate_json(&path, &["--strict"]);
    assert!(!strict_output.status.success());
    assert_eq!(strict["valid"], false);
    let issues = strict["issues"].as_array().unwrap();
    assert!(
        issues
            .iter()
            .any(|issue| issue["path"] == "shutdownGraceperiod")
    );
}

#[test]
fn unimplemented_fields_outrank_ordinary_differences() {
    let dir = TempDir::new("unimplemented");
    let mut config = base_config();
    config["log"] = json!({"loglevel": "warning", "access": "/tmp/access.log"});
    let path = dir.write_json("config", &config);
    let (output, value) = validate_json(&path, &["--compat"]);
    assert!(output.status.success());
    assert_eq!(value["valid"], true);
    let warnings = value["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|warning| warning["path"] == "log.access"
                && warning["category"] == "unimplemented"
                && warning["compatibility"] == "unimplemented")
    );
    assert_eq!(value["compatibility"]["classification"], "unimplemented");

    let mut mixed = base_config();
    mixed["log"] = json!({"loglevel": "warning", "access": "/tmp/access.log"});
    mixed["shutdownGraceperiod"] = json!(5);
    let mixed_path = dir.write_json("mixed", &mixed);
    let (mixed_output, mixed_value) = validate_json(&mixed_path, &["--compat"]);
    assert!(mixed_output.status.success());
    assert_eq!(mixed_value["valid"], true);
    assert_eq!(
        mixed_value["compatibility"]["classification"],
        "unimplemented"
    );
}

#[test]
fn invalid_json_with_compat_is_classified_invalid() {
    let dir = TempDir::new("invalid-json");
    let path = dir.write_text("broken.json", "{ not json");
    let (output, value) = validate_json(&path, &["--compat"]);
    assert!(!output.status.success());
    assert_eq!(value["valid"], false);
    assert_eq!(value["compatibility"]["classification"], "invalid");
    let message = value["issues"][0]["message"].as_str().unwrap();
    assert!(
        message.contains("line") && message.contains("column"),
        "{message}"
    );
}

#[test]
fn multiple_inbounds_are_all_located() {
    let dir = TempDir::new("multi-inbounds");
    let config = json!({
        "inbounds": [
            {"tag": "a", "protocol": "vmess", "port": 1080},
            {"tag": "b", "protocol": "trojan", "port": 1081},
        ],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let path = dir.write_json("config", &config);
    let (output, value) = validate_json(&path, &[]);
    assert!(!output.status.success());
    assert_eq!(value["valid"], false);
    let issues = value["issues"].as_array().unwrap();
    assert_eq!(issues.len(), 2);
    assert!(issues.iter().any(|issue| issue["path"] == "inbounds[a]"));
    assert!(issues.iter().any(|issue| issue["path"] == "inbounds[b]"));
    assert!(
        issues
            .iter()
            .all(|issue| issue["hint"].as_str().unwrap().contains("vless"))
    );
}

#[test]
fn unknown_keys_get_levenshtein_suggestions() {
    let dir = TempDir::new("unknown-stream");
    let config = json!({
        "inbounds": [{
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": 1080,
            "streamSettings": {
                "network": "tcp",
                "netwrok": "ws",
                "secruity": "tls",
            },
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let path = dir.write_json("config", &config);
    let (output, value) = validate_json(&path, &[]);
    assert!(!output.status.success());
    assert_eq!(value["valid"], false);
    let issues = value["issues"].as_array().unwrap();
    assert!(issues.iter().any(|issue| {
        issue["hint"]
            .as_str()
            .is_some_and(|hint| hint.contains("network"))
    }));
    let warnings = value["warnings"].as_array().unwrap();
    let network = warnings
        .iter()
        .find(|warning| warning["path"] == "inbounds[0].streamSettings.netwrok")
        .unwrap();
    assert!(network["hint"].as_str().unwrap().contains("network"));
    let security = warnings
        .iter()
        .find(|warning| warning["path"] == "inbounds[0].streamSettings.secruity")
        .unwrap();
    assert!(security["hint"].as_str().unwrap().contains("security"));
}

#[test]
fn enum_value_errors_carry_a_hint() {
    let dir = TempDir::new("enum-hint");
    let config = json!({
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {},
            "streamSettings": {"network": "tcp", "security": "xtls"},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let path = dir.write_json("config", &config);
    let (output, value) = validate_json(&path, &[]);
    assert!(!output.status.success());
    assert_eq!(value["valid"], false);
    let issues = value["issues"].as_array().unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0]["path"], "inbounds[]");
    assert!(issues[0]["hint"].as_str().unwrap().contains("tls"));
}

#[test]
fn compatibility_reports_aliases_and_extensions() {
    let dir = TempDir::new("compat");
    let config = json!({
        "shutdownGracePeriod": 10,
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {},
            "streamSettings": {"network": "raw", "security": "none"},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let path = dir.write_json("config", &config);
    let (output, value) = validate_json(&path, &["--compat"]);
    assert!(output.status.success());
    assert_eq!(value["valid"], true);
    assert_eq!(value["compatibility"]["classification"], "xun-extension");
    let findings = value["compatibility"]["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|finding| finding["compatibility"] == "xun-extension")
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding["compatibility"] == "compatible"
                && finding["message"].as_str().unwrap().contains("raw"))
    );
}

#[test]
fn show_materializes_defaults_sources_and_redacts_secrets() {
    let dir = TempDir::new("show");
    let api_token = "api-token-supersecret";
    let private_key = "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE";
    let seed = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let short_id = "deadbeef";
    let uuid = "12345678-1234-1234-1234-123456789abc";
    let username = "alice";
    let password = "s3cr3t-pass";
    let config = json!({
        "api": {"listen": "127.0.0.1:9527", "token": api_token},
        "inbounds": [
            {
                "port": 1080,
                "protocol": "socks",
                "tag": "socks://urluser:urlpass@example.com",
                "settings": {
                    "auth": "password",
                    "accounts": {username: password},
                },
            },
            {
                "listen": "127.0.0.1",
                "port": 443,
                "protocol": "vless",
                "tag": "v",
                "settings": {"clients": [{"id": uuid}]},
                "streamSettings": {
                    "network": "raw",
                    "security": "reality",
                    "realitySettings": {
                        "show": true,
                        "serverNames": ["www.microsoft.com"],
                        "privateKey": private_key,
                        "shortIds": [short_id],
                        "mldsa65Seed": seed,
                    },
                },
            },
        ],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let path = dir.write_json("config", &config);
    let output = run(&["-c", path_str(&path), "config", "show", "--json"]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json_output(&output);
    assert_eq!(report["valid"], true);
    assert_eq!(report["static"], true);
    assert_eq!(report["mode"], "static");
    assert!(report.get("issues").is_none());
    let warnings = report["warnings"].as_array().unwrap();
    assert!(warnings.iter().any(|warning| {
        warning["path"]
            .as_str()
            .is_some_and(|path| path.ends_with("realitySettings.show"))
    }));
    assert_eq!(report["config"]["log"]["loglevel"], "warning");
    assert_eq!(report["config"]["shutdownGracePeriod"], 15);
    assert_eq!(report["config"]["inbounds"][0]["listen"], "0.0.0.0");
    assert_eq!(
        report["config"]["inbounds"][0]["sniffing"]["enabled"],
        false
    );
    assert_eq!(
        report["config"]["inbounds"][1]["streamSettings"]["network"],
        "tcp"
    );
    assert_eq!(
        report["config"]["inbounds"][1]["streamSettings"]["realitySettings"]["dest"],
        "www.microsoft.com:443"
    );
    assert_eq!(
        report["config"]["inbounds"][1]["streamSettings"]["realitySettings"]["maxTimeDiff"],
        0
    );
    let sources = report["sources"].as_object().unwrap();
    assert_eq!(sources["log.loglevel"], "default");
    assert_eq!(sources["inbounds[0].listen"], "default");
    assert_eq!(sources["inbounds[0].port"], "config");
    assert_eq!(sources["inbounds[1].streamSettings.network"], "normalized");
    assert_eq!(sources["inbounds[1].streamSettings.security"], "config");
    assert_eq!(
        sources["inbounds[1].streamSettings.realitySettings.dest"],
        "default"
    );

    let text = report.to_string();
    for secret in [
        api_token,
        private_key,
        seed,
        short_id,
        uuid,
        username,
        password,
        "urluser",
        "urlpass",
    ] {
        assert!(!text.contains(secret), "leaked {secret}: {text}");
    }
    assert!(text.contains("[redacted]"));
}

#[test]
fn show_previews_semantically_invalid_config_with_real_findings() {
    let dir = TempDir::new("show-invalid-preview");
    let config = json!({
        "log": {"loglevel": "warning", "access": "/tmp/access.log"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "vmess",
            "tag": "bad",
            "settings": {},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let path = dir.write_json("config", &config);
    let output = run(&["-c", path_str(&path), "config", "show", "--json"]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json_output(&output);
    assert_eq!(report["static"], true);
    assert_eq!(report["mode"], "static");
    assert_eq!(report["valid"], false);
    assert!(report["config"].is_object());
    let issues = report["issues"].as_array().unwrap();
    assert!(
        issues.iter().any(|issue| issue["path"] == "inbounds[bad]"),
        "{issues:?}"
    );
    let warnings = report["warnings"].as_array().unwrap();
    assert!(warnings.iter().any(|warning| {
        warning["path"] == "log.access"
            && warning["category"] == "unimplemented"
            && warning["severity"] == "warning"
    }));
}

#[test]
fn password_none_does_not_rewrite_legal_security_or_hints() {
    let dir = TempDir::new("none-password");
    let uuid = "12345678-1234-1234-1234-123456789abc";
    let config_with = |security: &str| {
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": 1080,
                "protocol": "socks",
                "settings": {
                    "auth": "password",
                    "accounts": {"alice": "none"},
                },
                "streamSettings": {"network": "tcp", "security": "none"},
            }],
            "outbounds": [{
                "protocol": "vless",
                "tag": "proxy",
                "settings": {
                    "vnext": [{
                        "address": "example.com",
                        "port": 443,
                        "users": [{"id": uuid, "encryption": "none"}],
                    }],
                },
                "streamSettings": {"network": "tcp", "security": security},
            }],
        })
    };
    let config = config_with("none");
    let path = dir.write_json("show", &config);
    let show = run(&["-c", path_str(&path), "config", "show", "--json"]);
    assert!(show.status.success());
    let report = json_output(&show);
    assert_eq!(report["valid"], true);
    assert_eq!(
        report["config"]["inbounds"][0]["streamSettings"]["security"],
        "none"
    );
    assert_eq!(
        report["config"]["outbounds"][0]["streamSettings"]["security"],
        "none"
    );
    let text = report.to_string();
    assert!(!text.contains("alice"), "{text}");

    let invalid_security = json!({
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {
                "auth": "password",
                "accounts": {"alice": "none"},
            },
            "streamSettings": {"network": "tcp", "security": "bad"},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let invalid_path = dir.write_json("invalid-security", &invalid_security);
    let (output, value) = validate_json(&invalid_path, &[]);
    assert!(!output.status.success());
    let issues = value["issues"].as_array().unwrap();
    assert_eq!(issues[0]["hint"], "supported: none, tls, reality");

    let new_config = config_with("tls");
    let new_path = dir.write_json("diff-new", &new_config);
    let diff = run(&[
        "-c",
        path_str(&path),
        "config",
        "diff",
        path_str(&path),
        path_str(&new_path),
        "--json",
    ]);
    assert_eq!(
        diff.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&diff.stderr)
    );
    let diff_report = json_output(&diff);
    assert_eq!(diff_report["equal"], false);
    let security_change = diff_report["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|change| {
            change["path"]
                .as_str()
                .is_some_and(|path| path.ends_with("outbounds[0].streamSettings.security"))
        })
        .unwrap();
    assert_eq!(security_change["old"], "none");
    assert_eq!(security_change["new"], "tls");
}

#[test]
fn diff_is_semantic_and_order_sensitive_for_arrays() {
    let dir = TempDir::new("diff");
    let mut old = base_config();
    let mut new = base_config();
    new["inbounds"][0]["listen"] = json!("127.0.0.1");
    new["inbounds"][0]["port"] = json!(1080);
    new["outbounds"][0]["tag"] = json!("direct");
    let old_path = dir.write_json("equal-old", &old);
    let new_path = dir.write_json("equal-new", &new);
    let equal = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&new_path),
        "--json",
    ]);
    assert!(equal.status.success());
    let equal_report = json_output(&equal);
    assert_eq!(equal_report["equal"], true);
    assert_eq!(equal_report["changes"].as_array().unwrap().len(), 0);

    old["routing"] = json!({
        "rules": [
            {"type": "field", "domain": ["a.example"], "outboundTag": "direct"},
            {"type": "field", "domain": ["b.example"], "outboundTag": "direct"},
        ],
    });
    new["routing"] = json!({
        "rules": [
            {"type": "field", "domain": ["b.example"], "outboundTag": "direct"},
            {"type": "field", "domain": ["a.example"], "outboundTag": "direct"},
        ],
    });
    let old_path = dir.write_json("order-old", &old);
    let new_path = dir.write_json("order-new", &new);
    let ordered = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&new_path),
        "--json",
    ]);
    assert_eq!(ordered.status.code(), Some(1));
    let ordered_report = json_output(&ordered);
    assert_eq!(ordered_report["equal"], false);
    let changes = ordered_report["changes"].as_array().unwrap();
    assert!(changes.iter().any(|change| {
        change["path"]
            .as_str()
            .unwrap()
            .starts_with("routing.rules[0]")
    }));
    assert!(changes.iter().any(|change| {
        change["path"]
            .as_str()
            .unwrap()
            .starts_with("routing.rules[1]")
    }));
}

#[test]
fn diff_and_show_never_emit_nested_credentials() {
    let dir = TempDir::new("diff-secret");
    let old = json!({
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {
                "auth": "password",
                "accounts": {"alice": "old-secret-pass"},
            },
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let new = json!({
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {
                "auth": "password",
                "accounts": {"alice": "new-secret-pass"},
            },
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let old_path = dir.write_json("old", &old);
    let new_path = dir.write_json("new", &new);
    let diff = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&new_path),
        "--json",
    ]);
    assert_eq!(diff.status.code(), Some(1));
    let report = json_output(&diff);
    assert_eq!(report["equal"], false);
    let changes = report["changes"].as_array().unwrap();
    assert!(!changes.is_empty());
    assert!(
        changes
            .iter()
            .any(|change| change["path"].as_str().unwrap().contains("[redacted]"))
    );
    let text = report.to_string();
    for secret in ["alice", "old-secret-pass", "new-secret-pass"] {
        assert!(!text.contains(secret), "leaked {secret}: {text}");
    }
    assert!(text.contains("[redacted]"));

    let show = run(&["-c", path_str(&old_path), "config", "show", "--json"]);
    assert!(show.status.success());
    let show_text = json_output(&show).to_string();
    for secret in ["alice", "old-secret-pass"] {
        assert!(!show_text.contains(secret), "leaked {secret}: {show_text}");
    }
}

#[test]
fn diagnose_redacts_errors_from_nested_settings() {
    let dir = TempDir::new("doctor-error");
    let config = json!({
        "inbounds": [{
            "tag": "s",
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": 1080,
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
    let path = dir.write_json("config", &config);
    let output = run(&["-c", path_str(&path), "doctor", "--json"]);
    assert!(!output.status.success());
    let report = json_output(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["valid"], false);
    let text = report.to_string();
    for secret in ["alice", "leak-pass-one", "leak-pass-two"] {
        assert!(!text.contains(secret), "leaked {secret}: {text}");
    }
    assert!(text.contains("[redacted]"));

    let explain = versioned(
        &path,
        &["explain", "--to", "example.com:443"],
        "explain",
        1,
        Some("config_invalid"),
    );
    assert!(!explain.to_string().contains("alice"), "{explain}");

    let invalid_accounts = json!({
        "inbounds": [{
            "tag": "s",
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": 1080,
            "settings": {"accounts": "leak-secret-string"},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let path = dir.write_json("invalid-accounts", &invalid_accounts);
    let output = run(&["-c", path_str(&path), "doctor", "--json"]);
    assert!(!output.status.success());
    let report = json_output(&output);
    let text = report.to_string();
    assert!(!text.contains("leak-secret-string"), "{text}");
}

#[test]
fn parse_errors_never_echo_sensitive_values() {
    let dir = TempDir::new("parse-error");
    let secret = "SUPERSECRET-SHORTID-1234";
    let config = json!({
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": 443,
            "protocol": "vless",
            "settings": {},
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {"shortIds": secret},
            },
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let path = dir.write_json("config", &config);

    let show = run(&["-c", path_str(&path), "config", "show", "--json"]);
    assert!(!show.status.success());
    let show_report = json_output(&show);
    let show_text = show_report.to_string();
    assert!(!show_text.contains(secret), "{show_text}");
    assert!(show_text.contains("[redacted]"), "{show_text}");
    assert!(!String::from_utf8_lossy(&show.stderr).contains(secret));

    let (validate_output, validation) = validate_json(&path, &["--compat"]);
    assert!(!validate_output.status.success());
    assert_eq!(validation["valid"], false);
    assert_eq!(validation["compatibility"]["classification"], "invalid");
    assert!(!validation.to_string().contains(secret), "{validation}");
    for (args, command) in [
        (&["status"][..], "status"),
        (&["explain", "--to", "example.com:443"], "explain"),
    ] {
        let report = versioned(&path, args, command, 1, Some("config_parse"));
        assert!(!report.to_string().contains(secret), "{report}");
    }
}

#[test]
fn validate_rejects_duplicate_fields() {
    let dir = TempDir::new("duplicate-field");
    let path = dir.write_text(
        "duplicate.json",
        r#"{"inbounds":[],"outbounds":[],"log":{"loglevel":"warning"},"log":{"loglevel":"debug"}}"#,
    );
    let (output, value) = validate_json(&path, &[]);
    assert!(!output.status.success());
    assert_eq!(value["valid"], false);
    let issues = value["issues"].as_array().unwrap();
    let message = issues[0]["message"].as_str().unwrap();
    assert!(message.contains("duplicate field"), "{message}");
}

#[test]
fn diagnostic_hints_do_not_echo_config_values() {
    let dir = TempDir::new("controlled-hints");
    let mut config = base_config();
    config["inbounds"][0]["tag"] = json!("tag(supported: leaked-value)");
    config["inbounds"][0]["protocol"] = json!("vmess");
    let path = dir.write_json("config", &config);
    let (output, value) = validate_json(&path, &[]);
    assert!(!output.status.success());
    let hint = value["issues"][0]["hint"]
        .as_str()
        .expect("supported protocol hint");
    assert!(hint.contains("vless"), "{hint}");
    assert!(!hint.contains("leaked-value"), "{hint}");
}

#[test]
fn allow_insecure_hint_recommends_trusted_certificates() {
    let dir = TempDir::new("allow-insecure-hint");
    let config = json!({
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {},
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {"allowInsecure": true},
            },
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let path = dir.write_json("config", &config);
    let (output, value) = validate_json(&path, &[]);
    assert!(!output.status.success());
    let issue = &value["issues"][0];
    assert_eq!(issue["code"], "removed_allow_insecure");
    let hint = issue["hint"].as_str().expect("hint");
    assert!(hint.contains("allowInsecure"), "{hint}");
    assert!(hint.contains("trusted certificate"), "{hint}");
    assert!(!hint.contains("pinnedPeerCertSha256"), "{hint}");
}

#[test]
fn semantic_invalid_config_is_never_compatible() {
    let dir = TempDir::new("semantic-invalid-compat");
    let mut config = base_config();
    config["inbounds"][0]["settings"] = json!({"accounts": "not-an-array"});
    let path = dir.write_json("config", &config);
    let (output, value) = validate_json(&path, &["--compat"]);
    assert!(!output.status.success());
    assert_eq!(value["valid"], false);
    assert_eq!(value["compatibility"]["classification"], "invalid");
}

#[test]
fn validate_strict_compat_rejects_multiple_vnext_or_users() {
    let dir = TempDir::new("vless-single-member");
    let uuid = "12345678-1234-1234-1234-123456789abc";
    let vnext = json!({
        "address": "example.com",
        "port": 443,
        "users": [{"id": uuid, "encryption": "none"}],
    });
    let single = json!({
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {},
        }],
        "outbounds": [{
            "protocol": "vless",
            "tag": "proxy",
            "settings": {"vnext": [vnext.clone()]},
            "streamSettings": {"network": "tcp", "security": "none"},
        }],
    });
    let single_path = dir.write_json("single", &single);
    let (output, report) = validate_json(&single_path, &["--strict", "--compat"]);
    assert!(output.status.success(), "{report}");
    assert_eq!(report["valid"], true);
    assert_eq!(report["inbounds"], 1);
    assert_eq!(report["outbounds"], 1);
    assert_eq!(report["compatibility"]["classification"], "compatible");

    let cases = [
        (
            "multiple-vnext",
            json!([vnext.clone(), vnext.clone()]),
            "settings.vnext",
        ),
        (
            "multiple-users",
            json!([{
                "address": "example.com",
                "port": 443,
                "users": [
                    {"id": uuid, "encryption": "none"},
                    {"id": uuid, "encryption": "none"},
                ],
            }]),
            "settings.vnext[0].users",
        ),
    ];
    for (name, vnext_list, diagnostic_path) in cases {
        let config = json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": 1080,
                "protocol": "socks",
                "settings": {},
            }],
            "outbounds": [{
                "protocol": "vless",
                "tag": "proxy",
                "settings": {"vnext": vnext_list},
                "streamSettings": {"network": "tcp", "security": "none"},
            }],
        });
        let path = dir.write_json(name, &config);
        let (output, report) = validate_json(&path, &["--strict", "--compat"]);
        assert_eq!(output.status.code(), Some(1), "{report}");
        assert_eq!(report["valid"], false);
        assert_eq!(report["compatibility"]["classification"], "invalid");
        let issues = report["issues"].as_array().expect("issues");
        let issue = issues
            .iter()
            .find(|issue| {
                issue["message"]
                    .as_str()
                    .is_some_and(|message| message.contains(diagnostic_path))
            })
            .expect("single-member diagnostic");
        assert_eq!(issue["path"], "routing");
        assert_eq!(issue["code"], "config_invalid");
        assert_eq!(issue["severity"], "error");
        let message = issue["message"].as_str().expect("message");
        assert!(message.contains("one and only one"), "{message}");
        assert!(message.contains("multiple VLESS outbounds"), "{message}");
        assert!(message.contains("routing balancer"), "{message}");
    }
}

#[test]
fn validate_json_diagnostics_include_stable_code_path_and_hint() {
    let dir = TempDir::new("stable-diagnostics");
    let missing = dir.path.join("absent.json");
    let (output, report) = validate_json(&missing, &[]);
    assert!(!output.status.success());
    let issue = &report["issues"][0];
    assert_eq!(issue["code"], "config_read");
    assert_eq!(issue["path"], "config");
    assert!(
        issue["hint"]
            .as_str()
            .is_some_and(|hint| hint.contains("genconfig")),
        "{issue}"
    );

    let malformed = dir.write_text("broken.json", "{ not json");
    let (output, report) = validate_json(&malformed, &[]);
    assert!(!output.status.success());
    let issue = &report["issues"][0];
    assert_eq!(issue["code"], "config_parse");
    assert_eq!(issue["path"], "config");
    assert!(issue["hint"].as_str().is_some_and(|hint| !hint.is_empty()));
    assert!(issue["line"].is_u64(), "{issue}");
    assert!(issue["column"].is_u64(), "{issue}");

    let mut config = base_config();
    config["inbounds"][0]["protocol"] = json!("vmess");
    let invalid = dir.write_json("invalid", &config);
    let (output, report) = validate_json(&invalid, &[]);
    assert!(!output.status.success());
    let issue = &report["issues"][0];
    assert_eq!(issue["code"], "unsupported_inbound_protocol");
    assert!(
        issue["path"].as_str().is_some_and(|path| !path.is_empty()),
        "{issue}"
    );
    assert!(
        issue["hint"]
            .as_str()
            .is_some_and(|hint| hint.contains("vless")),
        "{issue}"
    );

    let mut warning_config = base_config();
    warning_config["unexpectedField"] = json!(true);
    warning_config["log"] = json!({"loglevel": "warning", "access": "/tmp/access.log"});
    let warning_path = dir.write_json("warnings", &warning_config);
    let (output, report) = validate_json(&warning_path, &["--compat"]);
    assert!(output.status.success());
    let warnings = report["warnings"].as_array().expect("warnings");
    let unknown = warnings
        .iter()
        .find(|warning| warning["code"] == "unknown_key")
        .expect("unknown key code");
    assert_eq!(unknown["path"], "unexpectedField");
    assert!(
        unknown["hint"]
            .as_str()
            .is_some_and(|hint| !hint.is_empty())
    );
    let unimplemented = warnings
        .iter()
        .find(|warning| warning["code"] == "unimplemented_field")
        .expect("unimplemented field code");
    assert_eq!(unimplemented["path"], "log.access");
    assert!(
        unimplemented["hint"]
            .as_str()
            .is_some_and(|hint| !hint.is_empty())
    );
    let (_, strict) = validate_json(&warning_path, &["--strict"]);
    let issues = strict["issues"].as_array().expect("strict issues");
    assert!(
        issues
            .iter()
            .any(|issue| issue["code"] == "unknown_key" && issue["severity"] == "error"),
        "{issues:?}"
    );
}

#[test]
fn diff_impact_reports_per_change_and_overall_status() {
    let dir = TempDir::new("diff-impact");
    let mut old = base_config();
    old["routing"] = json!({
        "rules": [{"type": "field", "domain": ["a.example"], "outboundTag": "direct"}]
    });
    let mut routing_new = old.clone();
    routing_new["routing"]["rules"][0]["domain"] = json!(["b.example"]);
    let old_path = dir.write_json("old", &old);
    let routing_path = dir.write_json("routing", &routing_new);

    let routing_impact = if cfg!(unix) {
        "reloadable"
    } else {
        "restart_required"
    };
    let reloadable = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&routing_path),
        "--impact",
        "--json",
    ]);
    assert_eq!(reloadable.status.code(), Some(1));
    let report = json_output(&reloadable);
    assert_eq!(report["equal"], false);
    assert_eq!(report["impact"], routing_impact);
    assert_eq!(report["reloadable"], cfg!(unix));
    for change in report["changes"].as_array().expect("changes") {
        assert_eq!(change["impact"], routing_impact, "{change}");
    }

    let mut port_new = old.clone();
    port_new["inbounds"][0]["port"] = json!(1081);
    let port_path = dir.write_json("port", &port_new);
    let restart = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&port_path),
        "--impact",
        "--json",
    ]);
    assert_eq!(restart.status.code(), Some(1));
    let report = json_output(&restart);
    assert_eq!(report["impact"], "restart_required");
    assert_eq!(report["reloadable"], false);
    assert!(
        report["changes"]
            .as_array()
            .expect("changes")
            .iter()
            .all(|change| change["path"] == "inbounds[0].port"
                && change["impact"] == "restart_required")
    );

    let mut geo_new = old.clone();
    geo_new["routing"]["geoAssetDir"] = json!("/tmp/xun-geo");
    let geo_path = dir.write_json("geo", &geo_new);
    let geo = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&geo_path),
        "--impact",
        "--json",
    ]);
    assert_eq!(geo.status.code(), Some(1));
    let report = json_output(&geo);
    assert_eq!(report["impact"], "restart_required");
    let geo_change = report["changes"]
        .as_array()
        .expect("changes")
        .iter()
        .find(|change| change["path"] == "routing.geoAssetDir")
        .expect("geoAssetDir change");
    assert_eq!(geo_change["impact"], "restart_required");

    let mut mixed = routing_new.clone();
    mixed["inbounds"][0]["port"] = json!(1081);
    let mixed_path = dir.write_json("mixed", &mixed);
    let mixed_out = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&mixed_path),
        "--impact",
        "--json",
    ]);
    assert_eq!(mixed_out.status.code(), Some(1));
    let report = json_output(&mixed_out);
    assert_eq!(report["impact"], "restart_required");
    let changes = report["changes"].as_array().expect("changes");
    assert!(changes.iter().any(|change| {
        change["path"]
            .as_str()
            .is_some_and(|path| path.starts_with("routing."))
            && change["impact"] == routing_impact
    }));
    assert!(changes.iter().any(|change| {
        change["path"] == "inbounds[0].port" && change["impact"] == "restart_required"
    }));

    let unchanged = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&old_path),
        "--impact",
        "--json",
    ]);
    assert!(unchanged.status.success());
    let report = json_output(&unchanged);
    assert_eq!(report["equal"], true);
    assert_eq!(report["impact"], "unchanged");
    assert_eq!(report["reloadable"], false);
    assert!(report["changes"].as_array().expect("changes").is_empty());

    let without_impact = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&port_path),
        "--json",
    ]);
    assert_eq!(without_impact.status.code(), Some(1));
    let report = json_output(&without_impact);
    assert!(report.get("impact").is_none(), "{report}");
}

#[test]
fn diff_impact_uses_raw_restart_rule_before_redaction() {
    let dir = TempDir::new("diff-impact-raw");
    let old = base_config();
    let mut explicit_default = base_config();
    explicit_default["shutdownGracePeriod"] = json!(15);
    let old_path = dir.write_json("old", &old);
    let new_path = dir.write_json("explicit-default", &explicit_default);
    let output = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&new_path),
        "--impact",
        "--json",
    ]);
    assert!(output.status.success());
    let report = json_output(&output);
    assert_eq!(report["equal"], true);
    assert_eq!(report["impact"], "restart_required");
    assert!(report["changes"].as_array().expect("changes").is_empty());

    let secret_old = json!({
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {"auth": "password", "accounts": {"alice": "old-secret-pass"}},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let mut secret_new = secret_old.clone();
    secret_new["inbounds"][0]["settings"]["accounts"]["alice"] = json!("new-secret-pass");
    let secret_old_path = dir.write_json("secret-old", &secret_old);
    let secret_new_path = dir.write_json("secret-new", &secret_new);
    let secret = run(&[
        "-c",
        path_str(&secret_old_path),
        "config",
        "diff",
        path_str(&secret_old_path),
        path_str(&secret_new_path),
        "--impact",
        "--json",
    ]);
    assert_eq!(secret.status.code(), Some(1));
    let report = json_output(&secret);
    assert_eq!(report["impact"], "restart_required");
    let rendered = report.to_string();
    for value in ["alice", "old-secret-pass", "new-secret-pass"] {
        assert!(!rendered.contains(value), "leaked {value}: {rendered}");
    }
    assert!(rendered.contains("[redacted]"), "{rendered}");

    let invalid = json!({
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {"accounts": "leak-secret-string"},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    });
    let invalid_path = dir.write_json("invalid", &invalid);
    let failed = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&invalid_path),
        "--impact",
        "--json",
    ]);
    assert_eq!(failed.status.code(), Some(2));
    let report = json_output(&failed);
    assert_eq!(report["impact"], "invalid");
    assert_eq!(report["reloadable"], false);
    assert!(report.get("equal").is_none(), "{report}");
    assert!(report.get("changes").is_none(), "{report}");
    assert!(
        !report.to_string().contains("leak-secret-string"),
        "{report}"
    );

    let missing = dir.path.join("absent.json");
    let unreadable = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&missing),
        "--impact",
        "--json",
    ]);
    assert_eq!(unreadable.status.code(), Some(2));
    let report = json_output(&unreadable);
    assert_eq!(report["impact"], "unknown");
    assert_eq!(report["reloadable"], false);
    assert!(
        report["error"]
            .as_str()
            .is_some_and(|message| message.contains("absent.json")),
        "{report}"
    );
    assert!(report.get("equal").is_none(), "{report}");
    assert!(report.get("changes").is_none(), "{report}");

    let malformed = dir.write_text("malformed.json", "{ not json");
    let parsed = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&malformed),
        "--impact",
        "--json",
    ]);
    assert_eq!(parsed.status.code(), Some(2));
    let report = json_output(&parsed);
    assert_eq!(report["impact"], "invalid");
    assert_eq!(report["reloadable"], false);
    assert!(report["error"].as_str().is_some(), "{report}");
}

#[test]
fn diff_rejects_semantically_invalid_side_with_distinct_exit_code() {
    let dir = TempDir::new("diff-invalid");
    let old_path = dir.write_json("old", &base_config());
    let mut new = base_config();
    new["inbounds"][0]["settings"] = json!({"accounts": "leak-secret-string"});
    let new_path = dir.write_json("new", &new);

    let diff = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&new_path),
        "--json",
    ]);
    assert_eq!(
        diff.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&diff.stderr)
    );
    let report = json_output(&diff);
    assert!(report.get("equal").is_none(), "{report}");
    assert!(report.get("changes").is_none(), "{report}");
    let message = report["error"].as_str().unwrap();
    assert!(message.contains("new"), "{message}");
    assert!(message.contains("semantically invalid"), "{message}");
    let text = report.to_string();
    assert!(!text.contains("leak-secret-string"), "{text}");
    assert!(text.contains("[redacted]"), "{text}");
    assert!(String::from_utf8_lossy(&diff.stderr).is_empty());

    let malformed = dir.write_text("malformed.json", "{ not json");
    let diff = run(&[
        "-c",
        path_str(&old_path),
        "config",
        "diff",
        path_str(&old_path),
        path_str(&malformed),
        "--json",
    ]);
    assert_eq!(diff.status.code(), Some(2));
    let report = json_output(&diff);
    assert!(report["error"].as_str().is_some(), "{report}");
}

#[test]
fn validate_rejects_conflicting_listen_targets_and_accepts_distinct_ones() {
    let dir = TempDir::new("listen-conflicts");
    let dokodemo = |tag: &str, network: &str, port: u16| {
        json!({
            "tag": tag,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "dokodemo-door",
            "settings": {
                "network": network,
                "rewriteAddress": "127.0.0.1",
                "rewritePort": 8080
            }
        })
    };
    let invalid = [
        (
            "tcp",
            json!({
                "inbounds": [
                    {"tag": "a", "listen": "127.0.0.1", "port": 12101, "protocol": "socks", "settings": {}},
                    {"tag": "b", "listen": "127.0.0.1", "port": 12101, "protocol": "http", "settings": {}}
                ],
                "outbounds": [{"protocol": "freedom"}]
            }),
            ["inbounds[0]", "inbounds[1]", "TCP"],
        ),
        (
            "udp",
            json!({
                "inbounds": [
                    dokodemo("a", "udp", 12102),
                    dokodemo("b", "udp", 12102)
                ],
                "outbounds": [{"protocol": "freedom"}]
            }),
            ["inbounds[0]", "inbounds[1]", "UDP"],
        ),
        (
            "unix",
            json!({
                "inbounds": [
                    {"tag": "a", "listen": "/tmp/xun-cli-duplicate.sock", "protocol": "socks", "settings": {}},
                    {"tag": "b", "listen": "/tmp/xun-cli-duplicate.sock", "protocol": "socks", "settings": {}}
                ],
                "outbounds": [{"protocol": "freedom"}]
            }),
            ["inbounds[0]", "inbounds[1]", "unix"],
        ),
        (
            "api",
            json!({
                "api": {"listen": "127.0.0.1:12103"},
                "inbounds": [
                    {"tag": "a", "listen": "127.0.0.1", "port": 12103, "protocol": "socks", "settings": {}}
                ],
                "outbounds": [{"protocol": "freedom"}]
            }),
            ["api.listen", "inbounds[0]", "TCP"],
        ),
    ];
    for (name, config, needles) in invalid {
        let path = dir.write_json(name, &config);
        let (output, report) = validate_json(&path, &[]);
        assert!(!output.status.success(), "{report}");
        assert_eq!(report["valid"], false);
        let issues = report["issues"].as_array().unwrap();
        let expected = if cfg!(not(unix)) && name == "unix" {
            3
        } else {
            1
        };
        assert_eq!(issues.len(), expected, "{issues:?}");
        for (issue, tag) in issues[1..].iter().zip(["a", "b"]) {
            assert_eq!(issue["path"], format!("inbounds[{tag}]"));
            assert!(
                issue["message"]
                    .as_str()
                    .unwrap()
                    .contains("require a unix platform")
            );
        }
        assert_eq!(issues[0]["path"], "config");
        let message = issues[0]["message"].as_str().unwrap();
        for needle in needles {
            assert!(message.contains(needle), "{name}: {message}");
        }
    }

    let valid = [
        json!({
            "inbounds": [
                {"tag": "a", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}},
                {"tag": "b", "listen": "127.0.0.1", "port": 0, "protocol": "http", "settings": {}}
            ],
            "outbounds": [{"protocol": "freedom"}]
        }),
        json!({
            "inbounds": [
                {"tag": "a", "listen": "127.0.0.1", "port": 12104, "protocol": "socks", "settings": {}},
                dokodemo("b", "udp", 12104)
            ],
            "outbounds": [{"protocol": "freedom"}]
        }),
        json!({
            "inbounds": [
                {"tag": "a", "listen": "127.0.0.1", "port": 12105, "protocol": "socks", "settings": {}},
                {"tag": "b", "listen": "127.0.0.2", "port": 12105, "protocol": "http", "settings": {}}
            ],
            "outbounds": [{"protocol": "freedom"}]
        }),
        json!({
            "api": {"listen": "127.0.0.1:12106"},
            "inbounds": [dokodemo("a", "udp", 12106)],
            "outbounds": [{"protocol": "freedom"}]
        }),
    ];
    for (index, config) in valid.iter().enumerate() {
        let path = dir.write_json(&format!("valid-{index}"), config);
        let (output, report) = validate_json(&path, &[]);
        assert!(output.status.success(), "{report}");
        assert_eq!(report["valid"], true);
    }
}

#[test]
fn validate_rejects_unusable_inbound_flows_and_duplicate_uuids() {
    let dir = TempDir::new("inbound-flows");
    let hyphens = "12345678-1234-1234-1234-123456789abc";
    let compact = "12345678123412341234123456789abc";
    let second = "22345678-1234-1234-1234-123456789abc";
    let config_with_clients = |protocol: &str, flow: Value, stream: Value| {
        let mut client = json!({"id": hyphens});
        if !flow.is_null() {
            client["flow"] = flow;
        }
        json!({
            "inbounds": [{
                "tag": "v",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": protocol,
                "settings": {"clients": [client], "decryption": "none"},
                "streamSettings": stream
            }],
            "outbounds": [{"protocol": "freedom"}]
        })
    };
    let plain = json!({"network": "tcp", "security": "none"});
    for (name, flow) in [
        ("plain-vision", json!("xtls-rprx-vision")),
        ("plain-udp443", json!("xtls-rprx-vision-udp443")),
        ("plain-unknown", json!("bad-flow")),
        ("plain-nonstring", json!(42)),
    ] {
        let config = config_with_clients("vless", flow, plain.clone());
        let path = dir.write_json(name, &config);
        let (output, report) = validate_json(&path, &[]);
        assert!(!output.status.success(), "{report}");
        assert_eq!(report["valid"], false);
        let message = report["issues"][0]["message"].as_str().unwrap();
        assert!(message.contains("clients[1]"), "{name}: {message}");
        assert!(!report.to_string().contains(hyphens), "{name}: {report}");
    }

    let xhttp_vision = config_with_clients(
        "vless",
        json!("xtls-rprx-vision"),
        json!({
            "network": "xhttp",
            "security": "reality",
            "xhttpSettings": {},
            "realitySettings": {
                "dest": "www.microsoft.com:443",
                "serverNames": ["www.microsoft.com"],
                "privateKey": "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE",
                "shortIds": [""]
            }
        }),
    );
    let path = dir.write_json("xhttp-vision", &xhttp_vision);
    let (output, report) = validate_json(&path, &[]);
    assert!(!output.status.success(), "{report}");
    assert_eq!(report["valid"], false);

    let duplicate = json!({
        "inbounds": [{
            "tag": "v",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": hyphens}, {"id": compact}],
                "decryption": "none"
            }
        }],
        "outbounds": [{"protocol": "freedom"}]
    });
    let path = dir.write_json("duplicate-uuid", &duplicate);
    let (output, report) = validate_json(&path, &[]);
    assert!(!output.status.success(), "{report}");
    let message = report["issues"][0]["message"].as_str().unwrap();
    assert!(message.contains("clients[1]"), "{message}");
    assert!(message.contains("clients[2]"), "{message}");
    assert!(message.contains("same UUID"), "{message}");
    let rendered = report.to_string();
    assert!(!rendered.contains(hyphens), "{rendered}");
    assert!(!rendered.contains(compact), "{rendered}");

    let mut valid_configs = vec![
        json!({
            "inbounds": [{
                "tag": "v",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {"clients": [{"id": hyphens}], "decryption": "none"},
                "streamSettings": plain.clone()
            }],
            "outbounds": [{"protocol": "freedom"}]
        }),
        json!({
            "inbounds": [{
                "tag": "v",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": hyphens, "flow": ""}, {"id": second, "flow": "none"}],
                    "decryption": "none"
                },
                "streamSettings": plain.clone()
            }],
            "outbounds": [{"protocol": "freedom"}]
        }),
        json!({
            "inbounds": [{
                "tag": "v",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": hyphens, "flow": null}],
                    "decryption": "none"
                },
                "streamSettings": plain
            }],
            "outbounds": [{"protocol": "freedom"}]
        }),
    ];
    let reality_vision = config_with_clients(
        "vless",
        json!("xtls-rprx-vision"),
        json!({
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "dest": "www.microsoft.com:443",
                "serverNames": ["www.microsoft.com"],
                "privateKey": "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE",
                "shortIds": [""]
            }
        }),
    );
    valid_configs.push(reality_vision);
    for (index, config) in valid_configs.iter().enumerate() {
        let path = dir.write_json(&format!("valid-{index}"), config);
        let (output, report) = validate_json(&path, &[]);
        assert!(output.status.success(), "{report}");
        assert_eq!(report["valid"], true);
    }
}

#[test]
fn validate_rejects_inverted_reality_client_version_range() {
    let dir = TempDir::new("reality-version");
    let config = |min: Option<&str>, max: Option<&str>| {
        let mut reality = json!({
            "dest": "www.microsoft.com:443",
            "serverNames": ["www.microsoft.com"],
            "privateKey": "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE",
            "shortIds": [""]
        });
        if let Some(min) = min {
            reality["minClientVer"] = json!(min);
        }
        if let Some(max) = max {
            reality["maxClientVer"] = json!(max);
        }
        json!({
            "inbounds": [{
                "tag": "v",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": "12345678-1234-1234-1234-123456789abc"}],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": reality
                }
            }],
            "outbounds": [{"protocol": "freedom"}]
        })
    };
    for (name, min, max) in [
        ("lexicographic", Some("1.10"), Some("1.9")),
        ("inverted", Some("1.8.25"), Some("1.8.24")),
    ] {
        let path = dir.write_json(name, &config(min, max));
        let (output, report) = validate_json(&path, &[]);
        assert!(!output.status.success(), "{report}");
        assert_eq!(report["valid"], false);
        let message = report["issues"][0]["message"].as_str().unwrap();
        assert!(message.contains("minClientVer"), "{message}");
        assert!(message.contains("maxClientVer"), "{message}");
    }
    for (name, min, max) in [
        ("equal-parsed", Some("1.8"), Some("1.8.0")),
        ("equal", Some("1.8.24"), Some("1.8.24")),
        ("empty", Some(""), Some("")),
        ("max-only", None, Some("1.8")),
        ("min-only", Some("1.8"), None),
        ("absent", None, None),
    ] {
        let path = dir.write_json(name, &config(min, max));
        let (output, report) = validate_json(&path, &[]);
        assert!(output.status.success(), "{report}");
        assert_eq!(report["valid"], true);
    }
    let invalid = dir.write_json("invalid-format", &config(Some("256.0.0"), None));
    let (output, report) = validate_json(&invalid, &[]);
    assert!(!output.status.success(), "{report}");
    let message = report["issues"][0]["message"].as_str().unwrap();
    assert!(message.contains("minClientVer"), "{message}");
}
