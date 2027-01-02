//! Configuration diagnostics: validation, normalized inspection, semantic
//! diffing and sanitized reports.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use anyhow::Result;
use serde_json::{Map, Value, json};
use xray_proxy::config::{Config, OutboundProtocol};

use crate::machine::{self, CONFIG_INVALID, CONFIG_PARSE, CONFIG_READ, Failure};

mod diff;
mod normalize;
mod redact;

use diff::{change_impact, diff_values, impact_note, overall_impact};
use normalize::normalize_config;
pub(crate) use redact::redact_structural;
use redact::{Redactor, sanitize_value};

/// Validate a configuration, optionally emitting machine-readable JSON,
/// rejecting warnings in strict mode and classifying compatibility notes.
///
/// The JSON form keeps the `validate --json` contract: `{"valid":true,
/// "inbounds":N,"outbounds":M}` or `{"valid":false,"issues":[{path,message,
/// hint}...]}`. Warnings are reported under an additional `warnings` array;
/// strict mode promotes them into `issues` and makes the verdict false.
pub fn validate(path: &Path, json_output: bool, strict: bool, compat: bool) -> Result<ExitCode> {
    let text = match read_config_text(path) {
        Ok(text) => text,
        Err(error) => {
            if machine::enabled(json_output) {
                let verdict = json!({
                    "valid": false,
                    "issues": [read_failure_issue(&error)],
                });
                println!(
                    "{}",
                    machine::report("validate", verdict, Some(CONFIG_READ))
                );
                return Ok(ExitCode::FAILURE);
            }
            return Err(error);
        }
    };
    let analysis = analyze_text(&text, compat);
    let (valid, report) = build_report(&analysis, strict, compat);
    if machine::enabled(json_output) {
        let code = analysis.error_code(valid);
        println!("{}", machine::report("validate", report, code));
    } else {
        print_validation(path, &report, valid);
    }
    Ok(if valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Show a configuration with schema defaults materialized and the source of
/// every field (`config`, `default` or `normalized`). The report is a static
/// parse preview and carries the real compile-time verdict and findings.
pub fn show(path: &Path, json_output: bool) -> Result<ExitCode> {
    match show_report_inner(path) {
        Ok(report) => {
            if machine::enabled(json_output) {
                let report = machine::report("config show", report, None);
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let valid = report
                    .get("valid")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                println!("Static configuration preview (compile-time validation only)");
                println!("Validation: {}", if valid { "valid" } else { "invalid" });
                print_findings("Issues", report.get("issues"));
                print_findings("Warnings", report.get("warnings"));
                print_findings("Info", report.get("info"));
                println!("Normalized configuration");
                if let Some(config) = report.get("config") {
                    println!("{}", serde_json::to_string_pretty(config)?);
                }
                println!("Field sources");
                if let Some(sources) = report.get("sources").and_then(Value::as_object) {
                    for (field, source) in sources {
                        let source = source.as_str().unwrap_or("unknown");
                        println!("  {field}: {source}");
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            if machine::enabled(json_output) {
                error.print("config show");
                Ok(ExitCode::FAILURE)
            } else {
                Err(error.error)
            }
        }
    }
}

/// Compare two configurations semantically after default normalization.
/// Object key order is ignored; array element order is significant. A
/// semantic error or read/parse failure exits with code 2; valid differences
/// exit with code 1.
pub fn diff(old: &Path, new: &Path, json_output: bool, impact: bool) -> Result<ExitCode> {
    match diff_report_inner(old, new, impact) {
        Ok(report) => {
            let equal = report
                .get("equal")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let overall_impact = report
                .get("impact")
                .and_then(Value::as_str)
                .map(str::to_string);
            if machine::enabled(json_output) {
                let report = machine::report("config diff", report, None);
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if equal {
                println!("Configurations are semantically identical");
                if let Some(impact) = &overall_impact {
                    println!("Impact: {impact}");
                }
            } else if let Some(changes) = report.get("changes").and_then(Value::as_array) {
                for change in changes {
                    let kind = change
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("changed");
                    let path = change.get("path").and_then(Value::as_str).unwrap_or("");
                    let old_value = change.get("old").map(Value::to_string);
                    let new_value = change.get("new").map(Value::to_string);
                    let line = match (kind, old_value, new_value) {
                        ("added", _, Some(new_value)) => format!("+ {path}: {new_value}"),
                        ("removed", Some(old_value), _) => format!("- {path}: {old_value}"),
                        (_, Some(old_value), Some(new_value)) => {
                            format!("~ {path}: {old_value} -> {new_value}")
                        }
                        _ => format!("~ {path}"),
                    };
                    match change.get("impact").and_then(Value::as_str) {
                        Some(impact) => println!("{line} [impact: {impact}]"),
                        None => println!("{line}"),
                    }
                }
                if let Some(impact) = &overall_impact {
                    println!("Impact: {impact}");
                }
            }
            Ok(if equal {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Err(error) => {
            let error_impact = impact.then_some(if error.code == CONFIG_READ {
                "unknown"
            } else {
                "invalid"
            });
            if machine::enabled(json_output) {
                let mut payload = error.payload();
                if let Some(error_impact) = error_impact {
                    payload["impact"] = json!(error_impact);
                    payload["reloadable"] = json!(false);
                }
                println!(
                    "{}",
                    machine::report("config diff", payload, Some(error.code))
                );
            } else {
                eprintln!("Error: {}", error.message());
                if let Some(error_impact) = error_impact {
                    eprintln!("Impact: {error_impact}");
                }
            }
            Ok(ExitCode::from(2))
        }
    }
}

/// Produce a sanitized validation report for `doctor`: the failure code
/// and the same machine-readable shape as `validate --json`, including
/// warnings and with every sensitive value redacted.
pub fn diagnose(path: &Path) -> (Option<&'static str>, Value) {
    let text = match read_config_text(path) {
        Ok(text) => text,
        Err(error) => {
            let report = json!({
                "valid": false,
                "issues": [read_failure_issue(&error)],
            });
            return (Some(CONFIG_READ), report);
        }
    };
    let analysis = analyze_text(&text, false);
    let (valid, report) = build_report(&analysis, false, false);
    (analysis.error_code(valid), report)
}

fn read_failure_issue(error: &anyhow::Error) -> Value {
    let hint = if error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    {
        crate::config::missing_hint()
    } else {
        "Check the path, ownership, and read permissions"
    };
    json!({
        "code": CONFIG_READ,
        "path": "config",
        "message": format!("{error:#}"),
        "hint": hint,
    })
}

fn read_config_text(path: &Path) -> Result<String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(crate::config::not_found_error(path))
        }
        Err(error) => {
            let message = format!("Failed to read config file: {}: {error}", path.display());
            Err(anyhow::anyhow!(Redactor::default().scrub_error(&message)))
        }
    }
}

fn parse_config_text(text: &str, path: &Path) -> Result<(Config, Value)> {
    match serde_json::from_str::<Config>(text) {
        Ok(config) => {
            let raw: Value = serde_json::from_str(text).map_err(|error| {
                let message = format!(
                    "Failed to parse configuration JSON: {}: {error}",
                    path.display()
                );
                anyhow::anyhow!(Redactor::default().scrub_error(&message))
            })?;
            Ok((config, raw))
        }
        Err(error) => {
            let redactor = match serde_json::from_str::<Value>(text) {
                Ok(raw) => Redactor::from_value(&raw),
                Err(_) => Redactor::default(),
            };
            let message = format!(
                "Failed to parse configuration JSON: {}: {error}",
                path.display()
            );
            Err(anyhow::anyhow!(redactor.scrub_error(&message)))
        }
    }
}

fn show_report_inner(path: &Path) -> Result<Value, Failure> {
    let text = read_config_text(path).map_err(|e| Failure::new(CONFIG_READ, e))?;
    let (config, raw) =
        parse_config_text(&text, path).map_err(|e| Failure::new(CONFIG_PARSE, e))?;
    let redactor = Redactor::from_value(&raw);
    let analysis = analyze_loaded(&config, Some(&raw), false);
    let (valid, validation) = build_report(&analysis, false, false);
    let (normalized, sources) = normalize_config(&config, &raw).map_err(normalize_failure)?;
    let normalized = sanitize_value(&normalized, "");
    let scrubbed_sources = sources
        .into_iter()
        .map(|(path, source)| (redactor.scrub_path(&path), source))
        .collect::<BTreeMap<_, _>>();
    let mut source_map = Map::new();
    for (path, source) in scrubbed_sources {
        source_map.insert(path, Value::String(source));
    }
    let mut report = Map::new();
    report.insert("mode".to_string(), Value::String("static".to_string()));
    report.insert("static".to_string(), Value::Bool(true));
    report.insert("valid".to_string(), Value::Bool(valid));
    report.insert("config".to_string(), normalized);
    report.insert("sources".to_string(), Value::Object(source_map));
    for key in ["issues", "warnings", "info"] {
        if let Some(value) = validation.get(key) {
            report.insert(key.to_string(), value.clone());
        }
    }
    Ok(Value::Object(report))
}

pub fn config_failure(config: &Config, error: &str) -> Failure {
    let message = match serde_json::to_value(config) {
        Ok(raw) => Redactor::from_value(&raw).scrub_error(error),
        Err(_) => "Invalid configuration".to_owned(),
    };
    Failure::new(CONFIG_INVALID, anyhow::anyhow!(message))
}

fn normalize_failure(error: anyhow::Error) -> Failure {
    Failure::new(
        CONFIG_INVALID,
        anyhow::anyhow!(Redactor::default().scrub_error(&error.to_string())),
    )
}

fn diff_report_inner(old: &Path, new: &Path, impact: bool) -> Result<Value, Failure> {
    let old_text = read_config_text(old).map_err(|e| Failure::new(CONFIG_READ, e))?;
    let new_text = read_config_text(new).map_err(|e| Failure::new(CONFIG_READ, e))?;
    let (old_config, old_raw) =
        parse_config_text(&old_text, old).map_err(|e| Failure::new(CONFIG_PARSE, e))?;
    let (new_config, new_raw) =
        parse_config_text(&new_text, new).map_err(|e| Failure::new(CONFIG_PARSE, e))?;
    let old_analysis = analyze_loaded(&old_config, Some(&old_raw), false);
    let new_analysis = analyze_loaded(&new_config, Some(&new_raw), false);
    let old_invalid = diff_invalid_detail(&old_analysis);
    let new_invalid = diff_invalid_detail(&new_analysis);
    if old_invalid.is_some() || new_invalid.is_some() {
        let mut parts = Vec::new();
        if let Some(detail) = old_invalid {
            parts.push(format!("old {}: {detail}", old.display()));
        }
        if let Some(detail) = new_invalid {
            parts.push(format!("new {}: {detail}", new.display()));
        }
        return Err(Failure::new(
            CONFIG_INVALID,
            anyhow::anyhow!(
                "cannot diff semantically invalid configuration: {}",
                parts.join("; ")
            ),
        ));
    }
    let (old_norm, _) = normalize_config(&old_config, &old_raw).map_err(normalize_failure)?;
    let (new_norm, _) = normalize_config(&new_config, &new_raw).map_err(normalize_failure)?;
    let mut redactor = Redactor::from_value(&old_raw);
    redactor.extend_value(&new_raw);
    let mut changes = Vec::new();
    diff_values(&old_norm, &new_norm, "", &mut changes);
    let mut item_impacts = Vec::new();
    let rendered = changes
        .into_iter()
        .map(|change| {
            let item_impact = impact.then(|| change_impact(&change.path));
            if let Some(item_impact) = item_impact {
                item_impacts.push(item_impact);
            }
            let path = redactor.scrub_path(&change.path);
            let mut object = Map::new();
            object.insert("path".to_string(), Value::String(path));
            object.insert("kind".to_string(), Value::String(change.kind.to_string()));
            if let Some(item_impact) = item_impact {
                object.insert("impact".to_string(), Value::String(item_impact.to_string()));
            }
            if let Some(value) = change.old {
                object.insert("old".to_string(), sanitize_value(&value, &change.path));
            }
            if let Some(value) = change.new {
                object.insert("new".to_string(), sanitize_value(&value, &change.path));
            }
            Value::Object(object)
        })
        .collect::<Vec<_>>();
    let equal = rendered.is_empty();
    let mut report = Map::new();
    report.insert("equal".to_string(), Value::Bool(equal));
    report.insert("changes".to_string(), Value::Array(rendered));
    if impact {
        let requires_restart = crate::reload::requires_restart(&old_raw, &new_raw);
        let overall = overall_impact(equal, requires_restart, &item_impacts);
        report.insert("impact".to_string(), Value::String(overall.to_string()));
        report.insert(
            "reloadable".to_string(),
            Value::Bool(overall == "reloadable"),
        );
        report.insert(
            "reload".to_string(),
            crate::capabilities::reload_capability(),
        );
        report.insert(
            "note".to_string(),
            Value::String(impact_note(overall).to_string()),
        );
    }
    Ok(Value::Object(report))
}

fn diff_invalid_detail(analysis: &Analysis) -> Option<String> {
    let issues = analysis
        .findings
        .iter()
        .filter(|diag| diag.severity == Severity::Error)
        .map(|diag| format!("{}: {}", diag.path, diag.message))
        .collect::<Vec<_>>();
    if issues.is_empty() {
        None
    } else {
        Some(issues.join("; "))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Severity {
    Error,
    Warning,
    Info,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }
}

#[derive(Clone, Debug)]
struct Diag {
    code: &'static str,
    path: String,
    message: String,
    hint: Option<String>,
    severity: Severity,
    category: Option<&'static str>,
    compatibility: Option<&'static str>,
    line: Option<usize>,
    column: Option<usize>,
}

impl Diag {
    fn new(
        path: String,
        message: String,
        hint: Option<String>,
        severity: Severity,
        category: Option<&'static str>,
        compatibility: Option<&'static str>,
    ) -> Self {
        let code = diagnostic_code(&message, category);
        let hint = Some(hint.unwrap_or_else(|| default_hint(code)));
        Self {
            code,
            path,
            message,
            hint,
            severity,
            category,
            compatibility,
            line: None,
            column: None,
        }
    }

    fn with_location(mut self, line: usize, column: usize) -> Self {
        self.line = Some(line);
        self.column = Some(column);
        self
    }

    fn to_json(&self, include_compat: bool) -> Value {
        let mut object = Map::new();
        object.insert("code".to_string(), Value::String(self.code.to_string()));
        object.insert("path".to_string(), Value::String(self.path.clone()));
        object.insert("message".to_string(), Value::String(self.message.clone()));
        object.insert(
            "hint".to_string(),
            match &self.hint {
                Some(hint) => Value::String(hint.clone()),
                None => Value::Null,
            },
        );
        if let Some(line) = self.line {
            object.insert("line".to_string(), Value::Number(line.into()));
        }
        if let Some(column) = self.column {
            object.insert("column".to_string(), Value::Number(column.into()));
        }
        object.insert(
            "severity".to_string(),
            Value::String(self.severity.as_str().to_string()),
        );
        if let Some(category) = self.category {
            object.insert("category".to_string(), Value::String(category.to_string()));
        }
        if include_compat && let Some(compatibility) = self.compatibility {
            object.insert(
                "compatibility".to_string(),
                Value::String(compatibility.to_string()),
            );
        }
        Value::Object(object)
    }

    fn sanitized(&self, redactor: &Redactor) -> Self {
        Self {
            code: self.code,
            path: redactor.scrub_path(&self.path),
            message: redactor.scrub_error(&self.message),
            hint: self.hint.clone(),
            severity: self.severity,
            category: self.category,
            compatibility: self.compatibility,
            line: self.line,
            column: self.column,
        }
    }
}

fn diagnostic_code(message: &str, category: Option<&'static str>) -> &'static str {
    if let Some(category) = category {
        match category {
            "unimplemented" => return "unimplemented_field",
            "schema" => {
                if message.starts_with("Failed to parse configuration JSON") {
                    return CONFIG_PARSE;
                }
                if message.starts_with("unknown key") {
                    return "unknown_key";
                }
                return "schema_error";
            }
            "compatibility" => {
                let lower = message.to_ascii_lowercase();
                if lower.contains("xun extension") {
                    return "xun_extension";
                }
                if lower.contains("alias") {
                    return "alias_normalized";
                }
                if lower.contains("normalized") {
                    return "value_normalized";
                }
                return "compatibility_note";
            }
            _ => {}
        }
    }
    let lower = message.to_ascii_lowercase();
    if lower.contains("unsupported inbound protocol") {
        "unsupported_inbound_protocol"
    } else if lower.contains("unsupported outbound protocol") {
        "unsupported_outbound_protocol"
    } else if lower.contains("unknown field") {
        "unknown_field"
    } else if lower.contains("duplicate field") {
        "duplicate_field"
    } else if lower.contains("not implemented") {
        "not_implemented"
    } else if lower.contains("unsupported security") {
        "unsupported_security"
    } else if lower.contains("allowinsecure") {
        "removed_allow_insecure"
    } else if lower.contains("pinnedpeercertsha256") {
        "unsupported_pinned_peer_cert"
    } else if lower.contains("nonipquery") || lower.contains("blocktypes") {
        "removed_dns_policy"
    } else if lower.contains("fallbacks[") && lower.contains(".from") {
        "unsupported_fallback_range"
    } else if lower.contains("legacy") || lower.contains("removed") {
        "removed_feature"
    } else if lower.contains("unsupported")
        || lower.contains("not supported")
        || lower.contains("only implemented")
    {
        "unsupported_config"
    } else if lower.contains("invalid") || lower.contains("requires") || lower.contains("missing") {
        "invalid_config"
    } else {
        CONFIG_INVALID
    }
}

fn default_hint(code: &str) -> String {
    match code {
        CONFIG_PARSE => "Fix the JSON syntax and run `xun validate` again",
        "unknown_key" | "unknown_field" => {
            "Remove the unknown key or correct its spelling; see `xun config schema`"
        }
        "unimplemented_field" => "Remove this xray-core field; XUN does not implement it",
        "duplicate_field" => "Remove the duplicate JSON key so only one value remains",
        "xun_extension" | "alias_normalized" | "value_normalized" | "compatibility_note" => {
            "No action required; this is a compatibility note"
        }
        _ => "Correct the value at this path and run `xun validate` again",
    }
    .to_string()
}

struct Analysis {
    findings: Vec<Diag>,
    compat_findings: Vec<Diag>,
    inbounds: usize,
    outbounds: usize,
    parse_failed: bool,
}

impl Analysis {
    fn error_code(&self, valid: bool) -> Option<&'static str> {
        if valid {
            None
        } else if self.parse_failed {
            Some(CONFIG_PARSE)
        } else if self
            .findings
            .iter()
            .any(|diag| diag.severity == Severity::Error)
        {
            Some(CONFIG_INVALID)
        } else {
            Some(machine::CONFIG_STRICT)
        }
    }
}

fn analyze_text(text: &str, compat: bool) -> Analysis {
    let raw = serde_json::from_str::<Value>(text).ok();
    match serde_json::from_str::<Config>(text) {
        Ok(config) => analyze_loaded(&config, raw.as_ref(), compat),
        Err(error) => analyze_parse_failure(error, raw.as_ref(), compat),
    }
}

fn scan_parts(raw: Option<&Value>, compat: bool) -> (Vec<Diag>, Vec<Diag>) {
    let Some(raw) = raw else {
        return (Vec::new(), Vec::new());
    };
    let mut scan = RawScan::scan(raw, compat);
    let compat_findings = std::mem::take(&mut scan.compat_findings);
    (scan.warnings, compat_findings)
}

fn analyze_loaded(config: &Config, raw: Option<&Value>, compat: bool) -> Analysis {
    let redactor = match raw {
        Some(raw) => Redactor::from_value(raw),
        None => Redactor::default(),
    };
    let (warnings, compat_findings) = scan_parts(raw, compat);
    let mut findings = Vec::new();
    for issue in config.validate_detailed() {
        let hint = issue.hint.or_else(|| hint_for_message(&issue.message));
        let compatibility = classify_message(&issue.message);
        findings.push(Diag::new(
            issue.path,
            issue.message,
            hint,
            Severity::Error,
            None,
            compatibility,
        ));
    }
    findings.extend(warnings);
    let findings = findings
        .into_iter()
        .map(|diag| diag.sanitized(&redactor))
        .collect::<Vec<_>>();
    let compat_findings = compat_findings
        .into_iter()
        .map(|diag| diag.sanitized(&redactor))
        .collect::<Vec<_>>();
    Analysis {
        findings,
        compat_findings,
        inbounds: config.inbounds.len(),
        outbounds: config.outbounds.len(),
        parse_failed: false,
    }
}

fn analyze_parse_failure(error: serde_json::Error, raw: Option<&Value>, compat: bool) -> Analysis {
    let redactor = match raw {
        Some(raw) => Redactor::from_value(raw),
        None => Redactor::default(),
    };
    let (warnings, compat_findings) = scan_parts(raw, compat);
    let line = error.line();
    let column = error.column();
    let message = format!("Failed to parse configuration JSON: {error}");
    let hint = hint_for_message(&message);
    let mut findings = vec![
        Diag::new(
            "config".to_string(),
            message,
            hint,
            Severity::Error,
            Some("schema"),
            None,
        )
        .with_location(line, column),
    ];
    findings.extend(warnings);
    let findings = findings
        .into_iter()
        .map(|diag| diag.sanitized(&redactor))
        .collect::<Vec<_>>();
    let compat_findings = compat_findings
        .into_iter()
        .map(|diag| diag.sanitized(&redactor))
        .collect::<Vec<_>>();
    Analysis {
        findings,
        compat_findings,
        inbounds: 0,
        outbounds: 0,
        parse_failed: true,
    }
}

fn hint_for_message(message: &str) -> Option<String> {
    let lower = message.to_ascii_lowercase();
    if lower.contains("log level") {
        return Some(format!("supported: {}", crate::LOG_LEVELS.join(", ")));
    }
    if lower.contains("allowinsecure") {
        return Some(
            "remove tlsSettings.allowInsecure (removed upstream); configure trusted certificates instead"
                .to_string(),
        );
    }
    if lower.contains("pinnedpeercertsha256") {
        return Some(
            "tlsSettings.pinnedPeerCertSha256 is not implemented; remove the key".to_string(),
        );
    }
    if lower.contains("nonipquery") || lower.contains("blocktypes") {
        return Some("replace nonIPQuery/blockTypes with dns outbound settings.rules".to_string());
    }
    if lower.contains("fallbacks[") && lower.contains(".from") {
        return Some(
            "remove fallbacks[].from; XUN does not support fallback port ranges".to_string(),
        );
    }
    if lower.contains("xtls") {
        return Some("use security \"tls\" (legacy \"xtls\" was removed)".to_string());
    }
    if lower.contains("unknown field")
        && let Some(hint) = unknown_field_hint(message)
    {
        return Some(hint);
    }
    if lower.contains("unsupported outbound protocol") {
        return Some(format!(
            "Use a supported outbound protocol: {}",
            OutboundProtocol::ALL
                .map(|protocol| protocol.as_str())
                .join(", ")
        ));
    }
    if let Some(supported) = supported_clause(message) {
        return Some(supported);
    }
    if lower.contains("unsupported security") {
        return Some("supported: none, tls, reality".to_string());
    }
    None
}

fn unknown_field_hint(message: &str) -> Option<String> {
    let lower = message.to_ascii_lowercase();
    let field_start = lower.find("unknown field ")? + "unknown field ".len();
    let rest = &message[field_start..];
    let field = rest
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .find(|part| !part.is_empty())?;
    let lower_rest = rest.to_ascii_lowercase();
    let expected_start = lower_rest.find("expected one of ")? + "expected one of ".len();
    let expected = &rest[expected_start..];
    let expected_lower = expected.to_ascii_lowercase();
    let expected = match expected_lower.find(" at line ") {
        Some(end) => &expected[..end],
        None => expected,
    };
    let candidates = expected
        .split(',')
        .map(|item| item.trim().trim_matches('`').trim_matches('\''))
        .filter(|item| !item.is_empty())
        .collect::<Vec<_>>();
    nearest_key(field, &candidates).map(|candidate| format!("did you mean \"{candidate}\"?"))
}

fn supported_clause(message: &str) -> Option<String> {
    let lower = message.to_ascii_lowercase();
    let marker = "(supported: ";
    let start = lower.rfind(marker)? + marker.len();
    let rest = &message[start..];
    let end = rest.find(')')?;
    let values = &rest[..end];
    if values.is_empty()
        || !values.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || matches!(ch, ' ' | ',' | '+' | '-' | '_' | '/' | '.')
        })
    {
        return None;
    }
    Some(format!("supported: {values}"))
}

fn classify_message(message: &str) -> Option<&'static str> {
    let lower = message.to_ascii_lowercase();
    if lower.contains("not implemented")
        || lower.contains("unsupported inbound protocol")
        || lower.contains("unsupported outbound protocol")
    {
        Some("unimplemented")
    } else if lower.contains("legacy")
        || lower.contains("removed")
        || lower.contains("unsupported")
        || lower.contains("not supported")
        || lower.contains("only implemented")
    {
        Some("divergent")
    } else {
        None
    }
}

fn build_report(analysis: &Analysis, strict: bool, compat: bool) -> (bool, Value) {
    let mut errors = analysis
        .findings
        .iter()
        .filter(|diag| diag.severity == Severity::Error)
        .cloned()
        .collect::<Vec<_>>();
    let warnings = analysis
        .findings
        .iter()
        .filter(|diag| diag.severity == Severity::Warning)
        .cloned()
        .collect::<Vec<_>>();
    let infos = analysis
        .findings
        .iter()
        .filter(|diag| diag.severity == Severity::Info)
        .cloned()
        .collect::<Vec<_>>();
    if strict {
        for warning in &warnings {
            let mut promoted = warning.clone();
            promoted.severity = Severity::Error;
            errors.push(promoted);
        }
    }
    let valid = errors.is_empty();
    let mut report = Map::new();
    report.insert("valid".to_string(), Value::Bool(valid));
    if valid {
        report.insert(
            "inbounds".to_string(),
            Value::Number(analysis.inbounds.into()),
        );
        report.insert(
            "outbounds".to_string(),
            Value::Number(analysis.outbounds.into()),
        );
    }
    if !errors.is_empty() {
        let issues = errors
            .iter()
            .map(|diag| diag.to_json(compat))
            .collect::<Vec<_>>();
        report.insert("issues".to_string(), Value::Array(issues));
    }
    if !warnings.is_empty() {
        let warning_values = warnings
            .iter()
            .map(|diag| diag.to_json(compat))
            .collect::<Vec<_>>();
        report.insert("warnings".to_string(), Value::Array(warning_values));
    }
    if !infos.is_empty() {
        let info_values = infos
            .iter()
            .map(|diag| diag.to_json(compat))
            .collect::<Vec<_>>();
        report.insert("info".to_string(), Value::Array(info_values));
    }
    if compat {
        report.insert("compatibility".to_string(), compatibility_report(analysis));
    }
    (valid, Value::Object(report))
}

fn compatibility_report(analysis: &Analysis) -> Value {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for label in analysis
        .findings
        .iter()
        .filter_map(|diag| diag.compatibility)
        .chain(
            analysis
                .compat_findings
                .iter()
                .filter_map(|diag| diag.compatibility),
        )
    {
        *counts.entry(label.to_string()).or_insert(0) += 1;
    }
    let has_errors = analysis
        .findings
        .iter()
        .any(|diag| diag.severity == Severity::Error);
    let classification = if analysis.parse_failed || has_errors {
        "invalid"
    } else if counts.contains_key("unimplemented") {
        "unimplemented"
    } else if counts.contains_key("divergent") {
        "divergent"
    } else if counts.contains_key("xun-extension") {
        "xun-extension"
    } else {
        "compatible"
    };
    let findings = analysis
        .compat_findings
        .iter()
        .map(|diag| diag.to_json(true))
        .collect::<Vec<_>>();
    let category_map = counts
        .into_iter()
        .map(|(key, count)| (key, Value::Number(count.into())))
        .collect::<Map<String, Value>>();
    json!({
        "classification": classification,
        "categories": Value::Object(category_map),
        "findings": findings,
    })
}

fn print_validation(path: &Path, report: &Value, valid: bool) {
    println!("Validating configuration: {}", path.display());
    if valid {
        println!("Configuration is valid");
        if let Some(inbounds) = report.get("inbounds").and_then(Value::as_u64) {
            println!("  Inbounds:  {inbounds}");
        }
        if let Some(outbounds) = report.get("outbounds").and_then(Value::as_u64) {
            println!("  Outbounds: {outbounds}");
        }
    } else {
        println!("Configuration is invalid");
    }
    print_findings("Issues", report.get("issues"));
    print_findings("Warnings", report.get("warnings"));
    print_findings("Info", report.get("info"));
    if let Some(compatibility) = report.get("compatibility") {
        let classification = compatibility
            .get("classification")
            .and_then(Value::as_str)
            .unwrap_or("compatible");
        println!("Compatibility: {classification}");
        print_findings("Compatibility notes", compatibility.get("findings"));
    }
}

fn print_findings(title: &str, findings: Option<&Value>) {
    let Some(Value::Array(items)) = findings else {
        return;
    };
    if items.is_empty() {
        return;
    }
    println!("{title}:");
    for item in items {
        let path = item.get("path").and_then(Value::as_str).unwrap_or("config");
        let message = item
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let hint = item.get("hint").and_then(Value::as_str).unwrap_or_default();
        if hint.is_empty() {
            println!("  [{path}] {message}");
        } else {
            println!("  [{path}] {message} (hint: {hint})");
        }
    }
}

struct RawScan {
    warnings: Vec<Diag>,
    compat_findings: Vec<Diag>,
    compat: bool,
}

impl RawScan {
    fn scan(raw: &Value, compat: bool) -> Self {
        let mut scan = Self {
            warnings: Vec::new(),
            compat_findings: Vec::new(),
            compat,
        };
        scan.scan_root(raw);
        scan
    }

    fn unimplemented(&mut self, path: String, key: &str) {
        self.warnings.push(Diag::new(
            path,
            format!("key \"{key}\" is an xray-core field not implemented by XUN"),
            None,
            Severity::Warning,
            Some("unimplemented"),
            Some("unimplemented"),
        ));
    }

    fn note(&mut self, path: String, message: String, compatibility: &'static str) {
        if !self.compat {
            return;
        }
        self.compat_findings.push(Diag::new(
            path,
            message,
            None,
            Severity::Info,
            Some("compatibility"),
            Some(compatibility),
        ));
    }

    fn check_keys(
        &mut self,
        object: &Map<String, Value>,
        path: &str,
        allowed: &str,
        unsupported: &str,
    ) {
        for key in object.keys() {
            if contains_key(allowed, key) {
                continue;
            }
            let child_path = join_path(path, key);
            if contains_key(unsupported, key) {
                self.unimplemented(child_path, key);
                continue;
            }
            let mut candidates = allowed
                .split_whitespace()
                .chain(unsupported.split_whitespace())
                .collect::<Vec<_>>();
            candidates.sort_unstable();
            let hint = nearest_key(key, &candidates)
                .map(|replacement| format!("did you mean \"{replacement}\"?"));
            self.warnings.push(Diag::new(
                child_path,
                format!("unknown key \"{key}\""),
                hint,
                Severity::Warning,
                Some("schema"),
                Some("divergent"),
            ));
        }
    }

    fn objects(value: Option<&Value>) -> &[Value] {
        value
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    fn scan_root(&mut self, raw: &Value) {
        let Some(root) = raw.as_object() else {
            return;
        };
        self.check_keys(
            root,
            "",
            "log inbounds outbounds routing dns fakeDns api shutdownGracePeriod",
            "stats policy reverse observatory burstObservatory transport metrics fakedns",
        );
        if root.contains_key("shutdownGracePeriod") {
            self.note(
                "shutdownGracePeriod".to_string(),
                "shutdownGracePeriod is a XUN extension".to_string(),
                "xun-extension",
            );
        }
        if let Some(log) = root.get("log").and_then(Value::as_object) {
            self.check_keys(log, "log", "loglevel", "access error dnsLog maskAddress");
        }
        if let Some(api) = root.get("api").and_then(Value::as_object) {
            self.check_keys(api, "api", "listen token", "");
        }
        for (index, inbound) in Self::objects(root.get("inbounds")).iter().enumerate() {
            self.scan_inbound(inbound, &format!("inbounds[{index}]"));
        }
        for (index, outbound) in Self::objects(root.get("outbounds")).iter().enumerate() {
            self.scan_outbound(outbound, &format!("outbounds[{index}]"));
        }
        if let Some(routing) = root.get("routing").and_then(Value::as_object) {
            self.scan_routing(routing, "routing");
        }
        if let Some(dns) = root.get("dns").and_then(Value::as_object) {
            self.scan_dns(dns, "dns");
        }
        if let Some(fake_dns) = root.get("fakeDns") {
            if let Some(pools) = fake_dns.as_array() {
                for (index, pool) in pools.iter().enumerate() {
                    self.scan_fake_dns_pool(pool, &format!("fakeDns[{index}]"));
                }
            } else {
                self.scan_fake_dns_pool(fake_dns, "fakeDns");
            }
        }
    }

    fn scan_inbound(&mut self, value: &Value, path: &str) {
        let Some(inbound) = value.as_object() else {
            return;
        };
        self.check_keys(
            inbound,
            path,
            "listen port protocol settings streamSettings sniffing tag",
            "allocate proxySettings",
        );
        let protocol = inbound
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if let Some(settings) = inbound.get("settings").and_then(Value::as_object) {
            let settings_path = join_path(path, "settings");
            let (allowed, unsupported) = match protocol.as_str() {
                "vless" => ("clients decryption fallbacks maxConnections", "userLevel"),
                "socks" => (
                    "auth accounts users udp ip maxConnections",
                    "packetEncoding userLevel",
                ),
                "http" => (
                    "accounts users allowTransparent maxConnections",
                    "timeout userLevel",
                ),
                "dokodemo-door" => (
                    "allowedNetwork network rewriteAddress address rewritePort port portMap followRedirect tproxy",
                    "userLevel",
                ),
                _ => ("", ""),
            };
            if !allowed.is_empty() {
                self.check_keys(settings, &settings_path, allowed, unsupported);
            }
            if settings.contains_key("maxConnections") {
                self.note(
                    join_path(&settings_path, "maxConnections"),
                    "settings.maxConnections is a XUN extension".to_string(),
                    "xun-extension",
                );
            }
            if protocol == "socks" && settings.get("accounts").is_some_and(Value::is_object) {
                self.note(
                    join_path(&settings_path, "accounts"),
                    "object-map accounts are a XUN extension".to_string(),
                    "xun-extension",
                );
            }
            if protocol == "vless" {
                for (index, client) in Self::objects(settings.get("clients")).iter().enumerate() {
                    if let Some(client) = client.as_object() {
                        self.check_keys(
                            client,
                            &format!("{settings_path}.clients[{index}]"),
                            "id flow level email",
                            "",
                        );
                    }
                }
                for (index, fallback) in Self::objects(settings.get("fallbacks")).iter().enumerate()
                {
                    if let Some(fallback) = fallback.as_object() {
                        self.check_keys(
                            fallback,
                            &format!("{settings_path}.fallbacks[{index}]"),
                            "name alpn path dest xver type from",
                            "",
                        );
                    }
                }
            }
            if protocol == "dokodemo-door"
                && settings.contains_key("network")
                && !settings.contains_key("allowedNetwork")
            {
                self.note(
                    join_path(&settings_path, "network"),
                    "network is accepted as an alias of allowedNetwork".to_string(),
                    "compatible",
                );
            }
        }
        if let Some(stream) = inbound.get("streamSettings") {
            self.scan_stream(stream, &join_path(path, "streamSettings"));
        }
        if let Some(sniffing) = inbound.get("sniffing").and_then(Value::as_object) {
            self.check_keys(
                sniffing,
                &join_path(path, "sniffing"),
                "enabled destOverride routeOnly domainsExcluded",
                "metadataOnly ipsExcluded",
            );
        }
    }

    fn scan_outbound(&mut self, value: &Value, path: &str) {
        let Some(outbound) = value.as_object() else {
            return;
        };
        self.check_keys(
            outbound,
            path,
            "protocol settings streamSettings mux tag",
            "proxySettings sendThrough",
        );
        let protocol = outbound
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if let Some(settings) = outbound.get("settings").and_then(Value::as_object) {
            self.scan_outbound_settings(&protocol, settings, &join_path(path, "settings"));
        }
        if let Some(stream) = outbound.get("streamSettings") {
            self.scan_stream(stream, &join_path(path, "streamSettings"));
        }
        if let Some(mux) = outbound.get("mux").and_then(Value::as_object) {
            self.check_keys(mux, &join_path(path, "mux"), "enabled concurrency", "");
        }
    }

    fn scan_outbound_settings(
        &mut self,
        protocol: &str,
        settings: &Map<String, Value>,
        path: &str,
    ) {
        match protocol {
            "vless" => {
                self.check_keys(settings, path, "vnext", "");
                for (index, server) in Self::objects(settings.get("vnext")).iter().enumerate() {
                    let Some(server) = server.as_object() else {
                        continue;
                    };
                    let server_path = format!("{path}.vnext[{index}]");
                    self.check_keys(server, &server_path, "address port users", "");
                    for (user_index, user) in Self::objects(server.get("users")).iter().enumerate()
                    {
                        if let Some(user) = user.as_object() {
                            self.check_keys(
                                user,
                                &format!("{server_path}.users[{user_index}]"),
                                "id encryption flow level email",
                                "",
                            );
                        }
                    }
                }
            }
            "freedom" => {
                self.check_keys(
                    settings,
                    path,
                    "finalRules domainStrategy targetStrategy",
                    "redirect noises interval fragment proxyProtocol sockopt userLevel",
                );
                for (index, rule) in Self::objects(settings.get("finalRules")).iter().enumerate() {
                    if let Some(rule) = rule.as_object() {
                        self.check_keys(
                            rule,
                            &format!("{path}.finalRules[{index}]"),
                            "action network port ip blockDelay",
                            "",
                        );
                    }
                }
            }
            "dns" => {
                self.check_keys(
                    settings,
                    path,
                    "rewriteNetwork rewriteAddress rewritePort network address port userLevel rules nonIPQuery blockTypes",
                    "",
                );
                if settings
                    .get("userLevel")
                    .is_some_and(|value| !value.is_null())
                {
                    self.unimplemented(join_path(path, "userLevel"), "userLevel");
                }
                if settings.contains_key("nonIPQuery") || settings.contains_key("blockTypes") {
                    let key = if settings.contains_key("nonIPQuery") {
                        "nonIPQuery"
                    } else {
                        "blockTypes"
                    };
                    self.note(
                        join_path(path, key),
                        "legacy DNS outbound policy keys are rejected".to_string(),
                        "divergent",
                    );
                }
                for (index, rule) in Self::objects(settings.get("rules")).iter().enumerate() {
                    if let Some(rule) = rule.as_object() {
                        self.check_keys(
                            rule,
                            &format!("{path}.rules[{index}]"),
                            "action qType domain rCode",
                            "",
                        );
                    }
                }
            }
            "socks" | "http" => {
                if settings.contains_key("servers") {
                    for (index, server) in Self::objects(settings.get("servers")).iter().enumerate()
                    {
                        let Some(server) = server.as_object() else {
                            continue;
                        };
                        let server_path = format!("{path}.servers[{index}]");
                        self.check_keys(server, &server_path, "address port users", "");
                        for (user_index, user) in
                            Self::objects(server.get("users")).iter().enumerate()
                        {
                            if let Some(user) = user.as_object() {
                                self.check_keys(
                                    user,
                                    &format!("{server_path}.users[{user_index}]"),
                                    "user pass level email",
                                    "",
                                );
                            }
                        }
                    }
                } else {
                    self.check_keys(settings, path, "address port user pass level email", "");
                }
            }
            _ => {}
        }
    }

    fn scan_stream(&mut self, value: &Value, path: &str) {
        let Some(stream) = value.as_object() else {
            return;
        };
        self.check_keys(
            stream,
            path,
            "sockopt network security realitySettings tlsSettings tcpSettings wsSettings httpupgradeSettings xhttpSettings splithttpSettings address port",
            "grpcSettings kcpSettings quicSettings dsSettings fragment finalmask httpSettings xtlsSettings",
        );
        if stream.get("network").and_then(Value::as_str) == Some("raw") {
            self.note(
                join_path(path, "network"),
                "\"raw\" is normalized to \"tcp\"".to_string(),
                "compatible",
            );
        }
        if let Some(sockopt) = stream.get("sockopt").and_then(Value::as_object) {
            self.check_keys(
                sockopt,
                &join_path(path, "sockopt"),
                "v6only",
                "tproxy domainStrategy dialerProxy interface mark receiveOriginalDestAddress",
            );
        }
        if let Some(reality) = stream.get("realitySettings").and_then(Value::as_object) {
            let reality_path = join_path(path, "realitySettings");
            self.check_keys(
                reality,
                &reality_path,
                "show dest target serverNames privateKey publicKey password shortIds shortId serverName fingerprint spiderX minClientVer maxClientVer maxTimeDiff postQuantum mldsa65Seed mldsa65Verify cipherPreference strictTargetHandshake limitFallbackUpload limitFallbackDownload",
                "",
            );
            if reality
                .get("show")
                .is_some_and(|value| !matches!(value, Value::Bool(false) | Value::Null))
            {
                self.unimplemented(join_path(&reality_path, "show"), "show");
            }
            if reality
                .get("spiderX")
                .is_some_and(|value| !matches!(value, Value::Null) && value.as_str() != Some(""))
            {
                self.unimplemented(join_path(&reality_path, "spiderX"), "spiderX");
            }
            for key in ["cipherPreference", "strictTargetHandshake"] {
                if reality.contains_key(key) {
                    self.note(
                        join_path(&reality_path, key),
                        format!("realitySettings.{key} is a XUN extension"),
                        "xun-extension",
                    );
                }
            }
            if reality.contains_key("target") && !reality.contains_key("dest") {
                self.note(
                    join_path(&reality_path, "target"),
                    "realitySettings.target is accepted as an alias of dest".to_string(),
                    "compatible",
                );
            }
        }
        if let Some(tls) = stream.get("tlsSettings").and_then(Value::as_object) {
            let tls_path = join_path(path, "tlsSettings");
            self.check_keys(
                tls,
                &tls_path,
                "serverName alpn certificates disableSystemRoot allowInsecure pinnedPeerCertSha256 verifyPeerCertByName",
                "fingerprint minVersion maxVersion cipherSuites curvePreferences rejectUnknownSni enableSessionResumption masterKeyLog echConfigList echSockopt",
            );
            for (index, certificate) in Self::objects(tls.get("certificates")).iter().enumerate() {
                let Some(certificate) = certificate.as_object() else {
                    continue;
                };
                let cert_path = format!("{tls_path}.certificates[{index}]");
                self.check_keys(
                    certificate,
                    &cert_path,
                    "certificate certChain key usage",
                    "certificateFile keyFile ocspStapling buildChain oneTimeLoading",
                );
                if certificate.contains_key("certChain") {
                    self.note(
                        join_path(&cert_path, "certChain"),
                        "tlsSettings.certificates.certChain is a XUN extension".to_string(),
                        "xun-extension",
                    );
                }
            }
        }
        if let Some(tcp) = stream.get("tcpSettings").and_then(Value::as_object) {
            let tcp_path = join_path(path, "tcpSettings");
            self.check_keys(tcp, &tcp_path, "header", "acceptProxyProtocol");
            if let Some(header) = tcp.get("header").and_then(Value::as_object) {
                self.check_keys(header, &join_path(&tcp_path, "header"), "type", "");
            }
        }
        if let Some(ws) = stream.get("wsSettings").and_then(Value::as_object) {
            let ws_path = join_path(path, "wsSettings");
            self.check_keys(
                ws,
                &ws_path,
                "host path headers heartbeatPeriod",
                "maxEarlyData useBrowserForwarding",
            );
            if ws.contains_key("heartbeatPeriod") {
                self.unimplemented(join_path(&ws_path, "heartbeatPeriod"), "heartbeatPeriod");
            }
        }
        if let Some(httpupgrade) = stream.get("httpupgradeSettings").and_then(Value::as_object) {
            self.check_keys(
                httpupgrade,
                &join_path(path, "httpupgradeSettings"),
                "host path headers",
                "",
            );
        }
        if let Some(xhttp) = stream.get("xhttpSettings").and_then(Value::as_object) {
            self.scan_xhttp(xhttp, &join_path(path, "xhttpSettings"));
        }
        if let Some(xhttp) = stream.get("splithttpSettings").and_then(Value::as_object) {
            if !stream.contains_key("xhttpSettings") {
                self.note(
                    join_path(path, "splithttpSettings"),
                    "splithttpSettings is accepted as an alias of xhttpSettings".to_string(),
                    "compatible",
                );
            }
            self.scan_xhttp(xhttp, &join_path(path, "splithttpSettings"));
        }
    }

    fn scan_xhttp(&mut self, xhttp: &Map<String, Value>, path: &str) {
        self.check_keys(
            xhttp,
            path,
            "host path mode headers xPaddingBytes noGRPCHeader noSSEHeader scMaxEachPostBytes scMinPostsIntervalMs scMaxBufferedPosts scStreamUpServerSecs downloadSettings",
            "xPaddingObfsMode xPaddingKey xPaddingHeader xPaddingPlacement xPaddingMethod uplinkHTTPMethod sessionPlacement sessionKey seqPlacement seqKey uplinkDataPlacement uplinkDataKey uplinkChunkSize serverMaxHeaderBytes",
        );
        if let Some(download) = xhttp.get("downloadSettings") {
            self.scan_stream(download, &join_path(path, "downloadSettings"));
        }
    }

    fn scan_routing(&mut self, routing: &Map<String, Value>, path: &str) {
        self.check_keys(
            routing,
            path,
            "domainStrategy balancers rules geoAssetDir",
            "script geoip strategy",
        );
        if routing.contains_key("geoAssetDir") {
            self.note(
                join_path(path, "geoAssetDir"),
                "routing.geoAssetDir is a XUN extension".to_string(),
                "xun-extension",
            );
        }
        for (index, rule) in Self::objects(routing.get("rules")).iter().enumerate() {
            if let Some(rule) = rule.as_object() {
                self.check_keys(
                    rule,
                    &format!("{path}.rules[{index}]"),
                    "type domain ip protocol port sourcePort network inboundTag outboundTag balancerTag",
                    "user attr ruleTag",
                );
            }
        }
        for (index, balancer) in Self::objects(routing.get("balancers")).iter().enumerate() {
            let Some(balancer) = balancer.as_object() else {
                continue;
            };
            let balancer_path = format!("{path}.balancers[{index}]");
            self.check_keys(
                balancer,
                &balancer_path,
                "tag selector strategy fallbackTag",
                "",
            );
            if balancer.contains_key("fallbackTag") {
                self.unimplemented(join_path(&balancer_path, "fallbackTag"), "fallbackTag");
            }
            if let Some(strategy) = balancer.get("strategy").and_then(Value::as_object) {
                self.check_keys(
                    strategy,
                    &join_path(&balancer_path, "strategy"),
                    "type settings",
                    "",
                );
            }
        }
    }

    fn scan_dns(&mut self, dns: &Map<String, Value>, path: &str) {
        self.check_keys(
            dns,
            path,
            "servers hosts queryStrategy disableCache",
            "clientIp disableFallback tag serveStale serveExpiredTTL",
        );
        for (index, server) in Self::objects(dns.get("servers")).iter().enumerate() {
            if let Some(server) = server.as_object() {
                self.check_keys(
                    server,
                    &format!("{path}.servers[{index}]"),
                    "address port domains skipFallback",
                    "expectIPs finalQuery serveStale tag clientIp",
                );
            }
        }
    }

    fn scan_fake_dns_pool(&mut self, value: &Value, path: &str) {
        if let Some(pool) = value.as_object() {
            self.check_keys(pool, path, "ipPool poolSize", "");
        }
    }
}

fn contains_key(list: &str, key: &str) -> bool {
    list.split_whitespace().any(|candidate| candidate == key)
}

fn join_path(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        key.to_string()
    } else {
        format!("{parent}.{key}")
    }
}

fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn nearest_key(raw: &str, candidates: &[&str]) -> Option<String> {
    let raw_lower = raw.to_ascii_lowercase();
    candidates
        .iter()
        .map(|candidate| {
            let candidate_lower = candidate.to_ascii_lowercase();
            let distance = if candidate_lower == raw_lower {
                0
            } else {
                levenshtein(&raw_lower, &candidate_lower)
            };
            (distance, *candidate)
        })
        .filter(|(distance, candidate)| {
            if candidate.eq_ignore_ascii_case(raw) {
                return true;
            }
            let limit = if raw.len() <= 4 {
                1
            } else if raw.len() <= 8 {
                2
            } else {
                3
            };
            *distance <= limit
        })
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, candidate)| candidate.to_string())
}

fn levenshtein(left: &str, right: &str) -> usize {
    let left_chars: Vec<char> = left.chars().collect();
    let right_chars: Vec<char> = right.chars().collect();
    let mut previous = (0..=right_chars.len()).collect::<Vec<_>>();
    let mut current = vec![0; right_chars.len() + 1];
    for (i, left_char) in left_chars.iter().enumerate() {
        current[0] = i + 1;
        for (j, right_char) in right_chars.iter().enumerate() {
            let substitution = previous[j] + usize::from(left_char != right_char);
            current[j + 1] = (previous[j + 1] + 1).min(current[j] + 1).min(substitution);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[right_chars.len()]
}
