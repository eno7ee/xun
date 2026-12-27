//! Read-only doctor report: local file, permission and dependency checks plus
//! every finding from inspect::diagnose.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use anyhow::Result;
use serde_json::{Value, json};

use crate::machine;

pub fn run(config_path: &Path, json_output: bool) -> Result<ExitCode> {
    let report = build_report(config_path);
    let healthy = report["ok"].as_bool().unwrap_or(false);
    if machine::enabled(json_output) {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_human(&report);
    }
    Ok(if healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn build_report(config_path: &Path) -> Value {
    let path = config_path.display().to_string();
    let quoted = format!("\"{path}\"");
    let mut checks: Vec<Value> = Vec::new();
    let metadata = fs::metadata(config_path);
    let exists = metadata.is_ok();
    let regular = metadata.as_ref().is_ok_and(|meta| meta.is_file());
    let mode = metadata.as_ref().ok().and_then(file_mode);

    if let Err(error) = &metadata {
        let hint = if error.kind() == std::io::ErrorKind::NotFound {
            format!("Create one with `xun genconfig -i -o {quoted}`, or see `xun --help`")
        } else {
            "Check the path and permissions; see `xun --help`".to_string()
        };
        checks.push(check(
            "file.config",
            machine::CONFIG_READ,
            path.as_str(),
            "error",
            format!("cannot access configuration file {path}: {error}"),
            &hint,
        ));
    } else if exists && !regular {
        checks.push(check(
            "file.config",
            "config_not_regular_file",
            path.as_str(),
            "error",
            format!("configuration path is not a regular file: {path}"),
            "Pass a JSON file with `-c <path>`; see `xun --help`",
        ));
    }

    let readable = regular
        && match fs::File::open(config_path) {
            Ok(_) => true,
            Err(error) => {
                checks.push(check(
                    "file.readable",
                    machine::CONFIG_READ,
                    path.as_str(),
                    "error",
                    format!("cannot read configuration file {path}: {error}"),
                    &format!("Check ownership and permissions for {quoted}"),
                ));
                false
            }
        };

    if readable
        && let Some(mode) = mode
        && ((mode & 0o007) != 0 || (mode & 0o020) != 0)
    {
        checks.push(check(
            "permission.config",
            "config_permissions",
            path.as_str(),
            "warning",
            format!("configuration file has mode {mode:04o}; use 0600 or 0640"),
            &format!("chmod 600 {quoted}"),
        ));
    }

    let mut error_code = Some(machine::CONFIG_READ);
    if readable {
        let (diagnosis_code, report) = crate::inspect::diagnose(config_path);
        error_code = diagnosis_code;
        let valid = diagnosis_code.is_none();
        let (status, message, hint) = if valid {
            ("ok", "configuration is valid".to_string(), String::new())
        } else {
            (
                "error",
                "configuration validation failed".to_string(),
                format!("Run `xun validate -c {quoted}` for details"),
            )
        };
        let valid_code = diagnosis_code.unwrap_or(machine::CONFIG_VALID);
        checks.push(check(
            "config.valid",
            valid_code,
            path.as_str(),
            status,
            message,
            &hint,
        ));
        append_findings(&report, &mut checks);
        if valid && let Some(finding) = low_port_finding(config_path) {
            checks.push(finding);
        }
    }

    for name in ["XUN_LOCATION_ASSET", "XRAY_LOCATION_ASSET"] {
        if let Some(dir) = std::env::var_os(name)
            && !dir.is_empty()
            && !Path::new(&dir).is_dir()
        {
            checks.push(check(
                "dependency.asset_dir",
                "asset_dir_missing",
                format!("env.{name}"),
                "warning",
                format!(
                    "{name} points to a missing directory: {}",
                    Path::new(&dir).display()
                ),
                &format!("Point {name} at a directory containing geoip.dat and geosite.dat"),
            ));
        }
    }

    let mut suggestions: Vec<String> = Vec::new();
    let mut errors = 0;
    for entry in &checks {
        if entry["status"] == "error" {
            errors += 1;
        }
        if let Some(hint) = entry["hint"].as_str()
            && !suggestions.iter().any(|item| item.as_str() == hint)
        {
            suggestions.push(hint.to_string());
        }
    }
    let valid = error_code.is_none();
    if errors != 0 {
        error_code.get_or_insert(machine::DOCTOR_FAILED);
    }

    let report = json!({
        "ok": error_code.is_none(),
        "valid": valid,
        "config": {"path": path, "exists": exists, "readable": readable, "valid": valid},
        "environment": {
            "version": env!("CARGO_PKG_VERSION"), "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        },
        "checks": checks,
        "suggestions": suggestions,
    });
    machine::report("doctor", report, error_code)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PortPrivileges {
    effective_uid: u32,
    has_bind_service: bool,
    unprivileged_start: u32,
}

fn low_ports_requiring_privilege(
    ports: impl IntoIterator<Item = u16>,
    policy: PortPrivileges,
) -> Vec<u16> {
    let mut denied: Vec<u16> = ports
        .into_iter()
        .filter(|port| {
            *port != 0
                && u32::from(*port) < policy.unprivileged_start
                && policy.effective_uid != 0
                && !policy.has_bind_service
        })
        .collect();
    denied.sort_unstable();
    denied.dedup();
    denied
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_status(text: &str) -> Option<(u32, bool)> {
    let mut effective_uid = None;
    let mut cap_effective = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match key.trim() {
            "Uid" => {
                effective_uid = value
                    .split_whitespace()
                    .nth(1)
                    .and_then(|uid| uid.parse::<u32>().ok());
            }
            "CapEff" => {
                cap_effective = u64::from_str_radix(value.trim(), 16).ok();
            }
            _ => {}
        }
    }
    Some((effective_uid?, cap_effective? & (1u64 << 10) != 0))
}

#[cfg(any(target_os = "linux", test))]
fn parse_unprivileged_port_start(text: &str) -> Option<u32> {
    let value: u32 = text.trim().parse().ok()?;
    (value <= u32::from(u16::MAX)).then_some(value)
}

fn runtime_port_policy() -> Option<PortPrivileges> {
    #[cfg(target_os = "linux")]
    {
        let status = fs::read_to_string("/proc/self/status").ok()?;
        let (effective_uid, has_bind_service) = parse_proc_status(&status)?;
        let raw = fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start").ok()?;
        let unprivileged_start = parse_unprivileged_port_start(&raw)?;
        Some(PortPrivileges {
            effective_uid,
            has_bind_service,
            unprivileged_start,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn inbound_ports(path: &Path) -> Vec<u16> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return Vec::new();
    };
    value["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|inbound| {
            inbound["port"]
                .as_u64()
                .and_then(|port| u16::try_from(port).ok())
        })
        .collect()
}

fn low_port_finding(config_path: &Path) -> Option<Value> {
    let policy = runtime_port_policy()?;
    let denied = low_ports_requiring_privilege(inbound_ports(config_path), policy);
    if denied.is_empty() {
        return None;
    }
    let ports = denied
        .iter()
        .map(|port| port.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Some(check(
        "permission.low_port",
        "low_port_required",
        config_path.display(),
        "warning",
        format!(
            "effective uid {} lacks CAP_NET_BIND_SERVICE; inbound ports [{ports}] are below ip_unprivileged_port_start={} and require privileges to bind",
            policy.effective_uid, policy.unprivileged_start
        ),
        &format!(
            "Run as root or grant CAP_NET_BIND_SERVICE, listen on ports >= {}, or lower net.ipv4.ip_unprivileged_port_start",
            policy.unprivileged_start
        ),
    ))
}

fn check(
    id: &str,
    code: &str,
    path: impl std::fmt::Display,
    status: &str,
    message: impl Into<String>,
    hint: &str,
) -> Value {
    let path = path.to_string();
    let message: String = message.into();
    let mut value = json!({
        "id": id,
        "code": code,
        "path": path,
        "status": status,
        "message": message,
    });
    if !hint.is_empty() {
        value["hint"] = json!(hint);
    }
    value
}

fn append_findings(report: &Value, checks: &mut Vec<Value>) {
    for (key, status) in [
        ("issues", "error"),
        ("warnings", "warning"),
        ("info", "info"),
    ] {
        for finding in report[key].as_array().into_iter().flatten() {
            let path = finding["path"].as_str().unwrap_or(key);
            let code = finding["code"].as_str().unwrap_or("config_finding");
            let message = finding["message"]
                .as_str()
                .unwrap_or("configuration finding");
            let hint = finding["hint"].as_str().unwrap_or("");
            let message = if message.starts_with(path) {
                message.to_string()
            } else {
                format!("{path}: {message}")
            };
            let mut entry = check(&format!("config.{path}"), code, path, status, message, hint);
            if let Some(line) = finding["line"].as_u64() {
                entry["line"] = json!(line);
            }
            if let Some(column) = finding["column"].as_u64() {
                entry["column"] = json!(column);
            }
            checks.push(entry);
        }
    }
}

fn file_mode(metadata: &fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(metadata.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        None
    }
}

fn print_human(report: &Value) {
    let config = &report["config"];
    let env = &report["environment"];
    println!(
        "XUN doctor\n  config: {} (valid: {}, readable: {})\n  environment: {} {} (xun v{})",
        config["path"].as_str().unwrap_or("?"),
        config["valid"].as_bool().unwrap_or(false),
        config["readable"].as_bool().unwrap_or(false),
        env["os"].as_str().unwrap_or("?"),
        env["arch"].as_str().unwrap_or("?"),
        env["version"].as_str().unwrap_or("?")
    );
    for entry in report["checks"].as_array().into_iter().flatten() {
        let raw = entry["status"].as_str().unwrap_or("info");
        let status = if raw == "warning" { "warn" } else { raw };
        println!(
            "  [{status}] {}: {}",
            entry["id"].as_str().unwrap_or("?"),
            entry["message"].as_str().unwrap_or("")
        );
        if let Some(hint) = entry["hint"].as_str() {
            println!("    hint: {hint}");
        }
    }
    println!(
        "\nResult: {}",
        if report["ok"].as_bool().unwrap_or(false) {
            "healthy"
        } else {
            "problems found"
        }
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_port_boundaries_follow_start_and_privileges() {
        let denied = PortPrivileges {
            effective_uid: 1000,
            has_bind_service: false,
            unprivileged_start: 1024,
        };
        assert_eq!(
            low_ports_requiring_privilege([80, 1023, 1024, 0, 443, 80], denied),
            vec![80, 443, 1023]
        );
        assert!(
            low_ports_requiring_privilege(
                [80],
                PortPrivileges {
                    effective_uid: 0,
                    ..denied
                }
            )
            .is_empty()
        );
        assert!(
            low_ports_requiring_privilege(
                [80],
                PortPrivileges {
                    has_bind_service: true,
                    ..denied
                }
            )
            .is_empty()
        );
        assert!(
            low_ports_requiring_privilege(
                [80],
                PortPrivileges {
                    unprivileged_start: 0,
                    ..denied
                }
            )
            .is_empty()
        );
    }

    #[test]
    fn proc_status_uses_effective_uid_and_cap_net_bind_service() {
        let status = "Name:\txun\nUid:\t1000\t1001\t1001\t1001\nCapEff:\t0000000000000400\n";
        assert_eq!(parse_proc_status(status), Some((1001, true)));
        let no_cap = "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t00000000000003ff\n";
        assert_eq!(parse_proc_status(no_cap), Some((1000, false)));
        assert_eq!(parse_proc_status("Uid:\t1000\n"), None);
    }

    #[test]
    fn unprivileged_port_start_accepts_only_port_values() {
        assert_eq!(parse_unprivileged_port_start("0\n"), Some(0));
        assert_eq!(parse_unprivileged_port_start("1024\n"), Some(1024));
        assert_eq!(parse_unprivileged_port_start("65535\n"), Some(65535));
        assert_eq!(parse_unprivileged_port_start("65536\n"), None);
        assert_eq!(parse_unprivileged_port_start("not-a-port\n"), None);
    }
}
