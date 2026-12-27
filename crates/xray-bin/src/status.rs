//! `xun status` subcommand: read the running instance's local management
//! API `/status` endpoint using the `-c` configuration's `api` block.
//!
//! Only loopback `api.listen` addresses are queried; a non-loopback address
//! is rejected before any connection or bearer token is used. Output never
//! echoes the API token or other configuration secrets.

use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use xray_proxy::status::ServerStatus;

use crate::machine::{self, Failure};

const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Query the local management API configured by `path` and print the status
/// as JSON when `json` is true or as key-value lines otherwise.
pub async fn run(path: &std::path::Path, json: bool) -> anyhow::Result<std::process::ExitCode> {
    match query(path).await {
        Ok(status) => {
            if machine::versioned() {
                let value = machine::report("status", serde_json::to_value(&status)?, None);
                println!("{value}");
            } else if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                print_human(&status);
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(failure) if machine::enabled(json) => {
            failure.print("status");
            Ok(ExitCode::FAILURE)
        }
        Err(failure) => Err(failure.error),
    }
}

async fn query(path: &Path) -> Result<ServerStatus, Failure> {
    let config = crate::config::load(path).map_err(Failure::load)?;
    let api = config.api.ok_or_else(|| {
        Failure::new(
            "api_not_configured",
            anyhow!(
                "no api.listen configured in {}; enable the local management API to query status",
                path.display()
            ),
        )
    })?;
    let addr: SocketAddr = api
        .listen
        .parse()
        .context("invalid api.listen in configuration (expected ip:port)")
        .map_err(|e| Failure::new(machine::CONFIG_INVALID, e))?;
    if !addr.ip().is_loopback() {
        return Err(Failure::new(
            "api_non_loopback",
            anyhow!(
                "refusing to query non-loopback api.listen: status only contacts the local management API and never sends credentials off-host"
            ),
        ));
    }
    if let Some(token) = api.token.as_deref()
        && (token.contains('\r') || token.contains('\n'))
    {
        return Err(Failure::new(
            machine::CONFIG_INVALID,
            anyhow!("api.token contains a line break and cannot be sent as a Bearer header"),
        ));
    }

    let raw = request_status(addr, api.token.as_deref())
        .await
        .map_err(|e| Failure::new("api_unavailable", e))?;
    let invalid = |error| Failure::new("api_invalid_response", error);
    let (code, body) = response(&raw, addr).map_err(invalid)?;
    if code == 401 {
        return Err(Failure::new(
            "api_unauthorized",
            anyhow!(
                "management API at {addr} rejected the request with 401 Unauthorized; check api.token in the configuration"
            ),
        ));
    }
    if code != 200 {
        return Err(Failure::new(
            "api_http_error",
            anyhow!("management API at {addr} returned HTTP status {code}"),
        ));
    }
    serde_json::from_slice::<ServerStatus>(body).map_err(|_| {
        invalid(anyhow!(
            "local management API at {addr} returned an invalid /status payload"
        ))
    })
}

async fn request_status(addr: SocketAddr, token: Option<&str>) -> Result<Vec<u8>> {
    let mut stream = tokio::time::timeout(REQUEST_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| anyhow!("timed out connecting to local management API at {addr}"))?
        .with_context(|| {
            format!(
                "cannot connect to local management API at {addr}; is xun running with this configuration?"
            )
        })?;

    let mut request = format!("GET /status HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    request.push_str("\r\n");

    tokio::time::timeout(REQUEST_TIMEOUT, stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| anyhow!("timed out sending request to local management API at {addr}"))?
        .with_context(|| format!("failed to send request to local management API at {addr}"))?;

    let mut raw = Vec::new();
    tokio::time::timeout(REQUEST_TIMEOUT, async {
        let mut limited = (&mut stream).take(MAX_RESPONSE_BYTES as u64 + 1);
        limited.read_to_end(&mut raw).await
    })
    .await
    .map_err(|_| anyhow!("timed out reading response from local management API at {addr}"))?
    .with_context(|| format!("failed to read response from local management API at {addr}"))?;
    Ok(raw)
}

fn response(raw: &[u8], addr: SocketAddr) -> Result<(u16, &[u8])> {
    if raw.len() > MAX_RESPONSE_BYTES {
        bail!("local management API response exceeded {MAX_RESPONSE_BYTES} bytes");
    }

    let head_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("invalid HTTP response from local management API at {addr}"))?;
    let head = std::str::from_utf8(&raw[..head_end])
        .map_err(|_| anyhow!("local management API returned a non-UTF-8 HTTP head"))?;
    let status_line = head
        .lines()
        .next()
        .ok_or_else(|| anyhow!("local management API returned a malformed HTTP status line"))?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| anyhow!("local management API returned a malformed HTTP status line"))?;
    Ok((code, &raw[head_end + 4..]))
}

fn print_human(status: &ServerStatus) {
    println!("version: {}", status.version);
    println!("instance_id: {}", status.instance_id);
    println!("state: {}", status.state);
    println!("ready: {}", status.ready);
    println!("draining: {}", status.draining);
    println!(
        "config_state.disk_matches_runtime: {}",
        optional(status.config_state.disk_matches_runtime)
    );
    println!(
        "config_state.reload_enabled: {}",
        optional(status.config_state.reload_enabled)
    );
    println!(
        "config_state.last_reload: {}",
        optional(status.config_state.last_reload)
    );
    println!(
        "config_state.last_applied_at: {}",
        optional(status.config_state.last_applied_at)
    );
    println!(
        "config_state.restart_required: {}",
        optional(status.config_state.restart_required)
    );
    println!("config_loaded_at: {}", status.config_loaded_at);
    println!("routing_reloads: {}", status.routing_reloads);
    println!(
        "routing_reload_failures: {}",
        status.routing_reload_failures
    );
    println!(
        "started_at: {}",
        status
            .started_at
            .map(|value| value.to_string())
            .unwrap_or_else(|| "null".to_string())
    );
    println!("config_load_ms: {}", status.config_load_ms);
    println!(
        "startup_ms: {}",
        status
            .startup_ms
            .map(|value| value.to_string())
            .unwrap_or_else(|| "null".to_string())
    );
    println!("uptime: {}s", status.uptime);
    println!(
        "connections: active={} total={}",
        status.connections.active, status.connections.total
    );
    println!(
        "statistics: uplink_bytes={} downlink_bytes={}",
        status.statistics.uplink_bytes, status.statistics.downlink_bytes
    );
    for name in ["statistics.uplink_bytes", "statistics.downlink_bytes"] {
        if let Some(definition) = status.definitions.get(name) {
            println!("definition.{name}: {definition}");
        }
    }
}

fn optional<T: std::fmt::Display>(value: Option<T>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "null".to_string())
}
