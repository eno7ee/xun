use std::process::Command;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

mod common;
use common::config::temp_config;
use common::guard::ProcessGuard;
use common::net::{self, wait_listening};
use common::socks;
#[cfg(unix)]
use common::spawn_logged::logged;
#[cfg(unix)]
use common::tmpdir::temp_scope_dir;
use common::xray_rs_bin::xray_rs_bin;

const SCOPE: &str = "status";

const SOCKS_CONNECTIONS: u16 = 10880;
const API_CONNECTIONS: u16 = 10920;
const ECHO_CONNECTIONS: u16 = 19330;

#[cfg(unix)]
const SOCKS_DRAIN: u16 = 10881;
#[cfg(unix)]
const API_DRAIN: u16 = 10921;
#[cfg(unix)]
const ECHO_DRAIN: u16 = 19331;

const SOCKS_CLI: u16 = 10882;
const API_CLI: u16 = 10922;

#[cfg(unix)]
const SOCKS_SIGHUP: u16 = 10883;
#[cfg(unix)]
const API_SIGHUP: u16 = 10923;

const SOCKS_CONFIG_STATE: u16 = 10887;
const API_CONFIG_STATE: u16 = 10928;

#[cfg(unix)]
const SOCKS_RELOAD_STATE: u16 = 10889;
#[cfg(unix)]
const API_RELOAD_STATE: u16 = 10929;

fn server_config(
    grace: u64,
    socks_port: u16,
    api_port: u16,
    token: Option<&str>,
    listen_ip: &str,
) -> String {
    let mut api = serde_json::json!({ "listen": format!("{listen_ip}:{api_port}") });
    if let Some(token) = token {
        api["token"] = serde_json::Value::String(token.to_string());
    }
    serde_json::json!({
        "log": { "loglevel": "warning" },
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "tag": "socks-in"
            }
        ],
        "outbounds": [
            { "protocol": "freedom", "tag": "direct" }
        ],
        "api": api,
        "shutdownGracePeriod": grace
    })
    .to_string()
}

fn spawn_server(
    name: &str,
    grace: u64,
    socks_port: u16,
    api_port: u16,
    token: Option<&str>,
) -> (ProcessGuard, String) {
    let path = temp_config(
        SCOPE,
        &format!("{name}.json"),
        &server_config(grace, socks_port, api_port, token, "127.0.0.1"),
    );
    let guard = common::spawn_xray::spawn_xray_rs(&path);
    wait_listening(net::loopback_addr(socks_port), "XUN SOCKS inbound");
    wait_listening(net::loopback_addr(api_port), "XUN API");
    (guard, path)
}

async fn http_get(port: u16, path: &str, token: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(net::loopback_addr(port))
        .await
        .expect("connect API");
    let auth = token
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    let request = format!("GET {path} HTTP/1.1\r\nHost: api\r\n{auth}Connection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("response timeout")
        .expect("read response");
    let text = String::from_utf8(raw).expect("UTF-8 response");
    let (head, body) = text.split_once("\r\n\r\n").expect("response shape");
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("status line");
    (status, body.to_string())
}

async fn wait_status<F>(
    api_port: u16,
    token: Option<&str>,
    what: &str,
    mut ready: F,
) -> serde_json::Value
where
    F: FnMut(&serde_json::Value) -> bool,
{
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (status, body) = http_get(api_port, "/status", token).await;
        if status == 200
            && let Ok(value) = serde_json::from_str::<serde_json::Value>(&body)
            && ready(&value)
        {
            return value;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}; last response: {status} {body}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(unix)]
fn send_signal(guard: &ProcessGuard, signal: libc::c_int) {
    let pid = guard.child.id() as libc::pid_t;
    // SAFETY: the pid is the live child process and kill reads only scalars.
    assert_eq!(unsafe { libc::kill(pid, signal) }, 0, "kill({signal})");
}

#[cfg(unix)]
fn wait_exit(guard: &mut ProcessGuard, timeout: Duration) -> Option<i32> {
    let deadline = Instant::now() + timeout;
    loop {
        match guard.child.try_wait().expect("poll child") {
            Some(status) => return status.code(),
            None if Instant::now() >= deadline => return None,
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn fake_http_response(code: u16, reason: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn spawn_fake_status_server(response: String) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind fake status server");
    let port = listener.local_addr().expect("fake status address").port();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(response.as_bytes());
        }
    });
    port
}

fn run_cli(config_path: &str, json: bool) -> std::process::Output {
    let mut command = Command::new(xray_rs_bin());
    command.args(["-c", config_path, "status"]);
    if json {
        command.arg("--json");
    }
    command.output().expect("run xun status")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_endpoint_requires_bearer_and_tracks_connections_and_traffic() {
    let token = "status-secret-token-1";
    net::spawn_tcp_echo_thread(net::loopback_addr(ECHO_CONNECTIONS));
    let (_server, _) = spawn_server(
        "connections",
        15,
        SOCKS_CONNECTIONS,
        API_CONNECTIONS,
        Some(token),
    );

    let (code, body) = http_get(API_CONNECTIONS, "/status", None).await;
    assert_eq!(code, 401, "{body}");
    assert!(!body.contains(token));

    let (code, body) = http_get(API_CONNECTIONS, "/status", Some("wrong-token")).await;
    assert_eq!(code, 401, "{body}");
    assert!(!body.contains(token));

    let (code, raw_body) = http_get(API_CONNECTIONS, "/status", Some(token)).await;
    assert_eq!(code, 200, "{raw_body}");
    assert!(!raw_body.contains(token));

    let value = wait_status(API_CONNECTIONS, Some(token), "running status", |value| {
        value["ready"].as_bool() == Some(true)
            && value["connections"]["active"].as_u64() == Some(0)
            && value["connections"]["total"].as_u64().unwrap_or(0) >= 1
    })
    .await;
    assert_eq!(value["version"].as_str(), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(value["state"].as_str(), Some("running"));
    assert_eq!(value["ready"].as_bool(), Some(true));
    assert_eq!(value["draining"].as_bool(), Some(false));
    let instance_id = value["instance_id"].as_str().expect("instance_id");
    assert!(!instance_id.is_empty());
    assert!(!instance_id.contains(token));
    let config_loaded_at = value["config_loaded_at"]
        .as_u64()
        .expect("config_loaded_at");
    let started_at = value["started_at"].as_u64().expect("started_at");
    assert!(config_loaded_at > 0);
    assert!(started_at >= config_loaded_at);
    assert!(value["startup_ms"].is_u64());
    assert!(value["config_load_ms"].is_u64());
    assert!(value["uptime"].is_u64());
    assert_eq!(value["connections"]["active"].as_u64(), Some(0));
    let baseline_total = value["connections"]["total"]
        .as_u64()
        .expect("baseline total");
    assert_eq!(value["statistics"]["uplink_bytes"].as_u64(), Some(0));
    assert_eq!(value["statistics"]["downlink_bytes"].as_u64(), Some(0));
    let definitions = value["definitions"].as_object().expect("definitions");
    for key in [
        "version",
        "instance_id",
        "config_loaded_at",
        "started_at",
        "startup_ms",
        "config_load_ms",
        "state",
        "ready",
        "draining",
        "uptime",
        "connections.active",
        "connections.total",
        "statistics.uplink_bytes",
        "statistics.downlink_bytes",
    ] {
        assert!(definitions.contains_key(key), "missing definition {key}");
    }

    let mut held = socks::connect_async(
        net::loopback_addr(SOCKS_CONNECTIONS),
        net::loopback_addr(ECHO_CONNECTIONS),
    )
    .await
    .expect("socks connect");
    let active = wait_status(API_CONNECTIONS, Some(token), "active connection", |value| {
        value["connections"]["active"].as_u64() == Some(1)
    })
    .await;
    assert_eq!(
        active["connections"]["total"].as_u64(),
        Some(baseline_total + 1)
    );

    let payload = b"hello status";
    held.write_all(payload).await.expect("write payload");
    let mut echoed = [0u8; 12];
    held.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(&echoed, payload);
    drop(held);

    let closed = wait_status(
        API_CONNECTIONS,
        Some(token),
        "closed connection traffic totals",
        |value| {
            value["connections"]["active"].as_u64() == Some(0)
                && value["statistics"]["uplink_bytes"].as_u64().unwrap_or(0) >= 12
        },
    )
    .await;
    assert_eq!(
        closed["connections"]["total"].as_u64(),
        Some(baseline_total + 1)
    );
    assert!(closed["statistics"]["downlink_bytes"].as_u64().unwrap_or(0) >= 12);

    let (reset_code, reset_body) = http_get(
        API_CONNECTIONS,
        "/stats?name=inbound%3E%3E%3Esocks-in%3E%3E%3Etraffic%3E%3E%3Euplink&reset=1",
        Some(token),
    )
    .await;
    assert_eq!(reset_code, 200, "{reset_body}");
    let after_reset = wait_status(
        API_CONNECTIONS,
        Some(token),
        "traffic total follows counter reset",
        |value| value["statistics"]["uplink_bytes"].as_u64() == Some(0),
    )
    .await;
    assert!(
        after_reset["statistics"]["downlink_bytes"]
            .as_u64()
            .unwrap_or(0)
            >= 12
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_reports_draining_while_shutdown_drains() {
    let token = "status-drain-token";
    net::spawn_tcp_echo_thread(net::loopback_addr(ECHO_DRAIN));
    let (mut server, _) = spawn_server("drain", 2, SOCKS_DRAIN, API_DRAIN, Some(token));

    wait_status(API_DRAIN, Some(token), "running status", |value| {
        value["ready"].as_bool() == Some(true)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _held = socks::connect_async(
        net::loopback_addr(SOCKS_DRAIN),
        net::loopback_addr(ECHO_DRAIN),
    )
    .await
    .expect("socks connect");
    wait_status(API_DRAIN, Some(token), "active connection", |value| {
        value["connections"]["active"].as_u64() == Some(1)
    })
    .await;

    send_signal(&server, libc::SIGTERM);
    let draining = wait_status(API_DRAIN, Some(token), "draining status", |value| {
        value["draining"].as_bool() == Some(true)
    })
    .await;
    assert_eq!(draining["state"].as_str(), Some("stopping"));
    assert_eq!(draining["ready"].as_bool(), Some(false));
    assert_eq!(draining["connections"]["active"].as_u64(), Some(1));

    let (readyz_code, readyz_body) = http_get(API_DRAIN, "/readyz", None).await;
    assert_eq!(readyz_code, 503, "{readyz_body}");
    assert!(readyz_body.contains("stopping"));

    assert_eq!(
        wait_exit(&mut server, Duration::from_secs(15)),
        Some(2),
        "expired drain with an active connection must exit 2"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_cli_prints_json_and_human_forms() {
    let token = "cli-secret-token";
    let (_server, config_path) = spawn_server("cli", 15, SOCKS_CLI, API_CLI, Some(token));
    wait_status(API_CLI, Some(token), "running status", |value| {
        value["ready"].as_bool() == Some(true)
    })
    .await;

    let output = run_cli(&config_path, true);
    assert!(
        output.status.success(),
        "status --json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains(token));
    assert!(!stderr.contains(token));
    let value: serde_json::Value = serde_json::from_str(&stdout).expect("status JSON");
    assert_eq!(value["version"].as_str(), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(value["state"].as_str(), Some("running"));
    assert_eq!(value["ready"].as_bool(), Some(true));
    assert!(
        value["instance_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty() && !id.contains(token))
    );

    let versioned = |path: &str, success: bool| {
        let output = Command::new(xray_rs_bin())
            .args(["-c", path, "status", "--json-v1"])
            .output()
            .expect("run versioned status");
        assert_eq!(output.status.success(), success);
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains(token) && !text.contains("wrong-token"));
        }
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["schema_version"], 1);
        assert_eq!(report["command"], "status");
        assert_eq!(report["ok"], success);
        report
    };
    let status = versioned(&config_path, true);
    assert_eq!(status["instance_id"], value["instance_id"]);
    assert!(status.get("error_code").is_none());

    let human = run_cli(&config_path, false);
    assert!(
        human.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&human.stderr)
    );
    let text = String::from_utf8(human.stdout).expect("UTF-8 stdout");
    assert!(!text.contains(token));
    for needle in [
        "version:",
        "instance_id:",
        "state: running",
        "ready: true",
        "connections: active=",
        "statistics: uplink_bytes=",
        "definition.statistics.uplink_bytes:",
        "definition.statistics.downlink_bytes:",
        "config_state.disk_matches_runtime:",
        "config_state.reload_enabled:",
        "config_state.last_reload:",
        "config_state.last_applied_at:",
        "config_state.restart_required:",
    ] {
        assert!(
            text.contains(needle),
            "human status missing {needle:?}: {text}"
        );
    }
    assert!(!text.contains("definition.version:"));
    assert!(!text.contains("definition.connections.active:"));

    let bad_path = temp_config(
        SCOPE,
        "cli-bad-token.json",
        &server_config(15, SOCKS_CLI, API_CLI, Some("wrong-token"), "127.0.0.1"),
    );
    let rejected = run_cli(&bad_path, true);
    assert!(!rejected.status.success());
    let rejected_stdout = String::from_utf8(rejected.stdout).expect("UTF-8 stdout");
    let rejected_stderr = String::from_utf8_lossy(&rejected.stderr);
    assert!(!rejected_stdout.contains(token));
    assert!(!rejected_stdout.contains("wrong-token"));
    assert!(!rejected_stderr.contains(token));
    assert!(!rejected_stderr.contains("wrong-token"));
    let error: serde_json::Value = serde_json::from_str(&rejected_stdout).expect("error JSON");
    let message = error["error"].as_str().unwrap_or_default();
    assert!(message.contains("401"), "{message}");
    assert!(message.contains("api.token"), "{message}");
    assert_eq!(
        versioned(&bad_path, false)["error_code"],
        "api_unauthorized"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_cli_refuses_non_loopback_and_reports_diagnostics() {
    let token = "never-sent-token";
    let non_loopback = temp_config(
        SCOPE,
        "non-loopback.json",
        &server_config(15, SOCKS_CLI + 10, 10924, Some(token), "0.0.0.0"),
    );
    let output = run_cli(&non_loopback, true);
    assert!(!output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains(token));
    assert!(!stderr.contains(token));
    let error: serde_json::Value = serde_json::from_str(&stdout).expect("error JSON");
    let message = error["error"].as_str().unwrap_or_default();
    assert!(message.contains("non-loopback"), "{message}");
    assert!(message.contains("loopback"), "{message}");

    let missing_api = temp_config(
        SCOPE,
        "missing-api.json",
        &serde_json::json!({
            "inbounds": [{"listen": "127.0.0.1", "port": 10926, "protocol": "socks"}],
            "outbounds": [{"protocol": "freedom"}]
        })
        .to_string(),
    );
    let output = run_cli(&missing_api, true);
    assert!(!output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let error: serde_json::Value = serde_json::from_str(&stdout).expect("error JSON");
    let message = error["error"].as_str().unwrap_or_default();
    assert!(message.contains("api.listen"), "{message}");

    let unreachable = temp_config(
        SCOPE,
        "unreachable.json",
        &server_config(15, SOCKS_CLI + 11, 10927, Some(token), "127.0.0.1"),
    );
    let output = run_cli(&unreachable, true);
    assert!(!output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains(token));
    assert!(!stderr.contains(token));
    let error: serde_json::Value = serde_json::from_str(&stdout).expect("error JSON");
    let message = error["error"].as_str().unwrap_or_default();
    assert!(message.contains("cannot connect"), "{message}");
    assert!(message.contains("127.0.0.1:10927"), "{message}");

    let invalid_listen = temp_config(
        SCOPE,
        "invalid-listen.json",
        &serde_json::json!({
            "inbounds": [],
            "outbounds": [],
            "api": {
                "listen": "secret-listen-value",
                "token": token
            }
        })
        .to_string(),
    );
    let output = run_cli(&invalid_listen, true);
    assert!(!output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains(token));
    assert!(!stdout.contains("secret-listen-value"));
    assert!(!stderr.contains("secret-listen-value"));
    let error: serde_json::Value = serde_json::from_str(&stdout).expect("error JSON");
    let message = error["error"].as_str().unwrap_or_default();
    assert!(message.contains("invalid api.listen"), "{message}");

    let malformed = temp_config(
        SCOPE,
        "malformed.json",
        r#"{"api":{"listen":"127.0.0.1:10922","token":"raw-config-secret"},"inbounds":["#,
    );
    let output = run_cli(&malformed, true);
    assert!(!output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("raw-config-secret"));
    assert!(!stderr.contains("raw-config-secret"));
    let error: serde_json::Value = serde_json::from_str(&stdout).expect("error JSON");
    let message = error["error"].as_str().unwrap_or_default();
    assert!(message.contains("configuration"), "{message}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_cli_rejects_unexpected_200_payload_without_echoing_body() {
    let token = "fake-server-token";
    let port = spawn_fake_status_server(fake_http_response(
        200,
        "OK",
        r#"{"arbitrary":"leaky-response-body"}"#,
    ));
    let config = temp_config(
        SCOPE,
        "fake-200.json",
        &server_config(15, 10894, port, Some(token), "127.0.0.1"),
    );
    let output = run_cli(&config, true);
    assert!(!output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("leaky-response-body"));
    assert!(!stderr.contains("leaky-response-body"));
    assert!(!stdout.contains(token));
    assert!(!stderr.contains(token));
    let error: serde_json::Value = serde_json::from_str(&stdout).expect("error JSON");
    let message = error["error"].as_str().unwrap_or_default();
    assert!(message.contains("invalid /status payload"), "{message}");

    let port = spawn_fake_status_server(fake_http_response(500, "UpsideDown", "leaky-error-body"));
    let config = temp_config(
        SCOPE,
        "fake-500.json",
        &server_config(15, 10895, port, Some(token), "127.0.0.1"),
    );
    let output = run_cli(&config, true);
    assert!(!output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("leaky-error-body"));
    assert!(!stderr.contains("leaky-error-body"));
    assert!(!stdout.contains("UpsideDown"));
    assert!(!stderr.contains("UpsideDown"));
    assert!(!stdout.contains(token));
    assert!(!stderr.contains(token));
    let error: serde_json::Value = serde_json::from_str(&stdout).expect("error JSON");
    let message = error["error"].as_str().unwrap_or_default();
    assert!(message.contains("HTTP status 500"), "{message}");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_does_not_wait_for_a_blocked_routing_loader() {
    use std::os::unix::fs::OpenOptionsExt;
    let path = temp_config(
        SCOPE,
        "reload-blocked.json",
        &server_config(1, 10886, 10926, None, "127.0.0.1"),
    );
    let mut cmd = Command::new(xray_rs_bin());
    cmd.args(["-c", &path, "run", "--reload-on-hup"]);
    let mut process = logged(cmd, temp_scope_dir(SCOPE).join("reload-blocked.log"));
    wait_listening(net::loopback_addr(10926), "API");
    std::fs::remove_file(&path).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let blocked_at = Instant::now();
    send_signal(&process, libc::SIGHUP);
    let (code, body) = http_get(10926, "/status", None).await;
    assert_eq!(code, 200, "{body}");
    let status: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(status["config_state"]["disk_matches_runtime"].is_null());
    assert!(status["config_state"]["restart_required"].is_null());
    let deadline = Instant::now() + Duration::from_secs(5);
    let _writer = loop {
        if let Ok(writer) = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
        {
            break writer;
        }
        assert!(Instant::now() < deadline, "reload did not open FIFO");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let remaining = Duration::from_millis(1100).saturating_sub(blocked_at.elapsed());
    if !remaining.is_zero() {
        tokio::time::sleep(remaining).await;
    }
    std::fs::remove_file(&path).unwrap();
    send_signal(&process, libc::SIGTERM);
    assert_eq!(wait_exit(&mut process, Duration::from_secs(3)), Some(0));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn routing_reload_switches_new_connections_and_keeps_old_relays_and_last_good_rules() {
    use serde_json::{Value, json};
    const API: u16 = 10925;
    const SOCKS: u16 = 10884;
    const ECHO: u16 = 19332;
    const TOKEN: &str = "local-reload-test";
    let addr = net::loopback_addr(SOCKS);
    let dest = socks::SocksDest::parse("127.0.0.1");
    net::spawn_tcp_echo_thread(net::loopback_addr(ECHO));
    let mut base: Value =
        serde_json::from_str(&server_config(15, SOCKS, API, Some(TOKEN), "127.0.0.1")).unwrap();
    base["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"protocol":"blackhole","tag":"block"}));
    let path = temp_config(SCOPE, "reload.json", &base.to_string());
    let log = temp_scope_dir(SCOPE).join("reload.log");
    let mut cmd = Command::new(xray_rs_bin());
    cmd.args(["-c", &path, "run", "--reload-on-hup"]);
    let process = logged(cmd, &log);
    wait_listening(addr, "SOCKS");
    wait_listening(net::loopback_addr(API), "API");
    let mut existing = socks::connect_dest(addr, dest, ECHO).await;
    existing.write_all(b"a").await.unwrap();
    assert_eq!(existing.read_u8().await.unwrap(), b'a');

    let mut blocked = base.clone();
    blocked["routing"] = json!({"rules":[{"type":"field","network":"tcp","outboundTag":"block"}]});
    let mut invalid = blocked.clone();
    invalid["routing"]["rules"][0]["outboundTag"] = json!("missing");
    let mut mixed = base.clone();
    mixed["inbounds"][0]["port"] = json!(10885);
    for (contents, applied, failed) in [
        (blocked.to_string(), 1, 0),
        (invalid.to_string(), 1, 1),
        ("{".into(), 1, 2),
        (mixed.to_string(), 1, 3),
        (base.to_string(), 2, 3),
    ] {
        std::fs::write(&path, contents).unwrap();
        send_signal(&process, libc::SIGHUP);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let (code, body) = http_get(API, "/status", Some(TOKEN)).await;
            assert_eq!(code, 200);
            let status: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(status["ready"], true);
            if status["routing_reloads"] == applied && status["routing_reload_failures"] == failed {
                break;
            }
            assert!(Instant::now() < deadline, "{body}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        existing.write_all(b"b").await.unwrap();
        assert_eq!(existing.read_u8().await.unwrap(), b'b');
        if applied == 1 {
            socks::assert_connect_blackholed(addr, dest, ECHO).await;
        } else {
            socks::assert_connect_echoes(addr, dest, ECHO, b"restored").await;
        }
    }
    assert!(!std::fs::read_to_string(log).unwrap().contains(TOKEN));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sighup_logs_visible_warning_and_keeps_serving() {
    let token = "sighup-secret-token";
    let config = server_config(15, SOCKS_SIGHUP, API_SIGHUP, Some(token), "127.0.0.1");
    {
        let mut silent: serde_json::Value = serde_json::from_str(&config).unwrap();
        silent["log"]["loglevel"] = serde_json::json!("none");
        let path = temp_config(SCOPE, "sighup-none.json", &silent.to_string());
        let log = temp_scope_dir(SCOPE).join("sighup-none.log");
        let mut command = Command::new(xray_rs_bin());
        command.args(["-c", &path, "run"]);
        let process = logged(command, &log);
        wait_listening(net::loopback_addr(API_SIGHUP), "XUN API");
        assert_eq!(http_get(API_SIGHUP, "/readyz", None).await.0, 200);
        send_signal(&process, libc::SIGHUP);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(http_get(API_SIGHUP, "/readyz", None).await.0, 200);
        assert!(
            !std::fs::read_to_string(log)
                .unwrap()
                .contains("SIGHUP received")
        );
    }
    let config_path = temp_config(SCOPE, "sighup.json", &config);
    let log_path = temp_scope_dir(SCOPE).join("sighup.log");
    let mut command = Command::new(xray_rs_bin());
    command.args(["-c", &config_path, "run"]);
    let mut process = logged(command, &log_path);
    wait_listening(net::loopback_addr(SOCKS_SIGHUP), "XUN SOCKS inbound");
    wait_listening(net::loopback_addr(API_SIGHUP), "XUN API");
    let (code, body) = http_get(API_SIGHUP, "/readyz", None).await;
    assert_eq!(code, 200, "{body}");
    tokio::time::sleep(Duration::from_millis(100)).await;

    send_signal(&process, libc::SIGHUP);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let text = std::fs::read_to_string(&log_path).unwrap_or_default();
        if let Some(line) = text.lines().find(|line| line.contains("SIGHUP received")) {
            assert!(
                line.contains("WARN"),
                "SIGHUP log must be a warning: {text}"
            );
            assert!(!text.contains(token));
            break;
        }
        assert!(
            Instant::now() < deadline,
            "SIGHUP warning never appeared in log: {text}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        process.child.try_wait().expect("poll child").is_none(),
        "SIGHUP must not terminate the server"
    );
    let (code, body) = http_get(API_SIGHUP, "/readyz", None).await;
    assert_eq!(code, 200, "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_state_tracks_disk_snapshot_and_parse_failures() {
    use serde_json::{Value, json};

    let token = "config-state-secret-token";
    let original = server_config(
        15,
        SOCKS_CONFIG_STATE,
        API_CONFIG_STATE,
        Some(token),
        "127.0.0.1",
    );
    let path = temp_config(SCOPE, "config-state.json", &original);
    let _server = common::spawn_xray::spawn_xray_rs(&path);
    wait_listening(net::loopback_addr(SOCKS_CONFIG_STATE), "XUN SOCKS inbound");
    wait_listening(net::loopback_addr(API_CONFIG_STATE), "XUN API");

    let initial = wait_status(
        API_CONFIG_STATE,
        Some(token),
        "initial config state",
        |value| {
            value["config_state"]["disk_matches_runtime"].as_bool() == Some(true)
                && value["config_state"]["reload_enabled"].as_bool() == Some(false)
                && value["config_state"]["restart_required"].as_bool() == Some(false)
                && value["config_state"]["last_reload"].is_null()
        },
    )
    .await;
    assert!(!serde_json::to_string(&initial).unwrap().contains(token));
    for key in [
        "config_state.disk_matches_runtime",
        "config_state.reload_enabled",
        "config_state.last_reload",
        "config_state.restart_required",
    ] {
        assert!(
            initial["definitions"].get(key).is_some(),
            "missing definition {key}"
        );
    }

    let mut routing_changed: Value = serde_json::from_str(&original).unwrap();
    routing_changed["routing"] = json!({
        "rules": [{"type": "field", "network": "tcp", "outboundTag": "direct"}]
    });
    std::fs::write(&path, routing_changed.to_string()).unwrap();
    let changed = wait_status(
        API_CONFIG_STATE,
        Some(token),
        "routing change on disk",
        |value| {
            value["config_state"]["disk_matches_runtime"].as_bool() == Some(false)
                && value["config_state"]["restart_required"].as_bool() == Some(true)
        },
    )
    .await;
    assert_eq!(changed["config_state"]["reload_enabled"], false);
    assert!(changed["config_state"]["last_reload"].is_null());

    std::fs::write(&path, "{").unwrap();
    let unparseable = wait_status(
        API_CONFIG_STATE,
        Some(token),
        "unparseable config on disk",
        |value| {
            value["config_state"]["disk_matches_runtime"].is_null()
                && value["config_state"]["restart_required"].is_null()
        },
    )
    .await;
    assert_eq!(unparseable["config_state"]["reload_enabled"], false);
    assert!(unparseable["config_state"]["last_reload"].is_null());

    std::fs::write(&path, &original).unwrap();
    wait_status(
        API_CONFIG_STATE,
        Some(token),
        "restored config on disk",
        |value| {
            value["config_state"]["disk_matches_runtime"].as_bool() == Some(true)
                && value["config_state"]["restart_required"].as_bool() == Some(false)
        },
    )
    .await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_state_tracks_reload_snapshots_and_keeps_last_reload_on_failure() {
    use serde_json::{Value, json};

    let token = "config-reload-secret-token";
    let original = server_config(
        15,
        SOCKS_RELOAD_STATE,
        API_RELOAD_STATE,
        Some(token),
        "127.0.0.1",
    );
    let path = temp_config(SCOPE, "config-reload-state.json", &original);
    let mut cmd = Command::new(xray_rs_bin());
    cmd.args(["-c", &path, "run", "--reload-on-hup"]);
    let process = logged(cmd, temp_scope_dir(SCOPE).join("config-reload-state.log"));
    wait_listening(net::loopback_addr(SOCKS_RELOAD_STATE), "XUN SOCKS inbound");
    wait_listening(net::loopback_addr(API_RELOAD_STATE), "XUN API");

    wait_status(
        API_RELOAD_STATE,
        Some(token),
        "initial reload config state",
        |value| {
            value["config_state"]["disk_matches_runtime"].as_bool() == Some(true)
                && value["config_state"]["reload_enabled"].as_bool() == Some(true)
                && value["config_state"]["restart_required"].as_bool() == Some(false)
                && value["config_state"]["last_reload"].is_null()
                && value["config_state"]["last_applied_at"].is_null()
        },
    )
    .await;

    let mut routing_changed: Value = serde_json::from_str(&original).unwrap();
    routing_changed["routing"] = json!({
        "rules": [{"type": "field", "network": "tcp", "outboundTag": "direct"}]
    });
    std::fs::write(&path, routing_changed.to_string()).unwrap();
    wait_status(
        API_RELOAD_STATE,
        Some(token),
        "pending routing change",
        |value| {
            value["config_state"]["disk_matches_runtime"].as_bool() == Some(false)
                && value["config_state"]["restart_required"].as_bool() == Some(false)
        },
    )
    .await;

    send_signal(&process, libc::SIGHUP);
    let applied = wait_status(
        API_RELOAD_STATE,
        Some(token),
        "applied routing change",
        |value| {
            value["routing_reloads"].as_u64() == Some(1)
                && value["config_state"]["disk_matches_runtime"].as_bool() == Some(true)
                && value["config_state"]["restart_required"].as_bool() == Some(false)
                && value["config_state"]["last_reload"].as_str() == Some("applied")
                && value["config_state"]["last_applied_at"].is_u64()
        },
    )
    .await;
    let last_applied_at = applied["config_state"]["last_applied_at"]
        .as_u64()
        .expect("last_applied_at timestamp");

    let mut invalid_routing = routing_changed.clone();
    invalid_routing["routing"]["rules"][0]["outboundTag"] = json!("missing");
    std::fs::write(&path, invalid_routing.to_string()).unwrap();
    wait_status(
        API_RELOAD_STATE,
        Some(token),
        "invalid routing on disk",
        |value| {
            value["config_state"]["disk_matches_runtime"].as_bool() == Some(false)
                && value["config_state"]["restart_required"].as_bool() == Some(false)
        },
    )
    .await;
    send_signal(&process, libc::SIGHUP);
    let prepare_failed = wait_status(
        API_RELOAD_STATE,
        Some(token),
        "rejected routing prepare",
        |value| {
            value["routing_reload_failures"].as_u64() == Some(1)
                && value["config_state"]["last_reload"].as_str() == Some("failed")
                && value["config_state"]["disk_matches_runtime"].as_bool() == Some(false)
                && value["config_state"]["restart_required"].as_bool() == Some(false)
        },
    )
    .await;
    assert_eq!(prepare_failed["routing_reloads"].as_u64(), Some(1));
    assert_eq!(
        prepare_failed["config_state"]["last_applied_at"].as_u64(),
        Some(last_applied_at)
    );

    let mut non_routing = routing_changed.clone();
    non_routing["log"]["loglevel"] = json!("debug");
    std::fs::write(&path, non_routing.to_string()).unwrap();
    wait_status(
        API_RELOAD_STATE,
        Some(token),
        "restart-requiring change on disk",
        |value| {
            value["config_state"]["disk_matches_runtime"].as_bool() == Some(false)
                && value["config_state"]["restart_required"].as_bool() == Some(true)
        },
    )
    .await;
    send_signal(&process, libc::SIGHUP);
    let rejected = wait_status(
        API_RELOAD_STATE,
        Some(token),
        "rejected restart-requiring change",
        |value| {
            value["routing_reload_failures"].as_u64() == Some(2)
                && value["config_state"]["disk_matches_runtime"].as_bool() == Some(false)
                && value["config_state"]["restart_required"].as_bool() == Some(true)
                && value["config_state"]["last_reload"].as_str() == Some("failed")
        },
    )
    .await;
    assert_eq!(rejected["routing_reloads"].as_u64(), Some(1));
    assert_eq!(
        rejected["config_state"]["last_applied_at"].as_u64(),
        Some(last_applied_at)
    );

    std::fs::write(&path, "{").unwrap();
    wait_status(
        API_RELOAD_STATE,
        Some(token),
        "unparseable config on disk",
        |value| {
            value["config_state"]["disk_matches_runtime"].is_null()
                && value["config_state"]["restart_required"].is_null()
        },
    )
    .await;
    send_signal(&process, libc::SIGHUP);
    let failed = wait_status(
        API_RELOAD_STATE,
        Some(token),
        "rejected unparseable config",
        |value| {
            value["routing_reload_failures"].as_u64() == Some(3)
                && value["config_state"]["disk_matches_runtime"].is_null()
                && value["config_state"]["restart_required"].is_null()
                && value["config_state"]["last_reload"].as_str() == Some("failed")
        },
    )
    .await;
    assert_eq!(failed["routing_reloads"].as_u64(), Some(1));
    assert_eq!(
        failed["config_state"]["last_applied_at"].as_u64(),
        Some(last_applied_at)
    );

    std::fs::write(&path, routing_changed.to_string()).unwrap();
    let restored = wait_status(
        API_RELOAD_STATE,
        Some(token),
        "last applied snapshot restored",
        |value| {
            value["config_state"]["disk_matches_runtime"].as_bool() == Some(true)
                && value["config_state"]["restart_required"].as_bool() == Some(false)
        },
    )
    .await;
    assert_eq!(
        restored["config_state"]["last_applied_at"].as_u64(),
        Some(last_applied_at)
    );
    assert_eq!(
        restored["config_state"]["last_reload"].as_str(),
        Some("failed")
    );
    assert_eq!(restored["routing_reloads"].as_u64(), Some(1));
    assert_eq!(restored["routing_reload_failures"].as_u64(), Some(3));
}
