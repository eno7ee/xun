//! End-to-end tests for `genconfig`, `genkey`, and `import` input and output
//! safety.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

const UUID: &str = "11111111-1111-1111-1111-111111111111";
const PUBLIC_KEY: &str = "ax859Er2Z4ZkrhzaN14fhtCsN4ohJ4R6NNAKn9AQwh0";
#[cfg(unix)]
const PRIVATE_KEY: &str = "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE";
#[cfg(unix)]
const PYTHON: &str = "python3";

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("xun-generation-{name}-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    fn entries(&self) -> Vec<PathBuf> {
        let mut entries: Vec<PathBuf> = fs::read_dir(&self.path)
            .expect("read temp dir")
            .map(|entry| entry.expect("dir entry").file_name().into())
            .collect();
        entries.sort();
        entries
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn xun() -> &'static str {
    env!("CARGO_BIN_EXE_xun")
}

fn run(args: &[&str]) -> Output {
    Command::new(xun()).args(args).output().expect("run xun")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_success(output: &Output, context: &str) {
    assert!(
        output.status.success(),
        "{context}: status={:?}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout(output),
        stderr(output)
    );
}

fn assert_failure(output: &Output, context: &str) {
    assert!(
        !output.status.success(),
        "{context}: unexpected success\nstdout:\n{}\nstderr:\n{}",
        stdout(output),
        stderr(output)
    );
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set mode");
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).expect("metadata").permissions().mode() & 0o7777
}

fn genconfig_base(output: &Path) -> Vec<String> {
    vec![
        "genconfig".to_string(),
        "--port".to_string(),
        "8443".to_string(),
        "--dest".to_string(),
        "example.com:443".to_string(),
        "--uuid".to_string(),
        UUID.to_string(),
        "--short-ids".to_string(),
        "abcd".to_string(),
        "--server-addr".to_string(),
        "203.0.113.10".to_string(),
        "--with-client".to_string(),
        "--output".to_string(),
        output.display().to_string(),
    ]
}

fn run_strings(args: &[String]) -> Output {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run(&refs)
}

fn client_path(output: &Path) -> PathBuf {
    output.with_file_name(format!(
        "{}-client.json",
        output
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("config")
    ))
}

fn share_link() -> String {
    format!(
        "vless://{UUID}@203.0.113.10:443?type=tcp&security=reality&encryption=none&sni=example.com&fp=chrome&pbk={PUBLIC_KEY}&sid=abcd"
    )
}

#[cfg(unix)]
fn run_pty(args: &[String], save: bool, overwrite: Option<&str>) -> Output {
    drive_pty(args, save, overwrite, &[])
}

#[cfg(unix)]
fn drive_pty(
    args: &[String],
    save: bool,
    overwrite: Option<&str>,
    prompts: &[(&str, &str)],
) -> Output {
    let script = r#"
import json
import os
import pty
import select
import sys
import time

binary = sys.argv[1]
args = sys.argv[2:]
save = os.environ.get("XUN_TEST_SAVE", "yes") == "yes"
overwrite = os.environ.get("XUN_TEST_OVERWRITE", "")
rules = [
    (b"Listen port", b"\n"),
    (b"Listen address", b"\n"),
    (b"REALITY destination", b"\n"),
]
if "--private-key" not in args and "--private-key-file" not in args:
    rules.append((b"Auto-generate REALITY keypair", b"\n"))
if "--uuid" not in args:
    rules.append((b"Auto-generate UUID", b"\n"))
if "--short-ids" not in args:
    rules.append((b"Auto-generate Short ID", b"\n"))
if (
    "--mldsa65-seed" not in args
    and "--mldsa65-seed-file" not in args
    and "--post-quantum" not in args
):
    rules.append((b"Enable ML-DSA-65", b"\n"))
rules.extend([
    (b"TLS 1.3 cipher preference", b"\n"),
    (b"Your server IP/domain", b"\n"),
    (b"Log level", b"\n"),
    (b"Save configuration to a file", b"y" if save else b"n"),
])
if save:
    rules.append((b"Output file path", b"\n"))
    if overwrite:
        rules.append((b"already exists", overwrite.encode()))
if prompts := json.loads(os.environ["XUN_TEST_PROMPTS"]):
    rules = [(needle.encode(), response.encode()) for needle, response in prompts]
pid, fd = pty.fork()
if pid == 0:
    os.execv(binary, [binary] + args)
out = bytearray()
cursor = 0
rule_idx = 0
deadline = time.time() + 25
status = None
while time.time() < deadline:
    ready, _, _ = select.select([fd], [], [], 0.05)
    if ready:
        try:
            data = os.read(fd, 4096)
        except OSError:
            data = b""
        if data:
            out.extend(data)
    while rule_idx < len(rules):
        needle, response = rules[rule_idx]
        segment = bytes(out)[cursor:]
        pos = segment.find(needle)
        if pos < 0:
            break
        cursor += pos + len(needle)
        time.sleep(0.02)
        try:
            os.write(fd, response)
        except OSError:
            break
        rule_idx += 1
    done, st = os.waitpid(pid, os.WNOHANG)
    if done == pid:
        status = st
        break
if status is None:
    try:
        os.kill(pid, 9)
    except ProcessLookupError:
        pass
    _, status = os.waitpid(pid, 0)
time.sleep(0.05)
while True:
    ready, _, _ = select.select([fd], [], [], 0.05)
    if not ready:
        break
    try:
        data = os.read(fd, 4096)
    except OSError:
        break
    if not data:
        break
    out.extend(data)
os.close(fd)
sys.stdout.buffer.write(out)
sys.exit(os.waitstatus_to_exitcode(status))
"#;
    let mut command = Command::new(PYTHON);
    command
        .arg("-c")
        .arg(script)
        .arg(xun())
        .args(args)
        .env("XUN_TEST_PROMPTS", serde_json::to_string(prompts).unwrap())
        .env("XUN_TEST_SAVE", if save { "yes" } else { "no" })
        .env("XUN_TEST_OVERWRITE", overwrite.unwrap_or(""))
        .stdin(Stdio::null());
    command.output().expect("run pty driver")
}

#[test]
fn init_without_a_terminal_points_to_scriptable_commands() {
    let output = run(&["init"]);
    assert_failure(&output, "non-interactive init");
    for hint in ["terminal", "xun genconfig", "xun import"] {
        assert!(stderr(&output).contains(hint), "{}", stderr(&output));
    }
}

#[cfg(unix)]
fn init(path: &Path, prompts: &[(&str, &str)]) -> Output {
    drive_pty(
        &["init".into(), "-c".into(), path_str(path).into()],
        true,
        None,
        prompts,
    )
}

#[cfg(unix)]
#[test]
fn init_client_hides_link_and_leaves_management_disabled_by_default() {
    let dir = TempDir::new("init-client");
    let path = dir.path("my client.json");
    let output = init(
        &path,
        &[
            ("Choose a setup", "\n"),
            ("VLESS share link", &format!("{}\n", share_link())),
            ("Local SOCKS port", "10888\n"),
            ("Enable local management", "\n"),
            ("Save configuration?", "y"),
        ],
    );
    assert_success(&output, "init client");
    let text = stdout(&output);
    for hint in [
        "Configuration check passed",
        " doctor",
        " run",
        "127.0.0.1:10888",
    ] {
        assert!(text.contains(hint), "{text}");
    }
    assert!(!text.contains(UUID) && !text.contains(PUBLIC_KEY));
    let config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(config["api"].is_null());
    assert_eq!(config["inbounds"][0]["port"], 10888);
    assert_eq!(mode(&path), 0o600);
    assert_success(
        &run(&["validate", "-c", path_str(&path)]),
        "validate client",
    );
}

#[cfg(unix)]
#[test]
fn init_server_checks_both_files_and_keeps_management_local_and_private() {
    let dir = TempDir::new("init-server");
    let path = dir.path("server.json");
    let client = dir.path("server-client.json");
    let mut prompts = [
        ("Choose a setup", "\x1b[B\n"),
        ("Public server IP", "server.example.org\n"),
        ("Server port", "8443\n"),
        ("Enable local management", "y"),
        ("Management port", "\n"),
        ("Save configuration?", "n"),
    ];
    assert_success(&init(&path, &prompts), "cancel init");
    assert!(dir.entries().is_empty());
    prompts[5].1 = "y";
    let output = init(&path, &prompts);
    assert_success(&output, "init server");
    let text = stdout(&output);
    let server: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(server["api"]["listen"], "127.0.0.1:9527");
    let token = server["api"]["token"].as_str().unwrap();
    assert!(!token.is_empty() && !text.contains(token));
    assert!(text.contains(" status  (in another terminal)"));
    assert!(
        !text.contains(
            server["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"]
                .as_str()
                .unwrap()
        )
    );
    let companion: Value = serde_json::from_slice(&fs::read(&client).unwrap()).unwrap();
    assert!(companion["api"].is_null());
    let peer = &companion["outbounds"][0]["settings"]["vnext"][0];
    assert_eq!(peer["address"], "server.example.org");
    assert_eq!(peer["port"], 8443);
    assert_eq!(
        peer["users"][0]["id"],
        server["inbounds"][0]["settings"]["clients"][0]["id"]
    );
    for file in [&path, &client] {
        assert_eq!(mode(file), 0o600);
        assert_success(
            &run(&["validate", "--strict", "-c", path_str(file)]),
            "validate init output",
        );
    }
    fs::remove_file(&path).unwrap();
    let original = fs::read(&client).unwrap();
    assert_failure(&init(&path, &prompts), "never overwrite client");
    assert!(!path.exists());
    assert_eq!(fs::read(&client).unwrap(), original);
}

#[test]
fn genconfig_refuses_overwrite_unless_forced() {
    let dir = TempDir::new("overwrite");
    let output_path = dir.path("server.json");
    fs::write(&output_path, "original").unwrap();

    let mut args = genconfig_base(&output_path);
    let first = run_strings(&args);
    assert_failure(&first, "existing output without --force");
    assert_eq!(fs::read_to_string(&output_path).unwrap(), "original");
    assert!(!client_path(&output_path).exists());
    let err = stderr(&first);
    assert!(err.contains("--force"), "stderr: {err}");
    assert!(err.contains("already exists"), "stderr: {err}");
    assert!(!stdout(&first).contains("Configuration Generated Successfully"));
    assert_eq!(dir.entries(), vec![PathBuf::from("server.json")]);

    args.push("--force".to_string());
    let second = run_strings(&args);
    assert_success(&second, "overwrite with --force");
    let server: Value = serde_json::from_str(&fs::read_to_string(&output_path).unwrap()).unwrap();
    assert_eq!(server["inbounds"][0]["port"], 8443);
    assert!(client_path(&output_path).exists());
    #[cfg(unix)]
    assert_eq!(mode(&client_path(&output_path)), 0o600);
    assert!(stdout(&second).contains("Configuration Generated Successfully"));
}

#[test]
fn genconfig_prechecks_every_output_before_writing() {
    let dir = TempDir::new("multifile");
    let output_path = dir.path("server.json");
    let client = client_path(&output_path);
    fs::write(&client, "keep-client").unwrap();

    let output = run_strings(&genconfig_base(&output_path));
    assert_failure(&output, "client output already exists");
    assert!(!output_path.exists());
    assert_eq!(fs::read_to_string(&client).unwrap(), "keep-client");
    assert_eq!(dir.entries(), vec![PathBuf::from("server-client.json")]);
    let err = stderr(&output);
    assert!(err.contains("server-client.json"), "stderr: {err}");
    assert!(err.contains("--force"), "stderr: {err}");
    assert!(!stdout(&output).contains("Configuration Generated Successfully"));
}

#[cfg(unix)]
#[test]
fn genconfig_overwrite_forces_private_permissions() {
    let dir = TempDir::new("permissions");
    let output_path = dir.path("server.json");
    let client = client_path(&output_path);
    fs::write(&output_path, "old-server").unwrap();
    fs::write(&client, "old-client").unwrap();
    set_mode(&output_path, 0o644);
    set_mode(&client, 0o604);

    let mut args = genconfig_base(&output_path);
    args.push("--force".to_string());
    let output = run_strings(&args);
    assert_success(&output, "forced overwrite permissions");
    assert_eq!(mode(&output_path), 0o600);
    assert_eq!(mode(&client), 0o600);
}

#[test]
fn post_quantum_share_link_round_trips_into_valid_client() {
    let dir = TempDir::new("pqv");
    let server = dir.path("server.json");
    let mut args = genconfig_base(&server);
    args.push("--post-quantum".into());
    let output = run_strings(&args);
    assert_success(&output, "generate post-quantum config");
    let text = stdout(&output);
    let link = text
        .split_whitespace()
        .find(|s| s.starts_with("vless://"))
        .unwrap();
    let read = |path: &Path| serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap();
    let generated = read(&client_path(&server));
    let key = generated
        .pointer("/outbounds/0/streamSettings/realitySettings/mldsa65Verify")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(!key.is_empty());
    assert!(
        link.split(['?', '&', '#'])
            .any(|p| p.strip_prefix("pqv=") == Some(key))
    );
    let client = dir.path("import.json");
    assert_success(
        &run(&["import", link, "--output", path_str(&client)]),
        "import pqv",
    );
    assert_eq!(
        read(&client)["outbounds"][0]["streamSettings"]["realitySettings"]["mldsa65Verify"],
        key
    );
    assert_success(
        &run(&["-c", path_str(&client), "validate", "--strict"]),
        "validate imported config",
    );
    let custom = dir.path("custom.json");
    let custom_link = link.replace("spx=%2F", "spx=%2Fcustom");
    assert_success(
        &run(&["import", &custom_link, "--output", path_str(&custom)]),
        "import custom spider path",
    );
    assert_eq!(
        read(&custom)["outbounds"][0]["streamSettings"]["realitySettings"]["spiderX"],
        "/custom"
    );
    let invalid = dir.path("invalid.json");
    assert_failure(
        &run(&[
            "import",
            &link.replace(key, "bad"),
            "--output",
            path_str(&invalid),
        ]),
        "reject malformed pqv",
    );
    assert!(!invalid.exists());
}

#[test]
fn genconfig_public_port_differs_from_listen_port_and_both_configs_validate() {
    let dir = TempDir::new("public-port");
    let output_path = dir.path("server.json");
    let mut args = genconfig_base(&output_path);
    args.push("--public-port".to_string());
    args.push("443".to_string());

    let output = run_strings(&args);
    assert_success(&output, "public-port generation");
    let server: Value = serde_json::from_str(&fs::read_to_string(&output_path).unwrap()).unwrap();
    let client_file = client_path(&output_path);
    let client: Value = serde_json::from_str(&fs::read_to_string(&client_file).unwrap()).unwrap();
    assert_eq!(server["inbounds"][0]["port"], 8443);
    assert_eq!(client["outbounds"][0]["settings"]["vnext"][0]["port"], 443);
    assert!(
        stdout(&output).contains("@203.0.113.10:443?"),
        "share link should use public port:\n{}",
        stdout(&output)
    );
    for path in [&output_path, &client_file] {
        let validated = run(&["-c", path_str(path), "validate", "--strict"]);
        assert_success(&validated, &format!("validate --strict {}", path.display()));
    }

    let default_output_path = dir.path("default.json");
    let default = run_strings(&genconfig_base(&default_output_path));
    assert_success(&default, "default client port");
    let client: Value =
        serde_json::from_str(&fs::read_to_string(client_path(&default_output_path)).unwrap())
            .unwrap();
    assert_eq!(client["outbounds"][0]["settings"]["vnext"][0]["port"], 8443);
}

#[test]
fn genconfig_rejects_invalid_fingerprint_and_conflicting_options() {
    let dir = TempDir::new("validation");
    let output_path = dir.path("server.json");
    let mut args = genconfig_base(&output_path);
    args.push("--fingerprint".to_string());
    args.push("not-a-preset".to_string());
    let invalid = run_strings(&args);
    assert_failure(&invalid, "invalid fingerprint");
    assert!(!output_path.exists());
    assert!(!client_path(&output_path).exists());
    let err = stderr(&invalid);
    assert!(err.contains("fingerprint"), "stderr: {err}");
    assert!(!stdout(&invalid).contains("Configuration Generated Successfully"));

    let link = run(&[
        "genconfig",
        "--port",
        "8443",
        "--dest",
        "example.com:443",
        "--server-addr",
        "203.0.113.10",
        "--fingerprint",
        "firefox",
        "--share-only",
    ]);
    assert_success(&link, "valid fingerprint share-only");
    assert!(
        stdout(&link).contains("fp=firefox"),
        "stdout: {}",
        stdout(&link)
    );

    let share_with_output = run(&[
        "genconfig",
        "--port",
        "8443",
        "--dest",
        "example.com:443",
        "--server-addr",
        "203.0.113.10",
        "--share-only",
        "--output",
        path_str(&output_path),
    ]);
    assert_failure(&share_with_output, "--share-only with --output");
    assert!(!output_path.exists());

    let share_with_client = run(&[
        "genconfig",
        "--port",
        "8443",
        "--dest",
        "example.com:443",
        "--server-addr",
        "203.0.113.10",
        "--share-only",
        "--with-client",
    ]);
    assert_failure(&share_with_client, "--share-only with --with-client");

    let interactive_share = run(&[
        "genconfig",
        "--interactive",
        "--share-only",
        "--port",
        "8443",
        "--dest",
        "example.com:443",
        "--server-addr",
        "203.0.113.10",
    ]);
    assert_failure(&interactive_share, "--interactive with --share-only");
}

#[test]
fn empty_secret_inputs_are_rejected_including_genkey() {
    let dir = TempDir::new("empty-secret");
    let empty = dir.path("empty.txt");
    let whitespace = dir.path("whitespace.txt");
    fs::write(&empty, "").unwrap();
    fs::write(&whitespace, "  \n\t").unwrap();

    for args in [
        vec!["genkey", "--input", ""],
        vec!["genkey", "--input", "   "],
        vec!["genkey", "--input-file", path_str(&empty)],
        vec!["genkey", "--input-file", path_str(&whitespace)],
    ] {
        let output = run(&args);
        assert_failure(&output, &format!("{args:?}"));
        assert!(!stdout(&output).contains("Private Key"));
        assert!(
            stderr(&output).contains("empty"),
            "stderr: {}",
            stderr(&output)
        );
    }

    let stdin_output = Command::new(xun())
        .args(["genkey", "--input-file", "-"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_failure(&stdin_output, "genkey empty stdin");
    assert!(stderr(&stdin_output).contains("empty"));

    let output_path = dir.path("server.json");
    let mut args = genconfig_base(&output_path);
    args.retain(|arg| arg != "--output" && arg != path_str(&output_path));
    args.extend([
        "--private-key-file".to_string(),
        path_str(&empty).to_string(),
        "--output".to_string(),
        path_str(&output_path).to_string(),
    ]);
    let genconfig_empty = run_strings(&args);
    assert_failure(&genconfig_empty, "genconfig empty private key file");
    assert!(!output_path.exists());
    assert!(stderr(&genconfig_empty).contains("empty"));

    let genconfig_inline = run(&[
        "genconfig",
        "--port",
        "8443",
        "--dest",
        "example.com:443",
        "--private-key",
        "",
        "--output",
        path_str(&output_path),
    ]);
    assert_failure(&genconfig_inline, "genconfig empty inline private key");
    assert!(!output_path.exists());
    assert!(stderr(&genconfig_inline).contains("empty"));
}

#[test]
fn import_uses_safe_output_writer_and_validates_fingerprint() {
    let dir = TempDir::new("import");
    let existing = dir.path("client.json");
    fs::write(&existing, "old-client").unwrap();
    #[cfg(unix)]
    set_mode(&existing, 0o644);
    let link = share_link();

    let refused = run(&["import", &link, "--output", path_str(&existing)]);
    assert_failure(&refused, "import existing without --force");
    assert_eq!(fs::read_to_string(&existing).unwrap(), "old-client");
    assert!(stderr(&refused).contains("--force"));
    assert!(!stderr(&refused).contains("wrote client configuration"));

    let forced = run(&["import", &link, "--output", path_str(&existing), "--force"]);
    assert_success(&forced, "import existing with --force");
    #[cfg(unix)]
    assert_eq!(mode(&existing), 0o600);
    let client: Value = serde_json::from_str(&fs::read_to_string(&existing).unwrap()).unwrap();
    assert_eq!(client["outbounds"][0]["settings"]["vnext"][0]["port"], 443);
    assert!(stderr(&forced).contains("wrote client configuration"));

    let fresh = dir.path("fresh.json");
    let fresh_out = run(&["import", &link, "--output", path_str(&fresh)]);
    assert_success(&fresh_out, "import fresh file");
    #[cfg(unix)]
    assert_eq!(mode(&fresh), 0o600);
    assert_eq!(dir.entries().len(), 2);

    let bad_link = link.replace("fp=chrome", "fp=bogus");
    let bad_path = dir.path("bad.json");
    let bad = run(&["import", &bad_link, "--output", path_str(&bad_path)]);
    assert_failure(&bad, "import invalid fingerprint");
    assert!(!bad_path.exists());
    assert!(stderr(&bad).contains("fingerprint"));
}

#[test]
fn non_tty_genconfig_does_not_prompt() {
    for args in [vec!["genconfig"], vec!["genconfig", "--interactive"]] {
        let output = Command::new(xun())
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_failure(&output, &format!("{args:?} without tty"));
        let combined = format!("{}\n{}", stdout(&output), stderr(&output));
        for prompt in [
            "Listen port",
            "Auto-generate",
            "REALITY destination",
            "Output file path",
        ] {
            assert!(
                !combined.contains(prompt),
                "unexpected prompt {prompt:?}:\n{combined}"
            );
        }
        assert!(
            combined.contains("terminal") || combined.contains("--port"),
            "missing guidance:\n{combined}"
        );
    }
}

#[cfg(unix)]
#[test]
fn interactive_prefills_explicit_options_and_writes_after_confirmation() {
    let dir = TempDir::new("interactive");
    let output_path = dir.path("server.json");
    let args = vec![
        "--log-level".to_string(),
        "debug".to_string(),
        "genconfig".to_string(),
        "--interactive".to_string(),
        "--port".to_string(),
        "8443".to_string(),
        "--dest".to_string(),
        "example.com:443".to_string(),
        "--uuid".to_string(),
        UUID.to_string(),
        "--short-ids".to_string(),
        "abcd".to_string(),
        "--private-key".to_string(),
        PRIVATE_KEY.to_string(),
        "--fingerprint".to_string(),
        "firefox".to_string(),
        "--server-addr".to_string(),
        "203.0.113.77".to_string(),
        "--with-client".to_string(),
        "--output".to_string(),
        output_path.display().to_string(),
    ];
    let output = run_pty(&args, true, None);
    assert_success(&output, "interactive save");
    let transcript = String::from_utf8_lossy(&output.stdout);
    assert!(transcript.contains("8443"), "transcript:\n{transcript}");
    assert!(transcript.contains(&UUID[..8]), "transcript:\n{transcript}");
    assert!(
        transcript.contains("Configuration Summary"),
        "transcript:\n{transcript}"
    );
    assert!(transcript.contains("[hidden]"), "transcript:\n{transcript}");
    assert!(
        !transcript.contains("Auto-generate REALITY keypair"),
        "transcript:\n{transcript}"
    );
    assert!(
        !transcript.contains("Auto-generate UUID"),
        "transcript:\n{transcript}"
    );
    assert!(
        !transcript.contains("Auto-generate Short ID"),
        "transcript:\n{transcript}"
    );
    assert!(
        !transcript.contains(PRIVATE_KEY),
        "explicit key echoed:\n{transcript}"
    );

    let server: Value = serde_json::from_str(&fs::read_to_string(&output_path).unwrap()).unwrap();
    assert_eq!(server["inbounds"][0]["port"], 8443);
    assert_eq!(server["inbounds"][0]["settings"]["clients"][0]["id"], UUID);
    assert_eq!(server["log"]["loglevel"], "debug");
    let resolved_private_key =
        server["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"]
            .as_str()
            .expect("server private key");
    assert!(
        !transcript.contains(resolved_private_key),
        "resolved key echoed:\n{transcript}"
    );
    let client_path = client_path(&output_path);
    let client_raw = fs::read_to_string(&client_path).unwrap();
    let client: Value = serde_json::from_str(&client_raw).unwrap();
    assert_eq!(
        client["outbounds"][0]["settings"]["vnext"][0]["address"],
        "203.0.113.77"
    );
    assert_eq!(
        client["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"],
        UUID
    );
    assert_eq!(
        client["outbounds"][0]["streamSettings"]["realitySettings"]["fingerprint"],
        "firefox"
    );
    assert_eq!(
        client["outbounds"][0]["streamSettings"]["realitySettings"]["shortId"],
        "abcd"
    );
}

#[test]
fn genconfig_uses_global_log_level_and_defaults_to_warning() {
    let dir = TempDir::new("log-level");
    let default_path = dir.path("default.json");
    let default = run_strings(&genconfig_base(&default_path));
    assert_success(&default, "default log level");
    let default_config: Value =
        serde_json::from_str(&fs::read_to_string(&default_path).unwrap()).unwrap();
    assert_eq!(default_config["log"]["loglevel"], "warning");

    let debug_path = dir.path("debug.json");
    let args = genconfig_base(&debug_path);
    let output = run_strings(
        &["--log-level".to_string(), "debug".to_string()]
            .into_iter()
            .chain(args)
            .collect::<Vec<_>>(),
    );
    assert_success(&output, "debug log level");
    let debug_config: Value =
        serde_json::from_str(&fs::read_to_string(&debug_path).unwrap()).unwrap();
    assert_eq!(debug_config["log"]["loglevel"], "debug");

    let log_only = run(&["--log-level", "debug", "genconfig"]);
    assert_failure(&log_only, "global log level counts as explicit");
    let err = stderr(&log_only);
    assert!(err.contains("options were passed"), "stderr: {err}");
    assert!(err.contains("at least one"), "stderr: {err}");
}

#[test]
fn genconfig_needs_at_least_one_of_port_or_dest_and_guides_modes() {
    let dir = TempDir::new("at-least-one");
    let dest_only = dir.path("dest-only.json");
    let output = run(&[
        "genconfig",
        "--dest",
        "example.com:443",
        "--uuid",
        UUID,
        "--short-ids",
        "abcd",
        "--output",
        path_str(&dest_only),
    ]);
    assert_success(&output, "dest without port");
    let server: Value = serde_json::from_str(&fs::read_to_string(&dest_only).unwrap()).unwrap();
    assert_eq!(server["inbounds"][0]["port"], 443);

    let port_only = dir.path("port-only.json");
    let output = run(&[
        "genconfig",
        "--port",
        "8443",
        "--uuid",
        UUID,
        "--short-ids",
        "abcd",
        "--output",
        path_str(&port_only),
    ]);
    assert_success(&output, "port without dest");
    let server: Value = serde_json::from_str(&fs::read_to_string(&port_only).unwrap()).unwrap();
    assert_eq!(server["inbounds"][0]["port"], 8443);

    let bad = run(&["genconfig", "--server-addr", "203.0.113.10"]);
    assert_failure(&bad, "options without port or dest");
    let err = stderr(&bad);
    assert!(err.contains("at least one"), "stderr: {err}");
    assert!(err.contains("-i"), "stderr: {err}");
    assert!(err.contains("-o"), "stderr: {err}");
}

#[test]
fn generated_default_configs_pass_strict_validation_without_default_spider_x() {
    let dir = TempDir::new("strict-default");
    let output_path = dir.path("server.json");
    let output = run_strings(&genconfig_base(&output_path));
    assert_success(&output, "default generation");
    let server: Value = serde_json::from_str(&fs::read_to_string(&output_path).unwrap()).unwrap();
    let client_file = client_path(&output_path);
    let client: Value = serde_json::from_str(&fs::read_to_string(&client_file).unwrap()).unwrap();
    assert!(
        server["inbounds"][0]["streamSettings"]["realitySettings"]["spiderX"].is_null(),
        "server must not write client spiderX"
    );
    assert!(
        client["outbounds"][0]["streamSettings"]["realitySettings"]
            .get("spiderX")
            .is_none(),
        "default client config must omit spiderX"
    );
    for path in [&output_path, &client_file] {
        let validated = run(&["-c", path_str(path), "validate", "--strict"]);
        assert_success(&validated, &format!("validate --strict {}", path.display()));
    }
    assert!(
        stdout(&output).contains("spx=%2F"),
        "share link keeps spiderX compatibility: {}",
        stdout(&output)
    );

    let custom_path = dir.path("custom.json");
    let mut args = genconfig_base(&custom_path);
    args.extend(["--spider-x".to_string(), "/custom".to_string()]);
    let custom = run_strings(&args);
    assert_success(&custom, "custom spider-x generation");
    let custom_client_path = client_path(&custom_path);
    let custom_client: Value =
        serde_json::from_str(&fs::read_to_string(&custom_client_path).unwrap()).unwrap();
    assert_eq!(
        custom_client["outbounds"][0]["streamSettings"]["realitySettings"]["spiderX"],
        "/custom"
    );
    assert!(
        stdout(&custom).contains("spx=%2Fcustom"),
        "share link keeps spiderX: {}",
        stdout(&custom)
    );
    let custom_server: Value =
        serde_json::from_str(&fs::read_to_string(&custom_path).unwrap()).unwrap();
    assert!(
        custom_server["inbounds"][0]["streamSettings"]["realitySettings"]["spiderX"].is_null(),
        "server must not write client spiderX"
    );
}

#[test]
fn stdin_secret_sources_are_rejected_before_reading() {
    let dir = TempDir::new("stdin-secret");
    let output_path = dir.path("server.json");
    let duplicate = run(&[
        "genconfig",
        "--port",
        "8443",
        "--dest",
        "example.com:443",
        "--private-key-file",
        "-",
        "--mldsa65-seed-file",
        "-",
        "--output",
        path_str(&output_path),
    ]);
    assert_failure(&duplicate, "duplicate stdin secrets");
    assert!(!output_path.exists());
    let err = stderr(&duplicate);
    assert!(err.contains("private-key-file"), "stderr: {err}");
    assert!(err.contains("mldsa65-seed-file"), "stderr: {err}");
    assert!(err.contains("stdin"), "stderr: {err}");

    for args in [
        vec![
            "genconfig",
            "--interactive",
            "--port",
            "8443",
            "--dest",
            "example.com:443",
            "--private-key-file",
            "-",
        ],
        vec![
            "genconfig",
            "--interactive",
            "--port",
            "8443",
            "--dest",
            "example.com:443",
            "--mldsa65-seed-file",
            "-",
        ],
    ] {
        let output = run(&args);
        assert_failure(&output, &format!("{args:?}"));
        let err = stderr(&output);
        assert!(err.contains("interactive"), "stderr: {err}");
        assert!(err.contains("stdin"), "stderr: {err}");
    }
}

#[cfg(unix)]
#[test]
fn interactive_cancel_leaves_no_files_and_prints_no_config() {
    let reference = TempDir::new("interactive-cancel-reference");
    let reference_path = reference.path("server.json");
    let reference_output = run(&[
        "genconfig",
        "--port",
        "8443",
        "--dest",
        "example.com:443",
        "--uuid",
        UUID,
        "--short-ids",
        "abcd",
        "--private-key",
        PRIVATE_KEY,
        "--server-addr",
        "203.0.113.77",
        "--output",
        path_str(&reference_path),
    ]);
    assert_success(&reference_output, "reference generation");
    let reference_server: Value =
        serde_json::from_str(&fs::read_to_string(&reference_path).unwrap()).unwrap();
    let resolved_private_key = reference_server["inbounds"][0]["streamSettings"]["realitySettings"]
        ["privateKey"]
        .as_str()
        .expect("reference private key")
        .to_string();

    let dir = TempDir::new("interactive-cancel");
    let output_path = dir.path("server.json");
    let args = vec![
        "--log-level".to_string(),
        "debug".to_string(),
        "genconfig".to_string(),
        "--interactive".to_string(),
        "--port".to_string(),
        "8443".to_string(),
        "--dest".to_string(),
        "example.com:443".to_string(),
        "--uuid".to_string(),
        UUID.to_string(),
        "--short-ids".to_string(),
        "abcd".to_string(),
        "--private-key".to_string(),
        PRIVATE_KEY.to_string(),
        "--server-addr".to_string(),
        "203.0.113.77".to_string(),
        "--with-client".to_string(),
        "--output".to_string(),
        output_path.display().to_string(),
    ];
    let output = run_pty(&args, false, None);
    assert_success(&output, "interactive cancel");
    let transcript = String::from_utf8_lossy(&output.stdout);
    assert!(
        transcript.contains("Cancelled"),
        "transcript:\n{transcript}"
    );
    assert!(
        !transcript.contains(PRIVATE_KEY),
        "explicit key leaked:\n{transcript}"
    );
    assert!(
        !transcript.contains(&resolved_private_key),
        "resolved key leaked:\n{transcript}"
    );
    assert!(!transcript.contains(UUID), "uuid leaked:\n{transcript}");
    assert!(
        !transcript.contains("vless://"),
        "share link leaked:\n{transcript}"
    );
    assert!(
        !transcript.contains("\"inbounds\""),
        "config leaked:\n{transcript}"
    );
    assert!(!output_path.exists());
    assert!(dir.entries().is_empty(), "residue: {:?}", dir.entries());
}

#[cfg(unix)]
#[test]
fn interactive_existing_output_and_companion_require_overwrite_confirmation() {
    let dir = TempDir::new("interactive-overwrite");
    let output_path = dir.path("server.json");
    let client = client_path(&output_path);
    fs::write(&client, "old-client").unwrap();
    let args = vec![
        "genconfig".to_string(),
        "--interactive".to_string(),
        "--port".to_string(),
        "8443".to_string(),
        "--dest".to_string(),
        "example.com:443".to_string(),
        "--uuid".to_string(),
        UUID.to_string(),
        "--short-ids".to_string(),
        "abcd".to_string(),
        "--private-key".to_string(),
        PRIVATE_KEY.to_string(),
        "--server-addr".to_string(),
        "203.0.113.77".to_string(),
        "--with-client".to_string(),
        "--output".to_string(),
        output_path.display().to_string(),
    ];

    let declined = run_pty(&args, true, Some("n"));
    assert_success(&declined, "decline overwrite");
    let transcript = String::from_utf8_lossy(&declined.stdout);
    assert!(
        transcript.contains("already exists"),
        "transcript:\n{transcript}"
    );
    assert!(
        transcript.contains("server-client.json"),
        "companion not mentioned:\n{transcript}"
    );
    assert!(
        !transcript.contains("vless://"),
        "cancelled output leaked:\n{transcript}"
    );
    assert!(!output_path.exists());
    assert_eq!(fs::read_to_string(&client).unwrap(), "old-client");
    assert_eq!(dir.entries(), vec![PathBuf::from("server-client.json")]);

    let accepted = run_pty(&args, true, Some("y"));
    assert_success(&accepted, "accept overwrite");
    let server: Value = serde_json::from_str(&fs::read_to_string(&output_path).unwrap()).unwrap();
    assert_eq!(server["inbounds"][0]["port"], 8443);
    let client_value: Value = serde_json::from_str(&fs::read_to_string(&client).unwrap()).unwrap();
    assert_eq!(
        client_value["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"],
        UUID
    );
    #[cfg(unix)]
    {
        assert_eq!(mode(&output_path), 0o600);
        assert_eq!(mode(&client), 0o600);
    }
    assert_eq!(dir.entries().len(), 2);
}
