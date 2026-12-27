//! Integration test: XUN client against an xray-core server
//!
//! This test verifies that the XUN REALITY client can successfully
//! connect to an xray-core REALITY server.
//!
//! # Server topology
//!
//! Each test starts two xray-core processes:
//!
//! 1. a plain-TLS camouflage target, and
//! 2. the REALITY server under test, whose `realitySettings.target` points
//!    at (1).
//!
//! (1) is mandatory, not cosmetic: xray-core v26.10.17 opens a TLS
//! connection to `target` while producing the REALITY ServerHello flight, so
//! the target must be a live TLS endpoint. A target that does not speak TLS
//! makes every handshake fail ("failed to read client hello"), and a target
//! on the public internet makes every handshake pay that host's latency —
//! its outages surface here as `handshake failed: read timeout` once the
//! client's 10 s budget expires.
//!
//! # Ports and process lifetime
//!
//! Every test has its own (REALITY, camouflage) port pair: nextest runs the
//! tests of one binary in parallel, each in its own process, so no two tests
//! may share a port. The spawned processes live in a guard the test owns, so
//! they are killed when the test ends instead of outliving it.
//!
//! # External server
//!
//! Set `XRAY_REALITY_SERVER_ADDR` to test against a server you manage
//! yourself (it then owns its camouflage target); the tests skip the spawn
//! and only connect.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use xray_reality::config::RealityClientConfig;
use xray_reality::handshake::{HandshakeResult, RealityConnector};

/// Path to xray-core binary (project-local official release; overridable
/// via the XRAY_BIN environment variable).
fn xray_bin() -> String {
    std::env::var("XRAY_BIN")
        .unwrap_or_else(|_| format!("{}/../../xray-core-bin/xray", env!("CARGO_MANIFEST_DIR")))
}

/// Server configuration file path (relative to the crate dir, which is the
/// test process working directory). The camouflage target and the listen
/// port are patched in at runtime, so the fixture never names a host the
/// test cannot control.
const SERVER_CONFIG: &str = "tests/interop/reality_server_config.json";

/// Address of an externally managed xray-core REALITY server. When set the
/// tests connect to it instead of spawning their own; that server owns its
/// camouflage target.
const EXTERNAL_SERVER_ENV: &str = "XRAY_REALITY_SERVER_ADDR";

/// SNI and certificate domain of the camouflage target.
const SERVER_NAME: &str = "addons.mozilla.org";

/// Test server public key (corresponds to private key in config)
/// Private key: 4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE
const SERVER_PUBLIC_KEY: &str = "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4";

/// Client id of the camouflage target's vless inbound.
const TARGET_UUID: &str = "12345678-1234-1234-1234-123456789abc";

/// (REALITY, camouflage) port pairs, one per test.
const PORTS_BASIC: (u16, u16) = (20101, 20102);
const PORTS_WRONG_PUBLIC_KEY: (u16, u16) = (20107, 20108);

/// The xray-core processes behind one test's server: the REALITY server
/// under test, and the camouflage target it borrows its ServerHello flight
/// from. Dropping the handle kills both.
struct TestServer {
    /// The REALITY server process.
    reality: Child,
    /// The camouflage target process.
    _target: Child,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        for child in [&mut self.reality, &mut self._target] {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Spawn `xray-core run -c <config>` with both output pipes drained.
///
/// An undrained pipe fills up (64 KiB) and blocks the server mid-handshake,
/// which shows up as an unrelated timeout in the test.
fn spawn_xray_core(config_path: &str) -> Child {
    let mut child = Command::new(xray_bin())
        .args(["run", "-c", config_path])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn xray-core");
    drain(child.stdout.take());
    drain(child.stderr.take());
    child
}

fn drain<R: std::io::Read + Send + 'static>(pipe: Option<R>) {
    if let Some(mut pipe) = pipe {
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut pipe, &mut std::io::sink());
        });
    }
}

/// Write `content` to a per-process temp file and return its path.
fn temp_config(name: &str, content: &str) -> String {
    let dir = std::env::temp_dir().join(format!("xun-reality-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create config dir");
    let path = dir.join(format!("{name}.json"));
    std::fs::write(&path, content).expect("write temp config");
    path.to_string_lossy().into_owned()
}

/// Short-lived self-signed certificate minted by xray-core itself (no
/// openssl in this environment); returns the raw `xray tls cert` JSON.
///
/// The camouflage target must present a certificate for the SNI the client
/// sends, otherwise xray-core cannot borrow its ServerHello flight.
fn xray_core_tls_cert(server_name: &str) -> serde_json::Value {
    let out = Command::new(xray_bin())
        .args(["tls", "cert", "--domain", server_name, "--expire", "2h"])
        .output()
        .expect("run xray tls cert");
    assert!(
        out.status.success(),
        "xray tls cert failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse xray tls cert output")
}

/// Plain-TLS vless inbound used as the camouflage target.
fn tls_target_config(cert: &serde_json::Value, port: u16) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": TARGET_UUID, "flow": ""}],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "certificates": [{"certificate": cert["certificate"], "key": cert["key"]}]
                }
            },
            "tag": "camouflage-target"
        }],
        "outbounds": [{"protocol": "freedom"}]
    })
    .to_string()
}

/// The REALITY server config: the fixture carries the key material and the
/// allow-lists, this patches in the listen port and the camouflage target
/// this test controls.
fn reality_server_config(reality_port: u16, target_port: u16) -> String {
    let raw = std::fs::read_to_string(SERVER_CONFIG).expect("read server config fixture");
    let mut config: serde_json::Value = serde_json::from_str(&raw).expect("parse server config");
    let inbound = &mut config["inbounds"][0];
    inbound["port"] = serde_json::json!(reality_port);
    inbound["streamSettings"]["realitySettings"]["target"] =
        serde_json::json!(format!("127.0.0.1:{target_port}"));
    config.to_string()
}

/// Wait until `addr` accepts TCP connections.
///
/// Fails fast when the child exits first: a port already in use makes
/// xray-core exit on bind, and waiting out the full budget would only
/// report the symptom later.
fn wait_until_listening(child: &mut Child, addr: SocketAddr, what: &str) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("{what} exited before listening: {status}"));
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(format!("{what} not listening on {addr}"))
}

/// Reserve a free port by binding to port 0 and releasing it.
fn reserve_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve port");
    listener.local_addr().expect("reserved addr").port()
}

/// Reserve a free port pair; used as the fallback when a stale process
/// still holds the test's fixed ports.
fn reserve_port_pair() -> (u16, u16) {
    let first = reserve_port();
    for _ in 0..16 {
        let second = reserve_port();
        if second != first {
            return (first, second);
        }
    }
    (first, reserve_port())
}

/// The server a test talks to, plus the guard that owns it.
struct TestEndpoint {
    /// The spawned processes; `None` when an external server is used. Held
    /// for its `Drop`, which kills the server pair when the test ends.
    _server: Option<TestServer>,
    /// Address of the REALITY server.
    addr: SocketAddr,
}

/// Start the camouflage target and the REALITY server on the given ports.
fn start_server_pair(
    cert: &serde_json::Value,
    reality_port: u16,
    target_port: u16,
) -> Result<TestEndpoint, String> {
    let reality_addr: SocketAddr = format!("127.0.0.1:{reality_port}").parse().unwrap();
    let target_addr: SocketAddr = format!("127.0.0.1:{target_port}").parse().unwrap();

    // The camouflage target first: the REALITY server contacts it during
    // every handshake, and a target that is not up yet turns the first
    // handshake into a failure rather than a slow start.
    let mut target = spawn_xray_core(&temp_config(
        &format!("tls-target-{target_port}"),
        &tls_target_config(cert, target_port),
    ));
    wait_until_listening(&mut target, target_addr, "xray-core TLS camouflage target")?;

    let mut reality = spawn_xray_core(&temp_config(
        &format!("reality-server-{reality_port}"),
        &reality_server_config(reality_port, target_port),
    ));
    wait_until_listening(&mut reality, reality_addr, "xray-core server")?;

    Ok(TestEndpoint {
        _server: Some(TestServer {
            reality,
            _target: target,
        }),
        addr: reality_addr,
    })
}

/// The server a test talks to: the test's own port pair, or the externally
/// managed server named by `XRAY_REALITY_SERVER_ADDR`.
fn ensure_server(ports: (u16, u16)) -> TestEndpoint {
    if let Ok(raw) = std::env::var(EXTERNAL_SERVER_ENV) {
        let addr: SocketAddr = raw.parse().expect("parse external server address");
        println!("Using external xray-core server at {}", addr);
        return TestEndpoint {
            _server: None,
            addr,
        };
    }

    let cert = xray_core_tls_cert(SERVER_NAME);
    // The test's own ports first; an ephemeral pair as fallback for the case
    // a stale process still holds them.
    let mut last = String::new();
    for (reality_port, target_port) in [ports, reserve_port_pair()] {
        match start_server_pair(&cert, reality_port, target_port) {
            Ok(endpoint) => return endpoint,
            Err(e) => last = e,
        }
    }
    panic!("could not start the xray-core server pair: {last}");
}

/// Create client configuration for testing
fn create_test_client_config() -> RealityClientConfig {
    RealityClientConfig {
        public_key: SERVER_PUBLIC_KEY.to_string(),
        server_name: SERVER_NAME.to_string(),
        short_id: "abcd1234".to_string(),
        fingerprint: "chrome".to_string(),
        post_quantum: false,
        mldsa65_verify: None,
    }
}

/// Test: Basic connection to xray-core REALITY server
#[tokio::test]
async fn test_xray_rs_client_to_xray_core_server() {
    let endpoint = ensure_server(PORTS_BASIC);

    let config = create_test_client_config();
    let connector = RealityConnector::new(config)
        .expect("Failed to create RealityConnector")
        .with_timeout(Duration::from_secs(10));

    let result = connector.connect(endpoint.addr).await;

    match result {
        Ok(HandshakeResult::Success { .. }) => {
            println!("✅ Handshake successful with temporary certificate");
        }
        other => {
            panic!(
                "expected a successful REALITY handshake with the temporary certificate, got {other:?}"
            );
        }
    }
}

/// Test: Connection with wrong public key should fail
#[tokio::test]
async fn test_xray_rs_client_wrong_public_key() {
    let endpoint = ensure_server(PORTS_WRONG_PUBLIC_KEY);

    let config = RealityClientConfig {
        public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        server_name: SERVER_NAME.to_string(),
        short_id: "abcd1234".to_string(),
        fingerprint: "chrome".to_string(),
        post_quantum: false,
        mldsa65_verify: None,
    };

    let connector = RealityConnector::new(config)
        .expect("Failed to create RealityConnector")
        .with_timeout(Duration::from_secs(10));

    let result = connector.connect(endpoint.addr).await;

    match result {
        Ok(HandshakeResult::Success { .. }) => {
            panic!("❌ Should not succeed with wrong public key");
        }
        Ok(HandshakeResult::RealCertificate) => {
            println!("✅ Wrong public key correctly triggered fallback");
        }
        Ok(HandshakeResult::Failed { reason }) => {
            println!("✅ Wrong public key correctly failed: {}", reason);
        }
        Err(e) => {
            println!("✅ Wrong public key correctly errored: {}", e);
        }
    }
}
