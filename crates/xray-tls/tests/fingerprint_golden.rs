//! Byte-level golden comparison between xray-tls ClientHello presets and
//! the real utls output of the pinned xray-core binary.
//!
//! Goldens are captured by driving the actual `xray-core` binary as a
//! VLESS+REALITY client (`fingerprint: chrome|firefox|safari`, i.e. the utls
//! `Hello{Chrome,Firefox,Safari}_Auto` targets of the version pinned in
//! `xray-core-src/go.mod`) against a plain capture listener and recording the
//! first TLS record. Non-deterministic fields are normalized before the
//! comparison:
//!
//! - `random` and `session_id` are zeroed;
//! - GREASE values (leading cipher-suite / group / version entries and the
//!   GREASE extension types) collapse to `0x0a0a`;
//! - key-share payloads are length-preserved but zeroed; the P-256 share the
//!   Firefox parrot offers is dropped on both sides (XUN cannot agree on
//!   P-256 — the one documented deviation, see `Fingerprint::key_shares`);
//! - the ECH-GREASE extension is compared in canonical form (suite/config
//!   asserted separately, random key and payload zeroed), with the payload
//!   length checked against the parrot's candidate set;
//! - Chrome shuffles its non-GREASE extensions per handshake, so the middle
//!   block is compared as a sorted multiset; Firefox and Safari keep the
//!   exact spec order.
//!
//! Regenerate goldens (needs the xray-core binary, gitignored):
//! `cargo test -p xray-tls --test fingerprint_golden -- --ignored --nocapture`
//!
//! Ports: capture listener 19471, SOCKS inbound 19472 (outside every other
//! test range). The xray-core outbound dials on demand, so the capture drives
//! one SOCKS5 CONNECT through a local socks inbound to trigger the handshake.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use xray_tls::builder::ClientHelloBuilder;
use xray_tls::fingerprint::{
    BrowserFingerprint, ChromeFingerprint, FirefoxFingerprint, SafariFingerprint,
};

#[test]
fn hybrid_and_classical_public_keys_are_serialized_independently() {
    let record = ClientHelloBuilder::from_browser(&ChromeFingerprint::chrome_133())
        .server_name(SERVER_NAME)
        .public_key([1; 32])
        .hybrid_public_key([2; 32])
        .mlkem_encaps_key([3; 1184])
        .build();
    let hello = parse_client_hello(&client_hello_body(&record));
    let data = &hello
        .extensions
        .iter()
        .find(|e| e.ext_type == 0x0033)
        .unwrap()
        .data;
    let shares = xray_tls::extensions::KeyShareEntry::parse_client_shares(data).unwrap();
    let classical = shares.iter().find(|s| s.is_x25519()).unwrap();
    let hybrid = shares.iter().find(|s| s.is_x25519_mlkem768()).unwrap();
    assert_eq!(classical.x25519_public_key(), Some([1; 32]));
    assert_eq!(hybrid.x25519_public_key(), Some([2; 32]));
}

#[test]
fn chrome_extension_order_varies_with_fixed_grease_slots() {
    let builder = ClientHelloBuilder::from_browser(&ChromeFingerprint::chrome_133())
        .server_name(SERVER_NAME)
        .public_key([7; 32])
        .mlkem_encaps_key([9; 1184]);
    let mut orders = std::collections::HashSet::new();
    for _ in 0..32 {
        let hello = parse_client_hello(&client_hello_body(&builder.build()));
        let extensions = hello.extensions;
        assert!(is_grease(extensions.first().unwrap().ext_type));
        assert!(is_grease(extensions.last().unwrap().ext_type));
        assert_eq!(extensions.first().unwrap().data.len(), 0);
        assert_eq!(extensions.last().unwrap().data.len(), 1);
        orders.insert(
            extensions[1..extensions.len() - 1]
                .iter()
                .map(|e| e.ext_type)
                .collect::<Vec<_>>(),
        );
    }
    assert!(orders.len() > 1, "Chrome extension order did not change");
}

const CAPTURE_PORT: u16 = 19471;
const SOCKS_PORT: u16 = 19472;
const SERVER_NAME: &str = "addons.mozilla.org";
const UUID: &str = "12345678-1234-1234-1234-123456789abc";
const PUBLIC_KEY: &str = "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4";
const SHORT_ID: &str = "abcd1234";

fn xray_core_bin() -> String {
    std::env::var("XRAY_CORE_BIN")
        .unwrap_or_else(|_| format!("{}/../../xray-core-bin/xray", env!("CARGO_MANIFEST_DIR")))
}

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

// ClientHello parsing / normalization

/// One parsed TLS extension.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Ext {
    ext_type: u16,
    data: Vec<u8>,
}

/// A parsed ClientHello (handshake body, without record/handshake headers).
#[derive(Clone, Debug)]
struct ClientHello {
    cipher_suites: Vec<u16>,
    compression: Vec<u8>,
    extensions: Vec<Ext>,
}

fn is_grease(value: u16) -> bool {
    (value & 0x0f0f) == 0x0a0a
}

fn parse_client_hello(body: &[u8]) -> ClientHello {
    let mut cursor = body;
    // legacy version
    let (_v, rest) = cursor.split_at(2);
    cursor = rest;
    // random
    let (_random, rest) = cursor.split_at(32);
    cursor = rest;
    // session id
    let sid_len = cursor[0] as usize;
    cursor = &cursor[1 + sid_len..];
    // cipher suites
    let suites_len = u16::from_be_bytes([cursor[0], cursor[1]]) as usize;
    cursor = &cursor[2..];
    let mut cipher_suites = Vec::new();
    for pair in cursor[..suites_len].as_chunks::<2>().0 {
        cipher_suites.push(u16::from_be_bytes(*pair));
    }
    cursor = &cursor[suites_len..];
    // compression methods
    let comp_len = cursor[0] as usize;
    let compression = cursor[1..1 + comp_len].to_vec();
    cursor = &cursor[1 + comp_len..];
    // extensions
    let ext_len = u16::from_be_bytes([cursor[0], cursor[1]]) as usize;
    cursor = &cursor[2..];
    let ext_block = &cursor[..ext_len];

    let mut extensions = Vec::new();
    let mut ext_cursor = ext_block;
    while !ext_cursor.is_empty() {
        let ext_type = u16::from_be_bytes([ext_cursor[0], ext_cursor[1]]);
        let data_len = u16::from_be_bytes([ext_cursor[2], ext_cursor[3]]) as usize;
        extensions.push(Ext {
            ext_type,
            data: ext_cursor[4..4 + data_len].to_vec(),
        });
        ext_cursor = &ext_cursor[4 + data_len..];
    }

    ClientHello {
        cipher_suites,
        compression,
        extensions,
    }
}

/// Strip the TLS record + handshake headers, returning the ClientHello body.
fn client_hello_body(record: &[u8]) -> Vec<u8> {
    assert_eq!(record[0], 0x16, "not a handshake record");
    let hs_len = ((record[3] as usize) << 8) | record[4] as usize;
    let handshake = &record[5..5 + hs_len];
    assert_eq!(handshake[0], 0x01, "not a ClientHello");
    let body_len =
        ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | handshake[3] as usize;
    handshake[4..4 + body_len].to_vec()
}

/// Canonical form used on both sides of the comparison.
fn normalize(
    hello: &ClientHello,
    drop_share_groups: &[u16],
    ech_payload_lits: &[u16],
) -> ClientHello {
    let cipher_suites = hello
        .cipher_suites
        .iter()
        .map(|&s| if is_grease(s) { 0x0a0a } else { s })
        .collect();

    let mut extensions: Vec<Ext> = Vec::new();
    for ext in &hello.extensions {
        let data = match ext.ext_type {
            0x0033 => normalize_key_share(ext, drop_share_groups),
            0x000a => {
                // body = u16 list length + u16 groups; drop groups whose
                // share XUN cannot emit (same documented deviation as
                // the key-share list) and recompute the list length.
                let mut out = ext.data[..2].to_vec();
                out.extend(
                    ext.data[2..]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|p| u16::from_be_bytes(*p))
                        .map(|g| if is_grease(g) { 0x0a0a } else { g })
                        .filter(|g| !drop_share_groups.contains(g))
                        .flat_map(|g| g.to_be_bytes()),
                );
                let len = (out.len() - 2) as u16;
                out[..2].copy_from_slice(&len.to_be_bytes());
                out
            }
            0x002b => {
                // body = u8 list length + u16 entries; skip the 1-byte header
                // before pairing, or every chunk misaligns.
                let mut out = vec![ext.data[0]];
                out.extend(
                    ext.data[1..]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|p| u16::from_be_bytes(*p))
                        .map(|v| if is_grease(v) { 0x0a0a } else { v })
                        .flat_map(|v| v.to_be_bytes()),
                );
                out
            }
            0xfe0d => {
                assert_eq!(ext.data[0], 0x00, "ECH GREASE must be an outer hello");
                let kdf = u16::from_be_bytes([ext.data[1], ext.data[2]]);
                let aead = u16::from_be_bytes([ext.data[3], ext.data[4]]);
                assert_eq!(kdf, 0x0001, "ECH GREASE kdf must be HKDF-SHA256");
                // The Firefox parrot picks the suite per handshake from
                // {(AES-128-GCM, 1), (ChaCha20-Poly1305, 3)}; Chrome and
                // Safari always emit 1.
                assert!(
                    aead == 0x0001 || aead == 0x0003,
                    "ECH GREASE aead must be AES-128-GCM or ChaCha20-Poly1305, got {aead}"
                );
                let key_len = u16::from_be_bytes([ext.data[6], ext.data[7]]) as usize;
                assert_eq!(
                    key_len, 32,
                    "ECH GREASE encapsulated key must be X25519-sized"
                );
                let payload_len =
                    u16::from_be_bytes([ext.data[8 + key_len], ext.data[9 + key_len]]) as usize;
                assert!(
                    ech_payload_lits.contains(&(payload_len as u16)),
                    "ECH GREASE payload len {payload_len} outside candidate set {ech_payload_lits:?}"
                );
                // Canonical body: suite fixed, all randomness zeroed, the
                // payload reduced to an empty list.
                let mut canonical = vec![0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x20];
                canonical.extend_from_slice(&[0u8; 32]);
                canonical.extend_from_slice(&[0x00, 0x00]);
                canonical
            }
            _ => ext.data.clone(),
        };
        let wire_type = if is_grease(ext.ext_type) {
            0x0a0a
        } else {
            ext.ext_type
        };
        extensions.push(Ext {
            ext_type: wire_type,
            data,
        });
    }

    ClientHello {
        cipher_suites,
        compression: hello.compression.clone(),
        extensions,
    }
}

/// Zero key-share payloads (length preserved), normalize the GREASE entry,
/// and drop shares for groups neither side can offer.
fn normalize_key_share(ext: &Ext, drop_groups: &[u16]) -> Vec<u8> {
    let mut cursor = &ext.data[..];
    let list_len = u16::from_be_bytes([cursor[0], cursor[1]]) as usize;
    cursor = &cursor[2..];
    let list = &cursor[..list_len];

    let mut out = Vec::new();
    let mut share_cursor = list;
    while !share_cursor.is_empty() {
        let group = u16::from_be_bytes([share_cursor[0], share_cursor[1]]);
        let payload_len = u16::from_be_bytes([share_cursor[2], share_cursor[3]]) as usize;
        let entry = &share_cursor[..4 + payload_len];
        share_cursor = &share_cursor[4 + payload_len..];
        if drop_groups.contains(&group) {
            continue;
        }
        if is_grease(group) {
            out.extend_from_slice(&[0x0a, 0x0a, 0x00, 0x01, 0x00]);
        } else {
            out.extend_from_slice(&entry[..4]);
            let zeroed = out.len() + payload_len;
            out.resize(zeroed, 0u8);
        }
    }

    let mut data = Vec::with_capacity(2 + out.len());
    data.extend_from_slice(&(out.len() as u16).to_be_bytes());
    data.extend_from_slice(&out);
    data
}

/// Sort the non-bookend extensions so the Chrome per-handshake shuffle does
/// not matter; GREASE slots stay at their positions.
fn sort_middle(extensions: Vec<Ext>) -> (Option<Ext>, Vec<Ext>, Option<Ext>) {
    let mut exts = extensions;
    let leading = if exts.first().is_some_and(|e| is_grease(e.ext_type)) {
        Some(exts.remove(0))
    } else {
        None
    };
    let trailing = if exts.last().is_some_and(|e| is_grease(e.ext_type)) {
        Some(exts.pop().unwrap())
    } else {
        None
    };
    exts.sort_by_key(|e| (e.ext_type, e.data.clone()));
    (leading, exts, trailing)
}

/// Build the XUN side ClientHello for a preset (deterministic fake keys;
/// all key payloads are zeroed by normalization anyway).
fn build_ours(fingerprint: xray_tls::fingerprint::Fingerprint) -> Vec<u8> {
    let mut mlkem = Box::new([0x22u8; 1184]);
    mlkem[0] = 0x23; // non-uniform, so a copy-paste bug would show
    ClientHelloBuilder::new(fingerprint)
        .server_name(SERVER_NAME)
        .public_key([0x11u8; 32])
        .mlkem_encaps_key(*mlkem)
        .build()
        .to_vec()
}

fn assert_golden_match(name: &str, ours: &[u8], golden: &[u8], ech_payload_lens: &[u16]) {
    // Shared deviations: the Firefox parrot's P-256 key share has no
    // XUN counterpart (see Fingerprint::key_shares).
    let ours = normalize(
        &parse_client_hello(&client_hello_body(ours)),
        &[0x0017],
        ech_payload_lens,
    );
    let golden = normalize(
        &parse_client_hello(&client_hello_body(golden)),
        &[0x0017],
        ech_payload_lens,
    );

    let (ours_lead, mut ours_mid, ours_trail) = sort_middle(ours.extensions);
    let (golden_lead, mut golden_mid, golden_trail) = sort_middle(golden.extensions);

    if name == "chrome_133" {
        // Chrome alone shuffles its middle extensions per handshake.
        ours_mid.sort_by_key(|e| (e.ext_type, e.data.clone()));
        golden_mid.sort_by_key(|e| (e.ext_type, e.data.clone()));
    }

    assert_eq!(
        ours.cipher_suites, golden.cipher_suites,
        "{name}: cipher suites"
    );
    assert_eq!(ours.compression, golden.compression, "{name}: compression");
    assert_eq!(ours_lead, golden_lead, "{name}: leading GREASE extension");
    assert_eq!(
        ours_trail, golden_trail,
        "{name}: trailing GREASE extension"
    );
    assert_eq!(ours_mid.len(), golden_mid.len(), "{name}: extension count");
    for (i, (o, g)) in ours_mid.iter().zip(golden_mid.iter()).enumerate() {
        let (ot, gt) = (o.ext_type, g.ext_type);
        assert_eq!(o, g, "{name}: extension #{i} ({ot:#06x} vs {gt:#06x})");
    }
}

// Golden capture (ignored; needs the xray-core binary)

/// VLESS+REALITY outbound with the given fingerprint; the "server" is our
/// capture listener, so the handshake fails right after ClientHello — which is
/// all we record.
fn core_client_config(socks_port: u16, capture_port: u16, fingerprint: &str) -> String {
    format!(
        r#"{{
    "log": {{"loglevel": "warning"}},
    "inbounds": [
        {{
            "listen": "127.0.0.1",
            "port": {socks_port},
            "protocol": "socks",
            "settings": {{"udp": false}},
            "tag": "socks-in"
        }}
    ],
    "outbounds": [
        {{
            "protocol": "vless",
            "settings": {{
                "vnext": [
                    {{
                        "address": "127.0.0.1",
                        "port": {capture_port},
                        "users": [
                            {{"id": "{uuid}", "encryption": "none", "flow": ""}}
                        ]
                    }}
                ]
            }},
            "streamSettings": {{
                "network": "tcp",
                "security": "reality",
                "realitySettings": {{
                    "fingerprint": "{fingerprint}",
                    "serverName": "{server_name}",
                    "publicKey": "{public_key}",
                    "shortId": "{short_id}"
                }}
            }},
            "tag": "vless-reality-out"
        }}
    ]
}}"#,
        capture_port = capture_port,
        socks_port = socks_port,
        uuid = UUID,
        fingerprint = fingerprint,
        server_name = SERVER_NAME,
        public_key = PUBLIC_KEY,
        short_id = SHORT_ID,
    )
}

/// Capture one ClientHello from the real xray-core utls client.
fn capture_client_hello(fingerprint: &str) -> Vec<u8> {
    let listener = TcpListener::bind(("127.0.0.1", CAPTURE_PORT)).expect("bind capture listener");
    listener.set_nonblocking(true).expect("set nonblocking");

    let config = write_config(
        &format!("xray-tls-golden-{fingerprint}.json"),
        &core_client_config(SOCKS_PORT, CAPTURE_PORT, fingerprint),
    );
    let mut child = Command::new(xray_core_bin())
        .args(["run", "-c", config.to_str().unwrap()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn xray-core");

    let deadline = std::time::Instant::now() + Duration::from_secs(15);

    // The VLESS outbound dials on demand: drive one no-auth SOCKS5 CONNECT
    // through the inbound so xray-core performs the REALITY handshake against
    // the capture listener. The proxy reply never arrives (we do not respond
    // to the tunnel); only the outbound ClientHello matters.
    let mut socks = loop {
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", SOCKS_PORT)) {
            break stream;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("xray-core SOCKS inbound never came up");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    socks
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socks.write_all(&[0x05, 0x01, 0x00]).expect("socks greet");
    let mut method = [0u8; 2];
    socks.read_exact(&mut method).expect("socks method reply");
    assert_eq!(method, [0x05, 0x00], "socks inbound must pick no-auth");
    socks
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90])
        .expect("socks connect request");

    let (mut stream, _) = loop {
        if let Ok(accepted) = listener.accept() {
            break accepted;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("xray-core never connected to the capture listener");
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).expect("read record header");
    let record_len = ((header[3] as usize) << 8) | header[4] as usize;
    let mut rest = vec![0u8; record_len];
    stream.read_exact(&mut rest).expect("read record body");

    let mut record = header.to_vec();
    record.extend_from_slice(&rest);
    let _ = child.kill();
    let _ = child.wait();
    record
}

fn write_config(name: &str, content: &str) -> PathBuf {
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, content).expect("write config");
    path
}

#[test]
#[ignore]
fn regenerate_goldens() {
    std::fs::create_dir_all(golden_dir()).expect("create golden dir");
    for fingerprint in ["chrome", "firefox", "safari"] {
        let record = capture_client_hello(fingerprint);
        let mut hex = String::with_capacity(record.len() * 2);
        for byte in &record {
            hex.push_str(&format!("{byte:02x}"));
        }
        let path = golden_dir().join(format!("{fingerprint}_auto.hex"));
        std::fs::write(&path, hex).expect("write golden");
        println!("wrote {} ({} bytes)", path.display(), record.len());
    }
}

// Comparison (default run, offline)

fn load_golden(name: &str) -> Vec<u8> {
    let path = golden_dir().join(format!("{name}.hex"));
    let hex = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("golden {path:?} missing (run the ignored regenerate_goldens test): {e}")
    });
    let hex = hex.trim();
    assert!(hex.len().is_multiple_of(2), "odd hex length in {path:?}");
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("valid hex"))
        .collect()
}

#[test]
fn golden_chrome_133_matches_utls() {
    let ours = build_ours(ChromeFingerprint::chrome_133().fingerprint().clone());
    let golden = load_golden("chrome_auto");
    assert_golden_match("chrome_133", &ours, &golden, &[144, 176, 208, 240]);
}

#[test]
fn golden_firefox_148_matches_utls() {
    let ours = build_ours(FirefoxFingerprint::firefox_148().fingerprint().clone());
    let golden = load_golden("firefox_auto");
    assert_golden_match("firefox_148", &ours, &golden, &[239]);
}

#[test]
fn golden_safari_26_3_matches_utls() {
    let ours = build_ours(SafariFingerprint::safari_26_3().fingerprint().clone());
    let golden = load_golden("safari_auto");
    assert_golden_match("safari_26_3", &ours, &golden, &[]);
}

// Preset / runtime coupling (offline, no capture involved)

/// Group codes listed in a supported_groups (`0x000a`) or key_share
/// (`0x0033`) extension body.
fn group_codes(hello: &ClientHello, ext_type: u16) -> Vec<u16> {
    let ext = hello
        .extensions
        .iter()
        .find(|e| e.ext_type == ext_type)
        .unwrap_or_else(|| panic!("missing extension {ext_type:#06x}"));
    let mut cursor = &ext.data[2..]; // skip the u16 list length
    if ext_type != 0x0033 {
        return cursor
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u16::from_be_bytes(*p))
            .collect();
    }
    let mut groups = Vec::new();
    while !cursor.is_empty() {
        let group = u16::from_be_bytes([cursor[0], cursor[1]]);
        let payload_len = u16::from_be_bytes([cursor[2], cursor[3]]) as usize;
        groups.push(group);
        cursor = &cursor[4 + payload_len..];
    }
    groups
}

/// The Chrome preset declares X25519MLKEM768 in both `supported_groups` and
/// `key_shares`, but the builder emits the hybrid share only when an
/// encapsulation key was supplied. Without one the group must leave
/// `supported_groups` as well: a server that prefers it answers
/// HelloRetryRequest, which the REALITY handshake cannot follow. The
/// golden comparisons above are blind to this — they always supply a key.
#[test]
fn chrome_133_drops_mlkem768_without_an_encapsulation_key() {
    let preset = ChromeFingerprint::chrome_133().fingerprint().clone();
    assert!(
        preset.supported_groups.contains(&0x11ec) && preset.key_shares.contains(&0x11ec),
        "preset no longer declares X25519MLKEM768, so this test would be vacuous"
    );

    let keyless = ClientHelloBuilder::new(preset.clone())
        .server_name(SERVER_NAME)
        .public_key([0x11u8; 32])
        .build();
    let keyless = parse_client_hello(&client_hello_body(&keyless));
    let groups = group_codes(&keyless, 0x000a);
    assert!(
        !groups.contains(&0x11ec),
        "keyless supported_groups still advertises X25519MLKEM768: {groups:?}"
    );
    assert!(
        groups.contains(&0x001d),
        "keyless supported_groups lost X25519: {groups:?}"
    );
    let shares: Vec<u16> = group_codes(&keyless, 0x0033)
        .into_iter()
        .filter(|g| !is_grease(*g))
        .collect();
    assert_eq!(shares, vec![0x001d], "keyless key_share");

    let keyed = parse_client_hello(&client_hello_body(&build_ours(preset)));
    let groups = group_codes(&keyed, 0x000a);
    assert!(
        groups.contains(&0x11ec) && groups.contains(&0x001d),
        "keyed supported_groups: {groups:?}"
    );
    let shares: Vec<u16> = group_codes(&keyed, 0x0033)
        .into_iter()
        .filter(|g| !is_grease(*g))
        .collect();
    assert_eq!(shares, vec![0x11ec, 0x001d], "keyed key_share");
}
