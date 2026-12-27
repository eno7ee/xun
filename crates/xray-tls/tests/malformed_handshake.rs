//! Malformed-handshake negative tests.
//!
//! Regression guard for the remote-input bounds fix in `handshake.rs`:
//! most cases below used to panic (bytes' `Buf` getters panic on
//! underrun) instead of returning an error; the rest close holes where a
//! malformed length was silently accepted. With `panic = "abort"` in the
//! release profile the panic class was a remote DoS on any
//! handshake-facing surface.

use bytes::BytesMut;
use xray_tls::TlsError;
use xray_tls::handshake::{ClientHello, ServerHello};

/// Wrap a handshake body into a handshake message (type + 3-byte length).
fn message(msg_type: u8, body: &[u8]) -> BytesMut {
    let len = body.len();
    let mut buf = BytesMut::new();
    buf.extend_from_slice(&[
        msg_type,
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
    ]);
    buf.extend_from_slice(body);
    buf
}

/// Well-formed minimal ClientHello body: version + random + empty session
/// ID + one cipher suite + one compression method + empty extensions.
fn minimal_client_hello_body() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy version
    body.extend_from_slice(&[0xaa; 32]); // random
    body.push(0x00); // session id length
    body.extend_from_slice(&[0x00, 0x02]); // cipher suites length
    body.extend_from_slice(&[0x13, 0x01]); // one cipher suite
    body.push(0x01); // compression methods length
    body.push(0x00); // null compression
    body.extend_from_slice(&[0x00, 0x00]); // extensions length
    body
}

/// Well-formed minimal ServerHello body (same layout, one suite).
fn minimal_server_hello_body() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy version
    body.extend_from_slice(&[0xbb; 32]); // random
    body.push(0x00); // session id length
    body.extend_from_slice(&[0x13, 0x01]); // cipher suite
    body.push(0x00); // compression method
    body.extend_from_slice(&[0x00, 0x00]); // extensions length
    body
}

const TOO_SHORT: &str = "expected BufferTooShort";

// ClientHello

#[test]
fn client_hello_empty_body_errors_not_panics() {
    let mut buf = message(0x01, &[]);
    let err = ClientHello::parse(&mut buf).expect_err("empty body must not parse");
    assert!(matches!(err, TlsError::BufferTooShort { .. }), "{err:?}");
}

#[test]
fn client_hello_truncated_random_errors() {
    let mut body = minimal_client_hello_body();
    body.truncate(20); // cut inside the random field
    let mut buf = message(0x01, &body);
    let err = ClientHello::parse(&mut buf).expect_err(TOO_SHORT);
    assert!(matches!(err, TlsError::BufferTooShort { .. }), "{err:?}");
}

#[test]
fn client_hello_session_id_length_lies_errors() {
    // Claim 32 session id bytes, provide none.
    let mut body = minimal_client_hello_body();
    body[2 + 32] = 32;
    let mut buf = message(0x01, &body);
    let err = ClientHello::parse(&mut buf).expect_err(TOO_SHORT);
    assert!(matches!(err, TlsError::BufferTooShort { .. }), "{err:?}");
}

#[test]
fn client_hello_session_id_over_limit_rejected() {
    // 33 > SessionId::MAX_LEN, bytes actually present so the only guard
    // is the explicit cap.
    let mut body = minimal_client_hello_body();
    body[2 + 32] = 33;
    body.resize(2 + 32 + 1 + 33, 0);
    let mut buf = message(0x01, &body);
    let err = ClientHello::parse(&mut buf).expect_err("over-limit session id must be rejected");
    assert!(matches!(err, TlsError::InvalidHandshake(_)), "{err:?}");
}

#[test]
fn client_hello_truncated_cipher_suites_errors() {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0xaa; 32]);
    body.push(0x00); // session id length
    body.extend_from_slice(&[0x00, 0x04]); // two suites claimed
    body.extend_from_slice(&[0x13, 0x01]); // one suite present
    let mut buf = message(0x01, &body);
    let err = ClientHello::parse(&mut buf).expect_err(TOO_SHORT);
    assert!(matches!(err, TlsError::BufferTooShort { .. }), "{err:?}");
}

#[test]
fn client_hello_compression_length_lies_errors() {
    // Claim 255 compression bytes, provide none.
    let mut body = minimal_client_hello_body();
    let comp_len_off = 2 + 32 + 1 + 2 + 2;
    body[comp_len_off] = 0xff;
    let mut buf = message(0x01, &body);
    let err = ClientHello::parse(&mut buf).expect_err(TOO_SHORT);
    assert!(matches!(err, TlsError::BufferTooShort { .. }), "{err:?}");
}

#[test]
fn client_hello_extension_length_lies_errors() {
    // Claim 8 extension bytes, provide none.
    let mut body = minimal_client_hello_body();
    let n = body.len();
    body[n - 2] = 0x00;
    body[n - 1] = 0x08;
    let mut buf = message(0x01, &body);
    let err = ClientHello::parse(&mut buf).expect_err(TOO_SHORT);
    assert!(matches!(err, TlsError::BufferTooShort { .. }), "{err:?}");
}

#[test]
fn client_hello_declared_length_exceeds_buffer_errors() {
    let mut buf = BytesMut::new();
    buf.extend_from_slice(&[0x01, 0x00, 0xff, 0xff]);
    buf.extend_from_slice(&minimal_client_hello_body());
    let err = ClientHello::parse(&mut buf).expect_err(TOO_SHORT);
    assert!(matches!(err, TlsError::BufferTooShort { .. }), "{err:?}");
}

#[test]
fn client_hello_minimal_body_still_parses() {
    let body = minimal_client_hello_body();
    let mut buf = message(0x01, &body);
    let ch = ClientHello::parse(&mut buf).expect("minimal ClientHello must parse");
    assert!(ch.session_id.is_empty());
    assert_eq!(ch.cipher_suites.len(), 1);
    assert_eq!(ch.compression_methods.len(), 1);
    assert!(ch.extensions.is_empty());
}

// ServerHello

#[test]
fn server_hello_empty_body_errors_not_panics() {
    let mut buf = message(0x02, &[]);
    let err = ServerHello::parse(&mut buf).expect_err("empty body must not parse");
    assert!(matches!(err, TlsError::BufferTooShort { .. }), "{err:?}");
}

#[test]
fn server_hello_session_id_length_lies_errors() {
    let mut body = minimal_server_hello_body();
    body[2 + 32] = 32;
    let mut buf = message(0x02, &body);
    let err = ServerHello::parse(&mut buf).expect_err(TOO_SHORT);
    assert!(matches!(err, TlsError::BufferTooShort { .. }), "{err:?}");
}

#[test]
fn server_hello_session_id_over_limit_rejected() {
    let mut body = minimal_server_hello_body();
    body[2 + 32] = 200;
    body.resize(2 + 32 + 1 + 200, 0);
    let mut buf = message(0x02, &body);
    let err = ServerHello::parse(&mut buf).expect_err("over-limit session id must be rejected");
    assert!(matches!(err, TlsError::InvalidHandshake(_)), "{err:?}");
}

#[test]
fn server_hello_truncated_cipher_suite_errors() {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0xbb; 32]);
    body.push(0x00);
    let mut buf = message(0x02, &body);
    let err = ServerHello::parse(&mut buf).expect_err(TOO_SHORT);
    assert!(matches!(err, TlsError::BufferTooShort { .. }), "{err:?}");
}

#[test]
fn server_hello_extension_length_lies_errors() {
    let mut body = minimal_server_hello_body();
    let n = body.len();
    body[n - 2] = 0x00;
    body[n - 1] = 0x10; // claim 16 extension bytes, none present
    let mut buf = message(0x02, &body);
    let err = ServerHello::parse(&mut buf).expect_err(TOO_SHORT);
    assert!(matches!(err, TlsError::BufferTooShort { .. }), "{err:?}");
}

#[test]
fn server_hello_minimal_body_still_parses() {
    let body = minimal_server_hello_body();
    let mut buf = message(0x02, &body);
    let sh = ServerHello::parse(&mut buf).expect("minimal ServerHello must parse");
    assert!(sh.session_id.is_empty());
    assert_eq!(sh.cipher_suite.0, 0x1301);

    // Without any extension block (body ends after compression method).
    let trimmed = &body[..body.len() - 2];
    let mut buf2 = message(0x02, trimmed);
    let sh2 = ServerHello::parse(&mut buf2).expect("extension-less ServerHello must parse");
    assert!(sh2.extensions.is_empty());
}
