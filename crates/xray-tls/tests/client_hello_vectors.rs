//! ClientHello parsing integration tests with real test vectors.
//!
//! These test vectors are based on real TLS 1.3 ClientHello messages.

use xray_tls::handshake::{ClientHello, SESSION_ID_LENGTH_OFFSET, SESSION_ID_OFFSET};
use xray_tls::record::{ContentType, RECORD_HEADER_SIZE, TlsRecord};

/// Test vector 1: TLS 1.3 ClientHello with X25519 key share
/// SNI: example.com
/// Session ID: 32 bytes (random)
/// Key Share: X25519
const CLIENT_HELLO_VECTOR_1: &[u8] = &[
    // === TLS Record Header (5 bytes) ===
    0x16, // ContentType: Handshake (22)
    0x03, 0x01, // Legacy version: TLS 1.0
    0x00, 0xeb, // Length: 235 bytes (handshake header 4 + body 231)
    // === Handshake Header (4 bytes) ===
    0x01, // HandshakeType: ClientHello (1)
    0x00, 0x00, 0xe7, // Length: 231 bytes
    // === ClientHello Body===
    // legacy_version (2bytes)
    0x03, 0x03, // TLS 1.2
    // random (32 bytes)
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    // session_id_length (1 byte)
    0x20, // 32 bytes
    // session_id (32 bytes) - this is where REALITY encrypts data
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
    // cipher_suites_length (2 bytes)
    0x00, 0x08, // 8 bytes = 4 cipher suites
    // cipher_suites (8 bytes)
    0x13, 0x01, // TLS_AES_128_GCM_SHA256
    0x13, 0x02, // TLS_AES_256_GCM_SHA384
    0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
    0x00, 0xff, // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
    // compression_methods_length (1 byte)
    0x01, // compression_methods (1 byte)
    0x00, // null compression
    // extensions_length (2 bytes)
    0x00, 0x96, // 150 bytes
    // === Extensions ===
    // Extension: server_name (SNI)
    0x00, 0x00, // type: server_name (0)
    0x00, 0x10, // length: 16 bytes
    0x00, 0x0e, // server_name_list_length: 14 bytes
    0x00, // name_type: host_name (0)
    0x00, 0x0b, // host_name_length: 11 bytes
    0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, // "example.com"
    // Extension: supported_versions
    0x00, 0x2b, // type: supported_versions (43)
    0x00, 0x03, // length: 3 bytes
    0x02, // versions_length: 2 bytes
    0x03, 0x04, // TLS 1.3
    // Extension: supported_groups
    0x00, 0x0a, // type: supported_groups (10)
    0x00, 0x04, // length: 4 bytes
    0x00, 0x02, // groups_length: 2 bytes
    0x00, 0x1d, // x25519
    // Extension: key_share
    0x00, 0x33, // type: key_share (51)
    0x00, 0x26, // length: 38 bytes
    0x00, 0x24, // client_shares_length: 36 bytes
    0x00, 0x1d, // group: x25519 (29)
    0x00, 0x20, // key_exchange_length: 32 bytes
    // X25519 public key (32 bytes)
    0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    // Extension: signature_algorithms
    0x00, 0x0d, // type: signature_algorithms (13)
    0x00, 0x04, // length: 4 bytes
    0x00, 0x02, // algorithms_length: 2 bytes
    0x04, 0x03, // ecdsa_secp256r1_sha256
    // Extension: ec_point_formats
    0x00, 0x0b, // type: ec_point_formats (11)
    0x00, 0x02, // length: 2 bytes
    0x01, // formats_length: 1 byte
    0x00, // uncompressed
    // Padding to reach expected length
    0x00, 0x15, // type: padding (21)
    0x00, 0x37, // length: 55 bytes
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Expected values for test vector 1
const VECTOR_1_SNI: &str = "example.com";
const VECTOR_1_SESSION_ID: &[u8] = &[
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
];
const VECTOR_1_X25519_KEY: &[u8] = &[
    0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
];

#[test]
fn test_parse_client_hello_vector_1() {
    // Skip record header, parse handshake directly
    let handshake_data = &CLIENT_HELLO_VECTOR_1[RECORD_HEADER_SIZE..];
    let mut cursor = handshake_data;

    let client_hello = ClientHello::parse(&mut cursor).expect("Failed to parse ClientHello");

    assert_eq!(client_hello.legacy_version.major, 3);
    assert_eq!(client_hello.legacy_version.minor, 3);

    assert_eq!(client_hello.session_id.len(), 32);
    assert_eq!(client_hello.session_id.as_bytes(), VECTOR_1_SESSION_ID);
}

#[test]
fn test_extract_sni_vector_1() {
    let handshake_data = &CLIENT_HELLO_VECTOR_1[RECORD_HEADER_SIZE..];
    let mut cursor = handshake_data;

    let client_hello = ClientHello::parse(&mut cursor).expect("Failed to parse ClientHello");

    let sni = client_hello.server_name().expect("SNI should be present");
    assert_eq!(sni, VECTOR_1_SNI);
}

#[test]
fn test_extract_key_share_vector_1() {
    let handshake_data = &CLIENT_HELLO_VECTOR_1[RECORD_HEADER_SIZE..];
    let mut cursor = handshake_data;

    let client_hello = ClientHello::parse(&mut cursor).expect("Failed to parse ClientHello");

    let key_shares = client_hello
        .key_shares()
        .expect("Key shares should be present");
    assert_eq!(key_shares.len(), 1);
    assert!(key_shares[0].is_x25519());

    let x25519_key = client_hello
        .x25519_public_key()
        .expect("X25519 key should be present");
    assert_eq!(&x25519_key[..], VECTOR_1_X25519_KEY);
}

#[test]
fn test_session_id_offset_vector_1() {
    // These offsets are from the start of the TLS record (including record header):
    // Record header (5) + Handshake header (4) + legacy_version (2) + random (32) = 43(session_id_length)
    // Record header (5) + Handshake header (4) + legacy_version (2) + random (32) + session_id_length (1) = 44 (session_id)

    // When accessing from handshake_data (after record header), subtract RECORD_HEADER_SIZE
    let handshake_data = &CLIENT_HELLO_VECTOR_1[RECORD_HEADER_SIZE..];
    let session_id_length_in_handshake = SESSION_ID_LENGTH_OFFSET - RECORD_HEADER_SIZE; // 38
    let session_id_in_handshake = SESSION_ID_OFFSET - RECORD_HEADER_SIZE; // 39

    assert_eq!(handshake_data[session_id_length_in_handshake], 0x20); // 32 bytes

    assert_eq!(
        &handshake_data[session_id_in_handshake..session_id_in_handshake + 32],
        VECTOR_1_SESSION_ID
    );
}

#[test]
fn test_parse_tls_record_vector_1() {
    let mut cursor = CLIENT_HELLO_VECTOR_1;
    let record = TlsRecord::parse(&mut cursor).expect("Failed to parse TLS record");

    assert_eq!(record.content_type, ContentType::Handshake);
    assert_eq!(record.version.major, 3);
    assert_eq!(record.version.minor, 1); // TLS 1.0 in record layer
}

#[test]
fn test_cipher_suites_vector_1() {
    let handshake_data = &CLIENT_HELLO_VECTOR_1[RECORD_HEADER_SIZE..];
    let mut cursor = handshake_data;

    let client_hello = ClientHello::parse(&mut cursor).expect("Failed to parse ClientHello");

    assert_eq!(client_hello.cipher_suites.len(), 4);
    assert_eq!(client_hello.cipher_suites[0].0, 0x1301); // TLS_AES_128_GCM_SHA256
    assert_eq!(client_hello.cipher_suites[1].0, 0x1302); // TLS_AES_256_GCM_SHA384
    assert_eq!(client_hello.cipher_suites[2].0, 0x1303); // TLS_CHACHA20_POLY1305_SHA256
}
