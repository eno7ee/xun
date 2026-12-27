//! Wire roundtrip contract tests
//! (docs/design/security-interop-verification.md).
//!
//! Each wire structure must satisfy, through the public API only:
//! - legal: parse(encode(x)) restores every field;
//! - truncated: every proper wire prefix is a parse error, never a panic;
//! - lying lengths: a length byte announcing more bytes than the buffer
//!   holds is a parse error, never a panic.
//!
//! In-module unit tests own golden vectors and single-error-case coverage
//! (`protocol.rs`, `mux.rs`, `addons.rs`, `udp.rs`); this file is the
//! systematic roundtrip pass over the whole surface.

use bytes::{BufMut, Bytes, BytesMut};
use xray_vless::addons::{FLOW_VISION, VlessAddons};
use xray_vless::mux::{Frame, FrameMetadata, MuxTarget, TargetNetwork, parse_frame};
use xray_vless::protocol::{Address, Command, Destination, Uuid, VlessRequest, VlessResponse};
use xray_vless::{PROTOCOL_VERSION, VlessError, mux};

/// Fixed non-secret test identity for wire fixtures only.
fn test_uuid() -> Uuid {
    Uuid::parse("090a5f8e-87b1-4c41-af6c-a1484d55b10c").unwrap()
}

/// One address per wire family (IPv4 / IPv6 / domain).
fn sample_addresses() -> Vec<Address> {
    vec![
        Address::IPv4([192, 0, 2, 1]),
        Address::IPv6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        Address::Domain("example.invalid".into()),
    ]
}

/// Legal roundtrip across the command × address matrix with full field
/// equality (Mux handled separately: its wire form omits port/address and
/// the parser reconstructs the canonical v1.mux.cool target).
#[test]
fn request_roundtrip_restores_every_field() {
    let addon = Bytes::from(VlessAddons::flow(FLOW_VISION).encode());
    for command in [Command::Tcp, Command::Udp] {
        for address in &sample_addresses() {
            let request = VlessRequest {
                version: PROTOCOL_VERSION,
                uuid: test_uuid(),
                addon: addon.clone(),
                command,
                port: 443,
                address: address.clone(),
            };
            let mut buf = BytesMut::new();
            request.write_to(&mut buf).unwrap();
            let parsed = VlessRequest::parse(&mut buf.freeze()).unwrap();

            assert_eq!(parsed.version, request.version);
            assert_eq!(parsed.uuid, request.uuid);
            assert_eq!(parsed.addon, request.addon);
            assert_eq!(parsed.command, request.command);
            assert_eq!(parsed.port, request.port);
            assert_eq!(parsed.address, request.address);
            assert_eq!(parsed.flow().as_deref(), Some(FLOW_VISION));
        }
    }
}

/// Mux headers round-trip through the canonical reconstruction: the
/// encoder omits port/address, the parser restores v1.mux.cool:9527.
#[test]
fn mux_request_roundtrip_reconstructs_canonical_target() {
    let request = VlessRequest {
        version: PROTOCOL_VERSION,
        uuid: test_uuid(),
        addon: Bytes::new(),
        command: Command::Mux,
        port: mux::MUX_COOL_PORT,
        address: Address::Domain(mux::MUX_COOL_ADDRESS.into()),
    };
    let mut buf = BytesMut::new();
    request.write_to(&mut buf).unwrap();
    let parsed = VlessRequest::parse(&mut buf.freeze()).unwrap();

    assert_eq!(parsed.uuid, request.uuid);
    assert_eq!(parsed.addon, request.addon);
    assert_eq!(parsed.command, Command::Mux);
    assert_eq!(parsed.port, request.port);
    assert_eq!(parsed.address, request.address);
}

/// A response whose addon length announces payload bytes round-trips once
/// those bytes are on the wire (parse consumes all of them).
#[test]
fn response_roundtrip_with_addon() {
    let response = VlessResponse {
        version: PROTOCOL_VERSION,
        addon_len: 7,
    };
    let mut buf = BytesMut::new();
    response.write_to(&mut buf);
    buf.put_slice(&[0xABu8; 7]);
    let mut wire = buf.freeze();

    let parsed = VlessResponse::parse(&mut wire).unwrap();
    assert_eq!(parsed.version, response.version);
    assert_eq!(parsed.addon_len, response.addon_len);
    assert!(wire.is_empty());
}

/// Maximal-shape mux frame (New + DATA + UDP target + Global ID + chunk)
/// round-trips through the public `parse_frame` entry with full equality.
#[test]
fn mux_frame_roundtrip_with_global_id_and_payload() {
    let mut metadata = FrameMetadata::new_session(
        0,
        MuxTarget {
            network: TargetNetwork::Udp,
            destination: Destination::new(Address::IPv4([8, 8, 8, 8]), 53),
        },
    );
    metadata.global_id = Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    let frame = Frame::data(metadata, Bytes::from_static(b"query"));

    let mut buf = BytesMut::new();
    frame.encode(&mut buf).unwrap();
    let parsed = parse_frame(&mut buf).unwrap().unwrap();

    assert_eq!(parsed, frame);
    assert!(buf.is_empty());
}

/// Every proper prefix of a request header is a clean parse error: the
/// systematic truncation property, for all address families plus the
/// address-less Mux form. Nothing panics.
#[test]
fn request_parse_rejects_every_truncated_prefix() {
    let mut requests: Vec<VlessRequest> = sample_addresses()
        .into_iter()
        .map(|address| VlessRequest {
            version: PROTOCOL_VERSION,
            uuid: test_uuid(),
            addon: Bytes::new(),
            command: Command::Tcp,
            port: 443,
            address,
        })
        .collect();
    requests.push(VlessRequest {
        version: PROTOCOL_VERSION,
        uuid: test_uuid(),
        addon: Bytes::new(),
        command: Command::Mux,
        port: mux::MUX_COOL_PORT,
        address: Address::Domain(mux::MUX_COOL_ADDRESS.into()),
    });

    for request in requests {
        let wire = request.to_bytes().unwrap();
        for end in 0..wire.len() {
            let mut view: &[u8] = &wire[..end];
            assert!(
                VlessRequest::parse(&mut view).is_err(),
                "a {end}-byte header prefix parsed"
            );
        }
    }
}

/// Addons are length-prefixed by one byte: 255 round-trips, 256 is rejected
/// before any byte reaches the destination buffer.
#[test]
fn request_addon_length_is_bounded_to_255() {
    let max_addon = Bytes::from(vec![0xABu8; 255]);
    let mut request = VlessRequest {
        version: PROTOCOL_VERSION,
        uuid: test_uuid(),
        addon: max_addon.clone(),
        command: Command::Tcp,
        port: 443,
        address: Address::Domain("example.invalid".into()),
    };
    let wire = request.to_bytes().unwrap();
    assert_eq!(wire[17], 255);
    let mut view: &[u8] = &wire;
    let parsed = VlessRequest::parse(&mut view).unwrap();
    assert_eq!(parsed.addon, max_addon);
    assert!(view.is_empty());

    request.addon = Bytes::from(vec![0xABu8; 256]);
    let mut buf = BytesMut::from(&b"keep"[..]);
    let before = buf.clone();
    assert!(request.write_to(&mut buf).is_err());
    assert_eq!(buf.as_ref(), before.as_ref());
    assert!(request.to_bytes().is_err());
}

/// A request whose addon length announces more bytes than the buffer holds
/// is a clean `BufferTooShort`, not a panic and not a short read.
#[test]
fn request_parse_rejects_lying_addon_length() {
    let mut buf = BytesMut::new();
    buf.put_u8(PROTOCOL_VERSION);
    buf.put_slice(&[0u8; 16]);
    buf.put_u8(200);
    buf.put_slice(&[0xABu8; 3]);
    assert!(matches!(
        VlessRequest::parse(&mut buf.freeze()),
        Err(VlessError::BufferTooShort {
            needed: 200,
            available: 3
        })
    ));
}

/// A response shorter than its fixed two bytes, or announcing addon bytes
/// that are not there, is a clean `BufferTooShort`.
#[test]
fn response_parse_rejects_truncation_and_lying_addon_length() {
    assert!(VlessResponse::parse(&mut BytesMut::new().freeze()).is_err());

    let mut one = BytesMut::new();
    one.put_u8(PROTOCOL_VERSION);
    assert!(VlessResponse::parse(&mut one.freeze()).is_err());

    let mut lying = BytesMut::new();
    lying.put_u8(PROTOCOL_VERSION);
    lying.put_u8(10);
    assert!(matches!(
        VlessResponse::parse(&mut lying.freeze()),
        Err(VlessError::BufferTooShort {
            needed: 10,
            available: 0
        })
    ));
}

/// Every proper prefix of an address on the wire is a clean parse error,
/// for all three address families.
#[test]
fn address_parse_rejects_every_truncated_prefix() {
    for address in sample_addresses() {
        let mut buf = BytesMut::new();
        address.write_to(&mut buf).unwrap();
        let wire = buf.freeze();
        for end in 0..wire.len() {
            let mut view: &[u8] = &wire[..end];
            assert!(
                Address::parse(&mut view).is_err(),
                "a {end}-byte address prefix parsed"
            );
        }
    }
}

/// A domain length byte announcing more than the buffer holds, and a
/// domain payload that is not UTF-8, are clean errors.
#[test]
fn address_parse_rejects_lying_domain_length_and_bad_utf8() {
    let mut wire = {
        let mut buf = BytesMut::new();
        Address::Domain("abcd".into()).write_to(&mut buf).unwrap();
        buf
    };
    let family_byte = wire[0];
    wire[1] = 255; // the length byte now lies beyond the buffer
    let mut view: &[u8] = &wire;
    assert!(matches!(
        Address::parse(&mut view),
        Err(VlessError::BufferTooShort { .. })
    ));

    let mut buf = BytesMut::new();
    buf.put_u8(family_byte);
    buf.put_u8(2);
    buf.put_slice(&[0xff, 0xfe]); // invalid UTF-8 with an honest length
    assert!(Address::parse(&mut buf.freeze()).is_err());
}
