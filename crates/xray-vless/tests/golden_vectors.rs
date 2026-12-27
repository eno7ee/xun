//! Golden wire vectors captured from pinned xray-core v26.11.9. Capture
//! design: `docs/design/security-interop-verification.md`; use-case table
//! `docs/06-compatibility.md` (G01–G03).
//!
//! The hex files in `vectors/` are verbatim byte streams the reference
//! binary emitted on a plain VLESS link (`security=none`). These tests are
//! the permanent contract: the XUN parsers must accept every vector and
//! recover the expected semantic fields. Only the shared interop test
//! credential appears in the vectors; rs-side emission is covered by the
//! black-box interop tests (mux_interop, xudp_interop, udp_interop).
//!
//! Wire facts these vectors pin down live in docs/01a-protocol-details.md
//! (§7.2 datagram framing, §8.1 header-less mux request, §8.2 frame layout).

use bytes::BytesMut;
use xray_vless::mux::{Frame, SessionStatus, TargetNetwork, parse_frame};
use xray_vless::protocol::{Address, Command, Destination, VlessRequest};

/// Shared interop test credential (also in `mux_interop.rs`).
const UUID: &str = "12345678-1234-1234-1234-123456789abc";
/// Domain the domain-form header carries (never resolved).
const DOMAIN_TARGET: &str = "golden.test";
/// Destination port encoded in the TCP request headers and mux target.
const CAPTURE_PORT: u16 = 19710;
/// Destination carried by the command=2 UDP request header.
const UDP_DEST_PORT: u16 = 19711;

const PAYLOAD_1: &[u8] = b"golden-probe-1";
const PAYLOAD_2: &[u8] = b"golden-probe-2";
const UDP_PAYLOAD_1: &[u8] = b"golden-udp-1";
const UDP_PAYLOAD_2: &[u8] = b"golden-udp-2";

fn decode(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str.trim()).unwrap_or_else(|e| panic!("committed vector is not valid hex: {e}"))
}

/// G01: `VlessRequest::parse` must accept the captured header and recover
/// every semantic field; the payload tail must stay untouched.
fn assert_request(bytes: &[u8], expected_address: Address, expected_command: Command) {
    let mut buf = BytesMut::from(bytes);
    let request =
        VlessRequest::parse(&mut buf).expect("rs parser rejected the reference request header");
    assert_eq!(request.version, 0);
    assert_eq!(request.uuid.to_string(), UUID);
    assert!(request.addon.is_empty(), "flow-less core emits no addons");
    assert_eq!(request.command, expected_command);
    assert_eq!(request.address, expected_address);
    let expected_port = match expected_command {
        // mux.cool requests carry no address/port on the wire; the parser
        // reconstructs the canonical v1.mux.cool:9527 (docs/01a §8.1).
        Command::Mux => 9527,
        _ => CAPTURE_PORT,
    };
    assert_eq!(request.port, expected_port);
    let tail = buf.to_vec();
    let expected_tail = match expected_command {
        Command::Tcp => PAYLOAD_1,
        // mux/UDP tails are asserted by their own tests.
        _ => return,
    };
    assert_eq!(&tail, expected_tail, "payload tail after the header");
}

#[test]
fn golden_request_header_tcp_ipv4() {
    let bytes = decode(include_str!("vectors/vless_request_tcp_ipv4.hex"));
    assert_request(&bytes, Address::IPv4([127, 0, 0, 1]), Command::Tcp);
}

#[test]
fn golden_request_header_tcp_domain() {
    let bytes = decode(include_str!("vectors/vless_request_tcp_domain.hex"));
    assert_request(
        &bytes,
        Address::Domain(DOMAIN_TARGET.to_owned()),
        Command::Tcp,
    );
}

#[test]
fn golden_request_header_tcp_ipv6() {
    let bytes = decode(include_str!("vectors/vless_request_tcp_ipv6.hex"));
    assert_request(
        &bytes,
        Address::IPv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        Command::Tcp,
    );
}

/// G02: header (command=3, no address on the wire) + two sequential
/// sub-connections: New+DATA(sid 1), End(sid 1), New+DATA(sid 2), End(sid 2),
/// then a clean end of stream.
#[test]
fn golden_mux_frame_sequence() {
    let bytes = decode(include_str!("vectors/mux_frame_sequence.hex"));
    let mut buf = BytesMut::from(&bytes[..]);
    let request = VlessRequest::parse(&mut buf).expect("rs parser rejected the mux request header");
    assert_eq!(request.command, Command::Mux);
    assert!(request.addon.is_empty());

    let target = Destination::new(Address::IPv4([127, 0, 0, 1]), CAPTURE_PORT);
    let expected = [
        (1u16, SessionStatus::New, Some(PAYLOAD_1), true),
        (1, SessionStatus::End, None, false),
        (2, SessionStatus::New, Some(PAYLOAD_2), true),
        (2, SessionStatus::End, None, false),
    ];
    for (index, entry) in expected.iter().enumerate() {
        let (session_id, status, payload, has_target) = *entry;
        let frame: Frame = match parse_frame(&mut buf) {
            Ok(Some(frame)) => frame,
            Ok(None) => panic!("stream ended early at frame #{index}"),
            Err(e) => panic!("rs mux parser rejected captured frame #{index}: {e}"),
        };
        assert_eq!(frame.metadata.session_id, session_id, "frame #{index} sid");
        assert_eq!(frame.metadata.status, status, "frame #{index} status");
        match (has_target, &frame.metadata.target) {
            (true, Some(t)) => {
                assert_eq!(t.network, TargetNetwork::Tcp, "frame #{index} network");
                assert_eq!(t.destination, target, "frame #{index} target");
            }
            (true, None) => panic!("frame #{index}: New frame without target"),
            (false, None) => {}
            (false, Some(other)) => panic!("frame #{index}: unexpected target {other:?}"),
        }
        match (payload, &frame.payload) {
            (None, None) => {}
            (Some(want), Some(got)) => assert_eq!(&**got, want, "frame #{index} payload"),
            (want, got) => panic!(
                "frame #{index} payload mismatch: expected {want:?}, captured {:?}",
                got.as_deref()
            ),
        }
    }
    assert!(
        matches!(parse_frame(&mut buf), Ok(None)),
        "frames after the second End"
    );
    assert!(buf.is_empty(), "trailing bytes after the last frame");
}

/// G03: command=2 header (fixed per-association destination) + two
/// length-prefixed datagrams (docs/01a §7.2), captured with the pinned
/// core's cone rewrite disabled (`XRAY_CONE_DISABLED=true`; the default 666
/// XUDP form is black-box covered in xudp_interop.rs).
#[test]
fn golden_udp_datagrams() {
    let bytes = decode(include_str!("vectors/vless_udp_datagrams.hex"));
    let mut buf = BytesMut::from(&bytes[..]);
    let request = VlessRequest::parse(&mut buf).expect("rs parser rejected the udp request header");
    assert_eq!(request.command, Command::Udp);
    assert_eq!(request.address, Address::IPv4([127, 0, 0, 1]));
    assert_eq!(request.port, UDP_DEST_PORT);

    for (index, payload) in [UDP_PAYLOAD_1, UDP_PAYLOAD_2].into_iter().enumerate() {
        let datagram = xray_vless::udp::parse_datagram(&mut buf)
            .unwrap_or_else(|e| panic!("rs datagram parser rejected datagram #{index}: {e}"))
            .unwrap_or_else(|| panic!("datagram #{index} missing"));
        assert_eq!(&datagram[..], payload, "datagram #{index} payload");
    }
    assert!(
        matches!(xray_vless::udp::parse_datagram(&mut buf), Ok(None)),
        "frames after the second datagram"
    );
    assert!(buf.is_empty(), "trailing bytes after the datagrams");
}
