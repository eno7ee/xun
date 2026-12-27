#![no_main]
//! Fuzz the XUDP/mux frame parsers.
//!
//! Mux frames carry multiplexed sub-traffic whose contents are chosen by
//! remote peers after the transport is established. Both entry points are
//! streaming parsers over `BytesMut`; the contract under test is that any
//! byte sequence — truncated, lying-length, or hostile — drains by returning
//! frames, `Ok(None)` for more data, or an error, never a panic or an
//! infinite loop.

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use xray_vless::mux::{parse_frame, parse_packet_frame};

/// Upper bound on frames walked per parser so a stream of maximal frames
/// keeps the harness itself linear and fast.
const MAX_FRAMES_PER_INPUT: usize = 64;

fuzz_target!(|data: &[u8]| {
    let mut buf = BytesMut::from(data);

    for _ in 0..MAX_FRAMES_PER_INPUT {
        match parse_frame(&mut buf) {
            Ok(Some(_)) => continue,
            // Ok(None): the buffer holds a frame prefix only — expected
            // truncation, not a crash. Err: malformed frame — also expected.
            _ => break,
        }
    }

    for _ in 0..MAX_FRAMES_PER_INPUT {
        match parse_packet_frame(&mut buf) {
            Ok(Some(_)) => continue,
            // `parse_packet_frame` consumes frameless keep-alives internally,
            // but the outer loop must still stop on Ok(None) to avoid
            // spinning on an input shorter than one frame.
            _ => break,
        }
    }
});
