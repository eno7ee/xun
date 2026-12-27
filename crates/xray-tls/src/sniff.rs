//! TLS wire markers for inner-TLS detection.
//!
//! Single home of the byte-level patterns the proxy's Vision flow matches
//! against the inner (end-to-end TLS) stream. A wire-level change lands here,
//! next to the record and handshake modules that produce and consume the same
//! bytes.

use crate::record::{ContentType, RECORD_HEADER_SIZE};

/// Record-header prefix of a ClientHello flight: handshake record with
/// legacy version major 3 (any minor version byte is tolerated here).
pub const CLIENT_HELLO_RECORD_START: [u8; 2] = [ContentType::Handshake.to_byte(), 0x03];

/// Record-header prefix of a ServerHello record: handshake record with the
/// TLS 1.2 legacy version `0x0303`.
pub const SERVER_HELLO_RECORD_START: [u8; 3] = [ContentType::Handshake.to_byte(), 0x03, 0x03];

/// Record-header prefix of an application-data record with the TLS 1.2
/// legacy version `0x0303`: the first inner record after the handshake.
pub const APPLICATION_DATA_RECORD_START: [u8; 3] =
    [ContentType::ApplicationData.to_byte(), 0x03, 0x03];

/// The ServerHello `supported_versions` extension as it appears on the wire:
/// type `0x002b`, list length 2, TLS 1.3 version `0x0304`.
pub const TLS13_SUPPORTED_VERSIONS_MARKER: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];

/// TLS 1.3 AEAD cipher suites for which direct copy is enabled;
/// `TLS_AES_128_CCM_8_SHA256` is excluded.
pub const TLS13_AEAD_CIPHER_SUITES: [u16; 4] = [0x1301, 0x1302, 0x1303, 0x1304];

/// Length of a complete TLS record at the buffer start (`RECORD_HEADER_SIZE`
/// header + payload), or `None` while the header or body is incomplete.
pub fn complete_record_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < RECORD_HEADER_SIZE {
        return None;
    }
    let total = RECORD_HEADER_SIZE + u16::from_be_bytes([buf[3], buf[4]]) as usize;
    (buf.len() >= total).then_some(total)
}
