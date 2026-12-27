//! UDP datagram framing for VLESS UDP associations.
//!
//! Over a VLESS UDP association (request command 2), every datagram travels
//! as a 2-byte big-endian length prefix followed by exactly that many payload
//! bytes. There is no per-datagram address: the destination is fixed by the
//! request header. Byte-level authority: `docs/01a-protocol-details.md`.

use crate::error::{VlessError, VlessResult};
use bytes::{Buf, BufMut, Bytes, BytesMut};

/// Maximum payload a single frame can carry (capacity of the u16 prefix).
pub(crate) const MAX_DATAGRAM_SIZE: usize = u16::MAX as usize;

/// Append one framed datagram to the buffer.
pub fn encode_datagram(payload: &[u8], buf: &mut BytesMut) -> VlessResult<()> {
    if payload.len() > MAX_DATAGRAM_SIZE {
        return Err(VlessError::DatagramTooLarge(payload.len()));
    }
    buf.reserve(2 + payload.len());
    buf.put_u16(payload.len() as u16);
    buf.put_slice(payload);
    Ok(())
}

/// Serialize one framed datagram into a standalone buffer.
pub fn datagram_to_bytes(payload: &[u8]) -> VlessResult<Bytes> {
    let mut buf = BytesMut::new();
    encode_datagram(payload, &mut buf)?;
    Ok(buf.freeze())
}

/// Try to extract one complete datagram from the front of the buffer.
///
/// Returns `Ok(None)` when more bytes are needed (the buffer is left
/// untouched). Consumes the frame bytes on success, including zero-length
/// datagrams, which are represented as an empty payload.
pub fn parse_datagram(buf: &mut BytesMut) -> VlessResult<Option<Bytes>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + len {
        return Ok(None);
    }

    buf.advance(2);
    if len == 0 {
        return Ok(Some(Bytes::new()));
    }
    Ok(Some(buf.split_to(len).freeze()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip_single_datagram() {
        let mut buf = BytesMut::new();
        encode_datagram(b"hello", &mut buf).unwrap();
        assert_eq!(buf.len(), 2 + 5);

        let parsed = parse_datagram(&mut buf).unwrap().unwrap();
        assert_eq!(&parsed[..], b"hello");
        assert!(buf.is_empty());
    }

    #[test]
    fn test_two_datagrams_in_one_buffer() {
        let mut buf = BytesMut::new();
        encode_datagram(b"first", &mut buf).unwrap();
        encode_datagram(b"second!", &mut buf).unwrap();

        let first = parse_datagram(&mut buf).unwrap().unwrap();
        let second = parse_datagram(&mut buf).unwrap().unwrap();
        assert_eq!(&first[..], b"first");
        assert_eq!(&second[..], b"second!");
        assert!(buf.is_empty());
    }

    #[test]
    fn test_partial_length_prefix_needs_more() {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&[0x00]);
        assert!(parse_datagram(&mut buf).unwrap().is_none());
        assert_eq!(buf.len(), 1);
    }

    #[test]
    fn test_partial_payload_needs_more() {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&10u16.to_be_bytes());
        buf.extend_from_slice(b"abcd");
        assert!(parse_datagram(&mut buf).unwrap().is_none());
        assert_eq!(buf.len(), 6);

        buf.extend_from_slice(b"efghij");
        let parsed = parse_datagram(&mut buf).unwrap().unwrap();
        assert_eq!(&parsed[..], b"abcdefghij");
    }

    #[test]
    fn test_encode_rejects_oversized_datagram() {
        let payload = vec![0u8; MAX_DATAGRAM_SIZE + 1];
        let mut buf = BytesMut::new();
        let err = encode_datagram(&payload, &mut buf).unwrap_err();
        assert!(matches!(err, VlessError::DatagramTooLarge(_)));
        assert!(buf.is_empty());
    }

    #[test]
    fn test_max_size_roundtrip() {
        let payload = vec![0xABu8; MAX_DATAGRAM_SIZE];
        let mut buf = BytesMut::new();
        encode_datagram(&payload, &mut buf).unwrap();
        assert_eq!(buf.len(), 2 + MAX_DATAGRAM_SIZE);

        let parsed = parse_datagram(&mut buf).unwrap().unwrap();
        assert_eq!(parsed.len(), MAX_DATAGRAM_SIZE);
        assert!(parsed.iter().all(|&b| b == 0xAB));
    }

    #[test]
    fn test_zero_length_datagram() {
        let mut buf = BytesMut::new();
        encode_datagram(b"", &mut buf).unwrap();
        let parsed = parse_datagram(&mut buf).unwrap().unwrap();
        assert!(parsed.is_empty());
    }

    #[test]
    fn test_incremental_delivery() {
        let framed = datagram_to_bytes(b"incremental").unwrap();

        let mut buf = BytesMut::new();
        for byte in framed.iter().take(framed.len() - 1) {
            buf.extend_from_slice(&[*byte]);
            assert!(parse_datagram(&mut buf).unwrap().is_none());
        }
        buf.extend_from_slice(&[framed[framed.len() - 1]]);
        let parsed = parse_datagram(&mut buf).unwrap().unwrap();
        assert_eq!(&parsed[..], b"incremental");
    }
}
