//! TLS record layer handling.

use crate::TlsVersion;
use crate::error::{TlsError, TlsResult};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Maximum TLS record size (16KB + overhead).
pub const MAX_RECORD_SIZE: usize = 16384 + 256;

/// TLS record header size.
pub const RECORD_HEADER_SIZE: usize = 5;

/// TLS content type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ContentType {
    /// Change cipher spec.
    ChangeCipherSpec = 20,
    /// Alert.
    Alert = 21,
    /// Handshake.
    Handshake = 22,
    /// Application data.
    ApplicationData = 23,
}

impl ContentType {
    /// Try to create from byte.
    pub fn from_byte(b: u8) -> TlsResult<Self> {
        match b {
            20 => Ok(Self::ChangeCipherSpec),
            21 => Ok(Self::Alert),
            22 => Ok(Self::Handshake),
            23 => Ok(Self::ApplicationData),
            _ => Err(TlsError::InvalidContentType(b)),
        }
    }

    /// Convert to byte.
    pub const fn to_byte(self) -> u8 {
        self as u8
    }
}

/// TLS record.
#[derive(Clone, Debug)]
pub struct TlsRecord {
    /// Content type.
    pub content_type: ContentType,
    /// Protocol version.
    pub version: TlsVersion,
    /// Record payload.
    pub payload: Bytes,
}

impl TlsRecord {
    /// Create a new TLS record.
    pub fn new(content_type: ContentType, version: TlsVersion, payload: impl Into<Bytes>) -> Self {
        Self {
            content_type,
            version,
            payload: payload.into(),
        }
    }

    /// Create a handshake record.
    pub fn handshake(payload: impl Into<Bytes>) -> Self {
        Self::new(ContentType::Handshake, TlsVersion::TLS_1_2, payload)
    }

    /// Parse a TLS record from bytes.
    pub fn parse(buf: &mut impl Buf) -> TlsResult<Self> {
        if buf.remaining() < RECORD_HEADER_SIZE {
            return Err(TlsError::BufferTooShort {
                needed: RECORD_HEADER_SIZE,
                available: buf.remaining(),
            });
        }

        let content_type = ContentType::from_byte(buf.get_u8())?;
        let major = buf.get_u8();
        let minor = buf.get_u8();
        let version = TlsVersion::from_bytes(major, minor);
        let length = buf.get_u16() as usize;

        if length > MAX_RECORD_SIZE {
            return Err(TlsError::InvalidRecord(format!(
                "record too large: {} bytes",
                length
            )));
        }

        if buf.remaining() < length {
            return Err(TlsError::BufferTooShort {
                needed: length,
                available: buf.remaining(),
            });
        }

        let payload = buf.copy_to_bytes(length);

        Ok(Self {
            content_type,
            version,
            payload,
        })
    }

    /// Serialize the record to bytes.
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(RECORD_HEADER_SIZE + self.payload.len());
        self.write_to(&mut buf);
        buf.freeze()
    }

    /// Write the record to a buffer.
    pub fn write_to(&self, buf: &mut impl BufMut) {
        buf.put_u8(self.content_type.to_byte());
        buf.put_slice(&self.version.to_bytes());
        buf.put_u16(self.payload.len() as u16);
        buf.put_slice(&self.payload);
    }
}

/// Read one TLS record (header and payload) from the stream, returning the
/// raw header-plus-payload bytes.
///
/// The whole record is framed in a single allocation so callers that need the
/// raw wire bytes (handshake transcripts, record-level decryption) can slice
/// them without a second copy. A declared length beyond
/// [`MAX_RECORD_SIZE`] is rejected rather than allocated.
///
/// This is the single authority for TLS record framing across the workspace:
/// `xray-tls` uses it for its own handshake and transport reads, and
/// `xray-reality` uses it for the records it reads while mirroring and
/// establishing handshakes. The 5-byte header is read first, then exactly the
/// declared payload length.
pub async fn read_record<S>(stream: &mut S) -> TlsResult<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; RECORD_HEADER_SIZE];
    stream.read_exact(&mut header).await?;
    let length = ((header[3] as usize) << 8) | (header[4] as usize);
    if length > MAX_RECORD_SIZE {
        return Err(TlsError::InvalidRecord(format!(
            "TLS record too large: {length} bytes"
        )));
    }
    // One allocation shaped header + payload: the payload read lands at its
    // final offset instead of a staging Vec plus a concatenation copy.
    let mut record = vec![0u8; RECORD_HEADER_SIZE + length];
    record[..RECORD_HEADER_SIZE].copy_from_slice(&header);
    stream.read_exact(&mut record[RECORD_HEADER_SIZE..]).await?;
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_content_type_roundtrip() {
        for ct in [
            ContentType::ChangeCipherSpec,
            ContentType::Alert,
            ContentType::Handshake,
            ContentType::ApplicationData,
        ] {
            let byte = ct.to_byte();
            let restored = ContentType::from_byte(byte).unwrap();
            assert_eq!(ct, restored);
        }
    }

    #[test]
    fn test_record_roundtrip() {
        let record = TlsRecord::handshake(vec![1, 2, 3, 4, 5]);
        let bytes = record.to_bytes();

        let mut cursor = bytes.as_ref();
        let parsed = TlsRecord::parse(&mut cursor).unwrap();

        assert_eq!(record.content_type, parsed.content_type);
        assert_eq!(record.version, parsed.version);
        assert_eq!(record.payload, parsed.payload);
    }

    #[test]
    fn test_buffer_too_short() {
        let mut buf = &[0u8; 3][..];
        let result = TlsRecord::parse(&mut buf);
        assert!(matches!(result, Err(TlsError::BufferTooShort { .. })));
    }

    #[test]
    fn an_oversized_record_length_is_rejected_before_any_payload_arrives() {
        let mut header = [0u8; RECORD_HEADER_SIZE];
        header[0] = ContentType::ApplicationData.to_byte();
        header[1] = 3;
        header[3] = 0xFF;
        header[4] = 0xFF;
        let mut buf = &header[..];
        let result = TlsRecord::parse(&mut buf);
        assert!(
            matches!(result, Err(TlsError::InvalidRecord(_))),
            "a 65535-byte declaration must fail as oversized, not wait for the body"
        );
        assert_eq!(
            buf.len(),
            0,
            "the declaration must be consumed before the error"
        );
    }
}
