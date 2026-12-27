//! TLS handshake message handling.

use crate::error::{TlsError, TlsResult};
use crate::extensions::{Extension, KeyShareEntry};
use crate::{CipherSuite, TlsVersion};
use bytes::{Buf, BufMut, Bytes, BytesMut};

/// Session ID offset in ClientHello message.
///
/// In a TLS ClientHello, the session_id field starts at byte 44:
/// - Record header: 5 bytes (content_type + version + length) [0-4]
/// - Handshake type: 1 byte \[5\]
/// - Handshake length: 3 bytes [6-8]
/// - legacy_version: 2 bytes [9-10]
/// - random: 32 bytes [11-42]
/// - session_id_length: 1 byte (at offset 43)
/// - session_id: starts at offset 44
///
/// For REALITY protocol, this is where the encrypted session ID is located.
pub const SESSION_ID_OFFSET: usize = 44;

/// Session ID length byte offset (where the length field is).
pub const SESSION_ID_LENGTH_OFFSET: usize = 43;

/// Handshake message type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HandshakeType {
    /// ClientHello message.
    ClientHello = 1,
    /// ServerHello message.
    ServerHello = 2,
    /// EncryptedExtensions message (TLS 1.3).
    EncryptedExtensions = 8,
    /// Certificate message.
    Certificate = 11,
    /// ServerKeyExchange message.
    ServerKeyExchange = 12,
    /// CertificateRequest message.
    CertificateRequest = 13,
    /// ServerHelloDone message.
    ServerHelloDone = 14,
    /// CertificateVerify message.
    CertificateVerify = 15,
    /// ClientKeyExchange message.
    ClientKeyExchange = 16,
    /// Finished message.
    Finished = 20,
}

impl HandshakeType {
    /// Try to create from byte.
    pub fn from_byte(b: u8) -> TlsResult<Self> {
        match b {
            1 => Ok(Self::ClientHello),
            2 => Ok(Self::ServerHello),
            8 => Ok(Self::EncryptedExtensions),
            11 => Ok(Self::Certificate),
            12 => Ok(Self::ServerKeyExchange),
            13 => Ok(Self::CertificateRequest),
            14 => Ok(Self::ServerHelloDone),
            15 => Ok(Self::CertificateVerify),
            16 => Ok(Self::ClientKeyExchange),
            20 => Ok(Self::Finished),
            _ => Err(TlsError::InvalidHandshakeType(b)),
        }
    }

    /// Convert to byte.
    pub fn to_byte(self) -> u8 {
        self as u8
    }
}

/// TLS random bytes (32 bytes).
#[derive(Clone, Debug, Default)]
pub struct Random(pub [u8; 32]);

impl Random {
    /// Create from bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Session ID (0-32 bytes).
#[derive(Clone, Debug, Default)]
pub struct SessionId(pub Vec<u8>);

impl SessionId {
    /// Maximum session ID length.
    pub const MAX_LEN: usize = 32;

    /// Create from bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> TlsResult<Self> {
        if bytes.len() > Self::MAX_LEN {
            return Err(TlsError::InvalidHandshake(format!(
                "session ID too long: {} bytes",
                bytes.len()
            )));
        }
        Ok(Self(bytes))
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Get length.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Check if empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// ClientHello message.
#[derive(Clone, Debug)]
pub struct ClientHello {
    /// Legacy version (TLS 1.2 for TLS 1.3).
    pub legacy_version: TlsVersion,
    /// Random bytes.
    pub random: Random,
    /// Session ID.
    pub session_id: SessionId,
    /// Cipher suites.
    pub cipher_suites: Vec<CipherSuite>,
    /// Compression methods.
    pub compression_methods: Vec<u8>,
    /// Extensions.
    pub extensions: Vec<Extension>,
    /// Raw extensions data for passthrough.
    pub raw_extensions: Option<Bytes>,
}

/// Require `want` bytes to be available, mapping a shortfall to
/// `BufferTooShort` instead of the `Buf` getters' panic on underrun.
/// All remote-controlled handshake parsing goes through this check.
fn ensure_remaining(want: usize, have: usize) -> TlsResult<()> {
    if have < want {
        return Err(TlsError::BufferTooShort {
            needed: want,
            available: have,
        });
    }
    Ok(())
}

/// Read a 3-byte big-endian length field.
pub(crate) fn get_u24(buf: &mut impl Buf) -> usize {
    ((buf.get_u8() as usize) << 16) | ((buf.get_u8() as usize) << 8) | (buf.get_u8() as usize)
}

/// Write a 3-byte big-endian length field.
pub(crate) fn put_u24(buf: &mut impl BufMut, length: usize) {
    buf.put_u8(((length >> 16) & 0xff) as u8);
    buf.put_u8(((length >> 8) & 0xff) as u8);
    buf.put_u8((length & 0xff) as u8);
}

/// Parse the 4-byte handshake header shared by every handshake message:
/// enough input for the header, the expected message type, and a declared
/// body length that fits the remaining input. Returns the body length; the
/// caller bounds its field reads to it.
pub(crate) fn parse_handshake_header(
    buf: &mut impl Buf,
    expected: HandshakeType,
) -> TlsResult<usize> {
    if buf.remaining() < 4 {
        return Err(TlsError::BufferTooShort {
            needed: 4,
            available: buf.remaining(),
        });
    }

    let msg_type = HandshakeType::from_byte(buf.get_u8())?;
    if msg_type != expected {
        return Err(TlsError::InvalidHandshake(format!(
            "expected {expected:?}, got {:?}",
            msg_type
        )));
    }

    let length = get_u24(buf);
    if buf.remaining() < length {
        return Err(TlsError::BufferTooShort {
            needed: length,
            available: buf.remaining(),
        });
    }

    Ok(length)
}

/// Parse the fields shared by the ClientHello and ServerHello bodies:
/// legacy version, random, and the MAX_LEN-capped session ID.
fn parse_hello_prefix(body: &mut impl Buf) -> TlsResult<(TlsVersion, Random, SessionId)> {
    ensure_remaining(2, body.remaining())?;
    let legacy_version = TlsVersion::from_bytes(body.get_u8(), body.get_u8());

    ensure_remaining(32, body.remaining())?;
    let mut random_bytes = [0u8; 32];
    body.copy_to_slice(&mut random_bytes);
    let random = Random::from_bytes(random_bytes);

    ensure_remaining(1, body.remaining())?;
    let session_id_len = body.get_u8() as usize;
    if session_id_len > SessionId::MAX_LEN {
        return Err(TlsError::InvalidHandshake(format!(
            "session ID too long: {}",
            session_id_len
        )));
    }
    ensure_remaining(session_id_len, body.remaining())?;
    let mut session_id_bytes = vec![0u8; session_id_len];
    body.copy_to_slice(&mut session_id_bytes);
    let session_id = SessionId(session_id_bytes);

    Ok((legacy_version, random, session_id))
}

impl ClientHello {
    /// Parse ClientHello from bytes.
    ///
    /// Field reads are confined to the declared handshake body length and
    /// length-checked first: this input is remote-controlled and `Buf`
    /// getters panic on underrun, so a truncated or lying body must yield
    /// [`TlsError::BufferTooShort`], never a panic.
    pub fn parse(buf: &mut impl Buf) -> TlsResult<Self> {
        let length = parse_handshake_header(buf, HandshakeType::ClientHello)?;

        // Confine all reads to the declared body so a field layout that
        // overruns `length` errors instead of consuming subsequent bytes.
        let mut body = buf.take(length);

        let (legacy_version, random, session_id) = parse_hello_prefix(&mut body)?;

        ensure_remaining(2, body.remaining())?;
        let cipher_suites_len = body.get_u16() as usize;
        if !cipher_suites_len.is_multiple_of(2) {
            return Err(TlsError::InvalidHandshake(
                "invalid cipher suites length".into(),
            ));
        }
        ensure_remaining(cipher_suites_len, body.remaining())?;
        let mut cipher_suites = Vec::with_capacity(cipher_suites_len / 2);
        for _ in 0..(cipher_suites_len / 2) {
            cipher_suites.push(CipherSuite(body.get_u16()));
        }

        ensure_remaining(1, body.remaining())?;
        let compression_len = body.get_u8() as usize;
        ensure_remaining(compression_len, body.remaining())?;
        let mut compression_methods = vec![0u8; compression_len];
        body.copy_to_slice(&mut compression_methods);

        ensure_remaining(2, body.remaining())?;
        let extensions_len = body.get_u16() as usize;
        ensure_remaining(extensions_len, body.remaining())?;
        let raw_extensions = body.copy_to_bytes(extensions_len);
        let extensions = Extension::parse_list(&mut raw_extensions.clone())?;

        Ok(Self {
            legacy_version,
            random,
            session_id,
            cipher_suites,
            compression_methods,
            extensions,
            raw_extensions: Some(raw_extensions),
        })
    }

    /// Get extension by type.
    pub fn get_extension(&self, ext_type: u16) -> Option<&Extension> {
        self.extensions
            .iter()
            .find(|e| e.extension_type == ext_type)
    }

    /// Get server name from SNI extension, borrowed from the extension data.
    ///
    /// The `&str` form exists because SNI is read several times per
    /// connection (routing key, validation, logging); each owned call was a
    /// whole-name copy.
    pub fn server_name_str(&self) -> Option<&str> {
        self.get_extension(0x0000).and_then(|ext| {
            let data = ext.data.as_ref();
            if data.len() < 5 {
                return None;
            }
            let name_len = ((data[3] as usize) << 8) | (data[4] as usize);
            let name = data.get(5..5 + name_len)?;
            std::str::from_utf8(name).ok()
        })
    }

    /// Get server name from SNI extension.
    pub fn server_name(&self) -> Option<String> {
        self.server_name_str().map(str::to_owned)
    }

    /// Get the ALPN protocol list from the ALPN extension (offered order).
    ///
    /// Each entry is one `ProtocolName` of the `application_layer_protocol
    /// _negotiation` (`0x0010`) extension, in offered order.
    pub fn alpn_protocols(&self) -> Vec<String> {
        let Some(ext) = self.get_extension(0x0010) else {
            return Vec::new();
        };
        let data = ext.data.as_ref();
        let mut protocols = Vec::new();
        if data.len() < 2 {
            return protocols;
        }
        let list_len = (((data[0] as usize) << 8) | data[1] as usize).min(data.len() - 2);
        let mut cursor = &data[2..2 + list_len];
        while !cursor.is_empty() {
            let name_len = cursor[0] as usize;
            if cursor.len() < 1 + name_len {
                break;
            }
            if let Ok(name) = std::str::from_utf8(&cursor[1..1 + name_len]) {
                protocols.push(name.to_owned());
            }
            cursor = &cursor[1 + name_len..];
        }
        protocols
    }

    /// Get key share entries from key_share extension.
    pub fn key_shares(&self) -> Option<Vec<KeyShareEntry>> {
        self.get_extension(Extension::KEY_SHARE)
            .and_then(|ext| KeyShareEntry::parse_client_shares(&ext.data).ok())
    }

    /// Get the first X25519 key share entry.
    pub fn x25519_key_share(&self) -> Option<KeyShareEntry> {
        self.key_shares()
            .and_then(|shares| shares.into_iter().find(|s| s.is_x25519()))
    }

    /// Get the first X25519MLKEM768 key share entry.
    pub fn x25519_mlkem768_key_share(&self) -> Option<KeyShareEntry> {
        self.key_shares()
            .and_then(|shares| shares.into_iter().find(|s| s.is_x25519_mlkem768()))
    }

    /// Get X25519 public key from key_share extension.
    ///
    /// Returns the 32-byte X25519 public key if available. Prefers a plain
    /// X25519 entry; falls back to the trailing 32 bytes of an
    /// X25519MLKEM768 share (both hybrid layouts place the X25519 key
    /// last).
    pub fn x25519_public_key(&self) -> Option<[u8; 32]> {
        if let Some(entry) = self.x25519_key_share() {
            return entry.x25519_public_key();
        }
        if let Some(entry) = self.x25519_mlkem768_key_share() {
            return entry.x25519_public_key();
        }
        None
    }
}

/// ServerHello message.
#[derive(Clone, Debug)]
pub struct ServerHello {
    /// Legacy version.
    pub legacy_version: TlsVersion,
    /// Random bytes.
    pub random: Random,
    /// Session ID.
    pub session_id: SessionId,
    /// Selected cipher suite.
    pub cipher_suite: CipherSuite,
    /// Compression method (always 0 for TLS 1.3).
    pub compression_method: u8,
    /// Extensions.
    pub extensions: Vec<Extension>,
}

impl ServerHello {
    /// Create a new ServerHello.
    pub fn new(
        random: Random,
        session_id: SessionId,
        cipher_suite: CipherSuite,
        extensions: Vec<Extension>,
    ) -> Self {
        Self {
            legacy_version: TlsVersion::TLS_1_2,
            random,
            session_id,
            cipher_suite,
            compression_method: 0,
            extensions,
        }
    }

    /// Serialize to bytes.
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::new();
        self.write_to(&mut buf);
        buf.freeze()
    }

    /// Write to buffer.
    pub fn write_to(&self, buf: &mut impl BufMut) {
        let mut body = BytesMut::new();

        body.put_slice(&self.legacy_version.to_bytes());

        body.put_slice(self.random.as_bytes());

        body.put_u8(self.session_id.len() as u8);
        body.put_slice(self.session_id.as_bytes());

        body.put_u16(self.cipher_suite.0);

        body.put_u8(self.compression_method);

        let mut ext_buf = BytesMut::new();
        for ext in &self.extensions {
            ext.write_to(&mut ext_buf);
        }
        body.put_u16(ext_buf.len() as u16);
        body.put_slice(&ext_buf);

        buf.put_u8(HandshakeType::ServerHello.to_byte());
        put_u24(buf, body.len());
        buf.put_slice(&body);
    }

    /// Parse ServerHello from bytes.
    ///
    /// Same remote-input bounds as [`ClientHello::parse`]: every field is
    /// length-checked against the declared body before it is read, and the
    /// session ID carries the same MAX_LEN cap as the ClientHello side.
    pub fn parse(buf: &mut impl Buf) -> TlsResult<Self> {
        let length = parse_handshake_header(buf, HandshakeType::ServerHello)?;

        let mut body = buf.take(length);

        let (legacy_version, random, session_id) = parse_hello_prefix(&mut body)?;

        ensure_remaining(3, body.remaining())?;
        let cipher_suite = CipherSuite(body.get_u16());
        let compression_method = body.get_u8();

        // TLS 1.3 ServerHello always carries an extension block; tolerate
        // its absence for robustness against downlevel peers.
        let extensions = if body.remaining() == 0 {
            Vec::new()
        } else {
            ensure_remaining(2, body.remaining())?;
            let ext_len = body.get_u16() as usize;
            ensure_remaining(ext_len, body.remaining())?;
            let mut ext_data = body.copy_to_bytes(ext_len);
            Extension::parse_list(&mut ext_data)?
        };

        Ok(Self {
            legacy_version,
            random,
            session_id,
            cipher_suite,
            compression_method,
            extensions,
        })
    }
}
