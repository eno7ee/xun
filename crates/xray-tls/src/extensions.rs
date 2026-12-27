//! TLS extensions handling.

use crate::error::{TlsError, TlsResult};
use crate::hybrid::X25519_MLKEM768_SERVER_SHARE_LEN;
use bytes::{Buf, BufMut, Bytes, BytesMut};

/// TLS extension.
#[derive(Clone, Debug)]
pub struct Extension {
    /// Extension type.
    pub extension_type: u16,
    /// Extension data.
    pub data: Bytes,
}

/// A `u16`-prefixed list of `u16` values (the `NamedGroupList` /
/// `SignatureSchemeList` wire shape).
pub(crate) fn u16_list_body(values: &[u16]) -> Bytes {
    let mut data = BytesMut::new();
    data.put_u16((values.len() * 2) as u16);
    for value in values {
        data.put_u16(*value);
    }
    data.freeze()
}

impl Extension {
    /// Server Name Indication (SNI).
    pub const SERVER_NAME: u16 = 0x0000;
    /// Supported Versions.
    pub const SUPPORTED_VERSIONS: u16 = 0x002b;
    /// Key Share.
    pub const KEY_SHARE: u16 = 0x0033;
    /// Signature Algorithms.
    pub const SIGNATURE_ALGORITHMS: u16 = 0x000d;
    /// Supported Groups.
    pub const SUPPORTED_GROUPS: u16 = 0x000a;
    /// Application Layer Protocol Negotiation.
    pub const ALPN: u16 = 0x0010;

    /// Create a new extension.
    pub fn new(extension_type: u16, data: impl Into<Bytes>) -> Self {
        Self {
            extension_type,
            data: data.into(),
        }
    }

    /// Create SNI extension.
    pub fn server_name(name: &str) -> Self {
        Self::new(Self::SERVER_NAME, Self::server_name_body(name))
    }

    /// SNI extension body: a `ServerNameList` with one `host_name` entry.
    ///
    /// Single authority for the RFC 6066 layout, shared by the plain client,
    /// the fingerprinted builder and the server helpers.
    pub fn server_name_body(name: &str) -> Bytes {
        let name_bytes = name.as_bytes();
        let mut data = BytesMut::new();
        // SNI list length
        data.put_u16((name_bytes.len() + 3) as u16);
        // Host name type (0)
        data.put_u8(0);
        // Host name length
        data.put_u16(name_bytes.len() as u16);
        // Host name
        data.put_slice(name_bytes);
        data.freeze()
    }

    /// `supported_groups` body: a `NamedGroupList`.
    pub fn supported_groups_body(groups: &[u16]) -> Bytes {
        u16_list_body(groups)
    }

    /// `signature_algorithms` body: a `SignatureSchemeList`.
    pub fn signature_algorithms_body(schemes: &[u16]) -> Bytes {
        u16_list_body(schemes)
    }

    /// ALPN body: a `ProtocolNameList`.
    pub fn alpn_body<'a>(protocols: impl IntoIterator<Item = &'a str>) -> Bytes {
        let mut list = BytesMut::new();
        for protocol in protocols {
            list.put_u8(protocol.len() as u8);
            list.put_slice(protocol.as_bytes());
        }
        let mut data = BytesMut::new();
        data.put_u16(list.len() as u16);
        data.put_slice(&list);
        data.freeze()
    }

    /// Create supported versions extension (client).
    pub fn supported_versions_client(versions: &[u16]) -> Self {
        Self::new(
            Self::SUPPORTED_VERSIONS,
            Self::supported_versions_client_body(versions),
        )
    }

    /// `supported_versions` body, client form.
    pub fn supported_versions_client_body(versions: &[u16]) -> Bytes {
        let mut data = BytesMut::new();
        data.put_u8((versions.len() * 2) as u8);
        for v in versions {
            data.put_u16(*v);
        }
        data.freeze()
    }

    /// Create supported versions extension (server).
    pub fn supported_versions_server(version: u16) -> Self {
        let mut data = BytesMut::new();
        data.put_u16(version);
        Self::new(Self::SUPPORTED_VERSIONS, data.freeze())
    }

    /// Create an ALPN extension selecting one protocol (server side,
    /// RFC 7301 §3.1). The extension body is the `ProtocolNameList` with a
    /// single entry.
    pub fn alpn(protocol: &str) -> Self {
        Self::new(Self::ALPN, Self::alpn_body([protocol]))
    }

    /// Create a key share extension carrying a single entry, as in a
    /// ServerHello or a HelloRetryRequest.
    pub fn key_share(group: u16, public_key: &[u8]) -> Self {
        Self::new(
            Self::KEY_SHARE,
            Self::key_share_entry_body(NamedGroup(group), public_key),
        )
    }

    /// `key_share` body in the ServerHello / HelloRetryRequest form: one
    /// `KeyShareEntry` with no enclosing list length.
    pub fn key_share_entry_body(group: NamedGroup, public_key: &[u8]) -> Bytes {
        let mut data = BytesMut::new();
        KeyShareEntry::new(group, Bytes::copy_from_slice(public_key)).write_to(&mut data);
        data.freeze()
    }

    /// `key_share` body in the ClientHello form: a `KeyShareEntry` list prefixed
    /// with its own length. The server forms above have no such prefix, so the
    /// two layouts stay distinct. Do not merge them into one encoder: adding
    /// the list-length prefix to the ServerHello form makes the server echo
    /// that length (`0x0024`) back as the selected group id and the handshake
    /// is rejected.
    pub fn client_key_share_body(entries: &[KeyShareEntry]) -> Bytes {
        let mut list = BytesMut::new();
        for entry in entries {
            entry.write_to(&mut list);
        }
        let mut data = BytesMut::new();
        data.put_u16(list.len() as u16);
        data.put_slice(&list);
        data.freeze()
    }

    /// Parse a single extension.
    pub fn parse(buf: &mut impl Buf) -> TlsResult<Self> {
        if buf.remaining() < 4 {
            return Err(TlsError::BufferTooShort {
                needed: 4,
                available: buf.remaining(),
            });
        }

        let extension_type = buf.get_u16();
        let length = buf.get_u16() as usize;

        if buf.remaining() < length {
            return Err(TlsError::BufferTooShort {
                needed: length,
                available: buf.remaining(),
            });
        }

        let data = buf.copy_to_bytes(length);

        Ok(Self {
            extension_type,
            data,
        })
    }

    /// Parse a list of extensions.
    pub fn parse_list(buf: &mut impl Buf) -> TlsResult<Vec<Self>> {
        let mut extensions = Vec::new();
        while buf.has_remaining() {
            extensions.push(Self::parse(buf)?);
        }
        Ok(extensions)
    }

    /// Write extension to buffer.
    pub fn write_to(&self, buf: &mut impl BufMut) {
        buf.put_u16(self.extension_type);
        buf.put_u16(self.data.len() as u16);
        buf.put_slice(&self.data);
    }

    /// Serialize to bytes.
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(4 + self.data.len());
        self.write_to(&mut buf);
        buf.freeze()
    }
}

/// Named group for key exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamedGroup(pub u16);

impl NamedGroup {
    /// X25519.
    pub const X25519: Self = Self(0x001d);
    /// X448.
    pub const X448: Self = Self(0x001e);
    /// secp256r1.
    pub const SECP256R1: Self = Self(0x0017);
    /// secp384r1.
    pub const SECP384R1: Self = Self(0x0018);
    /// secp521r1.
    pub const SECP521R1: Self = Self(0x0019);
    /// X25519MLKEM768 (hybrid post-quantum).
    ///
    /// The hybrid key agreement is implemented (see [`crate::hybrid`]); the
    /// ML-KEM-768 primitives come from `xray-crypto::mlkem`.
    pub const X25519_MLKEM768: Self = Self(0x11ec);

    /// Check if this is X25519.
    pub fn is_x25519(&self) -> bool {
        self.0 == Self::X25519.0
    }

    /// Check if this is X25519MLKEM768 (hybrid post-quantum).
    pub fn is_x25519_mlkem768(&self) -> bool {
        self.0 == Self::X25519_MLKEM768.0
    }

    /// Get the expected public key length for this group.
    pub fn public_key_len(&self) -> Option<usize> {
        match self.0 {
            0x001d => Some(32),  // X25519
            0x001e => Some(56),  // X448
            0x0017 => Some(65),  // secp256r1 (uncompressed)
            0x0018 => Some(97),  // secp384r1 (uncompressed)
            0x0019 => Some(133), // secp521r1 (uncompressed)
            // X25519MLKEM768 server share: ML-KEM-768 ciphertext + X25519
            // public key. A client share is 1216 bytes instead (ML-KEM-768
            // encapsulation key + X25519).
            0x11ec => Some(X25519_MLKEM768_SERVER_SHARE_LEN),
            _ => None,
        }
    }
}

/// Key share entry from TLS 1.3 key_share extension.
#[derive(Clone, Debug)]
pub struct KeyShareEntry {
    /// Named group.
    pub group: NamedGroup,
    /// Public key data.
    pub public_key: Bytes,
}

impl KeyShareEntry {
    /// Create a new key share entry.
    pub fn new(group: NamedGroup, public_key: impl Into<Bytes>) -> Self {
        Self {
            group,
            public_key: public_key.into(),
        }
    }

    /// Check if this is an X25519 key share.
    pub fn is_x25519(&self) -> bool {
        self.group.is_x25519()
    }

    /// Check if this is an X25519MLKEM768 key share.
    pub fn is_x25519_mlkem768(&self) -> bool {
        self.group.is_x25519_mlkem768()
    }

    /// Get the X25519 public key (32 bytes).
    /// For X25519MLKEM768, returns the last 32 bytes (X25519 part).
    pub fn x25519_public_key(&self) -> Option<[u8; 32]> {
        if self.group.is_x25519() && self.public_key.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&self.public_key);
            Some(key)
        } else if self.group.is_x25519_mlkem768() && self.public_key.len() >= 32 {
            // Both hybrid layouts put the X25519 public key LAST: a client
            // share is (ML-KEM-768 encapsulation key || X25519), a server
            // share is (ML-KEM-768 ciphertext || X25519). This extracts the
            // peer's X25519 key for the hybrid agreement's classical half;
            // the ML-KEM half is handled via `xray_tls::hybrid` +
            // `xray_crypto::mlkem`.
            let mut key = [0u8; 32];
            let start = self.public_key.len() - 32;
            key.copy_from_slice(&self.public_key[start..]);
            Some(key)
        } else {
            None
        }
    }

    /// Parse a single key share entry.
    pub fn parse(buf: &mut impl Buf) -> TlsResult<Self> {
        if buf.remaining() < 4 {
            return Err(TlsError::BufferTooShort {
                needed: 4,
                available: buf.remaining(),
            });
        }

        let group = NamedGroup(buf.get_u16());
        let key_len = buf.get_u16() as usize;

        if buf.remaining() < key_len {
            return Err(TlsError::BufferTooShort {
                needed: key_len,
                available: buf.remaining(),
            });
        }

        let public_key = buf.copy_to_bytes(key_len);

        Ok(Self { group, public_key })
    }

    /// Parse key share entries from ClientHello key_share extension data.
    ///
    /// Semantics per RFC 8446 §4.2.8: the two-byte list length delimits where
    /// entries stop, an entry must lie entirely inside that slice, and an entry
    /// carrying an empty key makes the whole extension invalid. Bytes past the
    /// declared list length are ignored, as they fall outside the extension
    /// body.
    pub fn parse_client_shares(data: &[u8]) -> TlsResult<Vec<Self>> {
        if data.len() < 2 {
            return Err(TlsError::BufferTooShort {
                needed: 2,
                available: data.len(),
            });
        }

        let mut head = data;
        let list_len = head.get_u16() as usize;

        if head.len() < list_len {
            return Err(TlsError::BufferTooShort {
                needed: list_len,
                available: head.len(),
            });
        }

        // Iterate inside the list-length-delimited slice, not the whole
        // extension body: an entry may not straddle the declared boundary.
        let mut body = &head[..list_len];
        let mut entries = Vec::new();
        while !body.is_empty() {
            let entry = Self::parse(&mut body)?;
            if entry.public_key.is_empty() {
                return Err(TlsError::InvalidHandshake(
                    "key share entry with an empty key".to_string(),
                ));
            }
            entries.push(entry);
        }

        Ok(entries)
    }

    /// Write key share entry to buffer.
    pub fn write_to(&self, buf: &mut impl BufMut) {
        buf.put_u16(self.group.0);
        buf.put_u16(self.public_key.len() as u16);
        buf.put_slice(&self.public_key);
    }
}
