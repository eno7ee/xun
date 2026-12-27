//! VLESS protocol types and structures.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use crate::PROTOCOL_VERSION;
use crate::error::{VlessError, VlessResult};
use crate::mux::{MUX_COOL_ADDRESS, MUX_COOL_PORT};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use sha1::{Digest, Sha1};

/// VLESS command type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Command {
    /// TCP connection.
    Tcp = 1,
    /// UDP connection.
    Udp = 2,
    /// Mux connection.
    Mux = 3,
}

impl Command {
    /// Try to create from byte.
    pub fn from_byte(b: u8) -> VlessResult<Self> {
        match b {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Udp),
            3 => Ok(Self::Mux),
            _ => Err(VlessError::InvalidCommand(b)),
        }
    }

    /// Convert to byte.
    pub fn to_byte(self) -> u8 {
        self as u8
    }
}

/// Address type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AddressType {
    /// IPv4 address.
    IPv4 = 1,
    /// Domain name.
    Domain = 2,
    /// IPv6 address.
    IPv6 = 3,
}

impl AddressType {
    /// Try to create from byte.
    pub fn from_byte(b: u8) -> VlessResult<Self> {
        match b {
            1 => Ok(Self::IPv4),
            2 => Ok(Self::Domain),
            3 => Ok(Self::IPv6),
            _ => Err(VlessError::InvalidAddressType(b)),
        }
    }
}

/// Network address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Address {
    /// IPv4 address.
    IPv4([u8; 4]),
    /// IPv6 address.
    IPv6([u8; 16]),
    /// Domain name.
    Domain(String),
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IPv4(octets) => {
                write!(f, "{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3])
            }
            // Bracket the canonical (compressed) form so the result is a
            // valid host for `host:port` dialing.
            Self::IPv6(octets) => write!(f, "[{}]", std::net::Ipv6Addr::from(*octets)),
            Self::Domain(domain) => f.write_str(domain),
        }
    }
}

impl Address {
    pub(crate) fn wire_len(&self) -> usize {
        match self {
            Self::IPv4(_) => 1 + 4,
            Self::IPv6(_) => 1 + 16,
            Self::Domain(domain) => 2 + domain.len(),
        }
    }

    /// The IP address this denotes, or `None` for a domain.
    pub fn as_ip(&self) -> Option<IpAddr> {
        match self {
            Self::IPv4(octets) => Some(IpAddr::from(*octets)),
            Self::IPv6(octets) => Some(IpAddr::from(*octets)),
            Self::Domain(_) => None,
        }
    }

    /// The domain name, or `None` for an IP literal.
    pub fn as_domain(&self) -> Option<&str> {
        match self {
            Self::Domain(domain) => Some(domain),
            _ => None,
        }
    }

    /// Convert a socket IP into an IP-literal address.
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::IPv4(ip.octets()),
            IpAddr::V6(ip) => Self::IPv6(ip.octets()),
        }
    }

    /// Parse from buffer.
    pub fn parse(buf: &mut impl Buf) -> VlessResult<Self> {
        if !buf.has_remaining() {
            return Err(VlessError::BufferTooShort {
                needed: 1,
                available: 0,
            });
        }

        let addr_type = AddressType::from_byte(buf.get_u8())?;

        match addr_type {
            AddressType::IPv4 => {
                if buf.remaining() < 4 {
                    return Err(VlessError::BufferTooShort {
                        needed: 4,
                        available: buf.remaining(),
                    });
                }
                let mut addr = [0u8; 4];
                buf.copy_to_slice(&mut addr);
                Ok(Self::IPv4(addr))
            }
            AddressType::IPv6 => {
                if buf.remaining() < 16 {
                    return Err(VlessError::BufferTooShort {
                        needed: 16,
                        available: buf.remaining(),
                    });
                }
                let mut addr = [0u8; 16];
                buf.copy_to_slice(&mut addr);
                Ok(Self::IPv6(addr))
            }
            AddressType::Domain => {
                if !buf.has_remaining() {
                    return Err(VlessError::BufferTooShort {
                        needed: 1,
                        available: 0,
                    });
                }
                let len = buf.get_u8() as usize;
                if buf.remaining() < len {
                    return Err(VlessError::BufferTooShort {
                        needed: len,
                        available: buf.remaining(),
                    });
                }
                let mut domain = vec![0u8; len];
                buf.copy_to_slice(&mut domain);
                let domain = String::from_utf8(domain)
                    .map_err(|_| VlessError::InvalidAddress("invalid UTF-8".into()))?;
                Ok(Self::Domain(domain))
            }
        }
    }

    /// Reject a domain exceeding the 255-byte wire limit.
    ///
    /// Encoders call this before writing any bytes so a rejected address
    /// leaves the destination buffer untouched instead of emitting a
    /// partially written, length-corrupt frame.
    pub(crate) fn validate(&self) -> VlessResult<()> {
        if let Self::Domain(domain) = self {
            let len = domain.len();
            if len > u8::MAX as usize {
                return Err(VlessError::InvalidAddress(format!(
                    "domain too long: {} bytes (wire limit 255)",
                    len
                )));
            }
        }
        Ok(())
    }

    /// Write to buffer.
    ///
    /// # Errors
    ///
    /// Returns `VlessError::InvalidAddress` when a domain exceeds the
    /// 255-byte wire limit; emitting it truncated would corrupt the
    /// length-prefixed format for the peer.
    pub fn write_to(&self, buf: &mut impl BufMut) -> VlessResult<()> {
        self.validate()?;
        match self {
            Self::IPv4(addr) => {
                buf.put_u8(AddressType::IPv4 as u8);
                buf.put_slice(addr);
            }
            Self::IPv6(addr) => {
                buf.put_u8(AddressType::IPv6 as u8);
                buf.put_slice(addr);
            }
            Self::Domain(domain) => {
                let len = domain.len();
                buf.put_u8(AddressType::Domain as u8);
                buf.put_u8(len as u8);
                buf.put_slice(domain.as_bytes());
            }
        }
        Ok(())
    }
}

/// A connection target: address plus port.
///
/// One type spans the VLESS request header, mux New frames and the proxy's
/// routing path, so a target keeps its parsed form from the wire to the
/// socket instead of being flattened into `"host:port"` and re-parsed.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Destination {
    /// Target address.
    pub address: Address,
    /// Target port.
    pub port: u16,
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.address, self.port)
    }
}

impl Destination {
    /// Create a destination from a parsed address.
    pub fn new(address: Address, port: u16) -> Self {
        Self { address, port }
    }

    /// Create a domain destination.
    pub fn domain(domain: impl Into<String>, port: u16) -> Self {
        Self::new(Address::Domain(domain.into()), port)
    }

    /// Build from a textual host: an IP literal stays an IP, anything else
    /// is a domain.
    ///
    /// Textual hosts arrive at trust boundaries (SOCKS and HTTP request
    /// parsing, CLI configuration); classifying them here keeps routing and
    /// dialing on one interpretation.
    pub fn from_host(host: &str, port: u16) -> Self {
        match host.parse::<IpAddr>() {
            Ok(ip) => Self::new(Address::from_ip(ip), port),
            Err(_) => Self::domain(host, port),
        }
    }

    /// Create a destination from a socket address.
    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        Self::new(Address::from_ip(addr.ip()), addr.port())
    }
}

/// UUID (16 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Uuid(pub [u8; 16]);

impl Uuid {
    /// Parse from string: 32 hex digits with 0-4 hyphens accepted only at the
    /// 8-4-4-4-12 group boundaries, or any 1-30 byte string deterministically
    /// derived into a UUID (custom-ID form: SHA-1 over the zero UUID and the
    /// raw bytes, version nibble 5, RFC variant bits). Empty, 31-byte and
    /// >36-byte inputs are rejected, as are `urn:uuid:` and braced spellings.
    pub fn parse(s: &str) -> VlessResult<Self> {
        let text = s.as_bytes();

        // Short custom strings map through the core derivation, byte for
        // byte, so an id accepted on one side means the same 16 bytes on
        // the other.
        if text.len() < 32 || text.len() > 36 {
            if text.is_empty() || text.len() > 30 {
                return Err(VlessError::InvalidUuid);
            }
            let mut hasher = Sha1::new();
            hasher.update([0u8; 16]);
            hasher.update(text);
            let digest = hasher.finalize();
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(&digest[..16]);
            uuid[6] = (uuid[6] & 0x0f) | (5 << 4);
            uuid[8] = (uuid[8] & (0xff >> 2)) | (0x02 << 6);
            return Ok(Self(uuid));
        }

        // Structural form: 8/4/4/4/12 hex groups, each optionally preceded
        // by exactly one hyphen (fixed positions, 0-4 hyphens total).
        let mut bytes = [0u8; 16];
        let mut rest = text;
        let mut out = 0;
        for group in [8, 4, 4, 4, 12] {
            if rest.first() == Some(&b'-') {
                rest = &rest[1..];
            }
            if rest.len() < group {
                return Err(VlessError::InvalidUuid);
            }
            hex::decode_to_slice(&rest[..group], &mut bytes[out..out + group / 2])
                .map_err(|_| VlessError::InvalidUuid)?;
            rest = &rest[group..];
            out += group / 2;
        }
        Ok(Self(bytes))
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// First 4 bytes as hex, for log lines that must not carry the full
    /// value: the UUID authenticates VLESS users, so it is a credential.
    pub fn redacted_prefix(&self) -> String {
        hex::encode(&self.0[..4])
    }
}

impl std::fmt::Debug for Uuid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: the UUID authenticates VLESS users, so `{:?}` on any
        // value containing it must not leak the credential into logs. The
        // full value stays available through `Display`/`as_bytes` for
        // explicit, intentional uses.
        write!(f, "Uuid({}...)", self.redacted_prefix())
    }
}

impl std::fmt::Display for Uuid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hex = hex::encode(self.0);
        write!(
            f,
            "{}-{}-{}-{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32]
        )
    }
}

/// VLESS request header.
#[derive(Clone, Debug)]
pub struct VlessRequest {
    /// Protocol version.
    pub version: u8,
    /// User UUID.
    pub uuid: Uuid,
    /// Raw header addons (protobuf `Addons` message; see [`crate::addons`]).
    ///
    /// Empty when the peer sent no addon. Note that a flow-less request must
    /// be encoded with an empty slice here so the addon-length byte is 0.
    pub addon: Bytes,
    /// Command.
    pub command: Command,
    /// Destination port.
    pub port: u16,
    /// Destination address.
    pub address: Address,
}

impl VlessRequest {
    /// Parse from buffer.
    pub fn parse(buf: &mut impl Buf) -> VlessResult<Self> {
        // 1 (version) + 16 (uuid) + 1 (addon length): the unconditional read
        // sequence below consumes exactly this many bytes, so the guard must
        // require no less — at exactly 17 bytes the trailing `get_u8` would
        // run on an empty buffer (bytes getters panic on underrun, and
        // release builds abort on panic).
        if buf.remaining() < 18 {
            return Err(VlessError::BufferTooShort {
                needed: 18,
                available: buf.remaining(),
            });
        }

        let version = buf.get_u8();
        if version != PROTOCOL_VERSION {
            return Err(VlessError::InvalidVersion(version));
        }

        let mut uuid_bytes = [0u8; 16];
        buf.copy_to_slice(&mut uuid_bytes);
        let uuid = Uuid(uuid_bytes);

        let addon_len = buf.get_u8();
        let addon = if addon_len > 0 {
            if buf.remaining() < addon_len as usize {
                return Err(VlessError::BufferTooShort {
                    needed: addon_len as usize,
                    available: buf.remaining(),
                });
            }
            buf.copy_to_bytes(addon_len as usize)
        } else {
            Bytes::new()
        };

        if !buf.has_remaining() {
            return Err(VlessError::BufferTooShort {
                needed: 1,
                available: 0,
            });
        }
        let command = Command::from_byte(buf.get_u8())?;
        // mux.cool requests carry no address/port on the wire; the target
        // rides per-session inside mux frames (docs/01a-protocol-details.md
        // §8.1). The canonical v1.mux.cool:9527 is reconstructed for the
        // routing layer.
        let (port, address) = if command == Command::Mux {
            (MUX_COOL_PORT, Address::Domain(MUX_COOL_ADDRESS.to_owned()))
        } else {
            if buf.remaining() < 2 {
                return Err(VlessError::BufferTooShort {
                    needed: 2,
                    available: buf.remaining(),
                });
            }
            let port = buf.get_u16();
            let address = Address::parse(buf)?;
            (port, address)
        };

        Ok(Self {
            version,
            uuid,
            addon,
            command,
            port,
            address,
        })
    }

    /// Flow requested in the header addons, if any.
    ///
    /// Returns `None` when no addon was sent or the addon fails to parse.
    pub fn flow(&self) -> Option<String> {
        if self.addon.is_empty() {
            return None;
        }
        crate::addons::VlessAddons::parse(&self.addon)
            .ok()
            .map(|addons| addons.flow)
    }

    fn validate(&self) -> VlessResult<u8> {
        self.address.validate()?;
        u8::try_from(self.addon.len()).map_err(|_| {
            VlessError::Protocol(format!(
                "VLESS addon too large: {} bytes (max 255)",
                self.addon.len()
            ))
        })
    }

    /// Write to buffer.
    ///
    /// # Errors
    ///
    /// Returns `VlessError::InvalidAddress` when the destination domain
    /// exceeds the 255-byte wire limit (see [`Address::write_to`]) and
    /// `VlessError::Protocol` when the addon exceeds the 255-byte wire limit;
    /// validation runs before any byte is written.
    pub fn write_to(&self, buf: &mut impl BufMut) -> VlessResult<()> {
        let addon_len = self.validate()?;
        buf.put_u8(self.version);
        buf.put_slice(self.uuid.as_bytes());
        buf.put_u8(addon_len);
        buf.put_slice(&self.addon);
        buf.put_u8(self.command.to_byte());
        if self.command != Command::Mux {
            buf.put_u16(self.port);
            self.address.write_to(buf)?;
        }
        Ok(())
    }

    /// Serialize to bytes.
    ///
    /// # Errors
    ///
    /// Same as [`Self::write_to`].
    pub fn to_bytes(&self) -> VlessResult<Bytes> {
        self.validate()?;
        let destination_len = if self.command == Command::Mux {
            0
        } else {
            2 + self.address.wire_len()
        };
        let mut buf = BytesMut::with_capacity(19 + self.addon.len() + destination_len);
        self.write_to(&mut buf)?;
        Ok(buf.freeze())
    }
}

/// VLESS response header.
///
/// Only the fixed two-byte header is represented. [`Self::write_to`] and
/// [`Self::to_bytes`] emit that header alone and do not write any addon
/// payload, while [`Self::parse`] consumes the header and skips the
/// `addon_len` addon bytes that follow it.
#[derive(Clone, Debug)]
pub struct VlessResponse {
    /// Protocol version.
    pub version: u8,
    /// Additional data length.
    pub addon_len: u8,
}

impl VlessResponse {
    /// Create a new response.
    pub fn new() -> Self {
        Self {
            version: 0,
            addon_len: 0,
        }
    }

    /// Parse from buffer.
    ///
    /// Reads the fixed two-byte header, then skips `addon_len` addon bytes
    /// without storing them; bytes after the addon stay in `buf`.
    pub fn parse(buf: &mut impl Buf) -> VlessResult<Self> {
        if buf.remaining() < 2 {
            return Err(VlessError::BufferTooShort {
                needed: 2,
                available: buf.remaining(),
            });
        }

        let version = buf.get_u8();
        let addon_len = buf.get_u8();

        if addon_len > 0 {
            if buf.remaining() < addon_len as usize {
                return Err(VlessError::BufferTooShort {
                    needed: addon_len as usize,
                    available: buf.remaining(),
                });
            }
            buf.advance(addon_len as usize);
        }

        Ok(Self { version, addon_len })
    }

    /// Write to buffer.
    ///
    /// Writes only the fixed two-byte header; a caller that sets `addon_len`
    /// above zero must write the addon payload separately.
    pub fn write_to(&self, buf: &mut impl BufMut) {
        buf.put_u8(self.version);
        buf.put_u8(self.addon_len);
    }

    /// Serialize to bytes.
    ///
    /// Returns only the fixed two-byte header.
    pub fn to_bytes(&self) -> Bytes {
        if self.version == 0 && self.addon_len == 0 {
            return Bytes::from_static(&[0, 0]);
        }
        let mut buf = BytesMut::with_capacity(2);
        self.write_to(&mut buf);
        buf.freeze()
    }
}

impl Default for VlessResponse {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hyphens may only sit at the 8-4-4-4-12 group boundaries (0-4 of
    /// them); fewer hyphens than canonical still parse to the same bytes.
    #[test]
    fn uuid_parse_accepts_only_group_boundary_hyphens() {
        let canonical = Uuid::parse("090a5f8e-87b1-4c41-af6c-a1484d55b10c").unwrap();
        // 33 bytes: the second hyphen dropped.
        assert_eq!(
            Uuid::parse("090a5f8e-87b14c41af6ca1484d55b10c").unwrap(),
            canonical
        );
        // 32 bytes: hyphenless.
        assert_eq!(
            Uuid::parse("090a5f8e87b14c41af6ca1484d55b10c").unwrap(),
            canonical
        );
        // A hyphen off the group boundary misaligns the groups: rejected.
        assert!(Uuid::parse("090a5f8e8-7b1-4c41-af6c-a1484d55b10c").is_err());
    }

    #[test]
    fn uuid_parse_rejects_bad_lengths_and_spellings() {
        assert!(Uuid::parse("").is_err());
        // 31 hex digits: too long for the custom-string derivation (≤30),
        // too short for the structural form (≥32).
        assert!(Uuid::parse("090a5f8e87b14c41af6ca1484d55b10").is_err());
        // 37 bytes.
        assert!(Uuid::parse("090a5f8e-87b1-4c41-af6c-a1484d55b10c-x").is_err());
        // urn: and braced spellings: both sides reject.
        assert!(Uuid::parse("urn:uuid:090a5f8e-87b1-4c41-af6c-a1484d55b10c").is_err());
        assert!(Uuid::parse("{090a5f8e-87b1-4c41-af6c-a1484d55b10c}").is_err());
        // Non-hex inside a group.
        assert!(Uuid::parse("zzzzzzzz-87b1-4c41-af6c-a1484d55b10c").is_err());
    }

    /// Core's custom-ID derivation: SHA-1 over the zero UUID and the raw
    /// string bytes, version nibble 5, RFC variant bits. Vectors computed
    /// independently of this implementation (Python hashlib).
    #[test]
    fn uuid_parse_derives_short_custom_strings_like_core() {
        let uuid = Uuid::parse("hello").unwrap();
        assert_eq!(
            hex::encode(uuid.as_bytes()),
            "b7502f40115259f2ba1069aeed522cdf"
        );
        let secret = Uuid::parse("my-secret").unwrap();
        assert_eq!(
            hex::encode(secret.as_bytes()),
            "b9fedf3bab025906b6dec5b0af9884b4"
        );
        assert_eq!(uuid.as_bytes()[6] >> 4, 5);
        assert_eq!(uuid.as_bytes()[8] >> 6, 0b10);
    }

    /// Exactly 17 bytes (version + uuid) must report `BufferTooShort`, not
    /// panic: the fixed-size prologue is 18 bytes and `Buf::get_u8` panics on
    /// an empty buffer (release profile aborts on panic).
    #[test]
    fn parse_exactly_17_bytes_is_buffer_too_short_not_panic() {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&[
            PROTOCOL_VERSION,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            10,
            11,
            12,
            13,
            14,
            15,
            16,
        ]);
        assert_eq!(buf.len(), 17);
        let mut view: &[u8] = &buf;
        match VlessRequest::parse(&mut view) {
            Err(VlessError::BufferTooShort { needed, .. }) => assert_eq!(needed, 18),
            _ => panic!("expected BufferTooShort for a 17-byte header prologue"),
        }
    }

    /// 18 bytes clear the fixed prologue; the parse must then stop cleanly on
    /// the missing command byte (no address read, no panic).
    #[test]
    fn parse_18_bytes_without_command_is_buffer_too_short() {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&[PROTOCOL_VERSION]);
        buf.extend_from_slice(&[0u8; 16]);
        buf.extend_from_slice(&[0u8]); // addon length 0
        let mut view: &[u8] = &buf;
        match VlessRequest::parse(&mut view) {
            Err(VlessError::BufferTooShort { needed, .. }) => assert_eq!(needed, 1),
            _ => panic!("expected BufferTooShort for the missing command byte"),
        }
    }

    /// A non-zero protocol version is `InvalidVersion`: the only defined
    /// version byte is 0.
    #[test]
    fn parse_bad_version_is_invalid_version() {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&[0x01]);
        buf.extend_from_slice(&[0u8; 16]);
        buf.extend_from_slice(&[0u8]); // addon length 0
        let mut view: &[u8] = &buf;
        match VlessRequest::parse(&mut view) {
            Err(VlessError::InvalidVersion(0x01)) => {}
            _ => panic!("expected InvalidVersion for version byte 0x01"),
        }
    }

    /// An unknown command byte is `InvalidCommand`; the parse must stop
    /// before reading any address bytes.
    #[test]
    fn parse_unknown_command_is_invalid_command() {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&[PROTOCOL_VERSION]);
        buf.extend_from_slice(&[0u8; 16]);
        buf.extend_from_slice(&[0u8]); // addon length 0
        buf.extend_from_slice(&[0x7f]); // command: undefined
        let mut view: &[u8] = &buf;
        match VlessRequest::parse(&mut view) {
            Err(VlessError::InvalidCommand(0x7f)) => {}
            _ => panic!("expected InvalidCommand for command byte 0x7f"),
        }
    }

    /// An unknown address family byte is `InvalidAddressType`.
    #[test]
    fn parse_unknown_address_family_is_invalid_address_type() {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&[PROTOCOL_VERSION]);
        buf.extend_from_slice(&[0u8; 16]);
        buf.extend_from_slice(&[0u8]); // addon length 0
        buf.extend_from_slice(&[Command::Tcp.to_byte()]);
        buf.extend_from_slice(&[0, 80]); // port 80
        buf.extend_from_slice(&[0x7f]); // address family: undefined
        let mut view: &[u8] = &buf;
        match VlessRequest::parse(&mut view) {
            Err(VlessError::InvalidAddressType(0x7f)) => {}
            _ => panic!("expected InvalidAddressType for family byte 0x7f"),
        }
    }

    #[test]
    fn test_command_roundtrip() {
        for cmd in [Command::Tcp, Command::Udp, Command::Mux] {
            let byte = cmd.to_byte();
            let restored = Command::from_byte(byte).unwrap();
            assert_eq!(cmd, restored);
        }
        assert!(Command::from_byte(99).is_err());
    }

    #[test]
    fn test_destination_display_and_ip_classification() {
        let ipv4 = Destination::from_host("192.168.1.1", 443);
        assert_eq!(ipv4.address, Address::IPv4([192, 168, 1, 1]));
        assert_eq!(ipv4.to_string(), "192.168.1.1:443");

        let ipv6 = Destination::from_host("2001:db8::1", 443);
        assert_eq!(
            ipv6.address,
            Address::IPv6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        assert_eq!(ipv6.to_string(), "[2001:db8::1]:443");

        let domain = Destination::from_host("example.com", 443);
        assert_eq!(domain.address, Address::Domain("example.com".into()));
        assert_eq!(domain.address.as_ip(), None);
    }

    #[test]
    fn test_destination_from_socket_addr() {
        let addr: std::net::SocketAddr = "[2001:db8::1]:8080".parse().unwrap();
        let dest = Destination::from_socket_addr(addr);
        assert_eq!(dest.address.as_ip(), Some(addr.ip()));
        assert_eq!(dest.port, 8080);
        assert_eq!(dest.to_string(), "[2001:db8::1]:8080");
    }

    #[test]
    fn test_address_display() {
        assert_eq!(Address::IPv4([192, 168, 1, 1]).to_string(), "192.168.1.1");
        assert_eq!(
            Address::IPv6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).to_string(),
            "[2001:db8::1]"
        );
        assert_eq!(
            Address::Domain("example.com".into()).to_string(),
            "example.com"
        );
    }

    /// A domain beyond the 255-byte wire limit must be rejected instead of
    /// silently truncating the length byte (which corrupts the stream for
    /// the peer).
    #[test]
    fn oversized_domain_is_rejected() {
        let addr = Address::Domain("a".repeat(256));
        let mut buf = BytesMut::new();
        assert!(addr.write_to(&mut buf).is_err());
        assert!(buf.is_empty());

        let request = VlessRequest {
            version: 0,
            uuid: Uuid([7u8; 16]),
            addon: Bytes::new(),
            command: Command::Tcp,
            port: 443,
            address: Address::Domain("a".repeat(256)),
        };
        assert!(request.to_bytes().is_err());

        // Encoding into a shared buffer must not leave a partial header.
        let mut buf = BytesMut::new();
        assert!(request.write_to(&mut buf).is_err());
        assert!(buf.is_empty());
    }

    #[test]
    fn test_vless_request_addon_roundtrip() {
        let addons = crate::addons::VlessAddons::flow(crate::addons::FLOW_VISION);
        let request = VlessRequest {
            version: 0,
            uuid: Uuid([7u8; 16]),
            addon: Bytes::from(addons.encode()),
            command: Command::Tcp,
            port: 443,
            address: Address::Domain("example.com".into()),
        };

        let mut buf = BytesMut::new();
        request.write_to(&mut buf).unwrap();
        let parsed = VlessRequest::parse(&mut buf.freeze()).unwrap();

        assert_eq!(parsed.addon, request.addon);
        assert_eq!(parsed.flow().as_deref(), Some(crate::addons::FLOW_VISION));
    }

    #[test]
    fn test_vless_request_flow_absent() {
        let request = VlessRequest {
            version: 0,
            uuid: Uuid([7u8; 16]),
            addon: Bytes::new(),
            command: Command::Tcp,
            port: 443,
            address: Address::Domain("example.com".into()),
        };
        assert!(request.flow().is_none());
    }

    #[test]
    fn test_mux_request_omits_address_on_wire() {
        // docs/01a §8.1: command 3 headers carry no port/address.
        let request = VlessRequest {
            version: 0,
            uuid: Uuid([7u8; 16]),
            addon: Bytes::new(),
            command: Command::Mux,
            port: crate::mux::MUX_COOL_PORT,
            address: Address::Domain(crate::mux::MUX_COOL_ADDRESS.into()),
        };
        assert_eq!(request.to_bytes().unwrap().len(), 1 + 16 + 1 + 1);
    }

    #[test]
    fn response_write_is_header_only_and_parse_skips_addon() {
        let response = VlessResponse {
            version: PROTOCOL_VERSION,
            addon_len: 3,
        };
        let header = response.to_bytes();
        assert_eq!(&header[..], &[PROTOCOL_VERSION, 3]);
        let mut buf = BytesMut::new();
        response.write_to(&mut buf);
        assert_eq!(&buf[..], &[PROTOCOL_VERSION, 3]);

        let mut wire = BytesMut::new();
        wire.extend_from_slice(&header);
        wire.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        wire.extend_from_slice(b"payload");
        let mut view: &[u8] = &wire;
        let parsed = VlessResponse::parse(&mut view).unwrap();
        assert_eq!(parsed.version, PROTOCOL_VERSION);
        assert_eq!(parsed.addon_len, 3);
        assert_eq!(view, b"payload");
    }

    #[test]
    fn test_mux_request_parse_reconstructs_target() {
        // A mux header followed by frame bytes must decode without
        // consuming the frame stream.
        let mut buf = BytesMut::new();
        buf.put_u8(0);
        buf.put_slice(&[7u8; 16]);
        buf.put_u8(0);
        buf.put_u8(Command::Mux as u8);
        buf.extend_from_slice(&[0x00, 0x04, 0x00, 0x01, 0x03, 0x00]); // End frame

        let parsed = VlessRequest::parse(&mut buf).unwrap();
        assert_eq!(parsed.command, Command::Mux);
        assert_eq!(
            parsed.address,
            Address::Domain(crate::mux::MUX_COOL_ADDRESS.into())
        );
        assert_eq!(parsed.port, crate::mux::MUX_COOL_PORT);
        assert_eq!(buf.len(), 6); // frame bytes untouched
    }
}
