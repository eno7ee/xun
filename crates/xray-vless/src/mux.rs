//! mux.cool frame codec for VLESS multiplexing (request command 3).
//!
//! Every frame is a length-prefixed metadata block followed by an optional
//! length-prefixed payload chunk. Client-to-server sessions open with a New
//! frame carrying the target; server-to-client frames are always Keep. The
//! byte-level authority is `docs/01a-protocol-details.md` §8.

use crate::error::{VlessError, VlessResult};
use crate::protocol::{Address, Destination};
use bytes::{Buf, BufMut, Bytes, BytesMut};

/// Canonical mux.cool target address.
pub const MUX_COOL_ADDRESS: &str = "v1.mux.cool";

/// Canonical mux.cool target port (`muxCoolPort`).
///
/// Never transmitted: VLESS request headers with command 3 carry no
/// address/port, and the mux server matches on the address only.
pub const MUX_COOL_PORT: u16 = 9527;

/// Receiver-side metadata length limit. A larger value is a protocol error
/// that must tear down the whole tunnel.
pub(crate) const MAX_METADATA_LEN: usize = 512;

/// Writer-side payload chunk cap for stream sessions.
///
/// This is a registered behavior difference (see docs/design/mux-cool.md):
/// peer parsers accept any chunk up to `MAX_CHUNK_LEN` and bound only
/// MetaLen, so larger chunks interop both ways. Larger chunks amortize
/// per-frame framing, queue hops, and TLS records on the mux hot path.
pub const MAX_STREAM_CHUNK_LEN: usize = 32 * 1024;

/// Hard capacity of the u16 chunk length prefix.
pub(crate) const MAX_CHUNK_LEN: usize = u16::MAX as usize;

/// Largest uplink datagram a packet-mode (666) writer forwards.
///
/// The writer buffer is 8192 bytes and a packet-mode frame spends 666 of them
/// on its header, so anything above 7526 bytes never reaches the wire.
pub const MAX_PACKET_DATAGRAM_LEN: usize = 8192 - 666;

/// Frame session status byte (docs/01a §8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionStatus {
    /// Session open request; the only frame kind that carries a target.
    New = 0x01,
    /// Follow-up frame; the only kind the server sends back to the client.
    Keep = 0x02,
    /// Session close.
    End = 0x03,
    /// Reserved keep-alive. Peers must tolerate it but never emit it.
    KeepAlive = 0x04,
}

impl SessionStatus {
    /// Try to create from the wire byte.
    pub fn from_byte(b: u8) -> VlessResult<Self> {
        match b {
            0x01 => Ok(Self::New),
            0x02 => Ok(Self::Keep),
            0x03 => Ok(Self::End),
            0x04 => Ok(Self::KeepAlive),
            other => Err(VlessError::InvalidMuxStatus(other)),
        }
    }

    /// Convert to the wire byte.
    pub fn to_byte(self) -> u8 {
        self as u8
    }
}

/// Target network byte inside a New frame (docs/01a §8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TargetNetwork {
    /// Stream target.
    Tcp = 0x01,
    /// Packet target (UDP over mux; out of scope for XUN).
    Udp = 0x02,
}

impl TargetNetwork {
    /// Try to create from the wire byte.
    pub fn from_byte(b: u8) -> VlessResult<Self> {
        match b {
            0x01 => Ok(Self::Tcp),
            0x02 => Ok(Self::Udp),
            other => Err(VlessError::InvalidMuxNetwork(other)),
        }
    }
}

/// Frame option bitmask (docs/01a §8.2).
///
/// Unknown bits are preserved on parse and ignored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionOptions(u8);

impl SessionOptions {
    /// A payload chunk follows the metadata.
    pub const DATA: Self = Self(0x01);
    /// End frame reports an upstream read failure.
    pub const ERROR: Self = Self(0x02);

    /// Wrap raw bits.
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Raw wire bits.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// True when no bits are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// True when every bit of `other` is set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Set the given bits.
    pub fn set(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Clear the given bits.
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

/// Session target carried in New frames: network plus destination, in that
/// wire order (docs/01a §8.2). The destination reuses the VLESS address
/// format, so the server routes it without a string round-trip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MuxTarget {
    /// Target network.
    pub network: TargetNetwork,
    /// Target address and port.
    pub destination: Destination,
}

impl MuxTarget {
    /// TCP convenience constructor.
    pub fn tcp(destination: Destination) -> Self {
        Self {
            network: TargetNetwork::Tcp,
            destination,
        }
    }

    /// Target port.
    pub fn port(&self) -> u16 {
        self.destination.port
    }

    /// Target address.
    pub fn address(&self) -> &Address {
        &self.destination.address
    }

    /// Parse from a buffer (network, port, address).
    fn parse(buf: &mut impl Buf) -> VlessResult<Self> {
        if buf.remaining() < 1 {
            return Err(VlessError::BufferTooShort {
                needed: 1,
                available: 0,
            });
        }
        let network = TargetNetwork::from_byte(buf.get_u8())?;
        if buf.remaining() < 2 {
            return Err(VlessError::BufferTooShort {
                needed: 2,
                available: buf.remaining(),
            });
        }
        let port = buf.get_u16();
        let address = Address::parse(buf)?;
        Ok(Self {
            network,
            destination: Destination::new(address, port),
        })
    }

    /// Write to a buffer (network, port, address).
    fn write_to(&self, buf: &mut impl BufMut) -> VlessResult<()> {
        buf.put_u8(self.network as u8);
        buf.put_u16(self.port());
        self.address().write_to(buf)
    }
}

/// Frame metadata block: the bytes covered by the outer u16 length prefix
/// (docs/01a §8.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameMetadata {
    /// Session identifier; client-allocated, increasing from 1. XUDP (666)
    /// frame streams keep it at zero.
    pub session_id: u16,
    /// Frame status.
    pub status: SessionStatus,
    /// Option bitmask.
    pub options: SessionOptions,
    /// Session target; required on New frames, otherwise absent (Keep frames
    /// only ever carry a UDP target, which UDP-over-mux uses).
    pub target: Option<MuxTarget>,
    /// XUDP Global ID tail (docs/01a §8.5). Present on the wire exactly when
    /// the peer heuristic extracts it — New + DATA option + UDP target +
    /// at least 8 trailing metadata bytes; there is no flag bit. Writers
    /// append it whenever it is set; a metadata-only New with a Global ID
    /// would therefore not round-trip, and callers never build one (the first
    /// datagram always rides the opening frame).
    pub global_id: Option<[u8; 8]>,
}

impl FrameMetadata {
    /// New-frame metadata opening `session_id` towards `target`.
    pub fn new_session(session_id: u16, target: MuxTarget) -> Self {
        Self {
            session_id,
            status: SessionStatus::New,
            options: SessionOptions::default(),
            target: Some(target),
            global_id: None,
        }
    }

    /// Keep-frame metadata for `session_id`.
    pub fn keep(session_id: u16) -> Self {
        Self {
            session_id,
            status: SessionStatus::Keep,
            options: SessionOptions::default(),
            target: None,
            global_id: None,
        }
    }

    /// Keep-frame metadata carrying a per-packet UDP target (UDP-over-mux
    /// return path, docs/01a §8.5). Never carries a Global ID.
    pub fn keep_with_target(session_id: u16, target: MuxTarget) -> Self {
        Self {
            session_id,
            status: SessionStatus::Keep,
            options: SessionOptions::default(),
            target: Some(target),
            global_id: None,
        }
    }

    /// End-frame metadata closing `session_id`; `error` sets the ERROR bit
    /// to report an upstream read failure.
    pub fn end(session_id: u16, error: bool) -> Self {
        let mut options = SessionOptions::default();
        if error {
            options.set(SessionOptions::ERROR);
        }
        Self {
            session_id,
            status: SessionStatus::End,
            options,
            target: None,
            global_id: None,
        }
    }

    /// KeepAlive-frame metadata. Reserved: XUN never sends it.
    pub fn keep_alive(session_id: u16) -> Self {
        Self {
            session_id,
            status: SessionStatus::KeepAlive,
            options: SessionOptions::default(),
            target: None,
            global_id: None,
        }
    }

    /// Wire length of the metadata block.
    fn wire_len(&self) -> usize {
        4 + self
            .target
            .as_ref()
            .map_or(0, |t| 3 + t.address().wire_len())
            + self.global_id.map_or(0, |_| 8)
    }

    /// Parse from exactly `bytes` (the metadata block, length prefix
    /// excluded).
    fn parse(bytes: &[u8]) -> VlessResult<Self> {
        if bytes.len() < 4 {
            return Err(VlessError::BufferTooShort {
                needed: 4,
                available: bytes.len(),
            });
        }

        let session_id = u16::from_be_bytes([bytes[0], bytes[1]]);
        let status = SessionStatus::from_byte(bytes[2])?;
        let options = SessionOptions::from_bits(bytes[3]);
        let mut rest: &[u8] = &bytes[4..];

        // New frames always carry a target. Keep frames carry one only for
        // UDP-over-mux, detected by the network byte being 0x02 (docs/01a
        // §8.2); any other trailing bytes are ignored.
        let target = if status == SessionStatus::New
            || (!rest.is_empty() && rest[0] == TargetNetwork::Udp as u8)
        {
            if rest.is_empty() {
                return Err(VlessError::MuxMissingTarget);
            }
            Some(MuxTarget::parse(&mut rest)?)
        } else {
            None
        };

        if status == SessionStatus::New && target.is_none() {
            return Err(VlessError::MuxMissingTarget);
        }

        // XUDP Global ID tail: New + DATA option + UDP target + at least 8
        // trailing bytes, all four conditions required. Anything else leaves
        // the trailing bytes ignored.
        let global_id = if status == SessionStatus::New
            && options.contains(SessionOptions::DATA)
            && target
                .as_ref()
                .is_some_and(|t| t.network == TargetNetwork::Udp)
            && rest.len() >= 8
        {
            // Any bytes past the Global ID tail stay ignored.
            let mut id = [0u8; 8];
            id.copy_from_slice(&rest[..8]);
            Some(id)
        } else {
            None
        };

        Ok(Self {
            session_id,
            status,
            options,
            target,
            global_id,
        })
    }
}

/// 666-form discriminator.
///
/// `first` holds the raw first-frame bytes as they came off the wire,
/// 2-byte MetaLen included. An XUDP frame stream is recognized by
/// SessionID == 0 with the first target byte = UDP network; fewer than 7
/// bytes conservatively counts as regular (non-XUDP) mux.
pub fn is_mux_and_not_xudp(first: &[u8]) -> bool {
    if first.len() < 7 {
        return true;
    }
    !(first[2] == 0 && first[3] == 0 && first[6] == TargetNetwork::Udp as u8)
}

/// One mux.cool frame: metadata plus an optional payload chunk.
///
/// The DATA option bit and the payload field are kept consistent by the
/// constructors and by [`Frame::encode`]: a frame with a payload always
/// carries the DATA bit, a frame without one never does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Frame metadata.
    pub metadata: FrameMetadata,
    /// Payload chunk; `Some` (possibly empty) exactly when the DATA bit is
    /// set on the wire.
    pub payload: Option<Bytes>,
}

impl Frame {
    /// Frame without a payload chunk (no DATA bit).
    pub fn metadata_only(metadata: FrameMetadata) -> Self {
        Self {
            metadata,
            payload: None,
        }
    }

    /// Frame carrying `payload`; the DATA bit is set here and re-derived by
    /// [`Frame::encode`] so the two can never disagree.
    ///
    /// An empty payload encodes as a zero-length chunk, which is how a
    /// session announces itself when no data is ready yet.
    pub fn data(metadata: FrameMetadata, payload: impl Into<Bytes>) -> Self {
        let mut metadata = metadata;
        metadata.options.set(SessionOptions::DATA);
        Self {
            metadata,
            payload: Some(payload.into()),
        }
    }

    /// End frame closing `session_id`.
    pub fn end(session_id: u16, error: bool) -> Self {
        Self::metadata_only(FrameMetadata::end(session_id, error))
    }

    /// True when this frame closes a session.
    pub fn is_end(&self) -> bool {
        self.metadata.status == SessionStatus::End
    }

    /// Append the frame to `buf`.
    ///
    /// The DATA bit is derived from the payload so the two can never
    /// disagree on the wire.
    pub fn encode(&self, buf: &mut BytesMut) -> VlessResult<()> {
        Self::encode_parts(&self.metadata, self.payload.as_deref(), buf)
    }

    /// Serialize one frame from metadata and raw payload without building an
    /// intermediate [`Frame`]. Byte-identical to the equivalent
    /// [`Frame::encode`]; the mux writers use this to encode the channel's
    /// owned chunk directly, without a second payload copy on the hot path.
    pub fn encode_parts(
        metadata: &FrameMetadata,
        payload: Option<&[u8]>,
        buf: &mut BytesMut,
    ) -> VlessResult<()> {
        let meta_len = metadata.wire_len();
        if meta_len > MAX_METADATA_LEN {
            return Err(VlessError::MuxMetadataTooLarge(meta_len));
        }
        if let Some(chunk) = payload
            && chunk.len() > MAX_CHUNK_LEN
        {
            return Err(VlessError::MuxChunkTooLarge(chunk.len()));
        }

        let mut options = metadata.options;
        if payload.is_some() {
            options.set(SessionOptions::DATA);
        } else {
            options.remove(SessionOptions::DATA);
        }

        buf.reserve(
            2 + meta_len
                + if payload.is_some() {
                    2 + payload.unwrap_or(&[]).len()
                } else {
                    0
                },
        );
        if let Some(target) = &metadata.target {
            target.address().validate()?;
        }
        buf.put_u16(meta_len as u16);
        buf.put_u16(metadata.session_id);
        buf.put_u8(metadata.status.to_byte());
        buf.put_u8(options.bits());
        if let Some(target) = &metadata.target {
            target.write_to(buf)?;
        }
        if let Some(global_id) = &metadata.global_id {
            buf.put_slice(global_id);
        }
        if let Some(payload) = payload {
            buf.put_u16(payload.len() as u16);
            buf.put_slice(payload);
        }
        Ok(())
    }

    /// Serialize the frame into a standalone buffer.
    pub fn to_bytes(&self) -> VlessResult<Bytes> {
        let mut buf = BytesMut::new();
        self.encode(&mut buf)?;
        Ok(buf.freeze())
    }
}

/// Try to extract one complete frame from the front of the buffer.
///
/// Returns `Ok(None)` when more bytes are needed (the buffer is left
/// untouched). On `Err` the frame stream is unrecoverable — every parse
/// failure tears down the whole tunnel — and the buffer contents are
/// unspecified; the caller must drop the connection.
pub fn parse_frame(buf: &mut BytesMut) -> VlessResult<Option<Frame>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let meta_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if meta_len > MAX_METADATA_LEN {
        return Err(VlessError::MuxMetadataTooLarge(meta_len));
    }

    let meta_end = 2 + meta_len;
    if buf.len() < meta_end {
        return Ok(None);
    }

    // The DATA bit decides whether a chunk follows; peek it before
    // consuming anything so an incomplete chunk leaves the buffer intact.
    // Only a complete metadata block (meta_len >= 4) has an option byte;
    // shorter metadata is rejected by the metadata parser below.
    let has_payload =
        meta_end >= 6 && SessionOptions::from_bits(buf[5]).contains(SessionOptions::DATA);

    let mut chunk_len = 0usize;
    if has_payload {
        if buf.len() < meta_end + 2 {
            return Ok(None);
        }
        chunk_len = u16::from_be_bytes([buf[meta_end], buf[meta_end + 1]]) as usize;
        if buf.len() < meta_end + 2 + chunk_len {
            return Ok(None);
        }
    }

    // Parse the metadata in place, then consume it.
    let metadata = FrameMetadata::parse(&buf[2..meta_end])?;
    buf.advance(meta_end);

    let payload = if has_payload {
        buf.advance(2);
        Some(buf.split_to(chunk_len).freeze())
    } else {
        None
    };

    Ok(Some(Frame { metadata, payload }))
}

/// One packet-mode (666) datagram frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketFrame {
    /// Per-packet source destination (full-cone return path) when the
    /// sender attached one; a fixed-destination association may ignore it.
    pub target: Option<MuxTarget>,
    /// Datagram payload.
    pub payload: Bytes,
}

/// Try to extract one packet-mode frame from the front of the buffer
/// (docs/01a §8.5).
///
/// Read rules: `MetaLen < 4` and any status other than Keep/KeepAlive end the
/// association; Keep parses its per-packet target only after checking the
/// network-byte flag; a payload chunk follows exactly when the option byte
/// equals 1 (equality, not a bitmask test); KeepAlive frames and frameless
/// Keep frames are consumed silently — only a Keep with a chunk yields a
/// [`PacketFrame`]. Returns `Ok(None)` when more bytes are needed; the
/// buffer is left untouched unless a complete frame was consumed.
pub fn parse_packet_frame(buf: &mut BytesMut) -> VlessResult<Option<PacketFrame>> {
    loop {
        if buf.len() < 2 {
            return Ok(None);
        }
        let meta_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if meta_len < 4 {
            return Err(VlessError::MuxPacketEof("metadata length below 4"));
        }
        let meta_end = 2 + meta_len;
        if buf.len() < meta_end {
            return Ok(None);
        }

        // Status checks before consuming anything (bounded-parse
        // discipline; the buffer must stay intact while incomplete).
        let status = buf[4];
        let options = buf[5];
        let discard = match status {
            0x02 => false,
            0x04 => true,
            _ => return Err(VlessError::MuxPacketEof("status not Keep/KeepAlive")),
        };
        let has_chunk = options == 0x01;

        let mut chunk_len = 0usize;
        if has_chunk {
            if buf.len() < meta_end + 2 {
                return Ok(None);
            }
            chunk_len = u16::from_be_bytes([buf[meta_end], buf[meta_end + 1]]) as usize;
            if buf.len() < meta_end + 2 + chunk_len {
                return Ok(None);
            }
        }

        // Per-packet target: check the network-byte flag FIRST, then parse.
        // The 2-byte MetaLen prefix keeps the flag at [6].
        let target = if meta_len > 4 && buf[6] == TargetNetwork::Udp as u8 {
            let mut body = &buf[6..meta_end];
            Some(MuxTarget::parse(&mut body)?)
        } else {
            None
        };
        buf.advance(meta_end);

        let payload = if has_chunk {
            buf.advance(2);
            buf.split_to(chunk_len).freeze()
        } else {
            Bytes::new()
        };

        // KeepAlive and frameless Keep frames produce nothing for the
        // association (core releases the buffer and keeps scanning).
        if discard || !has_chunk {
            continue;
        }
        return Ok(Some(PacketFrame { target, payload }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hot mux writers bypass `Frame` construction via
    /// [`Frame::encode_parts`]; pin byte-identity across the metadata shapes
    /// that reach it (New with target, Keep, End with error bit).
    #[test]
    fn encode_parts_matches_frame_encode() {
        let frames = vec![
            Frame::data(
                FrameMetadata::new_session(
                    7,
                    MuxTarget::tcp(Destination::domain("example.com", 443)),
                ),
                Bytes::from(vec![0xABu8; 300]),
            ),
            Frame::data(
                FrameMetadata::keep(7),
                Bytes::from(vec![0xCDu8; MAX_STREAM_CHUNK_LEN]),
            ),
            Frame::end(9, true),
        ];
        for frame in frames {
            let mut via_frame = BytesMut::new();
            frame.encode(&mut via_frame).unwrap();
            let mut via_parts = BytesMut::new();
            Frame::encode_parts(&frame.metadata, frame.payload.as_deref(), &mut via_parts).unwrap();
            assert_eq!(via_frame, via_parts);
        }
    }

    fn hex_bytes(s: &str) -> BytesMut {
        BytesMut::from(hex::decode(s).unwrap().as_slice())
    }

    fn example_target() -> MuxTarget {
        MuxTarget::tcp(Destination::domain("example.com", 80))
    }

    /// A domain beyond the 255-byte wire limit must fail encoding instead
    /// of corrupting the length-prefixed metadata on the wire.
    #[test]
    fn oversized_domain_target_is_rejected() {
        let target = MuxTarget::tcp(Destination::domain("a".repeat(256), 443));
        let frame = Frame::data(
            FrameMetadata::new_session(1, target),
            Bytes::from_static(b"x"),
        );
        let mut buf = BytesMut::new();
        assert!(frame.encode(&mut buf).is_err());
        assert!(buf.is_empty());
    }

    // Golden vectors: docs/01a-protocol-details.md §8.4.

    #[test]
    fn encode_new_with_data_matches_golden() {
        let frame = Frame::data(
            FrameMetadata::new_session(1, example_target()),
            Bytes::from_static(b"abcd"),
        );
        let bytes = frame.to_bytes().unwrap();
        assert_eq!(
            hex::encode(&bytes),
            "001400010101010050020b6578616d706c652e636f6d000461626364"
        );
    }

    #[test]
    fn encode_new_metadata_only_matches_golden() {
        let frame = Frame::metadata_only(FrameMetadata::new_session(
            2,
            MuxTarget::tcp(Destination::new(Address::IPv4([127, 0, 0, 1]), 443)),
        ));
        assert_eq!(
            hex::encode(frame.to_bytes().unwrap()),
            "000c000201000101bb017f000001"
        );
    }

    #[test]
    fn encode_keep_with_data_matches_golden() {
        let frame = Frame::data(FrameMetadata::keep(1), Bytes::from_static(b"efgh"));
        assert_eq!(
            hex::encode(frame.to_bytes().unwrap()),
            "000400010201000465666768"
        );
    }

    #[test]
    fn encode_end_matches_golden() {
        assert_eq!(
            hex::encode(Frame::end(1, false).to_bytes().unwrap()),
            "000400010300"
        );
    }

    #[test]
    fn encode_end_with_error_sets_option_bit() {
        assert_eq!(
            hex::encode(Frame::end(2, true).to_bytes().unwrap()),
            "000400020302"
        );
    }

    #[test]
    fn encode_keep_alive_matches_golden() {
        let frame = Frame::metadata_only(FrameMetadata::keep_alive(9));
        assert_eq!(hex::encode(frame.to_bytes().unwrap()), "000400090400");
    }

    #[test]
    fn encode_response_keep_with_data_matches_golden() {
        // Server-to-client frames are Keep even for the first data frame.
        let frame = Frame::data(FrameMetadata::keep(1), Bytes::from_static(b"hello"));
        assert_eq!(
            hex::encode(frame.to_bytes().unwrap()),
            "000400010201000568656c6c6f"
        );
    }

    #[test]
    fn encode_stream_chunk_boundary_matches_golden() {
        // Golden frame documents an 8192-byte (0x2000) chunk-length boundary.
        // The boundary is hardcoded so the vector stays valid regardless of
        // rs's writer-side chunk cap (32 KiB, a registered behavior
        // difference).
        let frame = Frame::data(
            FrameMetadata::new_session(
                4,
                MuxTarget::tcp(Destination::domain("split.example", 8080)),
            ),
            vec![0u8; 8192],
        );
        let bytes = frame.to_bytes().unwrap();
        assert_eq!(bytes.len(), 2 + 22 + 2 + 8192);
        assert_eq!(&bytes[24..26], &[0x20, 0x00][..]);
        assert_eq!(
            hex::encode(&bytes[..24]),
            "001600040101011f90020d73706c69742e6578616d706c65"
        );
    }

    #[test]
    fn parse_golden_new_with_data() {
        let mut buf = hex_bytes("001400010101010050020b6578616d706c652e636f6d000461626364");
        let frame = parse_frame(&mut buf).unwrap().unwrap();
        assert_eq!(frame.metadata.session_id, 1);
        assert_eq!(frame.metadata.status, SessionStatus::New);
        assert_eq!(frame.metadata.options, SessionOptions::DATA);
        assert_eq!(frame.metadata.target, Some(example_target()));
        assert_eq!(frame.payload.as_deref(), Some(b"abcd".as_slice()));
        assert!(buf.is_empty());
    }

    #[test]
    fn parse_golden_end_with_error() {
        let mut buf = hex_bytes("000400020302");
        let frame = parse_frame(&mut buf).unwrap().unwrap();
        assert_eq!(frame.metadata.session_id, 2);
        assert_eq!(frame.metadata.status, SessionStatus::End);
        assert!(frame.metadata.options.contains(SessionOptions::ERROR));
        assert!(frame.payload.is_none());
    }

    #[test]
    fn parse_two_frames_from_one_buffer() {
        let mut buf = hex_bytes("000400010201000465666768000400010300");
        let first = parse_frame(&mut buf).unwrap().unwrap();
        assert_eq!(first.payload.as_deref(), Some(b"efgh".as_slice()));
        let second = parse_frame(&mut buf).unwrap().unwrap();
        assert!(second.is_end());
        assert!(buf.is_empty());
    }

    #[test]
    fn parse_keep_with_udp_target_flag() {
        // Keep + network byte 0x02 parses a UDP target (UDP-over-mux wire
        // shape; XUN does not implement the session semantics).
        let mut buf = hex_bytes("000c000102000200350108080808");
        let frame = parse_frame(&mut buf).unwrap().unwrap();
        assert_eq!(frame.metadata.status, SessionStatus::Keep);
        assert_eq!(
            frame.metadata.target,
            Some(MuxTarget {
                network: TargetNetwork::Udp,
                destination: Destination::new(Address::IPv4([8, 8, 8, 8]), 53),
            })
        );
    }

    #[test]
    fn parse_ignores_trailing_metadata_bytes_on_keep() {
        // A Keep frame whose fifth byte is not 0x02 has no target; trailing
        // metadata bytes are ignored.
        let mut buf = hex_bytes("000500010201ff000162");
        let frame = parse_frame(&mut buf).unwrap().unwrap();
        assert_eq!(frame.metadata.target, None);
        assert_eq!(frame.payload.as_deref(), Some(b"b".as_slice()));
    }

    #[test]
    fn parse_incremental_delivery() {
        let framed = Frame::data(FrameMetadata::keep(1), Bytes::from_static(b"abcd"))
            .to_bytes()
            .unwrap();

        let mut buf = BytesMut::new();
        for byte in &framed[..framed.len() - 1] {
            buf.extend_from_slice(&[*byte]);
            assert!(parse_frame(&mut buf).unwrap().is_none());
        }
        buf.extend_from_slice(&[framed[framed.len() - 1]]);
        let frame = parse_frame(&mut buf).unwrap().unwrap();
        assert_eq!(frame.payload.as_deref(), Some(b"abcd".as_slice()));
        assert!(buf.is_empty());
    }

    #[test]
    fn parse_roundtrip_all_statuses() {
        let frames = vec![
            Frame::data(
                FrameMetadata::new_session(
                    7,
                    MuxTarget::tcp(Destination::new(Address::IPv6([1; 16]), 18374)),
                ),
                Bytes::from_static(b"x"),
            ),
            Frame::metadata_only(FrameMetadata::new_session(8, example_target())),
            Frame::data(FrameMetadata::keep(7), Bytes::new()),
            Frame::metadata_only(FrameMetadata::keep_alive(9)),
            Frame::end(7, true),
            Frame::end(8, false),
        ];

        let mut buf = BytesMut::new();
        for frame in &frames {
            frame.encode(&mut buf).unwrap();
        }
        for expected in &frames {
            let parsed = parse_frame(&mut buf).unwrap().unwrap();
            assert_eq!(&parsed, expected);
        }
        assert!(buf.is_empty());
    }

    #[test]
    fn parse_accepts_chunk_up_to_u16_capacity() {
        let frame = Frame::data(FrameMetadata::keep(1), vec![0xAB; MAX_CHUNK_LEN]);
        let mut buf = frame.to_bytes().unwrap().as_ref().into();
        let parsed = parse_frame(&mut buf).unwrap().unwrap();
        assert_eq!(
            parsed.payload.as_ref().map(|p| p.len()),
            Some(MAX_CHUNK_LEN)
        );
    }

    #[test]
    fn parse_rejects_metadata_over_512_without_consuming() {
        let mut buf = BytesMut::new();
        buf.put_u16((MAX_METADATA_LEN + 1) as u16);
        buf.resize(2 + MAX_METADATA_LEN + 1, 0);
        let len_before = buf.len();
        let err = parse_frame(&mut buf).unwrap_err();
        assert!(matches!(err, VlessError::MuxMetadataTooLarge(513)));
        assert_eq!(buf.len(), len_before);
    }

    #[test]
    fn parse_rejects_unknown_status() {
        let mut buf = hex_bytes("000400010500");
        assert!(matches!(
            parse_frame(&mut buf).unwrap_err(),
            VlessError::InvalidMuxStatus(5)
        ));
    }

    #[test]
    fn parse_rejects_unknown_target_network() {
        // meta_len 5 is enough to reach the network byte, which is 0x09.
        let mut buf = hex_bytes("00050001010009");
        assert!(matches!(
            parse_frame(&mut buf).unwrap_err(),
            VlessError::InvalidMuxNetwork(9)
        ));
    }

    #[test]
    fn parse_rejects_new_without_target() {
        // meta_len=4 with status New: no target bytes at all.
        let mut buf = hex_bytes("000400010100");
        assert!(matches!(
            parse_frame(&mut buf).unwrap_err(),
            VlessError::MuxMissingTarget
        ));
    }

    #[test]
    fn parse_waits_for_truncated_metadata() {
        let full = Frame::data(
            FrameMetadata::new_session(1, example_target()),
            Bytes::from_static(b"abcd"),
        )
        .to_bytes()
        .unwrap();

        let mut buf = BytesMut::from(&full[..full.len() - 2]);
        assert!(parse_frame(&mut buf).unwrap().is_none());
        assert_eq!(buf.len(), full.len() - 2);

        buf.extend_from_slice(&full[full.len() - 2..]);
        assert!(parse_frame(&mut buf).unwrap().is_some());
    }

    #[test]
    fn parse_waits_for_incomplete_chunk() {
        let mut buf = hex_bytes("0004000102010010");
        buf.extend_from_slice(b"only-four");
        let len_before = buf.len();
        assert!(parse_frame(&mut buf).unwrap().is_none());
        assert_eq!(buf.len(), len_before);
    }

    #[test]
    fn encode_rejects_oversized_chunk() {
        let frame = Frame::data(FrameMetadata::keep(1), vec![0u8; MAX_CHUNK_LEN + 1]);
        let err = frame.to_bytes().unwrap_err();
        assert!(matches!(err, VlessError::MuxChunkTooLarge(_)));
    }

    // XUDP / UDP-over-mux (docs/01a §8.5).

    fn xudp_target() -> MuxTarget {
        MuxTarget {
            network: TargetNetwork::Udp,
            destination: Destination::new(Address::IPv4([8, 8, 8, 8]), 53),
        }
    }

    fn sample_global_id() -> [u8; 8] {
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]
    }

    #[test]
    fn encode_xudp_new_with_global_id_matches_golden() {
        // First 666-form frame: SessionID 0, New + DATA, UDP target, 8-byte
        // GlobalID tail, first datagram as the chunk.
        let mut metadata = FrameMetadata::new_session(0, xudp_target());
        metadata.global_id = Some(sample_global_id());
        let frame = Frame::data(metadata, Bytes::from_static(b"abcd"));
        assert_eq!(
            hex::encode(frame.to_bytes().unwrap()),
            "00140000010102003501080808080011223344556677000461626364"
        );
    }

    #[test]
    fn parse_xudp_new_extracts_global_id() {
        let mut buf = hex_bytes("00140000010102003501080808080011223344556677000461626364");
        let frame = parse_frame(&mut buf).unwrap().unwrap();
        assert_eq!(frame.metadata.session_id, 0);
        assert_eq!(frame.metadata.global_id, Some(sample_global_id()));
        assert_eq!(frame.metadata.status, SessionStatus::New);
        assert_eq!(
            frame.metadata.target.as_ref().map(|t| t.network),
            Some(TargetNetwork::Udp)
        );
        assert_eq!(frame.payload.as_deref(), Some(b"abcd".as_slice()));
    }

    #[test]
    fn parse_new_without_data_option_ignores_global_id_tail() {
        // The DATA option is required; a New whose option byte lacks it must
        // not treat trailing bytes as a GlobalID. Built by hand: MetaLen 20,
        // SessionID 0, New, option 0x00, UDP target, 8B tail.
        let mut buf = hex_bytes("00140000010002003501080808080011223344556677");
        let frame = parse_frame(&mut buf).unwrap().unwrap();
        assert_eq!(frame.metadata.status, SessionStatus::New);
        assert_eq!(frame.metadata.global_id, None);
        // The UDP target is intact, so the DATA option is what suppresses the
        // extraction here.
        assert_eq!(
            frame.metadata.target.as_ref().map(|t| t.network),
            Some(TargetNetwork::Udp)
        );
    }

    #[test]
    fn parse_tcp_new_ignores_global_id_tail() {
        // The UDP-target condition is equally load-bearing: a New towards a
        // TCP target with 8 trailing bytes extracts nothing.
        let mut metadata = FrameMetadata::new_session(5, example_target());
        metadata.global_id = Some(sample_global_id());
        let frame = Frame::data(metadata, Bytes::from_static(b"x"));
        let mut buf = frame.to_bytes().unwrap().as_ref().into();
        let parsed = parse_frame(&mut buf).unwrap().unwrap();
        assert_eq!(parsed.metadata.global_id, None);
        // The target stays TCP, so the UDP-target condition is what suppresses
        // the extraction here.
        assert_eq!(
            parsed.metadata.target.as_ref().map(|t| t.network),
            Some(TargetNetwork::Tcp)
        );
    }

    #[test]
    fn parse_short_tail_does_not_extract_global_id() {
        // Fewer than 8 trailing metadata bytes: the tail is ignored entirely
        // (the heuristic consumes nothing).
        let metadata = FrameMetadata::new_session(0, xudp_target());
        // Zero-length chunk carries the DATA option without payload bytes.
        let frame = Frame::data(metadata, Bytes::new());
        let bytes = frame.to_bytes().unwrap().to_vec();
        // Splice 7 extra bytes into the metadata block and fix the length
        // prefix: New + DATA + UDP target + a 7-byte tail.
        let chunk_at = 2 + usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
        let mut spliced = bytes[..chunk_at].to_vec();
        spliced.extend_from_slice(&[0xAA; 7]);
        spliced.extend_from_slice(&bytes[chunk_at..]);
        let meta_len = u16::from_be_bytes([spliced[0], spliced[1]]) + 7;
        spliced[0..2].copy_from_slice(&meta_len.to_be_bytes());
        let mut buf = BytesMut::from(spliced.as_slice());
        let parsed = parse_frame(&mut buf).unwrap().unwrap();
        assert_eq!(parsed.metadata.global_id, None);
        assert_eq!(parsed.payload.as_deref(), Some([].as_slice()));
    }

    #[test]
    fn encode_keep_with_udp_target_roundtrip() {
        // Server return path: Keep + per-packet UDP target (never a
        // GlobalID tail).
        let frame = Frame::data(
            FrameMetadata::keep_with_target(3, xudp_target()),
            Bytes::from_static(b"pong"),
        );
        let mut buf = frame.to_bytes().unwrap().as_ref().into();
        let parsed = parse_frame(&mut buf).unwrap().unwrap();
        assert_eq!(parsed.metadata.status, SessionStatus::Keep);
        assert_eq!(parsed.metadata.target, Some(xudp_target()));
        assert_eq!(parsed.metadata.global_id, None);
        assert_eq!(parsed.payload.as_deref(), Some(b"pong".as_slice()));
    }

    #[test]
    fn is_mux_and_not_xudp_discriminates_666_form() {
        // Golden 666-form first frame: SessionID 0 + UDP network at byte 6.
        let xudp_first =
            hex::decode("00140000010102003501080808080011223344556677000461626364").unwrap();
        assert!(!is_mux_and_not_xudp(&xudp_first));

        // Regular mux session (SessionID 1) is not XUDP.
        let regular = hex::decode("001400010101010050020b6578616d706c652e636f6d").unwrap();
        assert!(is_mux_and_not_xudp(&regular));

        // TCP-target zero-session frame is not XUDP either.
        let tcp_first = hex::decode("000c000001000101bb017f000001").unwrap();
        assert!(is_mux_and_not_xudp(&tcp_first));

        // Short seeds are conservatively "not XUDP".
        assert!(is_mux_and_not_xudp(&[]));
        assert!(is_mux_and_not_xudp(&xudp_first[..6]));
    }

    // Packet-mode (666) read rules.

    #[test]
    fn parse_packet_keep_with_target_and_chunk() {
        // Keep + per-packet UDP target (8.8.8.8:53) + "pong" chunk.
        let mut buf = hex_bytes("000c0000020102003501080808080004706f6e67");
        let frame = parse_packet_frame(&mut buf).unwrap().unwrap();
        assert_eq!(frame.target, Some(xudp_target()));
        assert_eq!(frame.payload.as_ref(), b"pong");
        assert!(buf.is_empty());
    }

    #[test]
    fn parse_packet_keep_alive_and_frameless_keep_are_silent() {
        // KeepAlive with a chunk, then a frameless Keep (option byte 0x00):
        // both are consumed without producing a frame.
        let mut buf = hex_bytes("00040002040100026869000400020200");
        assert!(parse_packet_frame(&mut buf).unwrap().is_none());
        assert!(buf.is_empty());
    }

    #[test]
    fn parse_packet_end_and_short_meta_terminate() {
        // End is EOF for the association (default arm).
        let mut buf = hex_bytes("000400020300");
        assert!(matches!(
            parse_packet_frame(&mut buf).unwrap_err(),
            VlessError::MuxPacketEof("status not Keep/KeepAlive")
        ));

        // MetaLen < 4 is EOF too.
        let mut buf = hex_bytes("0003000201");
        assert!(matches!(
            parse_packet_frame(&mut buf).unwrap_err(),
            VlessError::MuxPacketEof("metadata length below 4")
        ));
    }

    #[test]
    fn parse_packet_option_bitmask_is_not_data() {
        // The chunk follows only when the option byte EQUALS 1: 0x03 has
        // the bit set but the frame is consumed without reading a chunk,
        // so the trailing bytes surface as the next metadata block.
        let mut buf = hex_bytes("0004000202030035000201");
        assert!(parse_packet_frame(&mut buf).unwrap().is_none());
    }

    #[test]
    fn parse_packet_waits_for_incomplete_frames() {
        let full = hex_bytes("000c0000020102003501080808080004706f6e67");
        for cut in [4, 8, full.len() - 3] {
            let mut buf = BytesMut::from(&full[..cut]);
            assert!(parse_packet_frame(&mut buf).unwrap().is_none());
            assert_eq!(
                buf.len(),
                cut,
                "incomplete frame must leave the buffer intact"
            );
        }
    }
}
