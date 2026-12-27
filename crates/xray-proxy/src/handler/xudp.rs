//! Client-side XUDP: UDP over mux, 666 form (docs/01a §8.5).
//!
//! Vision-flow UDP cannot ride a plain VLESS UDP association (the flow is
//! TCP-only): such requests are rewritten to `command = Mux` towards
//! `v1.mux.cool:666` and speak packet-mode mux frames with SessionID 0.
//! This module owns the client side of that rewrite: Global ID derivation
//! and the datagram flow over one such connection. The connection lives as
//! long as the UDP association; the server answers with Keep frames only.
//! Design: `docs/design/udp-over-mux-xudp.md`. The server-side
//! upstream registry lives in [`crate::handler::xudp_registry`].

use std::net::SocketAddr;
use std::sync::OnceLock;

use crate::error::ProxyResult;
use crate::outbound::Destination;
use bytes::BufMut;
use bytes::Bytes;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::debug;
use xray_vless::mux::{
    Frame, FrameMetadata, MAX_PACKET_DATAGRAM_LEN, MuxTarget, PacketFrame, TargetNetwork,
    parse_packet_frame,
};

/// Process-random XUDP BaseKey (32 random bytes at init).
/// Global IDs only need to be stable within one process: the server never
/// validates them against sources or destinations.
static BASE_KEY: OnceLock<[u8; 32]> = OnceLock::new();

fn base_key() -> [u8; 32] {
    *BASE_KEY.get_or_init(|| {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        key
    })
}

/// XUDP Global ID for one UDP association: keyed blake3 over
/// `"<source>|<destination>"` (keyed in the destination as well because the
/// SOCKS UDP model
/// is per-destination — source-only derivation would make same-source
/// different-destination associations evict each other on the server).
/// Without a known client source the ID stays all-zero, which the server
/// treats as a plain (non-XUDP) UDP session.
pub(crate) fn global_id(source: Option<SocketAddr>, destination: &Destination) -> [u8; 8] {
    let Some(source) = source else {
        return [0u8; 8];
    };
    let mut hasher = blake3::Hasher::new_keyed(&base_key());
    hasher.update(format!("{source}|{destination}").as_bytes());
    let mut id = [0u8; 8];
    hasher.finalize_xof().fill(&mut id);
    id
}

/// One XUDP association over an established VLESS (666) connection: the
/// request was already sent (`command = Mux`), datagrams ride packet-mode
/// mux frames with SessionID 0. Send and receive halves carry separate
/// locks so a parked downlink recv never blocks the uplink (full duplex,
/// mirroring [`crate::handler::udp_datagram::UdpVlessFlow`]).
///
/// Constructed only through the REALITY outbound's 666 path; the methods
/// stay crate-private.
pub(crate) struct XudpFlow {
    writer: tokio::sync::Mutex<FlowWriter>,
    reader: tokio::sync::Mutex<FlowReader>,
}

struct FlowWriter {
    writer: Box<dyn AsyncWrite + Send + Unpin>,
    /// Fixed association destination (target of the opening New frame).
    destination: Destination,
    global_id: [u8; 8],
    phase: UplinkPhase,
    /// Reused frame-encoding scratch: `encode_parts` writes header and payload here.
    scratch: bytes::BytesMut,
}

#[derive(Clone, Copy)]
enum UplinkPhase {
    Unopened,
    Open,
    Unusable,
}

impl FlowWriter {
    async fn send_packets<'a>(
        &mut self,
        packets: impl Iterator<Item = &'a [u8]>,
    ) -> ProxyResult<()> {
        self.scratch.clear();
        for packet in packets {
            if packet.is_empty() || packet.len() > MAX_PACKET_DATAGRAM_LEN {
                continue;
            }
            let metadata = match self.phase {
                UplinkPhase::Unusable => {
                    return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into());
                }
                UplinkPhase::Unopened if self.scratch.is_empty() => {
                    let mut metadata = FrameMetadata::new_session(
                        0,
                        MuxTarget {
                            network: TargetNetwork::Udp,
                            destination: self.destination.clone(),
                        },
                    );
                    metadata.global_id = Some(self.global_id);
                    metadata
                }
                _ => FrameMetadata::keep(0),
            };
            Frame::encode_parts(&metadata, Some(packet), &mut self.scratch)?;
        }
        if !self.scratch.is_empty() {
            self.phase = UplinkPhase::Unusable;
            self.writer.write_all(&self.scratch).await?;
            self.writer.flush().await?;
            self.phase = UplinkPhase::Open;
        }
        Ok(())
    }
}

struct FlowReader {
    reader: Box<dyn AsyncRead + Send + Unpin>,
    /// Framing buffer for partially received frames.
    buf: bytes::BytesMut,
}

impl XudpFlow {
    /// Wrap the (Vision-framed) write and read halves of a 666 connection.
    pub(crate) fn new(
        writer: Box<dyn AsyncWrite + Send + Unpin>,
        reader: Box<dyn AsyncRead + Send + Unpin>,
        destination: Destination,
        global_id: [u8; 8],
    ) -> Self {
        Self {
            writer: tokio::sync::Mutex::new(FlowWriter {
                writer,
                destination,
                global_id,
                phase: UplinkPhase::Unopened,
                scratch: bytes::BytesMut::new(),
            }),
            reader: tokio::sync::Mutex::new(FlowReader {
                reader,
                buf: bytes::BytesMut::with_capacity(8192),
            }),
        }
    }

    /// Send one uplink datagram. The first datagram rides the opening New
    /// frame (target + Global ID tail); later ones ride Keep frames.
    /// Datagrams outside the size watermark (empty or above
    /// [`MAX_PACKET_DATAGRAM_LEN`]) are silently dropped (the
    /// size watermark).
    pub(crate) async fn send(&self, datagram: &[u8]) -> ProxyResult<()> {
        if datagram.is_empty() || datagram.len() > MAX_PACKET_DATAGRAM_LEN {
            debug!(
                len = datagram.len(),
                "dropping XUDP uplink datagram outside the size watermark"
            );
            return Ok(());
        }
        self.writer
            .lock()
            .await
            .send_packets(std::iter::once(datagram))
            .await
    }

    /// Send a batch of uplink datagrams in one framed write.
    ///
    /// The first datagram of the association still rides the opening New
    /// frame; the rest are Keep frames. Out-of-watermark datagrams are
    /// dropped exactly as in [`Self::send`].
    pub(crate) async fn send_batch(&self, datagrams: &[Bytes]) -> ProxyResult<()> {
        self.writer
            .lock()
            .await
            .send_packets(datagrams.iter().map(Bytes::as_ref))
            .await
    }

    /// Non-blocking downlink: extract a datagram already buffered from the
    /// stream. `None` when the framing buffer needs another read (or the
    /// opposite direction currently holds the reader lock).
    pub(crate) fn try_recv<B: BufMut>(&self, buf: &mut B) -> ProxyResult<Option<usize>> {
        let Ok(mut state) = self.reader.try_lock() else {
            return Ok(None);
        };
        let framing = &mut state.buf;
        loop {
            let Some(frame) = parse_packet_frame(framing)? else {
                return Ok(None);
            };
            let n = frame.payload.len();
            if n == 0 {
                continue;
            }
            if n > buf.chunk_mut().len() {
                return Err(xray_vless::VlessError::DatagramTooLarge(n).into());
            }
            buf.put_slice(&frame.payload);
            return Ok(Some(n));
        }
    }

    /// Read the next complete downlink datagram, appended to `buf`'s spare
    /// capacity. Per-packet targets are parsed but ignored: the
    /// association's destination is fixed (same model as the plain VLESS UDP
    /// path). KeepAlive frames are consumed silently; any other frame kind
    /// ends the association with an error.
    pub(crate) async fn recv<B: BufMut>(&self, buf: &mut B) -> ProxyResult<usize> {
        let payload = self.recv_bytes().await?;
        let n = payload.len();
        if n > buf.chunk_mut().len() {
            return Err(xray_vless::VlessError::DatagramTooLarge(n).into());
        }
        buf.put_slice(&payload);
        Ok(n)
    }

    /// Read the next complete downlink datagram as a zero-copy chunk.
    pub(crate) async fn recv_bytes(&self) -> ProxyResult<bytes::Bytes> {
        let mut state = self.reader.lock().await;
        let FlowReader {
            reader,
            buf: framing,
        } = &mut *state;
        loop {
            if let Some(frame) = parse_packet_frame(framing)? {
                let PacketFrame { payload, .. } = frame;
                return Ok(payload);
            }

            framing.reserve(8192);
            let n = reader.read_buf(framing).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "XUDP association closed by remote",
                )
                .into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    fn udp_dest() -> Destination {
        Destination::new(xray_vless::protocol::Address::IPv4([8, 8, 8, 8]), 53)
    }

    async fn audit_send(flow: &XudpFlow, batch: bool) -> ProxyResult<()> {
        if batch {
            flow.send_batch(&[Bytes::from_static(b"ping")]).await
        } else {
            flow.send(b"ping").await
        }
    }

    #[tokio::test]
    async fn batch_opens_on_first_valid_packet_and_single_send_continues() {
        use xray_vless::mux::{SessionStatus, parse_frame};

        let (writer, mut peer) = duplex(256);
        let flow = XudpFlow::new(
            Box::new(writer),
            Box::new(tokio::io::empty()),
            udp_dest(),
            [7; 8],
        );
        flow.send_batch(&[Bytes::new()]).await.unwrap();
        flow.send_batch(&[Bytes::new(), "first".into(), "second".into()])
            .await
            .unwrap();
        flow.send(b"third").await.unwrap();
        drop(flow);
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        let mut buf = bytes::BytesMut::from(wire.as_slice());
        for (status, payload) in [
            (SessionStatus::New, "first"),
            (SessionStatus::Keep, "second"),
            (SessionStatus::Keep, "third"),
        ] {
            let frame = parse_frame(&mut buf).unwrap().unwrap();
            assert_eq!(frame.metadata.status, status);
            assert_eq!(frame.payload.unwrap().as_ref(), payload.as_bytes());
        }
        assert!(buf.is_empty());
    }

    #[tokio::test]
    async fn cancelling_flush_leaves_writer_unusable() {
        let (mut writer, mut peer) = duplex(32);
        writer.write_all(&[0; 32]).await.unwrap();
        let flow = XudpFlow::new(
            Box::new(tokio::io::BufWriter::with_capacity(128, writer)),
            Box::new(tokio::io::empty()),
            udp_dest(),
            [7; 8],
        );
        let mut send = Box::pin(flow.send(b"first"));
        assert!(
            send.as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        drop(send);
        peer.read_exact(&mut [0; 32]).await.unwrap();
        assert!(matches!(
            flow.send(b"next").await,
            Err(crate::error::ProxyError::Io(e)) if e.kind() == std::io::ErrorKind::BrokenPipe
        ));
    }

    #[tokio::test]
    async fn audit_five_encoding_failure_never_opens_xudp() {
        for batch in [false, true] {
            let (writer, mut peer) = duplex(128);
            let flow = XudpFlow::new(
                Box::new(writer),
                Box::new(tokio::io::empty()),
                Destination::new(xray_vless::protocol::Address::Domain("a".repeat(256)), 53),
                [7; 8],
            );
            assert!(audit_send(&flow, batch).await.is_err());
            let retry = audit_send(&flow, !batch).await;
            drop(flow);
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await.unwrap();
            assert!(wire.is_empty(), "unexpected bytes after error: {wire:x?}");
            assert!(retry.is_err());
        }
    }

    #[tokio::test]
    async fn audit_five_cancelled_partial_frame_refuses_further_writes() {
        let (mut writer, mut peer) = duplex(128);
        let mut padding = [0; 127];
        writer.write_all(&padding).await.unwrap();
        let flow = XudpFlow::new(
            Box::new(writer),
            Box::new(tokio::io::empty()),
            udp_dest(),
            [7; 8],
        );
        let mut opening = Box::pin(audit_send(&flow, true));
        assert!(
            opening
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        drop(opening);
        peer.read_exact(&mut padding).await.unwrap();
        let mut prefix = [0; 1];
        let mut buf = tokio::io::ReadBuf::new(&mut prefix);
        assert!(matches!(
            tokio::io::AsyncRead::poll_read(
                std::pin::Pin::new(&mut peer),
                &mut std::task::Context::from_waker(std::task::Waker::noop()),
                &mut buf
            ),
            std::task::Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled().len(), 1);
        let retry = audit_send(&flow, false).await;
        drop(flow);
        let mut tail = Vec::new();
        peer.read_to_end(&mut tail).await.unwrap();
        assert!(retry.is_err() && tail.is_empty());
    }

    #[tokio::test]
    async fn audit_five_cancelled_open_never_emits_keep_first() {
        use std::task::{Context, Waker};
        use xray_vless::mux::{SessionStatus, parse_frame};

        for batch in [false, true] {
            let (mut writer, mut peer) = duplex(128);
            let mut padding = [0; 128];
            writer.write_all(&padding).await.unwrap();
            let flow = XudpFlow::new(
                Box::new(writer),
                Box::new(tokio::io::empty()),
                udp_dest(),
                [7; 8],
            );
            let mut opening = Box::pin(audit_send(&flow, batch));
            assert!(
                opening
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            drop(opening);
            peer.read_exact(&mut padding).await.unwrap();
            let retry = audit_send(&flow, !batch).await;
            drop(flow);
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await.unwrap();
            if wire.is_empty() {
                assert!(retry.is_err());
            } else {
                let frame = parse_frame(&mut bytes::BytesMut::from(&wire[..]))
                    .unwrap()
                    .expect("complete opening frame");
                assert_eq!(frame.metadata.status, SessionStatus::New);
            }
        }
    }

    #[test]
    fn global_id_is_stable_per_source_and_destination() {
        let source: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        let a = global_id(Some(source), &udp_dest());
        let b = global_id(Some(source), &udp_dest());
        assert_eq!(a, b, "same source and destination must reuse the ID");

        // Same source, different destination: the IDs must differ so the
        // server never evicts one association for the other.
        let other = Destination::new(udp_dest().address, 443);
        assert_ne!(a, global_id(Some(source), &other));

        // Different source, same destination differs as well.
        let other_source: SocketAddr = "198.51.100.7:40001".parse().unwrap();
        assert_ne!(a, global_id(Some(other_source), &udp_dest()));

        // Without a source the ID is empty (plain-session semantics).
        assert_eq!(global_id(None, &udp_dest()), [0u8; 8]);
    }

    /// The first datagram rides New (SessionID 0, UDP target, Global ID
    /// tail, DATA chunk); later datagrams ride Keep frames.
    #[tokio::test]
    async fn uplink_frame_sequence_new_then_keep() {
        let (wire, mut peer) = duplex(4096);
        let flow = XudpFlow::new(
            Box::new(wire),
            Box::new(tokio::io::empty()),
            udp_dest(),
            [7u8; 8],
        );

        flow.send(b"ping").await.unwrap();
        flow.send(b"pong").await.unwrap();

        // The flow owns the write half for the association's life, so the
        // peer never sees EOF: read the exact wire size of the two frames
        // (28-byte New with the Global ID tail + 12-byte Keep).
        let mut wire_bytes = vec![0u8; 40];
        peer.read_exact(&mut wire_bytes).await.unwrap();
        let expected = "00140000010102003501080808080707070707070707000470696e67".to_owned()
            + "0004000002010004706f6e67";
        assert_eq!(hex::encode(&wire_bytes), expected);
    }

    /// Empty and oversized uplink datagrams are silently dropped; nothing
    /// reaches the wire (including no opening New frame).
    #[tokio::test]
    async fn uplink_watermark_drops_out_of_band_datagrams() {
        let (wire, mut peer) = duplex(64 * 1024);
        let flow = XudpFlow::new(
            Box::new(wire),
            Box::new(tokio::io::empty()),
            udp_dest(),
            [7u8; 8],
        );

        flow.send(b"").await.unwrap();
        flow.send(&vec![0u8; MAX_PACKET_DATAGRAM_LEN + 1])
            .await
            .unwrap();
        // Nothing may reach the wire: a short read would block forever on
        // the missing bytes, so bound it.
        let mut probe = [0u8; 1];
        tokio::time::timeout(std::time::Duration::from_millis(100), peer.read(&mut probe))
            .await
            .expect_err("dropped datagrams must not reach the wire");

        // The boundary value itself goes through (as the New frame).
        flow.send(&vec![0u8; MAX_PACKET_DATAGRAM_LEN])
            .await
            .unwrap();
        peer.read_exact(&mut [0u8; 2]).await.unwrap();
    }

    /// Downlink: Keep chunks become datagrams (per-packet targets parsed
    /// but ignored), KeepAlive is dropped, End terminates the association.
    #[tokio::test]
    async fn downlink_keep_datagram_keepalive_then_end() {
        let (mut feed, read_half) = duplex(4096);
        let (write_half, _sink) = duplex(4096);
        let flow = XudpFlow::new(
            Box::new(write_half),
            Box::new(read_half),
            udp_dest(),
            [0; 8],
        );

        // Keep + per-packet target + "pong".
        feed.write_all(&hex::decode("000c0000020102003501080808080004706f6e67").unwrap())
            .await
            .unwrap();
        let mut buf = bytes::BytesMut::with_capacity(64);
        let n = flow.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong");
        buf.clear();

        // KeepAlive with a payload: consumed, no datagram.
        feed.write_all(&hex::decode("00040002040100026869").unwrap())
            .await
            .unwrap();
        // Followed by a real datagram to prove the scan continued.
        feed.write_all(&hex::decode("000400020201000161").unwrap())
            .await
            .unwrap();
        buf.clear();
        let n = flow.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"a");

        // End frame: association over (EOF semantics).
        feed.write_all(&hex::decode("000400020300").unwrap())
            .await
            .unwrap();
        let err = flow.recv(&mut buf).await.unwrap_err();
        assert!(
            err.to_string().contains("XUDP packet stream ended"),
            "{err}"
        );
    }

    /// A downlink datagram larger than the caller buffer is an explicit
    /// error, not a truncated copy (mirrors `UdpVlessFlow::recv`).
    #[tokio::test]
    async fn downlink_oversized_datagram_is_error() {
        let (mut feed, read_half) = duplex(4096);
        let (write_half, _sink) = duplex(4096);
        let flow = XudpFlow::new(
            Box::new(write_half),
            Box::new(read_half),
            udp_dest(),
            [0; 8],
        );

        let datagram = vec![0xABu8; 300];
        let frame = Frame::data(
            FrameMetadata::keep(0),
            bytes::Bytes::copy_from_slice(&datagram),
        )
        .to_bytes()
        .unwrap();
        feed.write_all(&frame).await.unwrap();

        let mut tiny = bytes::BytesMut::with_capacity(8);
        assert!(flow.recv(&mut tiny).await.is_err());
    }
}
