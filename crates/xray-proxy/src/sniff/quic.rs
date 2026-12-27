//! QUIC Initial sniffer, byte-for-byte.
//!
//! A QUIC Initial datagram carries an encrypted TLS ClientHello: the long
//! header is protected with an AES-128-ECB mask (RFC 9001 §5.4.2) and the
//! payload with AES-128-GCM keyed from HKDF over the destination CID and a
//! per-version salt (§5.2). This sniffer decrypts draft-29 / v1 / v2
//! Initials only, reassembles CRYPTO frames across coalesced packets and
//! extracts the ClientHello SNI with the shared TLS parser
//! ([`super::read_client_hello`]).
//!
//! Error mapping follows the sniffer dispatch contract:
//! inconclusive reads keep the gate reading
//! ([`Probe::NeedMore`]); every other failure (not a long header, unknown
//! version, malformed fields, AEAD auth failure, unexpected frame) is a
//! definitive miss ([`Probe::None`]).
//!
//! UDP-only; the crypto primitives live behind `xray-crypto`, including the
//! single-block AES-ECB header-protection mask.

use xray_crypto::aead::{AeadAlgorithm, AeadCipher, AeadKey, Nonce, TAG_SIZE};
use xray_crypto::block::Aes128BlockCipher;
use xray_crypto::hkdf::{DerivedKey, HkdfSha256};

use super::{Probe, SniffProtocol};

/// Per-version decryption parameters: the
/// Initial salt and the key-schedule label prefix differ between QUIC
/// versions (RFC 8999; draft-29 keeps the pre-RFC table).
struct VersionSpec {
    /// Long-header packet type that marks an Initial packet (0b00 for
    /// draft-29/v1, 0b01 for v2's reshuffled types). The wire version
    /// numbers themselves live in [`spec_for`]'s match arms.
    type_initial: u8,
    /// Initial salt (RFC 8446-style `HKDF-Extract` salt, 20 bytes).
    salt: &'static [u8; 20],
    /// Key-schedule label prefix ("quic" / "quicv2", prepended to
    /// `hp` / `key` / `iv`).
    label: &'static str,
}

/// Wire version `0xff00001d`; salt and labels per draft-29.
const DRAFT_29: VersionSpec = VersionSpec {
    type_initial: 0b00,
    salt: &[
        0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11,
        0xe0, 0x43, 0x90, 0xa8, 0x99,
    ],
    label: "quic",
};

/// Wire version `0x00000001`; salt per RFC 9001 §5.2.
const V1: VersionSpec = VersionSpec {
    type_initial: 0b00,
    salt: &[
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ],
    label: "quic",
};

/// Wire version `0x6b3343cf`; salt per RFC 9369. The
/// Initial moves to long-header type 0b01.
const V2: VersionSpec = VersionSpec {
    type_initial: 0b01,
    salt: &[
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
        0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
    ],
    label: "quicv2",
};

fn spec_for(version: u32) -> Option<&'static VersionSpec> {
    match version {
        0xff00_001d => Some(&DRAFT_29),
        0x0000_0001 => Some(&V1),
        0x6b33_43cf => Some(&V2),
        _ => None,
    }
}

/// Outcome of decrypting/inspecting one long-header packet of the
/// datagram.
enum PacketOutcome<'a> {
    /// The reassembled ClientHello yielded an SNI.
    Hit(String),
    /// A parse/decrypt failure that no further packet can repair.
    DefinitiveMiss,
    /// The datagram is shorter than the packet claims.
    NeedMoreData,
    /// Either a valid long-header packet that is not an Initial, or an
    /// Initial whose reassembled ClientHello is still incomplete: continue
    /// with the zero-stripped remainder.
    Continue(&'a [u8]),
}

/// Probe a UDP datagram for a QUIC Initial ClientHello.
/// `Probe::Hit` carries the SNI under the `quic` protocol; a conclusive
/// miss gives up for this sniffer, everything "not yet decidable" asks for
/// more bytes.
pub(super) fn sniff_quic(buffer: &[u8]) -> Probe {
    if buffer.is_empty() {
        return Probe::NeedMore; // an empty payload cannot decide
    }
    let mut rest = buffer;
    // CRYPTO reassembly persists across the datagram's coalesced packets.
    let mut crypto = CryptoReassembly::new();
    while !rest.is_empty() {
        match sniff_packet(rest, &mut crypto) {
            PacketOutcome::Hit(domain) => return Probe::Hit(Some(domain), SniffProtocol::Quic),
            PacketOutcome::DefinitiveMiss => return Probe::None,
            PacketOutcome::NeedMoreData => return Probe::NeedMore,
            PacketOutcome::Continue(tail) => rest = tail,
        }
    }
    // Every byte parsed as valid QUIC, ClientHello not (yet) complete.
    Probe::NeedMore
}

/// Decrypt and inspect the long-header packet starting at `b[0]`.
fn sniff_packet<'a>(b: &'a [u8], crypto: &mut CryptoReassembly) -> PacketOutcome<'a> {
    let type_byte = b[0];
    // Long header (0x80) with the fixed bit (0x40); anything else is not
    // sniffable QUIC.
    if type_byte & 0x80 == 0 || type_byte & 0x40 == 0 {
        return PacketOutcome::DefinitiveMiss;
    }
    let Some(version_bytes) = b.get(1..5) else {
        return PacketOutcome::DefinitiveMiss;
    };
    let version = u32::from_be_bytes([
        version_bytes[0],
        version_bytes[1],
        version_bytes[2],
        version_bytes[3],
    ]);
    let Some(spec) = spec_for(version) else {
        return PacketOutcome::DefinitiveMiss;
    };

    let mut pos = 5usize;
    // Destination CID: the HKDF input key material.
    let Some(&dcid_len) = b.get(pos) else {
        return PacketOutcome::DefinitiveMiss;
    };
    let dcid_len = usize::from(dcid_len);
    pos += 1;
    let Some(dcid) = b.get(pos..pos + dcid_len) else {
        return PacketOutcome::DefinitiveMiss;
    };
    pos += dcid_len;
    // Source CID is parsed and discarded.
    let Some(&scid_len) = b.get(pos) else {
        return PacketOutcome::DefinitiveMiss;
    };
    let scid_len = usize::from(scid_len);
    pos += 1;
    if b.len() < pos + scid_len {
        return PacketOutcome::DefinitiveMiss;
    }
    pos += scid_len;

    let packet_type = (type_byte & 0x30) >> 4;
    let is_initial = packet_type == spec.type_initial;

    // Only Initial packets carry a token (RFC 9000 §17.2.2).
    if is_initial {
        let Some((token_len, after)) = read_varint(b, pos) else {
            return PacketOutcome::DefinitiveMiss;
        };
        if token_len > b.len() || b.len() < after + token_len {
            return PacketOutcome::DefinitiveMiss;
        }
        pos = after + token_len;
    }

    let Some((packet_len, after)) = read_varint(b, pos) else {
        return PacketOutcome::DefinitiveMiss;
    };
    pos = after;
    if packet_len < 4 {
        return PacketOutcome::DefinitiveMiss;
    }
    let hdr_len = pos;
    if b.len() < hdr_len + packet_len {
        return PacketOutcome::NeedMoreData;
    }
    // Remainder after this packet; leading zero bytes fold zero-padded
    // datagrams back into the coalescing stream, so the next packet starts
    // cleanly.
    let rest_payload = strip_leading_zeros(&b[hdr_len + packet_len..]);
    if !is_initial {
        return PacketOutcome::Continue(rest_payload);
    }

    // RFC 9001 §5.2 key schedule: extract with the version salt over the
    // DCID, expand "client in", then the per-direction hp/key/iv labels.
    let initial_prk = initial_secret(spec, dcid);
    let Ok(secret) = hkdf_expand_label(initial_prk.as_bytes(), "client in", 32) else {
        return PacketOutcome::DefinitiveMiss;
    };
    let Ok(hp_key) = hkdf_expand_label(secret.as_bytes(), &format!("{} hp", spec.label), 16) else {
        return PacketOutcome::DefinitiveMiss;
    };
    // The sample is read from the whole remaining input, so a short
    // packet's sample may cross into a coalesced packet.
    let Some(sample) = b.get(hdr_len + 4..hdr_len + 4 + 16) else {
        return PacketOutcome::DefinitiveMiss;
    };
    let mut hp_key_bytes = [0u8; 16];
    hp_key_bytes.copy_from_slice(hp_key.as_bytes());
    // Header protection (RFC 9001 §5.4.2): the mask is one raw AES-ECB
    // block over the sample, which is why `Aes128BlockCipher` exists.
    let mut mask = [0u8; 16];
    mask.copy_from_slice(sample);
    Aes128BlockCipher::new(&hp_key_bytes).encrypt_block(&mut mask);

    // Unmask byte 0 (low nibble) and the packet-number field. The pn
    // length is the unmasked byte-0 low two bits + 1.
    let pn_len = ((b[0] ^ (mask[0] & 0x0f)) & 0x3) as usize + 1;
    let mut header = b[..hdr_len + pn_len].to_vec();
    header[0] ^= mask[0] & 0x0f;
    for (i, mask_byte) in mask[1..1 + pn_len].iter().enumerate() {
        header[hdr_len + i] ^= mask_byte;
    }

    // ---- Packet protection: AES-128-GCM over the payload
    let Ok(key) = hkdf_expand_label(secret.as_bytes(), &format!("{} key", spec.label), 16) else {
        return PacketOutcome::DefinitiveMiss;
    };
    let Ok(iv) = hkdf_expand_label(secret.as_bytes(), &format!("{} iv", spec.label), 12) else {
        return PacketOutcome::DefinitiveMiss;
    };
    // Nonce = IV XOR the left-aligned packet number (RFC 9001 §5.3).
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(iv.as_bytes());
    for (i, pn_byte) in header[hdr_len..hdr_len + pn_len].iter().enumerate() {
        nonce[12 - pn_len + i] ^= pn_byte;
    }

    let ext_hdr_len = hdr_len + pn_len;
    let Some(data) = b.get(ext_hdr_len..hdr_len + packet_len) else {
        return PacketOutcome::DefinitiveMiss;
    };
    if data.len() < TAG_SIZE {
        return PacketOutcome::DefinitiveMiss; // too short to carry the AEAD tag
    }
    let (ciphertext, tag_slice) = data.split_at(data.len() - TAG_SIZE);
    let mut tag = [0u8; TAG_SIZE];
    tag.copy_from_slice(tag_slice);
    let key_bytes = {
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(key.as_bytes());
        bytes
    };
    let cipher = match AeadCipher::new(AeadAlgorithm::Aes128Gcm, &AeadKey::new_128(key_bytes)) {
        Ok(cipher) => cipher,
        Err(_) => return PacketOutcome::DefinitiveMiss,
    };
    let mut plaintext = ciphertext.to_vec();
    if cipher
        .decrypt_detached(&Nonce::from_bytes(nonce), &mut plaintext, &header, &tag)
        .is_err()
    {
        return PacketOutcome::DefinitiveMiss;
    }

    // ---- Frame walk (only PADDING/PING/ACK/CRYPTO/CONNECTION_CLOSE are
    // permitted in an Initial; anything else is definitive).
    if parse_frames(&plaintext, crypto).is_none() {
        return PacketOutcome::DefinitiveMiss;
    }

    // The CRYPTO stream feeds the shared ClientHello parser. Any failure
    // (still incomplete, or definitively unparsable) defers to the next
    // coalesced packet.
    match super::read_client_hello(crypto.reassembled(), SniffProtocol::Quic) {
        Probe::Hit(Some(domain), _) => PacketOutcome::Hit(domain),
        _ => PacketOutcome::Continue(rest_payload),
    }
}

/// QUIC variable-length integer (RFC 9000 §16), capped at 65535.
/// `None` on truncation or overflow — both map to a definitive miss, so
/// one outcome covers them.
fn read_varint(b: &[u8], pos: usize) -> Option<(usize, usize)> {
    let first = *b.get(pos)?;
    let len = 1usize << (first >> 6);
    let mut value = (first & 0x3f) as usize;
    for offset in 1..len {
        value = (value << 8) | (*b.get(pos + offset)? as usize);
    }
    if value > 65535 {
        return None;
    }
    Some((value, pos + len))
}

/// Drop leading zero bytes so the next long header starts at a nonzero
/// byte.
fn strip_leading_zeros(mut bytes: &[u8]) -> &[u8] {
    while let Some((&0, tail)) = bytes.split_first() {
        bytes = tail;
    }
    bytes
}

/// CRYPTO-frame reassembly window (32767 bytes):
/// writes land at their wire offset, the high-water mark is the reassembled
/// length. Overflow past the cap is a definitive miss.
struct CryptoReassembly {
    data: Vec<u8>,
    len: usize,
}

const CRYPTO_CAP: usize = 32767;

impl CryptoReassembly {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            len: 0,
        }
    }

    /// Write `bytes` at `offset`, zero-filling any gap.
    fn write(&mut self, offset: usize, bytes: &[u8]) -> Option<()> {
        let end = offset.checked_add(bytes.len())?;
        if end > CRYPTO_CAP {
            return None;
        }
        if self.len < end {
            self.data.resize(end, 0);
            self.len = end;
        }
        self.data[offset..end].copy_from_slice(bytes);
        Some(())
    }

    /// The reassembled CRYPTO stream ([0, high-water mark)).
    fn reassembled(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

/// Walk a decrypted Initial packet's frames, feeding CRYPTO frames into
/// `crypto`. `None` on any parse failure, an
/// impermissible frame type, or reassembly overflow.
fn parse_frames(mut frames: &[u8], crypto: &mut CryptoReassembly) -> Option<()> {
    while !frames.is_empty() {
        let mut frame_type = usize::from(frames[0]);
        frames = &frames[1..];
        // Fold the PADDING run (read ahead while the type is 0x0).
        while frame_type == 0x00 && !frames.is_empty() {
            frame_type = usize::from(frames[0]);
            frames = &frames[1..];
        }
        match frame_type {
            0x00 | 0x01 => {} // PADDING / PING
            0x02 | 0x03 => {
                // ACK: Largest Acknowledged, ACK Delay, Range Count,
                // First Range, then Gap/Range pairs (+ ECN counts on 0x03).
                let (_, mut pos) = read_varint(frames, 0)?;
                let (_, p) = read_varint(frames, pos)?;
                let (range_count, p) = read_varint(frames, p)?;
                let (_, p) = read_varint(frames, p)?;
                pos = p;
                for _ in 0..range_count {
                    let (_, p) = read_varint(frames, pos)?;
                    let (_, p) = read_varint(frames, p)?;
                    pos = p;
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        let (_, p) = read_varint(frames, pos)?;
                        pos = p;
                    }
                }
                frames = &frames[pos..];
            }
            0x06 => {
                // CRYPTO: Offset, Length, data.
                let (offset, pos) = read_varint(frames, 0)?;
                let (length, pos) = read_varint(frames, pos)?;
                if frames.len() < pos + length {
                    return None;
                }
                crypto.write(offset, &frames[pos..pos + length])?;
                frames = &frames[pos + length..];
            }
            0x1c => {
                // CONNECTION_CLOSE (0x1c only): Error Code, Frame Type,
                // Reason Phrase Length + bytes.
                let (_, pos) = read_varint(frames, 0)?;
                let (_, pos) = read_varint(frames, pos)?;
                let (reason_len, pos) = read_varint(frames, pos)?;
                if frames.len() < pos + reason_len {
                    return None;
                }
                frames = &frames[pos + reason_len..];
            }
            _ => return None,
        }
    }
    Some(())
}

/// `HKDF-Extract(salt, dcid)` — the Initial secret (RFC 9001 §5.2). The
/// 32-byte PRK feeds [`hkdf_expand_label`] (whose `from_prk` requires
/// exactly HashLen).
fn initial_secret(spec: &VersionSpec, dcid: &[u8]) -> DerivedKey {
    HkdfSha256::extract(Some(spec.salt), dcid)
}

/// HKDF-Expand-Label (RFC 8446 §7.1) over a SHA-256 PRK.
fn hkdf_expand_label(
    prk: &[u8],
    label: &str,
    length: usize,
) -> Result<DerivedKey, xray_crypto::CryptoError> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1);
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(0); // context
    HkdfSha256::from_prk(prk)?.expand(&info, length)
}
