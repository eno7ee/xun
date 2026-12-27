//! Inner-TLS detection state for one proxy connection
//! (the Vision TLS filter, fed per chunk). The wire markers come from
//! [`xray_tls::sniff`](xray_tls::sniff), the single home of the TLS byte
//! patterns.

use xray_tls::handshake::HandshakeType;
use xray_tls::sniff::{
    CLIENT_HELLO_RECORD_START, SERVER_HELLO_RECORD_START, TLS13_AEAD_CIPHER_SUITES,
    TLS13_SUPPORTED_VERSIONS_MARKER,
};

/// Cap for the cross-chunk ServerHello accumulation buffer, set above the
/// largest legal TLS record (5-byte header + 2^14 payload), so legitimate
/// traffic never trips it. A record reaching the cap is malformed, and the
/// filter abandons its inspection instead of buffering attacker-controlled
/// lengths.
const SERVER_HELLO_BUFFER_CAP: usize = (1 << 14) + 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Write,
    Read,
}

/// Both directions share the chunk budget and verdict. Only the direction
/// that opened a ServerHello can contribute bytes to its body.
#[derive(Debug)]
pub(crate) struct TlsFilterState {
    /// Chunks still inspected before the filter gives up. The count
    /// drives only the countdown; whether inspection settled or froze
    /// is carried by [`InspectPhase`], not by this value.
    number_of_packet_to_filter: i32,
    phase: InspectPhase,
    prefixes: [Vec<u8>; 2],
}

/// Phase of the inner-TLS inspection for one connection.
///
/// Transitions (driven by the
/// head of each fed chunk and by the open record's countdown):
///
/// - `Fresh` → `HandshakeSeen`: a ClientHello record head.
/// - `Fresh` | `HandshakeSeen` | `Inspecting` → `Inspecting`: a
///   ServerHello record head. An already-open record is replaced (the
///   HelloRetryRequest shape); the parsed cipher is connection-sticky and
///   carries over, so the replacement cannot re-parse its own.
/// - `Inspecting` → `Settled`: the buffer cap is hit, the
///   supported_versions marker is found (verdict from the parsed cipher),
///   or the record countdown runs out without the marker.
/// - Any non-terminal phase → `Frozen`: the chunk budget is spent.
///
/// `Settled` and `Frozen` are both terminal: no transition leaves
/// either, and neither overwrites the other. `Frozen` snapshots the
/// verdict the phase held when the budget ran out, so every derived
/// predicate keeps its pre-freeze value.
#[derive(Debug)]
enum InspectPhase {
    /// No handshake record head has been seen.
    Fresh,
    /// A handshake record head was seen, but no ServerHello record has
    /// been opened.
    HandshakeSeen,
    /// A ServerHello record is open: header parsed, body accumulating
    /// across chunks.
    Inspecting(OpenRecord),
    /// A pinned stop: the supported_versions marker settled the verdict
    /// (`enable_xtls`), or the record or the buffer cap ended without one
    /// (verdict `false`). `cipher` is a test-only observation seam: the
    /// verdict itself is computed from the record before settling.
    Settled {
        enable_xtls: bool,
        #[cfg(test)]
        cipher: u16,
    },
    /// The chunk budget ran out before any settle. The payload is the
    /// verdict snapshot at freeze time, so derived predicates match
    /// the phase frozen in place; `enable_xtls` is always `false`
    /// because only a settle can enable direct copy.
    Frozen {
        is_tls: bool,
        is_tls12_or_above: bool,
        #[cfg(test)]
        cipher: u16,
    },
}

/// The single outward classification of the inner stream, returned by
/// [`TlsFilterState::verdict`].
///
/// Each variant pins one reachable combination of the legacy booleans
/// `(is_tls, is_tls12_or_above, enable_xtls, remaining <= 1)`:
///
/// | variant | is_tls | is_tls12_or_above | enable_xtls | remaining <= 1 |
/// |---|---|---|---|---|
/// | [`FilterVerdict::NotTls`] | false | false | false | either |
/// | [`FilterVerdict::HandshakeSeen`] | true | false | false | either |
/// | [`FilterVerdict::Inspecting`] | true | true | false | either |
/// | [`FilterVerdict::SettledDirect`] | true | true | true | true |
/// | [`FilterVerdict::SettledPlain`] | true | true | false | true |
/// | [`FilterVerdict::FrozenNotTls`] | false | false | false | true |
/// | [`FilterVerdict::FrozenHandshakeSeen`] | true | false | false | true |
/// | [`FilterVerdict::FrozenInspecting`] | true | true | false | true |
///
/// For the three non-terminal variants `remaining <= 1` is not pinned
/// by the variant, so callers that need the budget gate read it from
/// [`TlsFilterState::remaining_packets_to_filter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FilterVerdict {
    /// No TLS handshake head seen; budget may still be live.
    NotTls,
    /// A ClientHello head was seen, but no ServerHello opened.
    HandshakeSeen,
    /// A ServerHello record is open and still being inspected.
    Inspecting,
    /// Settled with a TLS 1.3 AEAD cipher: direct copy enabled.
    SettledDirect,
    /// Settled without direct copy (TLS 1.2 or below, a non-AEAD cipher,
    /// or an abandoned record).
    SettledPlain,
    /// Budget spent in `Fresh`: no TLS was ever seen.
    FrozenNotTls,
    /// Budget spent in `HandshakeSeen` before any ServerHello opened.
    FrozenHandshakeSeen,
    /// Budget spent while a ServerHello record was open.
    FrozenInspecting,
}

impl FilterVerdict {
    /// Whether the stream was identified as TLS at all.
    pub(crate) fn is_tls(self) -> bool {
        !matches!(self, Self::NotTls | Self::FrozenNotTls)
    }

    /// Whether the inner stream qualifies for direct copy.
    pub(crate) fn enable_xtls(self) -> bool {
        matches!(self, Self::SettledDirect)
    }
}

/// One open ServerHello record under inspection.
#[derive(Debug)]
struct OpenRecord {
    direction: Direction,
    /// Total length of the record being inspected (record header +
    /// payload). Unlike `remaining` it is never decremented, so it stays
    /// the record-level reference for the cipher-parse gate.
    record_len: i64,
    /// Bytes of the record still to inspect; decremented by whole chunk
    /// lengths (a per-chunk countdown).
    remaining: i64,
    /// Bytes of the record accumulated across chunks, so a record split
    /// by TCP reads is still parsed and scanned as one buffer (not just
    /// the chunk at hand).
    buf: Vec<u8>,
    /// Cipher suite parsed from the record; `0` until parsed. Sticky
    /// across record replacement (the cipher is sticky per
    /// connection): an inherited cipher disables re-parsing, so the
    /// parse gate reads the first ServerHello's suite for the whole
    /// connection.
    cipher: u16,
}

impl Default for TlsFilterState {
    fn default() -> Self {
        Self {
            number_of_packet_to_filter: 8,
            phase: InspectPhase::Fresh,
            prefixes: Default::default(),
        }
    }
}

impl TlsFilterState {
    /// The outward classification of the stream. This is the single
    /// entry point from which every derived predicate below is computed.
    pub(crate) fn verdict(&self) -> FilterVerdict {
        match &self.phase {
            InspectPhase::Fresh => {
                if self.number_of_packet_to_filter <= 0 {
                    FilterVerdict::FrozenNotTls
                } else {
                    FilterVerdict::NotTls
                }
            }
            InspectPhase::HandshakeSeen => {
                if self.number_of_packet_to_filter <= 0 {
                    FilterVerdict::FrozenHandshakeSeen
                } else {
                    FilterVerdict::HandshakeSeen
                }
            }
            InspectPhase::Inspecting(_) => {
                if self.number_of_packet_to_filter <= 0 {
                    FilterVerdict::FrozenInspecting
                } else {
                    FilterVerdict::Inspecting
                }
            }
            InspectPhase::Settled { enable_xtls, .. } => {
                if *enable_xtls {
                    FilterVerdict::SettledDirect
                } else {
                    FilterVerdict::SettledPlain
                }
            }
            InspectPhase::Frozen {
                is_tls12_or_above: true,
                ..
            } => FilterVerdict::FrozenInspecting,
            InspectPhase::Frozen { is_tls: false, .. } => FilterVerdict::FrozenNotTls,
            InspectPhase::Frozen { .. } => FilterVerdict::FrozenHandshakeSeen,
        }
    }

    /// Whether the stream has been identified as TLS at all.
    #[cfg(test)]
    pub fn is_tls(&self) -> bool {
        self.verdict().is_tls()
    }

    /// Whether a TLS 1.2+ ServerHello was observed.
    #[cfg(test)]
    pub fn is_tls12_or_above(&self) -> bool {
        matches!(
            self.verdict(),
            FilterVerdict::Inspecting
                | FilterVerdict::SettledDirect
                | FilterVerdict::SettledPlain
                | FilterVerdict::FrozenInspecting
        )
    }

    /// Whether the inner stream qualifies for direct copy (TLS 1.3 AEAD).
    #[cfg(test)]
    pub fn enable_xtls(&self) -> bool {
        self.verdict().enable_xtls()
    }

    /// Detected cipher suite, if any. Test seam for the verdict assertions.
    #[cfg(test)]
    pub fn cipher(&self) -> Option<u16> {
        let cipher = match &self.phase {
            InspectPhase::Inspecting(record) => record.cipher,
            InspectPhase::Settled { cipher, .. } => *cipher,
            InspectPhase::Frozen { cipher, .. } => *cipher,
            _ => 0,
        };
        (cipher != 0).then_some(cipher)
    }

    /// Remaining inspection budget (chunks).
    pub fn remaining_packets_to_filter(&self) -> i32 {
        self.number_of_packet_to_filter
    }

    /// The open ServerHello record under inspection, if any. Test seam for
    /// the accumulation invariants: a settled filter holds no record.
    #[cfg(test)]
    fn open_record(&self) -> Option<&OpenRecord> {
        match &self.phase {
            InspectPhase::Inspecting(record) => Some(record),
            _ => None,
        }
    }

    /// Feed one chunk accepted by the writer.
    pub fn filter_tls(&mut self, chunk: &[u8]) {
        self.feed(Direction::Write, chunk);
    }

    /// Feed one chunk delivered by the reader.
    pub fn filter_read(&mut self, chunk: &[u8]) {
        self.feed(Direction::Read, chunk);
    }

    fn feed(&mut self, direction: Direction, chunk: &[u8]) {
        if self.number_of_packet_to_filter <= 0 {
            self.freeze();
            return;
        }
        self.number_of_packet_to_filter -= 1;
        if !matches!(&self.phase, InspectPhase::Inspecting(record) if record.direction != direction)
        {
            self.inspect(direction, chunk);
        }
        if self.number_of_packet_to_filter <= 0 {
            self.freeze();
        }
    }

    fn inspect(&mut self, direction: Direction, chunk: &[u8]) {
        let prefix = &mut self.prefixes[direction as usize];
        if !matches!(self.phase, InspectPhase::Inspecting(_))
            && (!prefix.is_empty() || chunk.len() < 6)
        {
            let take = (6 - prefix.len()).min(chunk.len());
            prefix.extend_from_slice(&chunk[..take]);
            if prefix.len() < 6 {
                if !CLIENT_HELLO_RECORD_START.starts_with(prefix)
                    && !prefix.starts_with(&CLIENT_HELLO_RECORD_START)
                {
                    prefix.clear();
                }
                return;
            }
            let header = std::mem::take(prefix);
            self.inspect_header(direction, &header);
            self.accumulate(&header);
            self.accumulate(&chunk[take..]);
        } else {
            self.inspect_header(direction, chunk);
            self.accumulate(chunk);
        }
    }

    fn inspect_header(&mut self, direction: Direction, header: &[u8]) {
        if header.starts_with(&SERVER_HELLO_RECORD_START)
            && header.get(5) == Some(&HandshakeType::ServerHello.to_byte())
        {
            let record_len = i64::from(u16::from_be_bytes([header[3], header[4]])) + 5;
            self.open_server_hello(direction, record_len);
        } else if header.starts_with(&CLIENT_HELLO_RECORD_START)
            && header.get(5) == Some(&HandshakeType::ClientHello.to_byte())
            && matches!(self.phase, InspectPhase::Fresh)
        {
            self.mark_client_hello();
        }
    }

    fn accumulate(&mut self, chunk: &[u8]) {
        if let InspectPhase::Inspecting(record) = &mut self.phase {
            // Accumulate the chunk's bytes that belong to the record, so a
            // ServerHello split across reads is parsed and scanned as a
            // whole.
            let end = (record.remaining as usize).min(chunk.len());
            let room = SERVER_HELLO_BUFFER_CAP - record.buf.len();
            let scan_from = record
                .buf
                .len()
                .saturating_sub(TLS13_SUPPORTED_VERSIONS_MARKER.len() - 1);
            record.buf.extend_from_slice(&chunk[..end.min(room)]);
            if record.buf.len() >= SERVER_HELLO_BUFFER_CAP {
                // Cap reached: the record exceeds any legal TLS record, so
                // stop inspecting and settle into the frozen state.
                let cipher = record.cipher;
                self.settle(cipher, false);
                return;
            }
            Self::parse_server_hello_cipher(record);

            if contains_at(&record.buf[scan_from..], &TLS13_SUPPORTED_VERSIONS_MARKER) {
                let enable_xtls = TLS13_AEAD_CIPHER_SUITES.contains(&record.cipher);
                let cipher = record.cipher;
                self.settle(cipher, enable_xtls);
            } else {
                record.remaining -= chunk.len() as i64;
                if record.remaining <= 0 {
                    // TLS 1.2 or below: never enable direct copy.
                    let cipher = record.cipher;
                    self.settle(cipher, false);
                }
            }
        }
    }

    /// Fresh → HandshakeSeen: a ClientHello record head identifies the inner
    /// stream as TLS without opening a ServerHello record.
    ///
    /// Only [`InspectPhase::Fresh`] can make this transition; the caller
    /// checks it, and the guard keeps a future call site from silently
    /// re-entering a phase that was already left.
    fn mark_client_hello(&mut self) {
        debug_assert!(matches!(self.phase, InspectPhase::Fresh));
        self.phase = InspectPhase::HandshakeSeen;
    }

    /// Open (or replace) the ServerHello record under inspection.
    ///
    /// A replacement inherits the connection-sticky cipher from the open
    /// record and cannot re-parse its own (the HelloRetryRequest shape).
    /// [`InspectPhase::Settled`] is terminal, so a settled filter refuses to
    /// reopen even if a future feed site reaches here.
    fn open_server_hello(&mut self, direction: Direction, record_len: i64) {
        let cipher = match &self.phase {
            InspectPhase::Inspecting(record) => record.cipher,
            InspectPhase::Settled { .. } => {
                debug_assert!(false, "a settled inspection cannot open another record");
                return;
            }
            InspectPhase::Frozen { .. } => {
                debug_assert!(false, "a frozen inspection cannot open another record");
                return;
            }
            InspectPhase::Fresh | InspectPhase::HandshakeSeen => 0,
        };
        self.phase = InspectPhase::Inspecting(OpenRecord {
            direction,
            record_len,
            remaining: record_len,
            cipher,
            buf: Vec::new(),
        });
    }

    /// Pin the chunk budget and hold the settled verdict: the open record
    /// (and its buffer) is dropped. `cipher` is stored for the test seam
    /// only in test builds.
    fn settle(&mut self, _cipher: u16, enable_xtls: bool) {
        debug_assert!(
            !matches!(
                self.phase,
                InspectPhase::Settled { .. } | InspectPhase::Frozen { .. }
            ),
            "settle is terminal"
        );
        self.number_of_packet_to_filter = 0;
        self.phase = InspectPhase::Settled {
            enable_xtls,
            #[cfg(test)]
            cipher: _cipher,
        };
    }

    /// Snapshot the current verdict into the terminal `Frozen` phase.
    /// `Settled` and an already-`Frozen` phase are left untouched.
    fn freeze(&mut self) {
        #[cfg(test)]
        let cipher = match &self.phase {
            InspectPhase::Inspecting(record) => record.cipher,
            _ => 0,
        };
        let (is_tls, is_tls12_or_above) = match &self.phase {
            InspectPhase::Fresh => (false, false),
            InspectPhase::HandshakeSeen => (true, false),
            InspectPhase::Inspecting(_) => (true, true),
            InspectPhase::Settled { .. } | InspectPhase::Frozen { .. } => return,
        };
        self.phase = InspectPhase::Frozen {
            is_tls,
            is_tls12_or_above,
            #[cfg(test)]
            cipher,
        };
    }

    /// Parse the cipher suite once enough of the accumulated record is
    /// buffered. The record-length gate (< 79 bytes stays unparsed, "tls
    /// 1.2 or older?") gate.
    fn parse_server_hello_cipher(record: &mut OpenRecord) {
        if record.record_len < 79 || record.cipher != 0 {
            return;
        }
        if record.buf.len() < 44 {
            return;
        }
        let session_id_len = record.buf[43] as usize;
        let cipher_at = 43 + session_id_len + 1;
        if record.buf.len() >= cipher_at + 2 {
            record.cipher = u16::from_be_bytes([record.buf[cipher_at], record.buf[cipher_at + 1]]);
        }
    }
}

fn contains_at(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// ServerHello record shaped like the one in `vision/tests.rs` (which
    /// is private to that module): 32-byte session id, a
    /// `supported_versions` extension (`00 2b 00 02 03 04`) and a
    /// `key_share` extension, 127 bytes in total. Layout offsets the filter
    /// relies on: session id length at record offset 43, cipher at 76..78,
    /// marker at 81..87.
    fn server_hello_record(cipher: u16) -> Vec<u8> {
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]); // supported_versions
        extensions.extend_from_slice(&[0x00, 0x33, 0x00, 0x24]); // key_share
        extensions.extend_from_slice(&[0x00, 0x1d, 0x00, 0x20]); // x25519, 32B
        extensions.extend_from_slice(&[0x11u8; 32]);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x5Au8; 32]); // random
        body.push(0x20); // session id length (32)
        body.extend_from_slice(&[0x42u8; 32]); // session id
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0x00); // compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let record = tls_record(0x02, &body);
        assert_eq!(record[43], 0x20);
        assert_eq!(&record[76..78], &cipher.to_be_bytes());
        assert_eq!(&record[81..87], &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        record
    }

    /// Minimal TLS 1.2-style record: 5-byte record header plus 4-byte
    /// handshake header plus `body`.
    fn tls_record(handshake_type: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0x16, 0x03, 0x03];
        out.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        out.push(handshake_type);
        // Handshake header length is 3 bytes, so body starts at offset 9.
        out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(body);
        out
    }

    /// Minimal ServerHello record shorter than 79 bytes (no session id, no
    /// key_share). The filter's record-level gate treats it as "tls 1.2 or
    /// older?" and leaves the cipher unparsed.
    fn short_server_hello_record() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x5Au8; 32]); // random
        body.push(0x00); // session id length (empty)
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(0x00); // compression
        body.extend_from_slice(&[0x00, 0x06]); // extensions length (6)
        body.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]); // supported_versions
        let record = tls_record(0x02, &body);
        assert_eq!(record.len(), 55);
        record
    }

    // -- Contract: a single-block ServerHello decides exactly as before. --

    #[test]
    fn single_block_tls13_server_hello_enables_xtls() {
        let mut f = TlsFilterState::default();
        f.filter_tls(&server_hello_record(0x1301));
        assert!(f.is_tls());
        assert!(f.is_tls12_or_above());
        assert_eq!(f.cipher(), Some(0x1301));
        assert!(f.enable_xtls());
        assert_eq!(f.remaining_packets_to_filter(), 0);
    }

    #[test]
    fn single_block_non_aead_cipher_stays_disabled() {
        let mut f = TlsFilterState::default();
        f.filter_tls(&server_hello_record(0x002f));
        assert!(f.is_tls12_or_above());
        assert_eq!(f.cipher(), Some(0x002f));
        assert!(!f.enable_xtls());
    }

    #[test]
    fn short_single_block_record_keeps_cipher_unparsed() {
        // Records shorter than 79 bytes stay unparsed ("tls 1.2 or older?"
        // gate), so even a TLS 1.3 cipher inside one
        // does not enable direct copy.
        let mut f = TlsFilterState::default();
        f.filter_tls(&short_server_hello_record());
        assert!(f.is_tls12_or_above());
        assert_eq!(f.cipher(), None);
        assert!(!f.enable_xtls());
    }

    // -- Contract: non-TLS and ClientHello-only paths are unchanged. --

    #[test]
    fn non_tls_traffic_is_ignored() {
        let mut f = TlsFilterState::default();
        f.filter_tls(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        assert!(!f.is_tls());
        assert!(!f.is_tls12_or_above());
        assert!(!f.enable_xtls());
        assert_eq!(f.cipher(), None);
    }

    #[test]
    fn client_hello_only_never_enables_xtls() {
        let mut f = TlsFilterState::default();
        // ClientHello: handshake record, minor version 1 (not the 0x0303
        // ServerHello prefix), handshake type 0x01.
        let mut ch = vec![0x16, 0x03, 0x01];
        ch.extend_from_slice(&[0x00, 0x2e]);
        ch.push(0x01);
        ch.extend_from_slice(&[0x00u8; 46]);
        f.filter_tls(&ch);
        assert!(f.is_tls());
        assert!(!f.is_tls12_or_above());
        assert!(!f.enable_xtls());
    }

    // -- Contract: the 8-chunk budget and its freeze are unchanged. --

    #[test]
    fn budget_freezes_after_eight_chunks() {
        let mut f = TlsFilterState::default();
        assert_eq!(f.remaining_packets_to_filter(), 8);
        for _ in 0..8 {
            f.filter_tls(b"plain");
        }
        assert_eq!(f.remaining_packets_to_filter(), 0);
        // A frozen filter ignores everything it is fed afterwards.
        f.filter_tls(&server_hello_record(0x1301));
        assert!(!f.is_tls());
        assert!(!f.enable_xtls());
        assert_eq!(f.remaining_packets_to_filter(), 0);
    }

    #[test]
    fn budget_exhausted_mid_server_hello_freezes_inspecting_predicates() {
        let sh = server_hello_record(0x1301);
        let mut f = TlsFilterState::default();
        for chunk in sh.chunks(10).take(8) {
            f.filter_tls(chunk);
        }
        assert!(f.is_tls());
        assert!(f.is_tls12_or_above());
        assert!(!f.enable_xtls());
        assert_eq!(f.remaining_packets_to_filter(), 0);
        assert_eq!(f.cipher(), Some(0x1301));
        for chunk in sh.chunks(10).skip(8) {
            f.filter_tls(chunk);
        }
        f.filter_tls(&server_hello_record(0x1301));
        assert!(f.is_tls());
        assert!(f.is_tls12_or_above());
        assert!(!f.enable_xtls());
        assert_eq!(f.remaining_packets_to_filter(), 0);
        assert_eq!(f.cipher(), Some(0x1301));
    }

    #[test]
    fn shared_budget_across_both_feed_sites_exhausts_mid_server_hello() {
        let mut ch = vec![0x16, 0x03, 0x01];
        ch.extend_from_slice(&[0x00, 0x2e]);
        ch.push(0x01);
        ch.extend_from_slice(&[0x00u8; 46]);
        let sh = server_hello_record(0x1301);
        let mut fragments = sh.chunks(10);
        let mut f = TlsFilterState::default();
        f.filter_tls(&ch);
        for _ in 0..7 {
            f.filter_tls(fragments.next().expect("fragment"));
        }
        assert!(f.is_tls());
        assert!(f.is_tls12_or_above());
        assert!(!f.enable_xtls());
        assert_eq!(f.remaining_packets_to_filter(), 0);
        f.filter_tls(fragments.next().expect("fragment"));
        f.filter_tls(&ch);
        f.filter_tls(&server_hello_record(0x1301));
        assert!(f.is_tls());
        assert!(f.is_tls12_or_above());
        assert!(!f.enable_xtls());
        assert_eq!(f.remaining_packets_to_filter(), 0);
    }

    // -- Contract: any split point decides like the single-block feed. --

    #[test]
    fn fragmented_cipher_and_marker_in_second_chunk_enable_xtls() {
        // Split at 70: the head carries the record header but neither the
        // cipher (76..78) nor the marker (81..87); both land in the tail.
        let sh = server_hello_record(0x1301);
        let (head, tail) = sh.split_at(70);
        assert_eq!(head.len(), 70);
        let mut f = TlsFilterState::default();
        f.filter_tls(head);
        assert_eq!(f.cipher(), None);
        assert!(!f.enable_xtls());
        f.filter_tls(tail);
        assert!(f.enable_xtls());
    }

    #[test]
    fn fragmented_marker_straddling_chunks_enable_xtls() {
        // Split at 83: the cipher sits in the head, but the marker
        // (81..87) straddles the boundary, so neither chunk contains it
        // whole. The decision must still be made from the accumulated
        // record instead of degrading to "TLS 1.2 or below".
        let sh = server_hello_record(0x1301);
        let (head, tail) = sh.split_at(83);
        assert_eq!(tail.len(), 44);
        let mut f = TlsFilterState::default();
        f.filter_tls(head);
        assert_eq!(f.cipher(), Some(0x1301));
        assert!(!f.enable_xtls());
        f.filter_tls(tail);
        assert!(f.enable_xtls());
    }

    #[test]
    fn every_split_point_matches_the_single_block_decision() {
        for cipher in [0x1301u16, 0x002f] {
            let expected = cipher == 0x1301;
            let sh = server_hello_record(cipher);
            for split in 1..sh.len() {
                let mut f = TlsFilterState::default();
                f.filter_tls(&sh[..split]);
                f.filter_tls(&sh[split..]);
                assert_eq!(
                    f.enable_xtls(),
                    expected,
                    "split at {split}, cipher {cipher:#06x}"
                );
                assert_eq!(
                    f.cipher(),
                    Some(cipher),
                    "split at {split}, cipher {cipher:#06x}"
                );
            }
        }
    }

    #[test]
    fn fragmented_after_cipher_still_enables() {
        // Split at 80: the whole cipher is in the head, the marker arrives
        // whole in the tail (the shape `vision/tests.rs` already covers).
        let sh = server_hello_record(0x1301);
        let (head, tail) = sh.split_at(80);
        let mut f = TlsFilterState::default();
        f.filter_tls(head);
        assert_eq!(f.cipher(), Some(0x1301));
        assert!(!f.enable_xtls());
        f.filter_tls(tail);
        assert!(f.enable_xtls());
    }

    #[test]
    fn short_record_split_across_chunks_stays_disabled() {
        // Even fragmented, a sub-79-byte record keeps the "tls 1.2 or
        // older?" gate: no cipher parse, no direct copy. Same split-boundary
        // rule as above: the head must carry the full record header.
        let sh = short_server_hello_record();
        for split in 6..sh.len() {
            let mut f = TlsFilterState::default();
            f.filter_tls(&sh[..split]);
            f.filter_tls(&sh[split..]);
            assert_eq!(f.cipher(), None, "split at {split}");
            assert!(!f.enable_xtls(), "split at {split}");
        }
    }

    // -- Contract: a decided filter keeps no buffer residue. --

    #[test]
    fn decided_filter_clears_accumulation_buffer() {
        let sh = server_hello_record(0x1301);
        let (head, tail) = sh.split_at(70);
        let mut f = TlsFilterState::default();
        f.filter_tls(head);
        assert!(
            !f.open_record()
                .expect("record open mid-inspection")
                .buf
                .is_empty()
        );
        f.filter_tls(tail);
        assert!(f.enable_xtls());
        // A settled filter holds no record: no residue, no length.
        assert!(f.open_record().is_none());
        // The record-exhausted path clears too: the tail of a TLS 1.2-shaped
        // record pushes the countdown past the record end.
        let sh12 = server_hello_record(0x002f);
        let mut g = TlsFilterState::default();
        g.filter_tls(&sh12[..50]);
        g.filter_tls(&sh12[50..]);
        assert!(!g.enable_xtls());
        assert!(g.open_record().is_none());
    }

    // -- Contract: the accumulation buffer is capped. --

    #[test]
    fn oversized_record_hits_cap_and_settles() {
        // A record declaring far more than the 16 KiB TLSPlaintext ceiling:
        // the buffer stops at the cap, the filter settles into the frozen
        // state with direct copy off, and no residue remains.
        let mut oversized = vec![0x16, 0x03, 0x03, 0xff, 0xff, 0x02];
        oversized.extend_from_slice(&[0x00u8; SERVER_HELLO_BUFFER_CAP]);
        let mut f = TlsFilterState::default();
        f.filter_tls(&oversized);
        assert!(f.is_tls12_or_above());
        assert!(!f.enable_xtls());
        assert_eq!(f.remaining_packets_to_filter(), 0);
        assert!(f.open_record().is_none());
        // Frozen: further chunks change nothing (is_tls was already set by
        // the oversized record's own header before the cap hit).
        f.filter_tls(&server_hello_record(0x1301));
        assert!(f.is_tls());
        assert!(!f.enable_xtls());
        assert_eq!(f.remaining_packets_to_filter(), 0);
    }

    // -- Contract: chunks fed through the two relay sites in causal order
    // decide exactly like one contiguous buffer. --

    #[test]
    fn causal_order_across_relay_sites_decides_as_one_buffer() {
        let mut ch = vec![0x16, 0x03, 0x01];
        ch.extend_from_slice(&[0x00, 0x2e]);
        ch.push(0x01);
        ch.extend_from_slice(&[0x00u8; 46]);
        let sh = server_hello_record(0x1301);

        let mut f = TlsFilterState::default();
        f.filter_tls(&ch); // write path: `VisionWriter::poll_write`
        f.filter_read(&sh[..70]); // read path: `VisionReader::poll_read`, first read
        f.filter_read(&sh[70..]); // read path: `VisionReader::poll_read`, second read
        assert!(f.is_tls());
        assert_eq!(f.cipher(), Some(0x1301));
        assert!(f.enable_xtls());
    }

    #[test]
    fn same_direction_interleaved_bytes_are_part_of_the_record() {
        let sh = server_hello_record(0x1301);
        let (head, tail) = sh.split_at(70);
        let mut app_data = vec![0x17, 0x03, 0x03, 0x00, 0x14];
        app_data.extend_from_slice(&[0xAAu8; 20]);

        let mut f = TlsFilterState::default();
        f.filter_tls(head);
        f.filter_tls(&app_data);
        f.filter_tls(tail);
        // Garbage: the interleaved bytes parsed as the cipher suite.
        assert_eq!(f.cipher(), Some(0xAAAA));
        assert!(!f.enable_xtls());
        // Frozen at the settle point, not by the chunk budget.
        assert_eq!(f.remaining_packets_to_filter(), 0);
        assert!(f.open_record().is_none());
    }

    // -- Contract: a second ServerHello head replaces the open record
    // (HelloRetryRequest shape) with the parsed cipher carried over sticky. --

    #[test]
    fn second_server_hello_replaces_the_open_record() {
        // The first record's cipher parses early (80 bytes cover the
        // cipher at 76..78) while the record is still open.
        let sh12 = server_hello_record(0x002f);
        let mut f = TlsFilterState::default();
        f.filter_tls(&sh12[..80]);
        assert_eq!(f.cipher(), Some(0x002f));
        // The retry's head replaces the open record; the residue of the
        // first record must not leak into the replacement's buffer.
        let sh13 = server_hello_record(0x1301);
        let (head, tail) = sh13.split_at(80);
        f.filter_tls(head);
        let record = f.open_record().expect("replacement record open");
        assert_eq!(record.buf.len(), 80);
        // The cipher is sticky, so the retry cannot re-parse its own
        // 0x1301: the marker settles from the inherited 0x002f — no
        // direct copy.
        f.filter_tls(tail);
        assert!(!f.enable_xtls());
        assert_eq!(f.cipher(), Some(0x002f));
    }

    // -- Contract: `Settled` is terminal; a later record cannot reopen it. --

    #[test]
    fn settled_is_terminal_a_later_server_hello_cannot_reopen() {
        let mut f = TlsFilterState::default();
        f.filter_tls(&server_hello_record(0x1301));
        assert!(f.enable_xtls());
        assert_eq!(f.cipher(), Some(0x1301));
        assert_eq!(f.remaining_packets_to_filter(), 0);

        // A later ServerHello head must change neither the pinned verdict
        // nor the pinned cipher, and must not leave a record open.
        f.filter_tls(&server_hello_record(0x002f));
        assert!(f.enable_xtls());
        assert_eq!(f.cipher(), Some(0x1301));
        assert_eq!(f.remaining_packets_to_filter(), 0);
        assert!(f.open_record().is_none());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn arbitrary_chunking_decides_like_one_buffer(
            cipher in prop_oneof![
                Just(0x1301u16),
                Just(0x1302),
                Just(0x1303),
                Just(0x1304),
                Just(0x002f),
            ],
            cuts in prop::collection::vec(1usize..128, 0..7),
        ) {
            let sh = server_hello_record(cipher);
            let mut bounds: Vec<usize> = cuts
                .into_iter()
                .map(|cut| 1 + cut % (sh.len() - 1))
                .collect();
            bounds.sort_unstable();
            bounds.dedup();

            let mut f = TlsFilterState::default();
            let mut start = 0;
            for end in bounds.into_iter().take(7).chain(std::iter::once(sh.len())) {
                f.filter_tls(&sh[start..end]);
                start = end;
            }

            prop_assert!(f.is_tls());
            prop_assert!(f.is_tls12_or_above());
            prop_assert_eq!(f.cipher(), Some(cipher));
            prop_assert_eq!(f.enable_xtls(), cipher != 0x002f);
        }
    }
}
