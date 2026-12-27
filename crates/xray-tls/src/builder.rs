//! ClientHello builder module.
//!
//! This module provides functionality to build TLS ClientHello messages
//! with specific browser fingerprints for fingerprint simulation.

use crate::CipherSuite;
use crate::extensions::{Extension, KeyShareEntry, NamedGroup, u16_list_body};
use crate::fingerprint::{BrowserFingerprint, Fingerprint, GreaseValue};
use crate::handshake::put_u24;
use crate::hybrid::{MLKEM768_ENCAPS_KEY_SIZE, X25519_MLKEM768_CLIENT_SHARE_LEN};
use bytes::{BufMut, Bytes, BytesMut};
use std::cell::Cell;
use std::sync::Arc;

/// ClientHello builder for constructing fingerprinted ClientHello messages.
#[derive(Clone, Debug)]
pub struct ClientHelloBuilder {
    /// Fingerprint configuration. Shared: a connector builds its template
    /// once and reuses it across handshakes, so per-handshake cost is an
    /// `Arc` clone instead of a deep `Fingerprint` clone.
    fingerprint: Arc<Fingerprint>,
    /// Server name (SNI).
    server_name: Option<String>,
    /// Session ID (32 bytes for REALITY).
    session_id: Option<Vec<u8>>,
    /// X25519 public key for key_share extension.
    public_key: Option<[u8; 32]>,
    /// Optional distinct X25519 public key for the hybrid share.
    hybrid_public_key: Option<[u8; 32]>,
    /// ML-KEM-768 encapsulation key for the X25519MLKEM768 key share.
    mlkem_encaps_key: Option<Box<[u8; MLKEM768_ENCAPS_KEY_SIZE]>>,
    /// Custom random bytes (32 bytes).
    random: Option<[u8; 32]>,
    /// Zero-based counter of GREASE-type extension slots already emitted
    /// (indexes [`Fingerprint::grease_ext_bodies`]).
    grease_slot: Cell<usize>,
    /// Per-hello GREASE value shared between the `supported_groups` lead
    /// entry and the `key_share` GREASE entry. Both derive from one
    /// connection-wide value; fingerprint frontends (e.g. Akamai in front of
    /// www.cisco.com) reject a ClientHello whose two values differ with
    /// `illegal_parameter`. Generated on first use, so extension build order
    /// does not matter.
    group_grease: Cell<Option<u16>>,
}

impl ClientHelloBuilder {
    /// Create a new builder with the given fingerprint.
    pub fn new(fingerprint: Fingerprint) -> Self {
        Self::from_arc(Arc::new(fingerprint))
    }

    /// Create a builder sharing an already-built fingerprint template.
    pub fn from_arc(fingerprint: Arc<Fingerprint>) -> Self {
        Self {
            fingerprint,
            server_name: None,
            session_id: None,
            public_key: None,
            hybrid_public_key: None,
            mlkem_encaps_key: None,
            random: None,
            grease_slot: Cell::new(0),
            group_grease: Cell::new(None),
        }
    }

    /// Create a builder from a browser fingerprint.
    pub fn from_browser<F: BrowserFingerprint>(browser: &F) -> Self {
        Self::new(browser.fingerprint().clone())
    }

    /// Set the server name (SNI).
    pub fn server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }

    /// Set the session ID.
    pub fn session_id(mut self, id: Vec<u8>) -> Self {
        self.session_id = Some(id);
        self
    }

    /// Set the X25519 public key for key_share.
    pub fn public_key(mut self, key: [u8; 32]) -> Self {
        self.public_key = Some(key);
        self
    }

    /// Set a distinct X25519 public key for the hybrid share.
    pub fn hybrid_public_key(mut self, key: [u8; 32]) -> Self {
        self.hybrid_public_key = Some(key);
        self
    }

    /// Offer an X25519MLKEM768 key share alongside the X25519 one.
    ///
    /// The hybrid share uses `hybrid_public_key` if set, otherwise `public_key`.
    pub fn mlkem_encaps_key(mut self, key: [u8; MLKEM768_ENCAPS_KEY_SIZE]) -> Self {
        self.mlkem_encaps_key = Some(Box::new(key));
        self
    }

    /// Set custom random bytes.
    pub fn random(mut self, random: [u8; 32]) -> Self {
        self.random = Some(random);
        self
    }

    /// Build the ClientHello message.
    pub fn build(&self) -> Bytes {
        self.build_with_suites().0.freeze()
    }

    /// Build the ClientHello message, returning the unfrozen record plus
    /// the cipher suites actually offered on the wire (fingerprint order,
    /// including the GREASE suite when enabled).
    ///
    /// The caller can mutate the record in place (e.g. REALITY replaces the
    /// zero session-id placeholder after using it as AAD), and gets the
    /// suites without re-parsing the bytes it just built.
    pub fn build_with_suites(&self) -> (BytesMut, Vec<CipherSuite>) {
        let mut body = BytesMut::new();

        // Legacy version (TLS 1.2)
        body.put_u8(0x03);
        body.put_u8(0x03);

        let random = self.random.unwrap_or_else(|| {
            let mut r = [0u8; 32];
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut r);
            r
        });
        body.put_slice(&random);

        let session_id = self.session_id.clone().unwrap_or_else(|| {
            let mut id = vec![0u8; 32];
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut id);
            id
        });
        body.put_u8(session_id.len() as u8);
        body.put_slice(&session_id);

        let cipher_suites: Vec<CipherSuite> = self
            .build_cipher_suites()
            .into_iter()
            .map(CipherSuite)
            .collect();
        body.put_u16((cipher_suites.len() * 2) as u16);
        for suite in &cipher_suites {
            body.put_u16(suite.0);
        }

        body.put_u8(self.fingerprint.compression_methods.len() as u8);
        for method in &self.fingerprint.compression_methods {
            body.put_u8(*method);
        }

        let extensions = self.build_extensions();
        body.put_u16(extensions.len() as u16);
        body.put_slice(&extensions);

        let mut handshake = BytesMut::new();
        handshake.put_u8(0x01); // ClientHello
        put_u24(&mut handshake, body.len());
        handshake.put_slice(&body);

        let mut record = BytesMut::new();
        record.put_u8(0x16); // Handshake
        record.put_u8(0x03);
        record.put_u8(0x01); // TLS 1.0 for record layer
        record.put_u16(handshake.len() as u16);
        record.put_slice(&handshake);

        (record, cipher_suites)
    }

    /// Build cipher suites with optional GREASE.
    fn build_cipher_suites(&self) -> Vec<u16> {
        let mut suites = Vec::new();

        if self.fingerprint.use_grease {
            suites.push(GreaseValue::random().0);
        }

        suites.extend(&self.fingerprint.cipher_suites);
        suites
    }

    /// Build all extensions.
    fn build_extensions(&self) -> Bytes {
        self.grease_slot.set(0);
        let mut buf = BytesMut::new();
        // GREASE wire types must be pairwise-distinct within one ClientHello:
        // receivers reject duplicate extension types as a decode error, and
        // real browsers never repeat a GREASE value inside one hello.
        let mut used_grease_types: Vec<u16> = Vec::new();

        let mut extension_order = self.fingerprint.extension_order.clone();
        if matches!(
            self.fingerprint.name.as_str(),
            "Chrome 133" | "Chrome 120" | "Chrome 110"
        ) {
            use rand::Rng;
            let mut rng = rand::thread_rng();
            for i in (1..extension_order.len()).rev() {
                let j = rng.gen_range(0..=i);
                let fixed = |ty| GreaseValue::is_grease(ty) || ty == 0x0015 || ty == 0x0029;
                if !fixed(extension_order[i]) && !fixed(extension_order[j]) {
                    extension_order.swap(i, j);
                }
            }
        }
        for &ext_type in &extension_order {
            if let Some(ext_data) = self.build_extension(ext_type) {
                // GREASE slots go out with a random GREASE type; the preset
                // stores a fixed placeholder.
                let wire_type = if GreaseValue::is_grease(ext_type) {
                    Self::next_grease_type(&mut used_grease_types)
                } else {
                    ext_type
                };
                buf.put_u16(wire_type);
                buf.put_u16(ext_data.len() as u16);
                buf.put_slice(&ext_data);
            }
        }

        buf.freeze()
    }

    /// Next unused GREASE wire type for this ClientHello. The 16-value GREASE
    /// set dwarfs the slot count (real presets carry at most a few), so the
    /// rejection loop terminates with probability 1.
    fn next_grease_type(used: &mut Vec<u16>) -> u16 {
        loop {
            let candidate = GreaseValue::random().0;
            if !used.contains(&candidate) {
                used.push(candidate);
                return candidate;
            }
        }
    }

    /// Build a single extension by type.
    fn build_extension(&self, ext_type: u16) -> Option<Bytes> {
        match ext_type {
            0x0000 => self.build_sni_extension(),
            0x0005 => Some(self.build_status_request()),
            0x000a => Some(self.build_supported_groups()),
            0x000b => Some(self.build_ec_point_formats()),
            0x000d => Some(self.build_signature_algorithms()),
            0x0010 => Some(self.build_alpn()),
            0x0012 => Some(Bytes::new()), // signed_certificate_timestamp (empty)
            0x0015 => Some(self.build_padding()),
            0x0017 => Some(Bytes::new()), // extended_master_secret (empty)
            0x001b => self.build_compress_certificate(),
            0x001c => self.build_record_size_limit(),
            0x0022 => self.build_delegated_credentials(),
            0x0023 => Some(Bytes::new()), // session_ticket (empty)
            0x002b => Some(self.build_supported_versions()),
            0x002d => Some(self.build_psk_key_exchange_modes()),
            0x0033 => self.build_key_share(),
            0x44cd => self.build_application_settings(),
            0xfe0d => self.build_ech_grease(),
            0xff01 => Some(self.build_renegotiation_info()),
            _ => {
                // Handle GREASE extensions: a random GREASE type on the wire
                // with the per-slot body length from the preset (real
                // browsers pad only specific slots).
                if GreaseValue::is_grease(ext_type) {
                    let body_len = self.next_grease_body_len();
                    Some(Bytes::from(vec![0u8; body_len]))
                } else {
                    None
                }
            }
        }
    }

    /// Body length for the next GREASE-type extension entry (see
    /// [`Fingerprint::grease_ext_bodies`]); slots beyond the list are empty.
    fn next_grease_body_len(&self) -> usize {
        let slot = self.grease_slot.get();
        self.grease_slot.set(slot + 1);
        self.fingerprint
            .grease_ext_bodies
            .get(slot)
            .copied()
            .unwrap_or(0) as usize
    }

    /// Build delegated_credentials extension.
    fn build_delegated_credentials(&self) -> Option<Bytes> {
        let algs = self.fingerprint.delegated_credentials.as_ref()?;
        Some(u16_list_body(algs))
    }

    /// Build the ALPS extension in its new format (type 0x44cd).
    fn build_application_settings(&self) -> Option<Bytes> {
        let protocols = self.fingerprint.application_settings.as_ref()?;
        Some(Extension::alpn_body(protocols.iter().map(String::as_str)))
    }

    /// Build the GREASE encrypted_client_hello extension (type 0xfe0d): outer
    /// CH flag, one randomly-picked HPKE suite, zero config id, a random
    /// 32-byte X25519-sized encapsulated key, and random payload sized
    /// `inner_len + 16` from one randomly-picked candidate.
    fn build_ech_grease(&self) -> Option<Bytes> {
        use rand::Rng;

        let ech = self.fingerprint.ech_grease.as_ref()?;
        if ech.cipher_suites.is_empty() || ech.candidate_payload_lens.is_empty() {
            return None;
        }

        let mut rng = rand::thread_rng();
        let (kdf_id, aead_id) = ech.cipher_suites[rng.gen_range(0..ech.cipher_suites.len())];
        let inner_len =
            ech.candidate_payload_lens[rng.gen_range(0..ech.candidate_payload_lens.len())];
        let payload_len = inner_len as usize + 16; // AEAD tag

        let mut key = [0u8; 32];
        use rand::RngCore;
        rng.fill_bytes(&mut key);
        let mut payload = vec![0u8; payload_len];
        rng.fill_bytes(&mut payload);

        let mut buf = BytesMut::new();
        buf.put_u8(0x00); // ClientHello type: outer
        buf.put_u16(kdf_id);
        buf.put_u16(aead_id);
        buf.put_u8(0x00); // config id
        buf.put_u16(key.len() as u16);
        buf.put_slice(&key);
        buf.put_u16(payload.len() as u16);
        buf.put_slice(&payload);
        Some(buf.freeze())
    }

    /// Build SNI extension.
    fn build_sni_extension(&self) -> Option<Bytes> {
        let name = self.server_name.as_ref()?;
        Some(Extension::server_name_body(name))
    }

    /// Build status_request extension (OCSP stapling).
    fn build_status_request(&self) -> Bytes {
        let mut buf = BytesMut::new();
        buf.put_u8(0x01); // status_type: ocsp
        buf.put_u16(0x0000); // responder_id_list length
        buf.put_u16(0x0000); // request_extensions length
        buf.freeze()
    }

    /// Build supported_groups extension.
    fn build_supported_groups(&self) -> Bytes {
        let mut groups = Vec::new();

        if self.fingerprint.use_grease {
            groups.push(self.group_grease());
        }

        let mut advertised = self.fingerprint.supported_groups.clone();

        if self.fingerprint.key_shares.is_empty() && self.mlkem_encaps_key.is_some() {
            // Legacy presets predate MLKEM768: keep the implicit prepend
            // (modern Chrome order) so post-quantum configs still negotiate
            // it.
            if !advertised.contains(&0x11ec) {
                advertised.insert(0, 0x11ec);
            }
        }

        // Share-capable groups whose share was dropped (missing MLKEM key
        // material, or a group we cannot agree on like P-256) must not stay
        // advertised: a server that prefers such a group (MLKEM768 is
        // preferred by current servers) answers HelloRetryRequest instead of
        // picking an offered share, and the REALITY handshake cannot follow
        // an HRR.
        let emitted = self.effective_share_groups();
        let candidates: Vec<u16> = if self.fingerprint.key_shares.is_empty() {
            vec![0x11ec, 0x001d]
        } else {
            self.fingerprint.key_shares.clone()
        };
        advertised.retain(|g| !candidates.contains(g) || emitted.contains(g));

        // Wire order comes verbatim from the preset (including any
        // X25519MLKEM768 entry) — no implicit reordering.
        groups.extend(&advertised);

        Extension::supported_groups_body(&groups)
    }

    /// Share groups actually emitted by `build_key_share`, in wire order.
    ///
    /// Preset-declared groups without runtime key material (MLKEM768 without
    /// an encapsulation key) or without a share implementation (P-256 in the
    /// Firefox parrot) yield no entry; `build_supported_groups` then drops
    /// them from the advertisement — see that method for why.
    fn effective_share_groups(&self) -> Vec<u16> {
        let has_public_key = self.public_key.is_some();
        let groups: Vec<u16> = if self.fingerprint.key_shares.is_empty() {
            // Legacy implicit order (older presets).
            let mut groups = Vec::new();
            if self.mlkem_encaps_key.is_some() {
                groups.push(0x11ec);
            }
            groups.push(0x001d);
            groups
        } else {
            self.fingerprint.key_shares.clone()
        };
        groups
            .into_iter()
            .filter(|g| match g {
                0x001d => has_public_key,
                0x11ec => self.mlkem_encaps_key.is_some(),
                _ => false,
            })
            .collect()
    }

    /// Per-hello GREASE value shared by `supported_groups` and the
    /// `key_share` GREASE entry — see the `group_grease` field docs.
    fn group_grease(&self) -> u16 {
        if let Some(v) = self.group_grease.get() {
            return v;
        }
        let v = GreaseValue::random().0;
        self.group_grease.set(Some(v));
        v
    }

    /// Build ec_point_formats extension.
    fn build_ec_point_formats(&self) -> Bytes {
        let mut buf = BytesMut::new();
        buf.put_u8(self.fingerprint.ec_point_formats.len() as u8);
        for f in &self.fingerprint.ec_point_formats {
            buf.put_u8(*f);
        }
        buf.freeze()
    }

    /// Build signature_algorithms extension.
    fn build_signature_algorithms(&self) -> Bytes {
        Extension::signature_algorithms_body(&self.fingerprint.signature_algorithms)
    }

    /// Build ALPN extension.
    fn build_alpn(&self) -> Bytes {
        Extension::alpn_body(self.fingerprint.alpn_protocols.iter().map(String::as_str))
    }

    /// Build padding extension (RFC 7685 allows an empty padding body).
    fn build_padding(&self) -> Bytes {
        Bytes::new()
    }

    /// Build compress_certificate extension.
    fn build_compress_certificate(&self) -> Option<Bytes> {
        if self.fingerprint.cert_compression_algos.is_empty() {
            return None;
        }

        let mut buf = BytesMut::new();
        buf.put_u8((self.fingerprint.cert_compression_algos.len() * 2) as u8);
        for algo in &self.fingerprint.cert_compression_algos {
            buf.put_u16(*algo);
        }
        Some(buf.freeze())
    }

    /// Build record_size_limit extension.
    fn build_record_size_limit(&self) -> Option<Bytes> {
        let limit = self.fingerprint.record_size_limit?;
        let mut buf = BytesMut::new();
        buf.put_u16(limit);
        Some(buf.freeze())
    }

    /// Build supported_versions extension.
    fn build_supported_versions(&self) -> Bytes {
        let mut versions = Vec::new();

        if self.fingerprint.use_grease {
            versions.push(GreaseValue::random().0);
        }

        versions.extend(&self.fingerprint.supported_versions);

        Extension::supported_versions_client_body(&versions)
    }

    /// Build psk_key_exchange_modes extension.
    fn build_psk_key_exchange_modes(&self) -> Bytes {
        let mut buf = BytesMut::new();
        buf.put_u8(self.fingerprint.psk_key_exchange_modes.len() as u8);
        for m in &self.fingerprint.psk_key_exchange_modes {
            buf.put_u8(*m);
        }
        buf.freeze()
    }

    /// Build key_share extension.
    ///
    /// Share entries follow the preset's `key_shares` list when set (legacy
    /// presets fall back to the implicit MLKEM768-then-X25519 order). GREASE
    /// prepends a placeholder entry whose group id is shared with the
    /// `supported_groups` GREASE value (`group_grease`) — fingerprint
    /// frontends reject a mismatch with `illegal_parameter`. Entries for
    /// groups without runtime key material (MLKEM768 without an
    /// encapsulation key, or groups we cannot agree on at all) are skipped,
    /// and `build_supported_groups` drops the matching advertisement — an
    /// advertised-but-unshared group would make HelloRetryRequest-preferring
    /// servers retry for it.
    fn build_key_share(&self) -> Option<Bytes> {
        let public_key = self.public_key?;

        let mut entries = Vec::new();

        if self.fingerprint.use_grease {
            // GREASE share: one placeholder byte. The group id must match the
            // `supported_groups` GREASE entry (see `group_grease`).
            entries.push(KeyShareEntry::new(
                NamedGroup(self.group_grease()),
                Bytes::from_static(&[0x00]),
            ));
        }

        for group in self.effective_share_groups() {
            match group {
                0x001d => entries.push(KeyShareEntry::new(
                    NamedGroup::X25519,
                    Bytes::copy_from_slice(&public_key),
                )),
                0x11ec => {
                    if let Some(ek) = &self.mlkem_encaps_key {
                        let mut share = BytesMut::with_capacity(X25519_MLKEM768_CLIENT_SHARE_LEN);
                        share.put_slice(ek.as_slice());
                        share.put_slice(&self.hybrid_public_key.unwrap_or(public_key));
                        entries.push(KeyShareEntry::new(
                            NamedGroup::X25519_MLKEM768,
                            share.freeze(),
                        ));
                    }
                }
                // Filtered out by `effective_share_groups`.
                _ => {}
            }
        }

        Some(Extension::client_key_share_body(&entries))
    }

    /// Build renegotiation_info extension.
    fn build_renegotiation_info(&self) -> Bytes {
        let mut buf = BytesMut::new();
        buf.put_u8(0x00); // empty renegotiated_connection
        buf.freeze()
    }
}
