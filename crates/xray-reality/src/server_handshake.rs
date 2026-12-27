//! REALITY server-side handshake phase.
//!
//! This is the server half of the REALITY protocol; the client half lives
//! in [`crate::handshake`]. Reads the client's first TLS record, validates
//! the ClientHello (AuthKey HMAC tail) and answers with the TLS 1.3 server
//! flight borrowed from the camouflage target; anything that fails before
//! authentication is relayed byte-transparently to the fallback target,
//! except for resource limits, timeouts, empty EOF and transport errors.
//!
//! Everything here is per-handshake state only: the caller boxes
//! [`establish_reality_session`] so the key schedule, transcript and
//! ClientHello buffer are released the moment the handshake completes
//! instead of staying pinned in the connection task for the relay lifetime.

#[path = "target_handshake.rs"]
mod target_handshake;

use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, error, info, warn};

use xray_crypto::aead::AeadAlgorithm;
use xray_crypto::ecdh::{EphemeralSecret, X25519PublicKey};
use xray_crypto::hmac::HmacSha512;
use xray_crypto::mlkem::{Mlkem768EncapsKey, mlkem768_encapsulate};
use xray_crypto::sign::Ed25519Keypair;
use xray_tls::CipherSuite;
use xray_tls::handshake::{ClientHello, SESSION_ID_OFFSET};
use xray_tls::hybrid::{build_server_share, hybrid_shared_secret};
use xray_tls::record::{MAX_RECORD_SIZE, RECORD_HEADER_SIZE, TlsRecord, read_record};
use xray_tls::tls13_handshake::Finished;
use xray_tls::tls13_server::Tls13ServerHandshake;
use zeroize::Zeroizing;

use crate::auth::{AuthKey, ENCRYPTED_SESSION_ID_SIZE};
use crate::cert::{build_temp_certificate, build_temp_certificate_with_mldsa};
use crate::fallback::FallbackHandler;
use crate::server::{RealityServer, ValidatedClient};
use crate::transport::{RealityTransport, TransportConfig};
use crate::{RealityError, RealityResult};

/// Total budget for reading the client's first TLS record (the ClientHello).
/// No deadline on this read would let a client that trickles bytes (or sends
/// nothing at all) pin a task and its buffers indefinitely; this is a
/// deliberate hardening divergence. 10 s is generous for a legitimate
/// ClientHello (at most ~16 KiB) and matches the Finished-wait and
/// fallback-connect budgets used below.
const FIRST_RECORD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Handshake facts the VLESS layer needs after the REALITY handshake: the
/// client's SNI (the only live fallback routing key — ALPN is never
/// negotiated, so the fallback ALPN match is always against the empty
/// default).
#[derive(Debug, Clone, Default)]
pub struct HandshakeMeta {
    /// Client's SNI as offered in the ClientHello.
    pub server_name: String,
}

/// Why the client's first record did not yield a REALITY session. This
/// enum is the single enumeration of the camouflage partition
/// (docs/01-reality-protocol.md §3.3): failures of the peer's protocol
/// bytes relay byte-transparently to the fallback target, so a prober
/// sees the ordinary HTTPS site; transport-level failures have nothing
/// to camouflage and give up without relaying.
/// [`dispose_first_record_failure`] holds the one match that maps every
/// variant to its side, so a new failure kind cannot be added without
/// choosing its side.
#[derive(Debug)]
enum FirstRecordFailure {
    /// EOF with partial bytes retained (a half-closed probe).
    PartialEof,
    /// Record shorter than a TLS record header + handshake header.
    TooShort,
    /// The record is not a parseable ClientHello.
    ClientHelloParse,
    /// REALITY authentication failed.
    AuthFailed,
    /// No usable cipher suite among the client's offers.
    NoCipherSuite,
    /// EOF before any byte arrived.
    EmptyEof,
    /// Record beyond the TLSPlaintext ceiling.
    Oversized,
    /// The fixed reassembly budget expired.
    TimedOut,
    /// Reading the record failed.
    Read(std::io::Error),
}

/// Dispose of a first record that did not yield a REALITY session: the
/// camouflage partition (see [`FirstRecordFailure`]) relays the peer's
/// protocol failures to the fallback target and gives up on the rest.
/// `client_hello_raw` is the prefix replayed to the target before the
/// remaining stream (empty for failures observed before any bytes were
/// retained).
async fn dispose_first_record_failure<S>(
    failure: FirstRecordFailure,
    reality: &RealityServer,
    socket: S,
    client_hello_raw: &[u8],
    peer_addr: SocketAddr,
    meta: HandshakeMeta,
) -> RealityResult<(Option<RealityTransport<S>>, HandshakeMeta)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match failure {
        FirstRecordFailure::PartialEof
        | FirstRecordFailure::TooShort
        | FirstRecordFailure::ClientHelloParse
        | FirstRecordFailure::AuthFailed
        | FirstRecordFailure::NoCipherSuite => {
            relay_via_fallback(reality, socket, client_hello_raw, peer_addr, meta).await
        }
        FirstRecordFailure::EmptyEof => {
            Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "empty first record").into())
        }
        FirstRecordFailure::Oversized => {
            Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "TLS record too large").into())
        }
        FirstRecordFailure::TimedOut => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timeout waiting for the client's first TLS record",
        )
        .into()),
        FirstRecordFailure::Read(e) => Err(e.into()),
    }
}

/// Server side of the REALITY + TLS 1.3 handshake: read and validate the
/// ClientHello (relaying unauthenticated traffic within resource limits),
/// complete the TLS 1.3 server flight, and return the ready
/// transport.
///
/// Handshake-only state is local to this phase and dropped on return; the
/// caller boxes this future so the connection task does not reserve its
/// size for the whole connection lifetime.
///
/// Returns `None` when the connection was unauthenticated and was served
/// by the fallback target instead ([`RealityServer::fallback_dest`]).
pub async fn establish_reality_session<S>(
    reality: &RealityServer,
    mut socket: S,
    peer_addr: SocketAddr,
) -> RealityResult<(Option<RealityTransport<S>>, HandshakeMeta)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if reality.strict_target_handshake() && reality.has_cipher_preference() {
        return Err(RealityError::Config(
            "strict_target_handshake cannot be combined with cipher preference".into(),
        ));
    }

    // Reassemble fragmented ClientHellos within a fixed total time and size
    // budget. Retain partial bytes on EOF for a half-closed probe; how each
    // failure is disposed of is the camouflage partition in
    // [`dispose_first_record_failure`].
    let (mut record_bytes, complete) =
        match tokio::time::timeout(FIRST_RECORD_TIMEOUT, read_first_record(&mut socket)).await {
            Ok(Ok(ok)) => ok,
            Ok(Err(failure)) => {
                return dispose_first_record_failure(
                    failure,
                    reality,
                    socket,
                    &[],
                    peer_addr,
                    HandshakeMeta::default(),
                )
                .await;
            }
            Err(_elapsed) => {
                return dispose_first_record_failure(
                    FirstRecordFailure::TimedOut,
                    reality,
                    socket,
                    &[],
                    peer_addr,
                    HandshakeMeta::default(),
                )
                .await;
            }
        };
    if !complete {
        return dispose_first_record_failure(
            FirstRecordFailure::PartialEof,
            reality,
            socket,
            &record_bytes,
            peer_addr,
            HandshakeMeta::default(),
        )
        .await;
    }
    let n = record_bytes.len();
    debug!("Received {} bytes from client", n);

    // Replay a complete but invalid record before relaying the rest of the
    // stream, so the target sees the original bytes.
    if n < RECORD_HEADER_SIZE + 4 {
        warn!(
            "[REALITY] First record too short ({} bytes), relaying to fallback target",
            n
        );
        return dispose_first_record_failure(
            FirstRecordFailure::TooShort,
            reality,
            socket,
            &record_bytes[..n],
            peer_addr,
            HandshakeMeta::default(),
        )
        .await;
    }

    debug!("[REALITY] Parsing TLS record...");
    let (record, client_hello) = match parse_first_record(&record_bytes[..n]) {
        Ok(parsed) => parsed,
        Err(e) => {
            warn!(
                "[REALITY] ClientHello parse failed ({:?}), relaying to fallback target",
                e
            );
            return dispose_first_record_failure(
                FirstRecordFailure::ClientHelloParse,
                reality,
                socket,
                &record_bytes[..n],
                peer_addr,
                HandshakeMeta::default(),
            )
            .await;
        }
    };
    debug!(
        "[REALITY] TLS record parsed: type={:?}",
        record.content_type
    );
    // Fallback routing key. Only SNI is live: ALPN is never negotiated (see
    // the struct doc), so the VLESS inbound's ALPN match always sees "".
    let meta = HandshakeMeta {
        server_name: client_hello
            .server_name_str()
            .unwrap_or_default()
            .to_owned(),
    };
    debug!("[REALITY] ClientHello parsed, SNI={:?}", meta.server_name);

    let random: [u8; 32] = *client_hello.random.as_bytes();

    debug!("[REALITY] Random[:20] (salt): {:02x?}", &random[..20]);
    debug!("[REALITY] Random[20:32] (nonce): {:02x?}", &random[20..32]);

    // Validate ClientHello (this decrypts session_id and validates auth)
    debug!("[REALITY] Validating ClientHello...");
    let session_id_zeroed = zero_session_id_in_place(&mut record_bytes, n);

    let validated = match reality.validate_client_hello(
        &client_hello,
        &random,
        &record_bytes[RECORD_HEADER_SIZE..n],
    ) {
        Ok(v) => v,
        Err(e) => {
            if let Some(session_id) = session_id_zeroed {
                restore_session_id(&mut record_bytes, session_id);
            }
            warn!("[REALITY] Validation failed: {:?}, initiating fallback", e);
            return dispose_first_record_failure(
                FirstRecordFailure::AuthFailed,
                reality,
                socket,
                &record_bytes[..n],
                peer_addr,
                meta,
            )
            .await;
        }
    };

    if let Some(session_id) = session_id_zeroed {
        restore_session_id(&mut record_bytes, session_id);
    }

    let target = if reality.strict_target_handshake() {
        Some(
            target_handshake::inspect_target(reality.fallback_dest(), &record_bytes, &client_hello)
                .await?,
        )
    } else {
        None
    };

    // Key share selection follows the standard client preference; see
    // [`negotiate_key_share`].
    let (key_share_group, key_share_data, tls_shared) =
        negotiate_key_share(&validated, target.as_ref())?;

    // TLS 1.3 server handshake state machine; the transcript covers
    // handshake messages only (no record headers, no ciphertext).
    let mut tls = Tls13ServerHandshake::new();
    tls.update_transcript(&record_bytes[RECORD_HEADER_SIZE..n])?;

    // Cipher suite selection (RFC 8446 §4.1.3): explicit preference if the
    // client offers it, else CPU capability (AES-GCM when hardware
    // accelerated, else ChaCha20), else any supported suite the client offers.
    let (cipher_suite, algorithm) = if let Some(target) = &target {
        (
            target.hello.cipher_suite,
            target.hello.cipher_suite.algorithm().ok_or_else(|| {
                RealityError::HandshakeFailed("unsupported target cipher suite".into())
            })?,
        )
    } else {
        match reality.select_cipher_suite(&client_hello) {
            Ok(selected) => selected,
            Err(e) => {
                warn!(
                    "[REALITY] Cipher suite selection failed ({:?}), relaying to fallback target",
                    e
                );
                return dispose_first_record_failure(
                    FirstRecordFailure::NoCipherSuite,
                    reality,
                    socket,
                    &record_bytes[..n],
                    peer_addr,
                    meta,
                )
                .await;
            }
        }
    };

    let server_hello = build_server_hello(
        reality,
        &client_hello,
        target.as_ref(),
        key_share_group,
        &key_share_data,
        cipher_suite,
    )?;
    tls.update_transcript(&server_hello[RECORD_HEADER_SIZE..])?;

    // Handshake keys from the negotiated shared secret (RFC 8446 §7.1 chain)
    tls.derive_handshake_keys(&tls_shared, algorithm)?;
    drop(tls_shared);

    // Encrypted server flight: EncryptedExtensions, Certificate,
    // CertificateVerify, Finished — all under the server hs traffic key.
    let flight = generate_server_flight(
        &mut tls,
        reality,
        &validated,
        &record_bytes[RECORD_HEADER_SIZE..n],
        &server_hello[RECORD_HEADER_SIZE..],
        target.as_ref(),
    )?;
    let mut out = bytes::BytesMut::with_capacity(server_hello.len() + 6 + flight.len());
    out.extend_from_slice(&server_hello);
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    out.extend_from_slice(&flight);
    socket.write_all(&out).await?;
    debug!(
        "[REALITY] Encrypted handshake flight sent ({} bytes)",
        flight.len()
    );

    // Read and verify the client's encrypted Finished
    verify_client_finished(&mut socket, &mut tls).await?;

    let transport = build_transport(socket, &mut tls, algorithm)?;

    // One info line per established handshake, summarizing validation,
    // server flight, and transport creation; every per-step event above is
    // debug (the handshake is logged at debug/info only on demand).
    info!(
        "REALITY handshake complete: server_name={}, peer={}, flight={} bytes",
        validated.server_name,
        peer_addr,
        flight.len()
    );

    Ok((Some(transport), meta))
}

/// Build the per-connection temporary certificate, optionally signing the
/// ML-DSA-65 extension over the reused-HMAC message
/// `HMAC-SHA512(auth_key, ed25519_pub || CH.raw || SH.raw)` (docs/
/// 01a-protocol-details.md §2.3). HMAC over the concatenation is
/// byte-identical to xtls/reality's write-then-reuse pattern.
///
/// Sync on purpose: keeps the 3309-byte signature and the HMAC state out of
/// `establish_reality_session`'s future (allocation hygiene).
fn build_server_certificate(
    reality: &RealityServer,
    auth_key: &AuthKey,
    client_hello_raw: &[u8],
    server_hello_raw: &[u8],
    server_name: &str,
) -> RealityResult<(Vec<u8>, Ed25519Keypair)> {
    let cert_keypair = Ed25519Keypair::generate();
    let mldsa65_signature = match reality.mldsa65_signing_key() {
        Some(signing_key) => {
            let mut mac = HmacSha512::new(auth_key.as_bytes());
            mac.update(&cert_keypair.public_key().to_bytes());
            mac.update(client_hello_raw);
            mac.update(server_hello_raw);
            let message = mac.finalize();
            Some(signing_key.sign(message.as_bytes())?)
        }
        None => None,
    };
    let now = chrono::Utc::now();
    let cert_der = match &mldsa65_signature {
        Some(signature) => {
            build_temp_certificate_with_mldsa(auth_key, &cert_keypair, server_name, now, signature)
        }
        None => build_temp_certificate(auth_key, &cert_keypair, server_name, now),
    };
    Ok((cert_der, cert_keypair))
}

/// Build the ClientHello handshake message used as AAD for session-id
/// decryption.
///
/// IMPORTANT: For AAD, both peers zero the session_id field of the
/// ClientHello handshake message (docs/01a §1.5). Derive the offset from
/// the shared xray-tls constant instead of restating it; the length byte
/// must announce 32 bytes for the layout to match — anything else fails
/// validation downstream and falls back, so we leave such bytes untouched
/// rather than zeroing the wrong range.
/// Zero the ClientHello session_id field in place, returning the replaced
/// bytes so the record can be restored. Mirrors the AAD construction of
/// `docs/01a-protocol-details.md` §1.5.
fn zero_session_id_in_place(
    record_bytes: &mut [u8],
    len: usize,
) -> Option<[u8; ENCRYPTED_SESSION_ID_SIZE]> {
    let session_id_offset_in_handshake = SESSION_ID_OFFSET - RECORD_HEADER_SIZE;
    let session_id_length_byte = session_id_offset_in_handshake - 1;
    let record = record_bytes.get(..len)?;
    let session_id_start = RECORD_HEADER_SIZE + session_id_offset_in_handshake;
    let session_id_end = session_id_start + ENCRYPTED_SESSION_ID_SIZE;
    let length_byte = RECORD_HEADER_SIZE + session_id_length_byte;
    if len < session_id_end || record[length_byte] as usize != ENCRYPTED_SESSION_ID_SIZE {
        return None;
    }
    let original: [u8; ENCRYPTED_SESSION_ID_SIZE] =
        record[session_id_start..session_id_end].try_into().ok()?;
    record_bytes[session_id_start..session_id_end].fill(0);
    Some(original)
}

/// Restore the session_id bytes a [`zero_session_id_in_place`] call replaced.
fn restore_session_id(record_bytes: &mut [u8], session_id: [u8; ENCRYPTED_SESSION_ID_SIZE]) {
    let start = SESSION_ID_OFFSET;
    let end = start + ENCRYPTED_SESSION_ID_SIZE;
    if let Some(field) = record_bytes.get_mut(start..end) {
        field.copy_from_slice(&session_id);
    }
}

type NegotiatedKeyShare = (u16, Vec<u8>, Zeroizing<Vec<u8>>);

/// Key share selection follows the standard client preference: a client
/// offering a valid X25519MLKEM768 share gets the hybrid group, else plain
/// X25519.
/// Hybrid combines the ML-KEM shared secret with X25519 by plain
/// concatenation (draft-ietf-tls-ecdhe-mlkem §3.1.3).
///
/// Returns the selected group, the server key share to advertise, and the
/// shared secret feeding the TLS key schedule. In strict mode the group
/// must also match the one the camouflage target picked.
fn negotiate_key_share(
    validated: &ValidatedClient,
    target: Option<&target_handshake::TargetFlight>,
) -> RealityResult<NegotiatedKeyShare> {
    // Per-connection ephemeral key for the TLS 1.3 key exchange
    // (docs/01a-protocol-details.md §3.1: forward secrecy).
    let server_ephemeral = EphemeralSecret::random();
    let server_ephemeral_public = server_ephemeral.public_key()?;

    if let Some(encaps_key) = validated
        .mlkem_encaps_key
        .filter(|_| target.is_none_or(|t| t.group == 0x11ec))
    {
        // The hybrid share's own X25519 component drives the TLS schedule
        // (it differs from the REALITY auth key for browser-shaped clients).
        let peer_x25519 = X25519PublicKey::from_bytes(
            validated
                .hybrid_x25519_public
                .unwrap_or_else(|| *validated.client_public.as_bytes()),
        );
        let (ss_mlkem, ciphertext) =
            mlkem768_encapsulate(&Mlkem768EncapsKey::from_bytes(encaps_key))?;
        let ss_x25519 = server_ephemeral
            .diffie_hellman(&peer_x25519)
            .map_err(RealityError::from)?;
        let shared = Zeroizing::new(hybrid_shared_secret(
            ss_mlkem.as_bytes(),
            ss_x25519.as_bytes(),
        ));
        let share = build_server_share(ciphertext.as_bytes(), server_ephemeral_public.as_bytes());
        Ok((0x11ec, share.to_vec(), Zeroizing::new(shared.to_vec())))
    } else {
        if target.is_some_and(|t| t.group != 0x001d) {
            return Err(RealityError::HandshakeFailed(
                "strict target key share is unavailable".into(),
            ));
        }
        let ss_x25519 = server_ephemeral
            .diffie_hellman(&validated.client_public)
            .map_err(RealityError::from)?;
        Ok((
            0x001d,
            server_ephemeral_public.as_bytes().to_vec(),
            Zeroizing::new(ss_x25519.as_bytes().to_vec()),
        ))
    }
}

/// Build the ServerHello record: strict mode mirrors the camouflage
/// target's ServerHello byte-for-byte, swapping in our key share; normal
/// mode generates one for the negotiated suite.
fn build_server_hello(
    reality: &RealityServer,
    client_hello: &ClientHello,
    target: Option<&target_handshake::TargetFlight>,
    key_share_group: u16,
    key_share_data: &[u8],
    cipher_suite: CipherSuite,
) -> RealityResult<bytes::Bytes> {
    if let Some(target) = target {
        let mut hello = target.hello.clone();
        let share = hello
            .extensions
            .iter_mut()
            .find(|e| e.extension_type == xray_tls::extensions::Extension::KEY_SHARE)
            .ok_or_else(|| RealityError::HandshakeFailed("missing target key share".into()))?;
        *share = xray_tls::extensions::Extension::key_share(key_share_group, key_share_data);
        Ok(TlsRecord::handshake(hello.to_bytes()).to_bytes())
    } else {
        reality.generate_server_hello(
            client_hello.session_id.as_bytes(),
            key_share_group,
            key_share_data,
            cipher_suite,
        )
    }
}

/// Generate the encrypted server flight for the negotiated handshake:
/// build the per-connection temporary certificate, then produce
/// EncryptedExtensions/Certificate/CertificateVerify/Finished — mirroring
/// the camouflage target's record layout in strict mode.
fn generate_server_flight(
    tls: &mut Tls13ServerHandshake,
    reality: &RealityServer,
    validated: &ValidatedClient,
    client_hello_raw: &[u8],
    server_hello_raw: &[u8],
    target: Option<&target_handshake::TargetFlight>,
) -> RealityResult<bytes::Bytes> {
    // Cert build + optional ML-DSA-65 signing live in a sync helper so the
    // 3309-byte signature never enters this future's state machine
    // (keeping per-connection allocations lean).
    let (cert_der, cert_keypair) = build_server_certificate(
        reality,
        &validated.auth_key,
        client_hello_raw,
        server_hello_raw,
        &validated.server_name,
    )?;
    tls.set_signing_key(cert_keypair);
    let flight = if let Some(target) = target {
        tls.generate_target_encrypted_handshake(Some(&cert_der), target.layout)?
    } else {
        tls.generate_encrypted_handshake(Some(&cert_der))?
    };
    Ok(flight)
}

/// Read and verify the client's encrypted Finished.
///
/// Middlebox-compatibility CCS records may precede the encrypted Finished
/// (real TLS 1.3 clients always send one); skip them.
async fn verify_client_finished<S>(
    socket: &mut S,
    tls: &mut Tls13ServerHandshake,
) -> RealityResult<()>
where
    S: AsyncRead + Unpin,
{
    let fin_record = tokio::time::timeout(
        tokio::time::Duration::from_secs(5),
        read_encrypted_record(socket),
    )
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timeout waiting for client Finished",
        )
    })??;

    let mut decryptor = tls.client_decryptor()?;
    let fin_header: [u8; RECORD_HEADER_SIZE] = fin_record[..RECORD_HEADER_SIZE]
        .try_into()
        .expect("record length checked by read_record");
    let (fin_inner, fin_plaintext) =
        decryptor.decrypt(&fin_record[RECORD_HEADER_SIZE..], &fin_header)?;
    if fin_inner != xray_tls::record::ContentType::Handshake {
        return Err(RealityError::HandshakeFailed(format!(
            "expected encrypted client Finished, got {fin_inner:?}"
        )));
    }
    let client_finished = Finished::parse(&mut &fin_plaintext[..])?;
    tls.verify_client_finished(&client_finished.verify_data)?;
    debug!("[REALITY] Client Finished verified");
    Ok(())
}

/// Derive the application traffic secrets (transcript
/// ClientHello...server Finished) and wrap the socket in the record-framed
/// REALITY transport.
///
/// The server writes with the server application keys and reads with the
/// client's.
fn build_transport<S>(
    socket: S,
    tls: &mut Tls13ServerHandshake,
    algorithm: AeadAlgorithm,
) -> RealityResult<RealityTransport<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tls.derive_application_keys()?;
    let server_app_keys = tls
        .take_server_app_keys()
        .ok_or_else(|| RealityError::HandshakeFailed("missing server application keys".into()))?;
    let client_app_keys = tls
        .take_client_app_keys()
        .ok_or_else(|| RealityError::HandshakeFailed("missing client application keys".into()))?;
    debug!("[REALITY] Application traffic keys derived");

    let transport_config = TransportConfig {
        aead_algorithm: algorithm,
        ..Default::default()
    };
    RealityTransport::with_config(socket, &server_app_keys, &client_app_keys, transport_config)
}

/// Read a bounded first record, retaining partial bytes on EOF. A non-handshake
/// first byte cannot start a ClientHello, so relay it without waiting for a
/// record header or interpreting arbitrary application bytes as a TLS length.
/// The read-level ends come back as [`FirstRecordFailure`] variants for
/// [`dispose_first_record_failure`] to classify.
async fn read_first_record<S: AsyncRead + Unpin>(
    socket: &mut S,
) -> Result<(Vec<u8>, bool), FirstRecordFailure> {
    let mut bytes = Vec::with_capacity(RECORD_HEADER_SIZE);
    let mut buf = [0u8; 4096];
    let mut expected = RECORD_HEADER_SIZE;
    loop {
        let want = (expected - bytes.len()).min(buf.len());
        let count = socket
            .read(&mut buf[..want])
            .await
            .map_err(FirstRecordFailure::Read)?;
        if count == 0 {
            if bytes.is_empty() {
                return Err(FirstRecordFailure::EmptyEof);
            }
            return Ok((bytes, false));
        }
        bytes.extend_from_slice(&buf[..count]);
        if !bytes.is_empty() && bytes[0] != xray_tls::record::ContentType::Handshake.to_byte() {
            return Ok((bytes, false));
        }
        if bytes.len() == expected {
            if expected == RECORD_HEADER_SIZE {
                let length = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
                if length > MAX_RECORD_SIZE {
                    return Err(FirstRecordFailure::Oversized);
                }
                if length == 0 {
                    return Ok((bytes, true));
                }
                expected += length;
                bytes.reserve(length);
            } else {
                return Ok((bytes, true));
            }
        }
    }
}

/// Parse the first wire record into the TLS record and its ClientHello.
fn parse_first_record(record_bytes: &[u8]) -> RealityResult<(TlsRecord, ClientHello)> {
    let mut cursor = record_bytes;
    let record = TlsRecord::parse(&mut cursor)?;
    let mut payload_cursor = record.payload.as_ref();
    let client_hello = ClientHello::parse(&mut payload_cursor)?;
    Ok((record, client_hello))
}

/// Serve an unauthenticated connection byte-transparently through the
/// fallback target: the bytes already read from the client are replayed to
/// the target first, then the remaining stream is spliced in both directions
/// (rate-limited). Every byte the TLS stack reads from the client is
/// forwarded to the target, so a parse or selection failure is
/// indistinguishable from the target site's own behavior.
async fn relay_via_fallback<S>(
    reality: &RealityServer,
    socket: S,
    client_hello_raw: &[u8],
    peer_addr: SocketAddr,
    meta: HandshakeMeta,
) -> RealityResult<(Option<RealityTransport<S>>, HandshakeMeta)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let fallback_dest = reality.fallback_dest();
    let fallback_handler =
        FallbackHandler::new(fallback_dest).with_limits(reality.fallback_limits());
    // Per-step disposal detail; the warn on the validation failure plus the
    // per-connection "Fallback complete" summary carry the signal.
    debug!(
        "[REALITY] Falling back to target: {} for peer {}",
        fallback_dest, peer_addr
    );
    match fallback_handler.handle(socket, client_hello_raw).await {
        Ok(stats) => {
            info!(
                "[REALITY] Fallback complete for {}: up={} down={} bytes",
                peer_addr, stats.bytes_to_target, stats.bytes_from_target
            );
            Ok((None, meta))
        }
        Err(fallback_err) => {
            error!(
                "[REALITY] Fallback failed for {}: {:?}",
                peer_addr, fallback_err
            );
            Err(fallback_err)
        }
    }
}

/// Read the next record that carries ciphertext (skipping plaintext
/// middlebox-compatibility ChangeCipherSpec records).
async fn read_encrypted_record<S>(socket: &mut S) -> RealityResult<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    loop {
        let record = read_record(socket).await?;
        if record.first() != Some(&xray_tls::record::ContentType::ChangeCipherSpec.to_byte()) {
            return Ok(record);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::config::RealityConfig;
    use tokio::io::AsyncReadExt;

    /// Minimal config that passes `RealityServer::new` validation; `dest`
    /// doubles as the fallback target, so tests point it at their local
    /// capture listener. The handshake tests below fail at ClientHello
    /// parsing, well before any authentication work.
    fn test_reality_server(dest: &str) -> RealityServer {
        let config = RealityConfig {
            private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            server_names: vec!["example.com".into()],
            short_ids: vec![],
            dest: dest.into(),
            ..RealityConfig::default()
        };
        RealityServer::new(config).unwrap()
    }

    /// Spawn a local fallback target that captures every byte relayed to it
    /// until EOF; returns the dest address and the capture task.
    async fn spawn_fallback_capture() -> (String, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest = listener.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 256];
            let mut received = Vec::new();
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            received
        });
        (dest, task)
    }

    #[tokio::test]
    async fn strict_mode_rejects_programmatic_cipher_preference() {
        let mut reality = test_reality_server("127.0.0.1:1")
            .with_cipher_preference(xray_crypto::aead::AeadAlgorithm::Aes128Gcm)
            .expect("AES-128-GCM is supported");
        reality.enable_strict_target_handshake_for_test();
        let (_client, server) = tokio::io::duplex(64);
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            establish_reality_session(&reality, server, "127.0.0.1:1234".parse().unwrap()),
        )
        .await
        .expect("conflict must fail before reading")
        .unwrap_err()
        .to_string();
        assert!(error.contains("cipher preference"), "{error}");
    }

    #[tokio::test]
    async fn strict_mode_mirrors_authenticated_hello_and_rejects_invalid_target() {
        use crate::config::RealityClientConfig;
        use crate::handshake::RealityConnector;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = RealityConfig {
            private_key: "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE".into(),
            server_names: vec!["example.com".into()],
            short_ids: vec!["abcd1234".into()],
            dest: listener.local_addr().unwrap().to_string(),
            ..RealityConfig::default()
        };
        let mut reality = RealityServer::new(config).unwrap();
        reality.enable_strict_target_handshake_for_test();
        let target = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let hello = read_record(&mut socket).await.unwrap();
            socket
                .write_all(&[0x15, 0x03, 0x03, 0, 2, 2, 40])
                .await
                .unwrap();
            hello
        });
        let server_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server_listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, peer) = server_listener.accept().await.unwrap();
            establish_reality_session(&reality, socket, peer).await
        });
        let connector = RealityConnector::new(RealityClientConfig {
            public_key: "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4".into(),
            server_name: "example.com".into(),
            short_id: "abcd1234".into(),
            fingerprint: "chrome".into(),
            post_quantum: false,
            mldsa65_verify: None,
        })
        .unwrap()
        .with_timeout(std::time::Duration::from_secs(2));
        let client = tokio::spawn(async move { connector.connect(addr).await });
        let result = tokio::time::timeout(std::time::Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
        assert!(
            result.is_err(),
            "invalid target must fail rather than use the default handshake"
        );
        let mirrored = tokio::time::timeout(std::time::Duration::from_secs(3), target)
            .await
            .unwrap()
            .unwrap();
        assert!(parse_first_record(&mirrored).is_ok());
        let _ = client.await.unwrap();
    }

    #[tokio::test]
    async fn strict_mode_rejects_unverifiable_encrypted_target_flight() {
        check_target_share(
            xray_tls::CipherSuite::TLS_AES_128_GCM_SHA256,
            [8; 32],
            false,
            Some("target encrypted flight layout cannot be verified"),
        )
        .await;
    }

    #[tokio::test]
    async fn strict_mode_completes_sha384_target_handshake() {
        check_target_share(
            xray_tls::CipherSuite::TLS_AES_256_GCM_SHA384,
            [8; 32],
            false,
            None,
        )
        .await;
    }

    #[tokio::test]
    async fn strict_mode_rejects_non_contributory_target_key_share() {
        check_target_share(
            xray_tls::CipherSuite::TLS_AES_128_GCM_SHA256,
            [0; 32],
            false,
            Some("non-contributory target key share"),
        )
        .await;
    }

    #[tokio::test]
    async fn strict_mode_rejects_target_session_id_mismatch() {
        check_target_share(
            xray_tls::CipherSuite::TLS_AES_128_GCM_SHA256,
            [8; 32],
            true,
            Some("invalid or unsupported target ServerHello"),
        )
        .await;
    }

    async fn check_target_share(
        suite: xray_tls::CipherSuite,
        share: [u8; 32],
        mismatch: bool,
        expected_error: Option<&str>,
    ) {
        use crate::config::RealityClientConfig;
        use crate::handshake::RealityConnector;
        use xray_tls::extensions::Extension;
        use xray_tls::handshake::{Random, ServerHello};

        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = RealityConfig {
            private_key: "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE".into(),
            server_names: vec!["example.com".into()],
            short_ids: vec!["abcd1234".into()],
            dest: target_listener.local_addr().unwrap().to_string(),
            ..RealityConfig::default()
        };
        let mut reality = RealityServer::new(config).unwrap();
        reality.enable_strict_target_handshake_for_test();
        let complete = expected_error.is_none();
        let target = tokio::spawn(async move {
            let (mut socket, _) = target_listener.accept().await.unwrap();
            let client_record = read_record(&mut socket).await.unwrap();
            let (_, hello) = parse_first_record(&client_record).unwrap();
            assert!(hello.cipher_suites.contains(&suite));
            let session_id = if mismatch {
                xray_tls::handshake::SessionId::from_bytes(vec![0; 32]).unwrap()
            } else {
                hello.session_id
            };
            let server_hello = ServerHello::new(
                Random::from_bytes([7; 32]),
                session_id,
                suite,
                vec![
                    Extension::key_share(0x001d, &share),
                    Extension::supported_versions_server(0x0304),
                ],
            );
            let mut flight = TlsRecord::handshake(server_hello.to_bytes())
                .to_bytes()
                .to_vec();
            flight.extend_from_slice(&[0x14, 3, 3, 0, 1, 1]);
            let lengths: &[u16] = if complete { &[28, 2048, 94, 74] } else { &[22] };
            for &wire in lengths {
                flight.extend_from_slice(&[0x17, 3, 3]);
                flight.extend_from_slice(&(wire - 5).to_be_bytes());
                flight.resize(flight.len() + usize::from(wire - 5), 0);
            }
            socket.write_all(&flight).await.unwrap();
        });
        let server_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server_listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, peer) = server_listener.accept().await.unwrap();
            establish_reality_session(&reality, socket, peer).await
        });
        let connector = RealityConnector::new(RealityClientConfig {
            public_key: "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4".into(),
            server_name: "example.com".into(),
            short_id: "abcd1234".into(),
            fingerprint: "chrome".into(),
            post_quantum: false,
            mldsa65_verify: None,
        })
        .unwrap()
        .with_timeout(std::time::Duration::from_secs(2));
        let client = tokio::spawn(async move { connector.connect(addr).await });
        let result = tokio::time::timeout(std::time::Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
        target.await.unwrap();
        let client = client.await.unwrap();
        if let Some(expected_error) = expected_error {
            let error = result.unwrap_err().to_string();
            assert!(error.contains(expected_error), "{error}");
        } else {
            assert!(result.unwrap().0.is_some());
            assert!(matches!(
                client.unwrap(),
                crate::handshake::HandshakeResult::Success {
                    algorithm: AeadAlgorithm::Aes256Gcm,
                    ..
                }
            ));
        }
    }

    /// Regression: a ClientHello record delivered in small TCP segments must
    /// be reassembled (header-declared length) before parsing, and a record
    /// that fails to parse must then be relayed byte-exactly to the fallback
    /// target, not silently closed — an active prober would otherwise
    /// distinguish the proxy from the real destination site.
    #[tokio::test]
    async fn fragmented_garbage_record_is_relayed_to_fallback() {
        let (fallback_dest, target) = spawn_fallback_capture().await;
        let reality = test_reality_server(&fallback_dest);
        let (mut client, mut server) = tokio::io::duplex(64);

        let mut record = vec![0x16u8, 0x03, 0x01, 0x00, 0x20];
        record.extend_from_slice(&[0xee; 0x20]);
        let expected = record.clone();

        let writer = tokio::spawn(async move {
            for chunk in record.chunks(7) {
                client.write_all(chunk).await.unwrap();
                client.flush().await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            // Drop the client half: EOF ends the client->target relay.
        });

        let (transport, _meta) =
            establish_reality_session(&reality, &mut server, "127.0.0.1:12345".parse().unwrap())
                .await
                .expect("unparseable ClientHello must be relayed to the fallback target");
        assert!(
            transport.is_none(),
            "unauthenticated connection must not produce a transport"
        );

        writer.await.unwrap();
        let received = tokio::time::timeout(std::time::Duration::from_secs(5), target)
            .await
            .expect("fallback target should see EOF promptly")
            .unwrap();
        assert_eq!(
            received, expected,
            "target must receive the exact bytes read from the client"
        );
    }

    /// A first record too short to contain a ClientHello header is relayed
    /// to the fallback target like any other unauthenticated stream, not
    /// closed (what was read is mirrored, then the rest spliced).
    #[tokio::test]
    async fn short_first_record_is_relayed_to_fallback() {
        let (fallback_dest, target) = spawn_fallback_capture().await;
        let reality = test_reality_server(&fallback_dest);
        let (mut client, mut server) = tokio::io::duplex(64);
        let record = vec![0x16u8, 0x03, 0x01, 0x00, 0x00];

        let writer = tokio::spawn(async move {
            client.write_all(&record).await.unwrap();
            client.flush().await.unwrap();
        });

        let (transport, _meta) =
            establish_reality_session(&reality, &mut server, "127.0.0.1:12345".parse().unwrap())
                .await
                .expect("short first record must be relayed to the fallback target");
        assert!(transport.is_none());

        writer.await.unwrap();
        let received = tokio::time::timeout(std::time::Duration::from_secs(5), target)
            .await
            .expect("fallback target should see EOF promptly")
            .unwrap();
        assert_eq!(received, vec![0x16u8, 0x03, 0x01, 0x00, 0x00]);
    }

    #[tokio::test]
    async fn truncated_record_half_close_reaches_target_and_returns_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reality = test_reality_server(&listener.local_addr().unwrap().to_string());
        let (mut client, server) = tokio::io::duplex(128);
        let request = [0x16, 0x03, 0x01, 0x00, 0x10, 0xaa, 0xbb];
        let target = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            socket.read_to_end(&mut received).await.unwrap();
            socket.write_all(b"target response").await.unwrap();
            received
        });
        let handshake = tokio::spawn(async move {
            establish_reality_session(&reality, server, "127.0.0.1:12345".parse().unwrap()).await
        });
        client.write_all(&request).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response, b"target response");
        assert_eq!(target.await.unwrap(), request);
        assert!(handshake.await.unwrap().unwrap().0.is_none());
    }

    #[tokio::test]
    async fn truncated_record_header_is_relayed_to_fallback() {
        let (fallback_dest, target) = spawn_fallback_capture().await;
        let reality = test_reality_server(&fallback_dest);
        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(&[0x16, 0x03]).await.unwrap();
        client.shutdown().await.unwrap();
        let (transport, _) =
            establish_reality_session(&reality, server, "127.0.0.1:12345".parse().unwrap())
                .await
                .unwrap();
        assert!(transport.is_none());
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), target)
                .await
                .unwrap()
                .unwrap(),
            [0x16, 0x03]
        );
    }

    #[tokio::test]
    async fn non_tls_request_is_relayed_without_waiting_for_client_eof() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reality = test_reality_server(&listener.local_addr().unwrap().to_string());
        let (mut client, server) = tokio::io::duplex(128);
        let target = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 18];
            socket.read_exact(&mut request).await.unwrap();
            socket.write_all(b"response").await.unwrap();
            request
        });
        let handshake = tokio::spawn(async move {
            establish_reality_session(&reality, server, "127.0.0.1:12345".parse().unwrap()).await
        });
        client.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        let mut response = [0; 8];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.read_exact(&mut response),
        )
        .await
        .expect("target must receive the request without client EOF")
        .unwrap();
        assert_eq!(&response, b"response");
        assert_eq!(&target.await.unwrap(), b"GET / HTTP/1.0\r\n\r\n");
        client.shutdown().await.unwrap();
        assert!(handshake.await.unwrap().unwrap().0.is_none());
    }

    #[tokio::test]
    async fn empty_eof_does_not_connect_to_fallback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reality = test_reality_server(&listener.local_addr().unwrap().to_string());
        let (mut client, server) = tokio::io::duplex(64);
        client.shutdown().await.unwrap();
        assert!(
            establish_reality_session(&reality, server, "127.0.0.1:12345".parse().unwrap())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn incomplete_record_timeout_does_not_connect_to_fallback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reality = test_reality_server(&listener.local_addr().unwrap().to_string());
        let (mut client, server) = tokio::io::duplex(64);
        client
            .write_all(&[0x16, 0x03, 0x01, 0x00, 0x10, 0xaa])
            .await
            .unwrap();
        let result = tokio::time::timeout(
            FIRST_RECORD_TIMEOUT + std::time::Duration::from_secs(2),
            establish_reality_session(&reality, server, "127.0.0.1:12345".parse().unwrap()),
        )
        .await
        .unwrap();
        assert!(format!("{:#}", result.unwrap_err()).contains("timeout"));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    }

    /// A declared record length beyond the TLS maximum must be rejected
    /// before the payload allocation.
    #[tokio::test]
    async fn oversized_record_is_rejected_before_allocation() {
        let reality = test_reality_server("example.com:443");
        let (mut client, mut server) = tokio::io::duplex(64);

        let writer = tokio::spawn(async move {
            let header = [0x16u8, 0x03, 0x01, 0xff, 0xff];
            client.write_all(&header).await.unwrap();
            client.flush().await.unwrap();
        });

        let err =
            establish_reality_session(&reality, &mut server, "127.0.0.1:12345".parse().unwrap())
                .await
                .expect_err("oversized record must be rejected");

        writer.await.unwrap();
        let msg = format!("{err:#}");
        assert!(msg.contains("too large"), "got: {msg}");
    }
}
