//! Inspection of the target's observable TLS flight in strict mode.

use tokio::io::AsyncWriteExt;
use xray_crypto::ecdh::{EphemeralSecret, X25519PublicKey};
use xray_tls::TlsVersion;
use xray_tls::extensions::Extension;
use xray_tls::handshake::{ClientHello, ServerHello};
use xray_tls::record::read_record;
use xray_tls::tls13_server::TargetFlightLayout;

use crate::{RealityError, RealityResult};

const TARGET_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn unsupported(reason: &str) -> RealityError {
    RealityError::HandshakeFailed(format!("strict target handshake: {reason}"))
}

pub(super) struct TargetFlight {
    pub hello: ServerHello,
    pub group: u16,
    pub layout: TargetFlightLayout,
}

pub(super) async fn inspect_target(
    dest: &str,
    client_record: &[u8],
    client_hello: &ClientHello,
) -> RealityResult<TargetFlight> {
    tokio::time::timeout(TARGET_TIMEOUT, async {
        let mut target = tokio::net::TcpStream::connect(dest).await?;
        // Strict emulation replays small request/response flights; disable
        // Nagle so each flight leaves immediately.
        target.set_nodelay(true)?;
        target.write_all(client_record).await?;
        let record = read_record(&mut target).await?;
        if record.len() < 9 || record[..3] != [0x16, 0x03, 0x03] {
            return Err(unsupported(
                "target did not send a TLS 1.3 ServerHello record",
            ));
        }
        let message = &record[5..];
        let hello = ServerHello::parse(&mut &message[..])?;
        // The generic parser accepts trailing bytes and missing extensions.
        // Require an exact encoding before using target-controlled selections.
        if hello.to_bytes().as_ref() != message
            || hello.legacy_version != TlsVersion::TLS_1_2
            || hello.random.as_bytes() == &HELLO_RETRY_RANDOM
            || hello.session_id.as_bytes() != client_hello.session_id.as_bytes()
            || hello.compression_method != 0
            || hello.cipher_suite.algorithm().is_none()
            || !client_hello.cipher_suites.contains(&hello.cipher_suite)
        {
            return Err(unsupported("invalid or unsupported target ServerHello"));
        }
        if hello.extensions.len() != 2 {
            return Err(unsupported("unsupported target ServerHello extensions"));
        }
        let version = hello
            .extensions
            .iter()
            .find(|e| e.extension_type == Extension::SUPPORTED_VERSIONS);
        let share = hello
            .extensions
            .iter()
            .find(|e| e.extension_type == Extension::KEY_SHARE);
        let (Some(version), Some(share)) = (version, share) else {
            return Err(unsupported("missing target TLS version or key share"));
        };
        if version.data.as_ref() != [0x03, 0x04] || share.data.len() < 4 {
            return Err(unsupported("invalid target TLS version or key share"));
        }
        let group = u16::from_be_bytes([share.data[0], share.data[1]]);
        let length = u16::from_be_bytes([share.data[2], share.data[3]]) as usize;
        let expected = match group {
            0x001d => 32,
            0x11ec => 1120,
            _ => return Err(unsupported("unsupported target key share group")),
        };
        if length != expected
            || share.data.len() != expected + 4
            || !client_hello
                .key_shares()
                .is_some_and(|entries| entries.iter().any(|entry| entry.group.0 == group))
        {
            return Err(unsupported(
                "target key share does not match the client offer",
            ));
        }
        // Both supported groups put the X25519 public key last. A low-order
        // target point cannot produce a valid TLS key agreement, even though
        // this connection replaces the target's share before responding.
        let target_key = X25519PublicKey::try_from_slice(&share.data[share.data.len() - 32..])?;
        EphemeralSecret::random()
            .diffie_hellman(&target_key)
            .map_err(|_| unsupported("non-contributory target key share"))?;
        let ccs = read_record(&mut target).await?;
        if ccs != [0x14, 0x03, 0x03, 0, 1, 1] {
            return Err(unsupported("unsupported target ChangeCipherSpec layout"));
        }
        let flight = read_record(&mut target).await?;

        if flight.len() < 22 || flight[..3] != [0x17, 0x03, 0x03] {
            return Err(unsupported("invalid target encrypted record"));
        }
        // A large first ciphertext is treated as a merged flight. Its
        // plaintext cannot be authenticated: the mirrored ClientHello's
        // ephemeral private key belongs to the client.
        let layout = if flight.len() > 512 {
            TargetFlightLayout::Merged(flight.len())
        } else {
            let mut lengths = [flight.len(), 0, 0, 0];
            for length in &mut lengths[1..] {
                let record = read_record(&mut target).await.map_err(|e| {
                    unsupported(&format!(
                        "target encrypted flight layout cannot be verified: {e}"
                    ))
                })?;
                if record.len() < 22 || record[..3] != [0x17, 0x03, 0x03] {
                    return Err(unsupported("invalid target encrypted record"));
                }
                *length = record.len();
            }
            TargetFlightLayout::Separate(lengths)
        };
        Ok(TargetFlight {
            hello,
            group,
            layout,
        })
    })
    .await
    .map_err(|_| unsupported("target inspection timed out"))?
}
