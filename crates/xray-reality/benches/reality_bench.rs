//! REALITY protocol performance benchmarks.
//!
//! These benchmarks measure the performance of REALITY-specific operations
//! including session ID encryption, authentication, and handshake flows.

use criterion::{Criterion, Throughput, black_box, criterion_group, criterion_main};
use rand::RngCore;

use bytes::{Bytes, BytesMut};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use base64::Engine as _;
use chrono::Utc;
use xray_crypto::aead::{AeadAlgorithm, AeadCipher, AeadKey, Nonce};
use xray_crypto::ecdh::{EphemeralSecret, X25519StaticSecret};
use xray_crypto::hkdf::HkdfSha256;
use xray_crypto::sign::Ed25519Keypair;
use xray_reality::REALITY_B64;
use xray_reality::auth::{AuthKey, SessionIdPlaintext};
use xray_reality::cert::build_temp_certificate;
use xray_reality::client::RealityClient;
use xray_reality::config::RealityClientConfig;
use xray_reality::transport::RealityTransport;
use xray_tls::builder::ClientHelloBuilder;
use xray_tls::crypto_record::RecordEncryptor;
use xray_tls::fingerprint::{BrowserFingerprint, ChromeFingerprint};
use xray_tls::handshake::SESSION_ID_OFFSET;
use xray_tls::record::ContentType;
use xray_tls::tls13_key_schedule::Tls13KeySchedule;

/// In-memory wire serving a fixed buffer: delivers at most 32 KiB per
/// poll (loopback-TCP-segment shape), then EOF.
struct SliceStream {
    data: Bytes,
    pos: usize,
}

impl AsyncRead for SliceStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let remaining = self.data.len() - self.pos;
        if remaining == 0 || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let n = remaining.min(32 * 1024).min(buf.remaining());
        buf.put_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

/// The record read path of an established transport — the CPU cost every
/// encrypted (non-direct-copy) REALITY byte pays: wire read, per-record
/// decrypt, and delivery into the caller's buffer.
fn bench_record_read_path(c: &mut Criterion) {
    let mut group = c.benchmark_group("REALITY Record Read");
    const RECORDS: usize = 8;
    const PAYLOAD: usize = 16 * 1024;

    let schedule = Tls13KeySchedule::new();
    let secret = [0x42u8; 32];
    let keys = schedule.derive_traffic_keys(&secret, 16);

    let mut encryptor = RecordEncryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();
    let mut wire = BytesMut::new();
    let payload = vec![0xA5u8; PAYLOAD];
    for _ in 0..RECORDS {
        encryptor
            .encrypt_into(ContentType::ApplicationData, &payload, &mut wire)
            .unwrap();
    }
    let wire = wire.freeze();

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    group.throughput(Throughput::Bytes((RECORDS * PAYLOAD) as u64));
    for (name, caller_size) in [
        ("decrypt 8x16KiB records", 32 * 1024),
        ("decrypt 8x16KiB records with 4KiB caller", 4 * 1024),
    ] {
        group.bench_function(name, |b| {
            b.iter(|| {
                rt.block_on(async {
                    let stream = SliceStream {
                        data: wire.clone(),
                        pos: 0,
                    };
                    let mut transport = RealityTransport::new(stream, &keys, &keys).unwrap();
                    let mut out = Vec::with_capacity(RECORDS * PAYLOAD);
                    let mut buf = vec![0u8; caller_size];
                    loop {
                        let n = transport.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        out.extend_from_slice(&buf[..n]);
                    }
                    assert_eq!(black_box(out.len()), RECORDS * PAYLOAD);
                });
            });
        });
    }

    group.finish();
}

/// Benchmark the complete AuthKey derivation flow.
fn bench_auth_key_derivation(c: &mut Criterion) {
    let mut group = c.benchmark_group("REALITY AuthKey");

    let server_secret = X25519StaticSecret::random();
    let server_public = server_secret.public_key();

    group.bench_function("full derivation (ECDH + HKDF)", |b| {
        b.iter(|| {
            let client_secret = EphemeralSecret::random();
            let _client_public = client_secret.public_key().unwrap();

            let shared = client_secret
                .diffie_hellman(black_box(&server_public))
                .unwrap();

            let hkdf = HkdfSha256::new(None, shared.as_bytes());
            let auth_key: [u8; 32] = hkdf.expand_fixed(b"REALITY").unwrap();
            black_box(auth_key)
        })
    });

    let client_secret = EphemeralSecret::random();
    let shared = client_secret.diffie_hellman(&server_public).unwrap();

    group.bench_function("HKDF only", |b| {
        b.iter(|| {
            let hkdf = HkdfSha256::new(None, black_box(shared.as_bytes()));
            let auth_key: [u8; 32] = hkdf.expand_fixed(b"REALITY").unwrap();
            black_box(auth_key)
        })
    });

    group.finish();
}

/// Benchmark Session ID encryption/decryption.
fn bench_session_id_crypto(c: &mut Criterion) {
    let mut group = c.benchmark_group("REALITY Session ID");

    let mut auth_key_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut auth_key_bytes);
    let key = AeadKey::new_256(auth_key_bytes);
    let cipher = AeadCipher::new(AeadAlgorithm::Aes256Gcm, &key).unwrap();

    let mut random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random);

    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&random[20..32]);
    let nonce = Nonce::from_bytes(nonce_bytes);

    // Plaintext session ID (16 bytes)
    let plaintext = SessionIdPlaintext {
        version: (1, 8, 24),
        timestamp: 1234567890,
        short_id: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
    };
    let plaintext_bytes = plaintext.to_bytes();

    // AAD (simulated ClientHello, ~200 bytes typical)
    let mut aad = vec![0u8; 200];
    rand::thread_rng().fill_bytes(&mut aad);

    group.bench_function("encrypt", |b| {
        b.iter(|| {
            cipher
                .encrypt(
                    black_box(&nonce),
                    black_box(&plaintext_bytes),
                    black_box(&aad),
                )
                .unwrap()
        })
    });

    let ciphertext = cipher.encrypt(&nonce, &plaintext_bytes, &aad).unwrap();

    group.bench_function("decrypt", |b| {
        b.iter(|| {
            cipher
                .decrypt(black_box(&nonce), black_box(&ciphertext), black_box(&aad))
                .unwrap()
        })
    });

    group.finish();
}

/// Benchmark server-side validation flow.
fn bench_server_validation(c: &mut Criterion) {
    let mut group = c.benchmark_group("REALITY Server Validation");

    let server_secret = X25519StaticSecret::random();
    let server_public = server_secret.public_key();

    let client_secret = EphemeralSecret::random();
    let client_public = client_secret.public_key().unwrap();

    let shared = client_secret.diffie_hellman(&server_public).unwrap();
    let hkdf = HkdfSha256::new(None, shared.as_bytes());
    let _auth_key_bytes: [u8; 32] = hkdf.expand_fixed(b"REALITY").unwrap();

    group.bench_function("complete validation", |b| {
        b.iter(|| {
            let server_shared = server_secret
                .diffie_hellman(black_box(&client_public))
                .unwrap();

            let hkdf = HkdfSha256::new(None, server_shared.as_bytes());
            let auth_key: [u8; 32] = hkdf.expand_fixed(b"REALITY").unwrap();

            black_box(auth_key)
        })
    });

    group.finish();
}

/// Benchmark handshake latency simulation.
fn bench_handshake_latency(c: &mut Criterion) {
    let mut group = c.benchmark_group("REALITY Handshake");

    let server_secret = X25519StaticSecret::random();
    let server_public = server_secret.public_key();

    group.bench_function("client side (key gen + ECDH + encrypt)", |b| {
        b.iter(|| {
            let client_secret = EphemeralSecret::random();
            let client_public = client_secret.public_key().unwrap();

            let shared = client_secret
                .diffie_hellman(black_box(&server_public))
                .unwrap();

            let hkdf = HkdfSha256::new(None, shared.as_bytes());
            let auth_key: [u8; 32] = hkdf.expand_fixed(b"REALITY").unwrap();

            let key = AeadKey::new_256(auth_key);
            let cipher = AeadCipher::new(AeadAlgorithm::Aes256Gcm, &key).unwrap();

            let nonce = Nonce::from_bytes([0u8; 12]);
            let plaintext = [0u8; 16];
            let aad = [0u8; 200];

            let _ciphertext = cipher.encrypt(&nonce, &plaintext, &aad).unwrap();

            black_box(client_public)
        })
    });

    group.finish();
}

/// Discarding sink counting accepted bytes; EOF on read.
struct SinkStream {
    written: Arc<AtomicUsize>,
}

impl AsyncWrite for SinkStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written.fetch_add(buf.len(), Ordering::Relaxed);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SinkStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The record write path of an established transport — the CPU cost every
/// encrypted (non-direct-copy) REALITY byte pays on egress: write buffering,
/// per-record encrypt, and hand-off to the underlying stream at flush.
fn bench_record_write_path(c: &mut Criterion) {
    let mut group = c.benchmark_group("REALITY Record Write");
    const RECORDS: usize = 8;
    const PAYLOAD: usize = 16 * 1024;

    let schedule = Tls13KeySchedule::new();
    let secret = [0x42u8; 32];
    let keys = schedule.derive_traffic_keys(&secret, 16);
    let payload = vec![0xA5u8; PAYLOAD];

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    group.throughput(Throughput::Bytes((RECORDS * PAYLOAD) as u64));
    group.bench_function("encrypt 8x16KiB records", |b| {
        b.iter(|| {
            rt.block_on(async {
                let written = Arc::new(AtomicUsize::new(0));
                let sink = SinkStream {
                    written: written.clone(),
                };
                let mut transport = RealityTransport::new(sink, &keys, &keys).unwrap();
                for _ in 0..RECORDS {
                    transport.write_all(&payload).await.unwrap();
                }
                transport.flush().await.unwrap();
                black_box(written.load(Ordering::Relaxed));
            });
        });
    });

    group.finish();
}

/// The server-side post-authentication crypto block paid once per
/// authenticated connection: a fresh Ed25519 keypair plus the temporary
/// certificate (DER construction + HMAC-SHA512 tail). Probers never reach
/// this path.
fn bench_server_cert_block(c: &mut Criterion) {
    let mut group = c.benchmark_group("REALITY Server Post-Auth");

    let server_secret = X25519StaticSecret::random();
    let shared = EphemeralSecret::random()
        .diffie_hellman(&server_secret.public_key())
        .unwrap();
    let auth_key = AuthKey::derive(&shared);

    group.bench_function("ed25519 keygen + temp cert (DER + HMAC)", |b| {
        b.iter(|| {
            let keypair = Ed25519Keypair::generate();
            let der = build_temp_certificate(
                black_box(&auth_key),
                &keypair,
                "addons.mozilla.org",
                Utc::now(),
            );
            black_box(der.len())
        });
    });

    group.finish();
}

/// The client-side pre-connection crypto block paid once per REALITY
/// connection: ML-KEM-768 keypair + two X25519 keypairs + the browser-
/// fingerprint ClientHello template build.
fn bench_client_start_handshake(c: &mut Criterion) {
    let mut group = c.benchmark_group("REALITY Client Start");

    let server_secret = X25519StaticSecret::random();
    let client = RealityClient::new(RealityClientConfig {
        public_key: REALITY_B64.encode(server_secret.public_key().to_bytes()),
        server_name: "addons.mozilla.org".into(),
        short_id: "abcd1234".into(),
        fingerprint: "chrome".into(),
        post_quantum: false,
        mldsa65_verify: None,
    })
    .unwrap();

    group.bench_function("start_handshake (keygens + ClientHello)", |b| {
        b.iter(|| {
            let handshake = client.start_handshake().unwrap();
            black_box(handshake.public_key_bytes());
        });
    });

    group.finish();
}

/// The per-handshake ClientHello assembly paid by the connector: shared
/// fingerprint template (Arc clone) + full hello build + in-place
/// session-id replacement (the shape `RealityConnector::build_client_hello`
/// runs after its crypto block).
fn bench_client_hello_build(c: &mut Criterion) {
    let mut group = c.benchmark_group("REALITY Client Hello");

    let fingerprint = Arc::new(ChromeFingerprint::chrome_133().fingerprint().clone());

    group.bench_function("build_with_suites + session id swap (chrome 133)", |b| {
        b.iter(|| {
            let builder = ClientHelloBuilder::from_arc(Arc::clone(&fingerprint))
                .server_name("addons.mozilla.org")
                .public_key([0u8; 32])
                .random([0u8; 32])
                .session_id(vec![0u8; 32]);
            let (mut hello, suites) = builder.build_with_suites();
            let start = SESSION_ID_OFFSET;
            hello[start..start + 32].copy_from_slice(&[0xabu8; 32]);
            black_box((hello.len(), suites.len()))
        })
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_auth_key_derivation,
    bench_session_id_crypto,
    bench_server_validation,
    bench_handshake_latency,
    bench_record_read_path,
    bench_record_write_path,
    bench_server_cert_block,
    bench_client_start_handshake,
    bench_client_hello_build,
);

criterion_main!(benches);
