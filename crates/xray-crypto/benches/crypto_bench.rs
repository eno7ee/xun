//! Cryptographic operations benchmark.
//!
//! Run with: cargo bench --bench crypto_bench

use criterion::{BenchmarkId, Criterion, Throughput, black_box, criterion_group, criterion_main};

use xray_crypto::aead::{AeadAlgorithm, AeadCipher, AeadKey, Nonce, TAG_SIZE};
use xray_crypto::ecdh::X25519StaticSecret;
use xray_crypto::hkdf::HkdfSha256;
use xray_crypto::hmac::{HmacSha256, HmacSha512};
use xray_crypto::mldsa::Mldsa65SigningKey;
use xray_crypto::mlkem::{mlkem768_decapsulate, mlkem768_encapsulate, mlkem768_keypair};

const DATA_1KB: usize = 1024;
const DATA_16KB: usize = 16 * 1024;

fn bench_x25519_key_exchange(c: &mut Criterion) {
    let mut group = c.benchmark_group("x25519");

    group.bench_function("generate_keypair", |b| {
        b.iter(|| {
            let secret = X25519StaticSecret::random();
            let _public = secret.public_key();
        });
    });

    let alice_secret = X25519StaticSecret::random();
    let bob_secret = X25519StaticSecret::random();
    let bob_public = bob_secret.public_key();

    group.bench_function("diffie_hellman", |b| {
        b.iter(|| {
            let _shared = alice_secret.diffie_hellman(black_box(&bob_public)).unwrap();
        });
    });

    group.finish();
}

fn bench_aes_gcm(c: &mut Criterion) {
    let mut group = c.benchmark_group("aes_gcm");

    let key_128 = AeadKey::new_128([0u8; 16]);
    let key_256 = AeadKey::new_256([0u8; 32]);
    let nonce = Nonce::from_bytes([0u8; 12]);
    let data_1kb = vec![0u8; DATA_1KB];
    let data_16kb = vec![0u8; DATA_16KB];

    group.throughput(Throughput::Bytes(DATA_1KB as u64));
    group.bench_function("aes128_encrypt_1kb", |b| {
        let cipher = AeadCipher::new(AeadAlgorithm::Aes128Gcm, &key_128).unwrap();
        b.iter(|| {
            let buf = black_box(&data_1kb);
            black_box(cipher.encrypt(black_box(&nonce), buf, &[])).unwrap();
        });
    });

    group.throughput(Throughput::Bytes(DATA_16KB as u64));
    group.bench_function("aes128_encrypt_16kb", |b| {
        let cipher = AeadCipher::new(AeadAlgorithm::Aes128Gcm, &key_128).unwrap();
        b.iter(|| {
            let buf = black_box(&data_16kb);
            black_box(cipher.encrypt(black_box(&nonce), buf, &[])).unwrap();
        });
    });

    group.throughput(Throughput::Bytes(DATA_1KB as u64));
    group.bench_function("aes256_encrypt_1kb", |b| {
        let cipher = AeadCipher::new(AeadAlgorithm::Aes256Gcm, &key_256).unwrap();
        b.iter(|| {
            let buf = black_box(&data_1kb);
            black_box(cipher.encrypt(black_box(&nonce), buf, &[])).unwrap();
        });
    });

    group.throughput(Throughput::Bytes(DATA_16KB as u64));
    group.bench_function("aes256_encrypt_16kb", |b| {
        let cipher = AeadCipher::new(AeadAlgorithm::Aes256Gcm, &key_256).unwrap();
        b.iter(|| {
            let buf = black_box(&data_16kb);
            black_box(cipher.encrypt(black_box(&nonce), buf, &[])).unwrap();
        });
    });

    group.finish();
}

fn bench_chacha20_poly1305(c: &mut Criterion) {
    let mut group = c.benchmark_group("chacha20_poly1305");

    let key = AeadKey::new_256([0u8; 32]);
    let nonce = Nonce::from_bytes([0u8; 12]);
    let data_1kb = vec![0u8; DATA_1KB];
    let data_16kb = vec![0u8; DATA_16KB];

    group.throughput(Throughput::Bytes(DATA_1KB as u64));
    group.bench_function("encrypt_1kb", |b| {
        let cipher = AeadCipher::new(AeadAlgorithm::ChaCha20Poly1305, &key).unwrap();
        b.iter(|| {
            let buf = black_box(&data_1kb);
            black_box(cipher.encrypt(black_box(&nonce), buf, &[])).unwrap();
        });
    });

    group.throughput(Throughput::Bytes(DATA_16KB as u64));
    group.bench_function("encrypt_16kb", |b| {
        let cipher = AeadCipher::new(AeadAlgorithm::ChaCha20Poly1305, &key).unwrap();
        b.iter(|| {
            let buf = black_box(&data_16kb);
            black_box(cipher.encrypt(black_box(&nonce), buf, &[])).unwrap();
        });
    });

    group.finish();
}

fn bench_hkdf(c: &mut Criterion) {
    let mut group = c.benchmark_group("hkdf");

    let ikm = [0u8; 32];
    let salt = [0u8; 32];
    let info = b"benchmark info";

    group.bench_function("derive_32_bytes", |b| {
        b.iter(|| {
            let hkdf = HkdfSha256::new(Some(black_box(&salt)), black_box(&ikm));
            let _output: [u8; 32] = hkdf.expand_fixed(black_box(info)).unwrap();
        });
    });

    group.bench_function("derive_64_bytes", |b| {
        b.iter(|| {
            let hkdf = HkdfSha256::new(Some(black_box(&salt)), black_box(&ikm));
            let _output: [u8; 64] = hkdf.expand_fixed(black_box(info)).unwrap();
        });
    });

    group.finish();
}

fn bench_hmac(c: &mut Criterion) {
    let mut group = c.benchmark_group("hmac");

    let key = [0u8; 32];
    let data_1kb = vec![0u8; DATA_1KB];

    group.throughput(Throughput::Bytes(DATA_1KB as u64));
    group.bench_function("sha256_1kb", |b| {
        b.iter(|| {
            let _ = HmacSha256::compute(black_box(&key), black_box(&data_1kb));
        });
    });

    group.throughput(Throughput::Bytes(DATA_1KB as u64));
    group.bench_function("sha512_1kb", |b| {
        b.iter(|| {
            let _ = HmacSha512::compute(black_box(&key), black_box(&data_1kb));
        });
    });

    group.finish();
}

/// Post-quantum handshake primitives, per REALITY connection with
/// `postQuantum`/`mldsa65Verify` configured: the client runs keypair +
/// decapsulate + certificate verify, the server runs encapsulate.
fn bench_post_quantum(c: &mut Criterion) {
    let mut group = c.benchmark_group("mlkem768");

    group.bench_function("keypair", |b| {
        b.iter(|| {
            let _ = mlkem768_keypair();
        });
    });

    let keypair = mlkem768_keypair();
    group.bench_function("encapsulate", |b| {
        b.iter(|| {
            let _ = mlkem768_encapsulate(black_box(&keypair.encaps_key)).unwrap();
        });
    });

    let (_secret, ciphertext) = mlkem768_encapsulate(&keypair.encaps_key).unwrap();
    group.bench_function("decapsulate", |b| {
        b.iter(|| {
            let _ = mlkem768_decapsulate(black_box(&ciphertext), black_box(&keypair.decaps_key))
                .unwrap();
        });
    });

    group.finish();

    let mut group = c.benchmark_group("mldsa65");
    let mut seed = [0u8; 32];
    seed.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
    let signing_key = Mldsa65SigningKey::from_seed(&seed);
    let public_key = signing_key.public_key();
    let message = [0xA5u8; 64];
    let signature = signing_key.sign(&message).unwrap();

    group.bench_function("verify", |b| {
        b.iter(|| {
            public_key
                .verify(black_box(&message), black_box(&signature))
                .unwrap();
        });
    });

    group.finish();
}

/// Detached in-place AEAD (the record-layer hot path shape: ciphertext
/// lives in the caller's buffer, tag separate, 5-byte TLS record header as
/// AAD). The allocating `encrypt` benches above include one extra payload
/// copy the record layer never pays, so the two must not be compared.
fn bench_aead_detached(c: &mut Criterion) {
    let key_128 = AeadKey::new_128([0u8; 16]);
    let key_256 = AeadKey::new_256([0u8; 32]);
    let nonce = Nonce::from_bytes([0u8; 12]);
    let aad = [0u8; 5]; // TLS record header shape

    let cases: [(&str, AeadAlgorithm, &AeadKey); 3] = [
        ("aes128", AeadAlgorithm::Aes128Gcm, &key_128),
        ("aes256", AeadAlgorithm::Aes256Gcm, &key_256),
        ("chacha20", AeadAlgorithm::ChaCha20Poly1305, &key_256),
    ];

    for (name, alg, key) in cases {
        let cipher = AeadCipher::new(alg, key).unwrap();
        let mut group = c.benchmark_group("aead_detached");

        for size in [DATA_1KB, DATA_16KB] {
            let plaintext = vec![0xA5u8; size];
            group.throughput(Throughput::Bytes(size as u64));

            group.bench_function(
                BenchmarkId::new(format!("{name}_encrypt_detached"), size),
                |b| {
                    let mut buf = plaintext.clone();
                    let mut tag = [0u8; TAG_SIZE];
                    b.iter(|| {
                        cipher
                            .encrypt_detached(
                                black_box(&nonce),
                                black_box(&mut buf),
                                &aad,
                                &mut tag,
                            )
                            .unwrap();
                    });
                },
            );

            // Produce a genuine tag once so decrypt exercises the verify path.
            let mut ciphertext = plaintext.clone();
            let tag = {
                let mut tag = [0u8; TAG_SIZE];
                cipher
                    .encrypt_detached(&nonce, &mut ciphertext, &aad, &mut tag)
                    .unwrap();
                tag
            };

            group.bench_function(
                BenchmarkId::new(format!("{name}_decrypt_detached"), size),
                |b| {
                    b.iter(|| {
                        // Decrypt converts the buffer in place, so each iteration
                        // starts from a fresh clone; the clone cost is setup
                        // noise shared by every candidate.
                        let mut buf = ciphertext.clone();
                        cipher
                            .decrypt_detached(
                                black_box(&nonce),
                                black_box(&mut buf),
                                &aad,
                                black_box(&tag),
                            )
                            .unwrap();
                    });
                },
            );
        }

        group.finish();
    }
}

criterion_group!(
    benches,
    bench_x25519_key_exchange,
    bench_aes_gcm,
    bench_chacha20_poly1305,
    bench_aead_detached,
    bench_hkdf,
    bench_hmac,
    bench_post_quantum,
);

criterion_main!(benches);
