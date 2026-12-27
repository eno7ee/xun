//! The established-stream record read path: the CPU cost every encrypted
//! TLS byte pays on a non-direct-copy connection — wire read, per-record
//! decrypt, and delivery into the caller's buffer. Same shape as the
//! REALITY Record Read bench (8×16 KiB records over a slice stream, a
//! fixed 32 KiB caller buffer per poll) so the two transports stay
//! comparable.

use bytes::{BufMut, Bytes, BytesMut};
use criterion::{Criterion, Throughput, black_box, criterion_group, criterion_main};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, ReadBuf};

use xray_crypto::aead::AeadAlgorithm;
use xray_tls::crypto_record::RecordEncryptor;
use xray_tls::record::ContentType;
use xray_tls::tls_client::TlsStream;
use xray_tls::tls13_key_schedule::Tls13KeySchedule;

/// Feeds a fixed byte slice as an async stream, at most 32 KiB per poll.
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

/// The same wire shape with a caller buffer below one record's ciphertext:
/// every record takes the queued slow path instead of the direct decrypt.
fn bench_slow_path_read(c: &mut Criterion) {
    let mut group = c.benchmark_group("TLS Record Read slow path");
    const RECORDS: usize = 8;
    const PAYLOAD: usize = 16 * 1024;
    const CALLER: usize = 4 * 1024;

    let schedule = Tls13KeySchedule::new();
    let keys = schedule.derive_traffic_keys(&[0x43u8; 32], 16);

    let mut encryptor = RecordEncryptor::new(&keys, AeadAlgorithm::Aes128Gcm).unwrap();
    let mut wire = BytesMut::new();
    let payload = vec![0x5Au8; PAYLOAD];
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
    group.bench_function("decrypt 8x16KiB into 4KiB caller", |b| {
        b.iter(|| {
            rt.block_on(async {
                let stream = SliceStream {
                    data: wire.clone(),
                    pos: 0,
                };
                let mut transport = TlsStream::new(
                    stream,
                    keys.clone(),
                    keys.clone(),
                    AeadAlgorithm::Aes128Gcm,
                    None,
                )
                .unwrap();
                let mut out = Vec::with_capacity(RECORDS * PAYLOAD);
                let mut buf = vec![0u8; CALLER];
                loop {
                    let n = tokio::io::AsyncReadExt::read(&mut transport, &mut buf)
                        .await
                        .unwrap();
                    if n == 0 {
                        break;
                    }
                    out.put_slice(&buf[..n]);
                }
                black_box(out.len());
            });
        });
    });

    group.finish();
}

fn bench_record_read_path(c: &mut Criterion) {
    let mut group = c.benchmark_group("TLS Record Read");
    const RECORDS: usize = 8;
    const PAYLOAD: usize = 16 * 1024;

    let schedule = Tls13KeySchedule::new();
    let keys = schedule.derive_traffic_keys(&[0x42u8; 32], 16);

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
    group.bench_function("decrypt 8x16KiB records", |b| {
        b.iter(|| {
            rt.block_on(async {
                let stream = SliceStream {
                    data: wire.clone(),
                    pos: 0,
                };
                let mut transport = TlsStream::new(
                    stream,
                    keys.clone(),
                    keys.clone(),
                    AeadAlgorithm::Aes128Gcm,
                    None,
                )
                .unwrap();
                // Relay-shaped read loop: a fixed 32 KiB buffer per poll.
                let mut out = Vec::with_capacity(RECORDS * PAYLOAD);
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    let n = tokio::io::AsyncReadExt::read(&mut transport, &mut buf)
                        .await
                        .unwrap();
                    if n == 0 {
                        break;
                    }
                    out.put_slice(&buf[..n]);
                }
                black_box(out.len());
            });
        });
    });

    group.finish();
}

criterion_group!(benches, bench_record_read_path, bench_slow_path_read);
criterion_main!(benches);
