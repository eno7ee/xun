//! Transport layer performance benchmarks.
//!
//! These benchmarks measure the performance of data relay operations
//! including bidirectional copy throughput and connection handling.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use criterion::{BenchmarkId, Criterion, Throughput, black_box, criterion_group, criterion_main};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::runtime::Runtime;

use xray_transport::http_head::{find_head_end, find_head_end_from};
use xray_transport::xhttp::h1::{H1BodyReader, H1RequestBody, H1RequestBodyFraming};
use xray_transport::{CONN_IDLE, RelayConfig, relay_with_config};

/// Create a pair of connected duplex streams for testing.
fn create_duplex_pair(buffer_size: usize) -> (DuplexStream, DuplexStream) {
    tokio::io::duplex(buffer_size)
}

/// Send and receive `size` bytes over a duplex pair, verifying total length.
async fn pump_through_duplex(size: usize) -> u64 {
    let (mut client, mut server) = create_duplex_pair(size);
    let data = vec![0x12u8; size];

    let write_task = tokio::spawn(async move {
        client.write_all(&data).await.unwrap();
        client.shutdown().await.unwrap();
    });

    let read_task = tokio::spawn(async move {
        let mut buf = Vec::with_capacity(size);
        server.read_to_end(&mut buf).await.unwrap();
        buf
    });

    write_task.await.unwrap();
    let received = read_task.await.unwrap();
    assert_eq!(received.len(), size);
    received.len() as u64
}

/// Push `size` bytes producer → relay → consumer through the real
/// `relay_with_config` path (per-chunk buffering, byte counters, optional
/// shared idle timer) and verify the relay accounted every byte.
async fn pump_through_relay(size: usize, config: RelayConfig) -> u64 {
    // Pipe capacity is transport buffering only; 64 KiB keeps every size
    // flowing without the pipe becoming the bottleneck.
    let (mut producer, source) = tokio::io::duplex(64 * 1024);
    let (dest, mut consumer) = tokio::io::duplex(64 * 1024);

    let data = vec![0xABu8; size];

    let relay_task = tokio::spawn(relay_with_config(source, dest, config));
    let producer_task = tokio::spawn(async move {
        producer.write_all(&data).await.unwrap();
        producer.shutdown().await.unwrap();
    });
    let consumer_task = tokio::spawn(async move {
        // Relay-shaped drain: a fixed 16 KiB read chunk per poll.
        let mut buf = vec![0u8; 16 * 1024];
        let mut got = 0u64;
        loop {
            let n = consumer.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got += n as u64;
        }
        // Half-close the consumer so the relay's download direction sees EOF
        // and the relay task can complete.
        consumer.shutdown().await.unwrap();
        got
    });

    producer_task.await.unwrap();
    let received = consumer_task.await.unwrap();
    let result = relay_task.await.unwrap().unwrap();
    assert!(result.completed, "relay error: {:?}", result.error);
    assert_eq!(received, size as u64, "relay lost bytes");
    assert_eq!(result.bytes_up, received, "relay lost bytes");
    assert_eq!(result.bytes_down, 0);
    received
}

/// Benchmark unidirectional relay throughput through the real relay path.
/// The raw duplex baseline lives in "Duplex Raw Throughput"; the delta is
/// what the relay itself (buffering, counters, timer bookkeeping) costs.
fn bench_relay_throughput(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let mut group = c.benchmark_group("Relay Throughput");

    for size in [1024, 4096, 16384, 65536, 262144, 1048576].iter() {
        group.throughput(Throughput::Bytes(*size as u64));

        group.bench_with_input(BenchmarkId::new("relay", size), size, |b, &size| {
            b.to_async(&rt).iter(|| async move {
                let config = RelayConfig::default();
                black_box(pump_through_relay(size, config).await)
            })
        });
    }

    group.finish();
}

/// Benchmark the production relay shape (idle deadline armed, as on the
/// proxy's inbound relays) across buffer sizes.
fn bench_relay_buffer_sizes(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let mut group = c.benchmark_group("Relay Buffer Sizes");

    let data_size = 1024 * 1024;
    group.throughput(Throughput::Bytes(data_size as u64));

    for buffer_size in [4096, 8192, 16384, 32768, 65536].iter() {
        group.bench_with_input(
            BenchmarkId::new("relay_idle", buffer_size),
            buffer_size,
            |b, &buffer_size| {
                b.to_async(&rt).iter(|| async move {
                    let config = RelayConfig {
                        buffer_size,
                        ..RelayConfig::default()
                    }
                    .with_idle_timeout(CONN_IDLE);
                    black_box(pump_through_relay(data_size, config).await)
                })
            },
        );
    }

    group.finish();
}

/// Benchmark memory copy operations (baseline).
fn bench_memory_copy(c: &mut Criterion) {
    let mut group = c.benchmark_group("Memory Copy Baseline");

    for size in [1024, 4096, 16384, 65536, 262144, 1048576].iter() {
        group.throughput(Throughput::Bytes(*size as u64));

        let src = vec![0xEFu8; *size];
        let mut dst = vec![0u8; *size];

        group.bench_with_input(BenchmarkId::new("copy", size), size, |b, _| {
            b.iter(|| {
                dst.copy_from_slice(&src);
            })
        });
    }

    group.finish();
}

/// Benchmark tokio duplex stream raw throughput.
fn bench_duplex_raw(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let mut group = c.benchmark_group("Duplex Raw Throughput");

    for size in [16384, 65536, 262144, 1048576].iter() {
        group.throughput(Throughput::Bytes(*size as u64));

        group.bench_with_input(BenchmarkId::new("write_read", size), size, |b, &size| {
            b.to_async(&rt)
                .iter(|| async move { black_box(pump_through_duplex(size).await) })
        });
    }

    group.finish();
}

fn bench_concurrent_group<F, Fut>(c: &mut Criterion, group_name: &str, id: &str, work: F)
where
    F: Fn(usize) -> Fut + Copy + 'static,
    Fut: Future<Output = u64> + Send + 'static,
{
    let rt = Runtime::new().unwrap();
    let mut group = c.benchmark_group(group_name);
    let data_size = 16384;

    for concurrency in [1, 2, 4, 8, 16].iter() {
        group.throughput(Throughput::Bytes((data_size * concurrency) as u64));

        group.bench_with_input(
            BenchmarkId::new(id, concurrency),
            concurrency,
            |b, &concurrency| {
                b.to_async(&rt).iter(|| async move {
                    let mut handles = Vec::with_capacity(concurrency);

                    for _ in 0..concurrency {
                        handles.push(tokio::spawn(work(data_size)));
                    }

                    for handle in handles {
                        black_box(handle.await.unwrap());
                    }
                })
            },
        );
    }

    group.finish();
}

/// Benchmark concurrent raw duplex streams (baseline for concurrent relays).
fn bench_concurrent_duplex_baseline(c: &mut Criterion) {
    bench_concurrent_group(
        c,
        "Concurrent Duplex Baseline",
        "duplex",
        pump_through_duplex,
    );
}

/// Benchmark concurrent real relay operations through `pump_through_relay`.
fn bench_concurrent_relay(c: &mut Criterion) {
    bench_concurrent_group(c, "Concurrent Relay Throughput", "relay", |size| {
        pump_through_relay(size, RelayConfig::default())
    });
}

/// Head framing under byte-at-a-time delivery: rescanning the accumulated
/// prefix is quadratic, while resuming three bytes before the previous end
/// is linear.
fn bench_http_head_scan(c: &mut Criterion) {
    let mut group = c.benchmark_group("HTTP Head Scan");

    for size in [1024usize, 4096, 16384] {
        let mut head = String::with_capacity(size + 32);
        head.push_str("GET / HTTP/1.1\r\nX-Test: ");
        while head.len() + 6 < size {
            head.push('a');
        }
        head.push_str("\r\n\r\n");
        let bytes = head.into_bytes();
        group.throughput(Throughput::Bytes(bytes.len() as u64));

        group.bench_with_input(BenchmarkId::new("complete", size), &bytes, |b, bytes| {
            b.iter(|| find_head_end(black_box(bytes)))
        });

        group.bench_with_input(
            BenchmarkId::new("full-rescan-per-byte", size),
            &bytes,
            |b, bytes| {
                b.iter(|| {
                    let mut scanned = 0usize;
                    for end in 1..=bytes.len() {
                        let found = find_head_end(black_box(&bytes[..end]));
                        scanned = end;
                        if found.is_some() {
                            break;
                        }
                    }
                    black_box(scanned)
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("resumable-per-byte", size),
            &bytes,
            |b, bytes| {
                b.iter(|| {
                    let mut scanned = 0usize;
                    for end in 1..=bytes.len() {
                        let found =
                            find_head_end_from(black_box(&bytes[..end]), scanned.saturating_sub(3));
                        scanned = end;
                        if found.is_some() {
                            break;
                        }
                    }
                    black_box(scanned)
                })
            },
        );
    }

    group.finish();
}

/// One byte per poll: exposes framing scans that restart at byte zero on
/// every refill.
struct OneByteRead {
    data: Vec<u8>,
    pos: usize,
}

impl AsyncRead for OneByteRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos == self.data.len() {
            return Poll::Ready(Ok(()));
        }
        let byte = self.data[self.pos];
        self.pos += 1;
        buf.put_slice(&[byte]);
        Poll::Ready(Ok(()))
    }
}

/// A legal chunked response whose chunk-size line carries a long extension.
/// The line arrives one byte per poll; a decoder that rescans the pending
/// line from byte zero on every refill is quadratic in the line length.
fn bench_chunked_line_scan(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let mut group = c.benchmark_group("Chunked Line Scan");

    for size in [1024usize, 4096, 16000] {
        let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        wire.extend_from_slice(b"1;");
        wire.extend(std::iter::repeat_n(b'a', size));
        wire.extend_from_slice(b"\r\nx\r\n0\r\n\r\n");
        group.throughput(Throughput::Bytes(wire.len() as u64));

        group.bench_with_input(
            BenchmarkId::new("byte-at-a-time", size),
            &wire,
            |b, wire| {
                b.to_async(&rt).iter(|| {
                    let wire = wire.clone();
                    async move {
                        let reader = OneByteRead { data: wire, pos: 0 };
                        let (mut body, _) = H1BodyReader::connect(reader, 16 * 1024).await.unwrap();
                        let mut out = Vec::new();
                        body.read_to_end(&mut out).await.unwrap();
                        black_box(out)
                    }
                })
            },
        );
    }

    group.finish();
}

fn bench_forwarding(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let mut group = c.benchmark_group("Forwarding");
    let input = vec![0xabu8; 1024 * 1024];
    let mut output = Vec::with_capacity(input.len());
    group.throughput(Throughput::Bytes(input.len() as u64));
    for buffer_size in [512, 32 * 1024] {
        group.bench_function(BenchmarkId::new("relay_idle", buffer_size), |b| {
            b.iter(|| {
                output.clear();
                let source = tokio::io::join(input.as_slice(), tokio::io::sink());
                let dest = tokio::io::join(tokio::io::empty(), &mut output);
                let config = RelayConfig {
                    buffer_size,
                    idle_timeout: Some(CONN_IDLE),
                };
                let result = rt
                    .block_on(relay_with_config(source, dest, config))
                    .unwrap();
                assert!(result.completed);
                assert_eq!(result.bytes_up, input.len() as u64);
                assert_eq!(black_box(&output).len(), input.len());
            });
            assert_eq!(output, input);
        });
    }

    let mut buffer = vec![0; 32 * 1024];
    for chunk_size in [8192, input.len()] {
        let mut wire = Vec::new();
        for chunk in input.chunks(chunk_size) {
            wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            wire.extend_from_slice(chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        group.bench_function(BenchmarkId::new("chunked", chunk_size), |b| {
            b.iter(|| {
                let mut body = H1RequestBody::new(
                    wire.as_slice(),
                    H1RequestBodyFraming::Chunked,
                    bytes::Bytes::new(),
                );
                rt.block_on(async {
                    let mut count = 0;
                    loop {
                        let n = body.read(&mut buffer).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        black_box(&buffer[..n]);
                        count += n;
                    }
                    assert_eq!(count, input.len());
                });
            });
        });
    }

    let tail = &input[..16 * 1024];
    group.throughput(Throughput::Bytes(tail.len() as u64));
    group.bench_function("content_length_tail", |b| {
        b.iter(|| {
            let mut body = H1RequestBody::new(
                tail,
                H1RequestBodyFraming::ContentLength(tail.len() as u64),
                bytes::Bytes::new(),
            );
            let n = rt.block_on(body.read(&mut buffer)).unwrap();
            assert_eq!(n, tail.len());
            black_box(&buffer[..n]);
        });
        assert_eq!(&buffer[..tail.len()], tail);
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_forwarding,
    bench_relay_throughput,
    bench_relay_buffer_sizes,
    bench_memory_copy,
    bench_duplex_raw,
    bench_concurrent_duplex_baseline,
    bench_concurrent_relay,
    bench_http_head_scan,
    bench_chunked_line_scan,
);

criterion_main!(benches);
