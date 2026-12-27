//! Deterministic payload pattern and the byte-integrity drivers shared by
//! the Vision / post-quantum interop tests. The per-scenario volume lives at
//! the call site (`PATTERN_BYTES` differs per file).

#![allow(dead_code)]

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;

/// Byte `i` of the verification payload.
pub fn pattern_byte(i: usize) -> u8 {
    (i * 31 + 7) as u8
}

/// Push `total` patterned bytes through `tunnel` and verify the echo.
pub async fn drive_pattern(mut tunnel: TcpStream, total: usize) {
    let writer = tokio::spawn(async move {
        let mut sent = 0usize;
        let chunk: Vec<u8> = (0..64 * 1024).map(pattern_byte).collect();
        while sent < total {
            let len = (total - sent).min(chunk.len());
            tunnel
                .write_all(&chunk[..len])
                .await
                .expect("pattern write");
            sent += len;
        }
        tunnel.shutdown().await.expect("tunnel shutdown");
        tunnel
    });

    let mut tunnel = writer.await.expect("writer task");
    let mut received = 0usize;
    let mut buf = vec![0u8; 64 * 1024];
    while received < total {
        let n = tunnel.read(&mut buf).await.expect("echo read");
        if n == 0 {
            panic!("echo closed early after {received} bytes");
        }
        for (i, &b) in buf[..n].iter().enumerate() {
            assert_eq!(
                b,
                pattern_byte(received + i),
                "payload corrupted at {}",
                received + i
            );
        }
        received += n;
    }
}

/// Duplex flavor of the pattern driver; errors carry the write-side
/// diagnostics so a stalled relay is distinguishable from a corrupted one.
pub async fn drive_duplex_pattern(mut peer: DuplexStream, total: usize) -> Result<(), String> {
    let writer = tokio::spawn(async move {
        let mut sent = 0usize;
        let mut write_error: Option<String> = None;
        let chunk: Vec<u8> = (0..64 * 1024).map(pattern_byte).collect();
        while sent < total {
            let len = (total - sent).min(chunk.len());
            if let Err(e) = peer.write_all(&chunk[..len]).await {
                write_error = Some(format!("pattern write at {sent}: {e}"));
                break;
            }
            sent += len;
        }
        let _ = peer.shutdown().await;
        (peer, write_error)
    });

    let (mut peer, write_error) = writer.await.expect("writer task");
    let mut received = 0usize;
    let mut buf = vec![0u8; 64 * 1024];
    while received < total {
        let n = peer
            .read(&mut buf)
            .await
            .map_err(|e| format!("echo read: {e}"))?;
        if n == 0 {
            return Err(format!(
                "echo closed early after {received} bytes (write_error: {write_error:?})"
            ));
        }
        for (i, &b) in buf[..n].iter().enumerate() {
            if b != pattern_byte(received + i) {
                return Err(format!("payload corrupted at {}", received + i));
            }
        }
        received += n;
    }
    Ok(())
}
