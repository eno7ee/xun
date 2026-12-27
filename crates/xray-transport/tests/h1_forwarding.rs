use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf, duplex};
use xray_transport::xhttp::h1::{H1BodyReader, H1RequestBody, H1RequestBodyFraming};

#[tokio::test]
async fn content_length_does_not_consume_the_next_message() {
    let mut wire = &b"bcdefNEXT"[..];
    let mut body = H1RequestBody::new(
        &mut wire,
        H1RequestBodyFraming::ContentLength(6),
        Bytes::from_static(b"a"),
    );
    let mut output = Vec::with_capacity(32 * 1024);
    body.read_to_end(&mut output).await.unwrap();
    assert_eq!(output, b"abcdef");
    assert_eq!(wire, b"NEXT");
}

#[tokio::test]
async fn content_length_tail_resumes_after_pending_without_overwriting_filled_bytes() {
    let (mut tx, mut rx) = duplex(32);
    let mut body = H1RequestBody::new(
        &mut rx,
        H1RequestBodyFraming::ContentLength(3),
        Bytes::new(),
    );
    let mut storage = [0; 32];
    let mut buf = ReadBuf::new(&mut storage);
    buf.put_slice(b"prefix:");
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        Pin::new(&mut body)
            .poll_read(&mut cx, &mut buf)
            .is_pending()
    );
    tx.write_all(b"abcNEXT").await.unwrap();
    assert!(matches!(
        Pin::new(&mut body).poll_read(&mut cx, &mut buf),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(buf.filled(), b"prefix:abc");
    let mut next = [0; 4];
    tx.shutdown().await.unwrap();
    rx.read_exact(&mut next).await.unwrap();
    assert_eq!(&next, b"NEXT");
}

#[tokio::test]
async fn truncated_payload_fails_even_when_a_response_accepts_eof_between_chunks() {
    for head in [
        "Content-Length: 9\r\n\r\n",
        "Transfer-Encoding: chunked\r\n\r\n9\r\n",
    ] {
        let wire = format!("HTTP/1.1 200 OK\r\n{head}short");
        let (mut body, _) = H1BodyReader::connect(wire.as_bytes(), 4096).await.unwrap();
        let mut output = Vec::new();
        let error = body.read_to_end(&mut output).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(output, b"short");
    }
}

#[tokio::test]
async fn chunked_stream_preserves_fragmented_payload_and_trailers_under_backpressure() {
    let (mut tx, rx) = duplex(4093);
    let data: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
    let mut body = H1RequestBody::new(
        rx,
        H1RequestBodyFraming::Chunked,
        Bytes::from_static(b"30d40\r"),
    );
    let send = async {
        tx.write_all(b"\n").await.unwrap();
        tx.write_all(&data).await.unwrap();
        tx.write_all(b"\r\n3;ext=1\r\nend\r\n0\r\nx: y\r\n\r\n")
            .await
            .unwrap();
        tx.shutdown().await.unwrap();
    };
    let mut output = Vec::new();
    let (_, received) = tokio::join!(send, body.read_to_end(&mut output));
    assert_eq!(received.unwrap(), data.len() + 3);
    assert_eq!(&output[..data.len()], data);
    assert_eq!(&output[data.len()..], b"end");
}

#[tokio::test]
async fn chunk_line_limit_includes_crlf_and_is_independent_of_fragmentation() {
    const LIMIT: usize = 16 * 1024;
    for (prefix, start, suffix, expected) in [
        ("", "1;", "x\r\n0\r\n\r\n", "x"),
        ("0\r\n", "x:", "\r\n", ""),
    ] {
        for size in [LIMIT - 1, LIMIT, LIMIT + 1, LIMIT + 2] {
            let padding = "a".repeat(size - start.len() - 2);
            let wire = format!("{prefix}{start}{padding}\r\n{suffix}");
            for split in [0, prefix.len() + LIMIT, prefix.len() + size - 1, wire.len()] {
                let mut body = H1RequestBody::new(
                    &wire.as_bytes()[split..],
                    H1RequestBodyFraming::Chunked,
                    Bytes::copy_from_slice(&wire.as_bytes()[..split]),
                );
                let mut output = Vec::new();
                let result = body.read_to_end(&mut output).await;
                if size <= LIMIT {
                    result.unwrap();
                    assert_eq!(output, expected.as_bytes());
                } else {
                    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
                }
            }
        }
    }
}

#[tokio::test]
async fn chunk_payload_requires_exactly_one_terminator_across_refills() {
    for separator in ["\r\n\r\n", "", "\r\n"] {
        let wire = format!("1\r\nx{separator}0\r\n\r\n");
        for split in 0..=wire.len() {
            let mut body = H1RequestBody::new(
                &wire.as_bytes()[split..],
                H1RequestBodyFraming::Chunked,
                Bytes::copy_from_slice(&wire.as_bytes()[..split]),
            );
            let mut output = Vec::new();
            let result = body.read_to_end(&mut output).await;
            if separator == "\r\n" {
                assert_eq!(result.unwrap(), 1);
            } else {
                assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
            }
            assert_eq!(output, b"x");
        }
    }
}
