use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use xray_transport::{WebSocketConfig, WebSocketStream};

#[tokio::test]
async fn concurrent_reads_progress_when_both_writers_are_backpressured() {
    let config = WebSocketConfig::default();
    let (client_io, server_io) = duplex(31);
    let exchange = async {
        let ((client, _), (server, _, _)) = tokio::try_join!(
            WebSocketStream::connect(client_io, &config, "localhost", None),
            WebSocketStream::accept(server_io, &config, None),
        )
        .unwrap();
        let (mut cr, mut cw) = tokio::io::split(client);
        let (mut sr, mut sw) = tokio::io::split(server);
        let mut up = [0; 256];
        let mut down = [0; 256];
        tokio::try_join!(
            async {
                cw.write_all(&[1; 256]).await?;
                cw.flush().await
            },
            async {
                sw.write_all(&[2; 256]).await?;
                sw.flush().await
            },
            cr.read_exact(&mut down),
            sr.read_exact(&mut up),
        )
        .unwrap();
        assert_eq!(up, [1; 256]);
        assert_eq!(down, [2; 256]);
    };
    tokio::time::timeout(Duration::from_secs(3), exchange)
        .await
        .expect("read progress depended on draining the local write half");
}

#[tokio::test]
async fn request_reply_survives_short_masked_and_unmasked_writes() {
    let config = WebSocketConfig::default();
    let (client_io, server_io) = duplex(31);
    let request: Vec<_> = (0..=255u8).collect();
    let response: Vec<_> = request.iter().rev().copied().collect();
    let exchange = async {
        let client = async {
            let (mut stream, _) =
                WebSocketStream::connect(client_io, &config, "localhost", None).await?;
            stream.write_all(&request).await?;
            let mut reply = vec![0; response.len()];
            stream.read_exact(&mut reply).await?;
            assert_eq!(reply, response);
            stream.write_all(b"!").await?;
            stream.flush().await?;
            Ok::<_, xray_transport::TransportError>(())
        };
        let server = async {
            let (mut stream, _, _) = WebSocketStream::accept(server_io, &config, None).await?;
            let mut received = vec![0; request.len()];
            stream.read_exact(&mut received).await?;
            assert_eq!(received, request);
            stream.write_all(&response).await?;
            assert_eq!(stream.read_u8().await?, b'!');
            Ok(())
        };
        tokio::try_join!(client, server).unwrap();
    };
    tokio::time::timeout(Duration::from_secs(3), exchange)
        .await
        .expect("request/reply stalled without an explicit flush");
}
