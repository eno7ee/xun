use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use xray_transport::{RelayConfig, relay_with_config};

#[tokio::test(start_paused = true)]
async fn partial_writes_refresh_idle_before_the_chunk_is_counted() {
    let source = tokio::io::join(&b"abcd"[..], tokio::io::sink());
    let (dest, mut peer) = duplex(1);
    let config = RelayConfig::default().with_idle_timeout(Duration::from_millis(100));
    let relay = tokio::spawn(relay_with_config(source, dest, config));
    for expected in b"abcd" {
        tokio::time::sleep(Duration::from_millis(70)).await;
        assert_eq!(peer.read_u8().await.unwrap(), *expected);
    }
    peer.shutdown().await.unwrap();
    let result = relay.await.unwrap().unwrap();
    assert!(result.completed, "{:?}", result.error);
    assert_eq!((result.bytes_up, result.bytes_down), (4, 0));
}

#[tokio::test]
async fn both_directions_drain_short_writes_and_count_each_chunk_once() {
    for idle_timeout in [None, Some(Duration::from_secs(2))] {
        let (left, source) = duplex(17);
        let (dest, right) = duplex(23);
        let up: Vec<_> = (0..8193).map(|i| (i % 251) as u8).collect();
        let down: Vec<_> = (0..4097).map(|i| (i % 193) as u8).collect();
        let exchange = async |stream: tokio::io::DuplexStream, payload: &[u8]| {
            let (mut read, mut write) = tokio::io::split(stream);
            let mut received = Vec::new();
            let send = async {
                write.write_all(payload).await?;
                write.shutdown().await
            };
            tokio::try_join!(send, read.read_to_end(&mut received)).unwrap();
            received
        };
        let config = RelayConfig {
            buffer_size: 257,
            idle_timeout,
        };
        let (result, received_down, received_up) =
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(
                    relay_with_config(source, dest, config),
                    exchange(left, &up),
                    exchange(right, &down)
                )
            })
            .await
            .expect("relay stalled");
        let result = result.unwrap();
        assert!(result.completed, "{:?}", result.error);
        assert_eq!((result.bytes_up, result.bytes_down), (8193, 4097));
        assert_eq!(received_up, up);
        assert_eq!(received_down, down);
    }
}
