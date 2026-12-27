//! VLESS request admission.
//!
//! One server-side implementation of "read, frame, parse and authenticate a
//! VLESS request", shared by every inbound (plain VLESS and VLESS over
//! REALITY). Inbounds decide what to do with the returned destination; they
//! do not re-implement header framing or account lookup.

use std::collections::HashMap;
use std::fmt;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};
use tracing::{debug, trace, warn};

use crate::error::{VlessError, VlessResult};
use crate::protocol::{Address, Command, Destination, Uuid, VlessRequest};

/// Upper bound on the request header (fixed prefix, addons, address).
///
/// The wire format bounds every length field at 255 bytes, so a valid header
/// is well under this; the cap only stops a peer from making the parser
/// buffer unbounded stream data across many partial reads.
pub(crate) const MAX_HEADER_BYTES: usize = 16 * 1024;

/// One server-side VLESS account.
#[derive(Clone, Debug)]
pub struct Client {
    /// User UUID.
    pub uuid: Uuid,
    /// User email/identifier (optional).
    pub email: Option<String>,
    /// User level for access control.
    pub level: u32,
    /// Flow configured for the account (`None` when the client has no flow
    /// entry). Request-time flow validation compares against this value.
    pub flow: Option<String>,
}

impl Client {
    /// Create a new VLESS client.
    pub fn new(uuid: Uuid) -> Self {
        Self {
            uuid,
            email: None,
            level: 0,
            flow: None,
        }
    }

    /// Create from UUID string.
    pub fn from_uuid_str(uuid_str: &str) -> VlessResult<Self> {
        let uuid = Uuid::parse(uuid_str)?;
        Ok(Self::new(uuid))
    }

    /// Set user email.
    pub fn with_email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }

    /// Set the account's configured flow.
    pub fn with_flow(mut self, flow: impl Into<String>) -> Self {
        self.flow = Some(flow.into());
        self
    }
}

/// Server-side account table, compiled once per inbound.
///
/// Keyed by UUID for O(1) authentication; built from the configuration by
/// the proxy layer, so protocol code never walks JSON settings.
#[derive(Clone, Debug, Default)]
pub struct ClientTable {
    users: HashMap<Uuid, Client>,
}

impl ClientTable {
    /// Create an empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a table from an iterator of clients (later duplicates win).
    pub fn from_clients(clients: impl IntoIterator<Item = Client>) -> Self {
        let mut table = Self::new();
        for client in clients {
            table.insert(client);
        }
        table
    }

    /// Insert or replace a client.
    pub fn insert(&mut self, client: Client) {
        self.users.insert(client.uuid, client);
    }

    /// Look up a client by UUID.
    ///
    /// HashMap probing is not constant-time. This is deliberate: the map key is
    /// the configured client set, not a secret compared against attacker-chosen
    /// input, so the constant-time rule for secret comparison does not apply.
    pub fn get(&self, uuid: &Uuid) -> Option<&Client> {
        self.users.get(uuid)
    }

    /// Whether the UUID is allowed.
    pub fn contains(&self, uuid: &Uuid) -> bool {
        self.users.contains_key(uuid)
    }

    /// Number of configured clients.
    pub fn len(&self) -> usize {
        self.users.len()
    }

    /// Whether no client is configured.
    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }

    /// Classify one post-handshake first block before any further parsing.
    ///
    /// A `Fallback` verdict means the connection must be routed through the
    /// fallback table when one is configured; `Admit` means the normal request
    /// decoder takes over (its failures disconnect).
    ///
    /// The block is inspected non-destructively; on `Fallback` the caller
    /// replays it to the fallback target byte-for-byte, since the first block
    /// is never consumed on a fallback path.
    pub fn classify_first_block(&self, first: &[u8]) -> FirstBlockVerdict {
        // An empty block means the client went silent or hung up before the
        // prefetch: that is a disconnect, not a fallback candidate. Routing the
        // decode path gives the same disconnect (EOF / timeout).
        if first.is_empty() {
            return FirstBlockVerdict::Admit;
        }
        // Fewer than 18 bytes cannot carry version + UUID, so the block falls
        // back even when the UUID bytes would later validate.
        if first.len() < 18 {
            return FirstBlockVerdict::Fallback;
        }
        // A non-zero version byte falls back too.
        if first[0] != 0 {
            return FirstBlockVerdict::Fallback;
        }
        // Version 0: the UUID lives at the fixed offset 1..17 inside the first
        // block; an unknown account falls back, a known one proceeds to full
        // header parsing.
        let uuid = Uuid(first[1..17].try_into().expect("16-byte slice"));
        if self.users.contains_key(&uuid) {
            FirstBlockVerdict::Admit
        } else {
            FirstBlockVerdict::Fallback
        }
    }
}

/// Verdict of [`ClientTable::classify_first_block`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstBlockVerdict {
    /// Route the connection through the fallback table (when configured).
    Fallback,
    /// Proceed to normal request admission (`accept_request`).
    Admit,
}

/// Parsed VLESS request with destination info.
#[derive(Clone, Debug)]
pub struct VlessDestination {
    /// Target address.
    pub address: Address,
    /// Target port.
    pub port: u16,
    /// Command type.
    pub command: Command,
    /// User that made the request.
    pub user: Option<Client>,
    /// Flow requested in the header addons (`None` when absent or not
    /// parseable); routing input for XTLS flows.
    pub flow: Option<String>,
}

impl fmt::Display for VlessDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.address, self.port)
    }
}

impl VlessDestination {
    /// The routing target for this request.
    pub fn target(&self) -> Destination {
        Destination::new(self.address.clone(), self.port)
    }

    /// Check if this is a TCP connection.
    pub fn is_tcp(&self) -> bool {
        matches!(self.command, Command::Tcp)
    }

    /// Check if this is a UDP connection.
    pub fn is_udp(&self) -> bool {
        matches!(self.command, Command::Udp)
    }
}

/// An accepted VLESS request.
#[derive(Clone, Debug)]
pub struct AcceptedRequest {
    /// Parsed, authenticated destination.
    pub destination: VlessDestination,
    /// Bytes read past the request header; the caller must forward them.
    pub payload: BytesMut,
}

/// Read, frame, parse and authenticate one VLESS request.
///
/// `prefix` holds bytes already read from the same stream (REALITY fallback
/// demux); they are treated exactly as if they had arrived from `stream`.
/// Reading stops as soon as the header is complete, so payload bytes that
/// followed it are returned in [`AcceptedRequest::payload`] instead of being
/// consumed.
///
/// The response header is intentionally not written here: callers keep their
/// existing routing-failure semantics.
pub async fn accept_request<S>(
    stream: &mut S,
    prefix: Bytes,
    clients: &ClientTable,
) -> VlessResult<AcceptedRequest>
where
    S: AsyncRead + Unpin,
{
    // Accumulate bytes until the header parses cleanly. Parsing runs on a
    // non-destructive view of the buffer so a partially received header can
    // be retried after more bytes arrive.
    let mut buf = BytesMut::with_capacity(prefix.len().max(512));
    buf.extend_from_slice(&prefix);

    let (request, header_len) = loop {
        if !buf.is_empty() {
            let mut view: &[u8] = &buf;
            match VlessRequest::parse(&mut view) {
                Ok(request) => break (request, buf.len() - view.remaining()),
                // Keep reading while the parser is merely short of bytes.
                Err(VlessError::BufferTooShort { needed, available }) if available < needed => {}
                Err(e) => return Err(e),
            }
        }

        if buf.len() >= MAX_HEADER_BYTES {
            return Err(VlessError::Protocol(format!(
                "VLESS request header exceeds {MAX_HEADER_BYTES} bytes"
            )));
        }

        let read = stream
            .read_buf(&mut buf)
            .await
            .map_err(|e| VlessError::Protocol(format!("failed to read request: {e}")))?;
        if read == 0 {
            return Err(VlessError::Protocol("connection closed".into()));
        }
        trace!(
            "Read {} bytes for VLESS request ({} buffered)",
            read,
            buf.len()
        );
    };

    debug!(
        "VLESS request: command={:?}, port={}, uuid_prefix={}",
        request.command,
        request.port,
        request.uuid.redacted_prefix()
    );

    let client = clients.get(&request.uuid).ok_or_else(|| {
        warn!("invalid UUID (prefix={})", request.uuid.redacted_prefix());
        VlessError::AuthenticationFailed
    })?;

    // Payload bytes that arrived together with (or right after) the header.
    // The caller is responsible for forwarding them.
    let payload = buf.split_off(header_len);
    let flow = request.flow();

    Ok(AcceptedRequest {
        destination: VlessDestination {
            address: request.address,
            port: request.port,
            command: request.command,
            user: Some(client.clone()),
            flow,
        },
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use tokio::io::AsyncWriteExt;

    const TEST_UUID: &str = "12345678-1234-1234-1234-123456789abc";

    fn test_request() -> VlessRequest {
        VlessRequest {
            version: 0,
            uuid: Uuid::parse(TEST_UUID).unwrap(),
            addon: Bytes::new(),
            command: Command::Tcp,
            port: 443,
            address: Address::Domain("example.com".into()),
        }
    }

    fn test_clients() -> ClientTable {
        ClientTable::from_clients([Client::from_uuid_str(TEST_UUID)
            .unwrap()
            .with_email("alice@example.com")])
    }

    #[test]
    fn test_vless_user_new() {
        let uuid = Uuid::parse(TEST_UUID).unwrap();
        let user = Client::new(uuid);
        assert!(user.email.is_none());
        assert_eq!(user.level, 0);
        assert!(user.flow.is_none());
    }

    #[test]
    fn test_vless_user_builder() {
        let user = Client::from_uuid_str(TEST_UUID)
            .unwrap()
            .with_email("test@example.com")
            .with_flow("xtls-rprx-vision");

        assert_eq!(user.email, Some("test@example.com".to_string()));
        assert_eq!(user.flow.as_deref(), Some("xtls-rprx-vision"));
    }

    #[test]
    fn test_client_table_duplicate_uuid_replaces() {
        let uuid = Uuid::parse(TEST_UUID).unwrap();
        let table = ClientTable::from_clients([
            Client::new(uuid),
            Client::new(uuid).with_email("second@example.com"),
        ]);

        assert_eq!(table.len(), 1);
        assert_eq!(
            table.get(&uuid).and_then(|client| client.email.as_deref()),
            Some("second@example.com")
        );
    }

    #[test]
    fn test_vless_destination() {
        let dest = VlessDestination {
            address: Address::Domain("example.com".into()),
            port: 443,
            command: Command::Tcp,
            user: None,
            flow: None,
        };

        assert_eq!(dest.to_string(), "example.com:443");
        assert!(dest.is_tcp());
        assert!(!dest.is_udp());
    }

    #[tokio::test]
    async fn accept_request_across_segment_split() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let mut request_bytes = test_request().to_bytes().unwrap();
        // Split inside the fixed 17-byte prefix so a single-read parser would
        // fail with "incomplete request".
        let first = request_bytes.split_to(10);

        client.write_all(&first).await.unwrap();
        let clients = test_clients();
        let task =
            tokio::spawn(async move { accept_request(&mut server, Bytes::new(), &clients).await });

        // Give the parser a chance to consume the first segment and block on
        // the next read, then deliver the remainder.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        client.write_all(&request_bytes).await.unwrap();

        let accepted = task.await.unwrap().unwrap();
        assert_eq!(
            accepted.destination.address,
            Address::Domain("example.com".into())
        );
        assert_eq!(accepted.destination.port, 443);
        assert_eq!(
            accepted.destination.user.and_then(|user| user.email),
            Some("alice@example.com".to_string())
        );
        assert!(accepted.payload.is_empty());
    }

    #[tokio::test]
    async fn accept_request_preserves_initial_payload() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let mut wire = BytesMut::from(&test_request().to_bytes().unwrap()[..]);
        wire.extend_from_slice(b"PING");
        client.write_all(&wire).await.unwrap();

        let accepted = accept_request(&mut server, Bytes::new(), &test_clients())
            .await
            .unwrap();

        assert_eq!(
            accepted.destination.address,
            Address::Domain("example.com".into())
        );
        assert_eq!(accepted.payload.as_ref(), b"PING");
    }

    #[tokio::test]
    async fn accept_request_reads_header_from_prefix() {
        // REALITY prefetches a block before deciding to treat the peer as a
        // VLESS client; the parser must not read the socket when the prefix
        // already holds the whole header.
        let (client, mut server) = tokio::io::duplex(4096);
        let mut wire = BytesMut::from(&test_request().to_bytes().unwrap()[..]);
        wire.extend_from_slice(b"FRAME");
        // The stream is left empty: any read would block until the test ends.

        let accepted = accept_request(&mut server, wire.freeze(), &test_clients())
            .await
            .unwrap();
        assert_eq!(
            accepted.destination.address,
            Address::Domain("example.com".into())
        );
        assert_eq!(accepted.payload.as_ref(), b"FRAME");

        drop(client);
    }

    #[tokio::test]
    async fn accept_request_rejects_unknown_uuid() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let mut request = test_request();
        request.uuid = Uuid([9u8; 16]);
        client
            .write_all(&request.to_bytes().unwrap())
            .await
            .unwrap();

        let err = accept_request(&mut server, Bytes::new(), &test_clients())
            .await
            .unwrap_err();
        assert!(matches!(err, VlessError::AuthenticationFailed));
    }

    #[tokio::test]
    async fn accept_request_keeps_mux_frames_in_payload() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let mut request = test_request();
        request.command = Command::Mux;
        request.port = crate::mux::MUX_COOL_PORT;
        request.address = Address::Domain(crate::mux::MUX_COOL_ADDRESS.into());

        let mut wire = BytesMut::from(&request.to_bytes().unwrap()[..]);
        let frames = [0x00, 0x04, 0x00, 0x01, 0x03, 0x00];
        wire.extend_from_slice(&frames);
        client.write_all(&wire).await.unwrap();

        let accepted = accept_request(&mut server, Bytes::new(), &test_clients())
            .await
            .unwrap();
        assert_eq!(accepted.destination.command, Command::Mux);
        assert_eq!(accepted.payload.as_ref(), frames);
    }

    #[tokio::test]
    async fn accept_request_rejects_closed_stream_mid_header() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(&[0u8; 10]).await.unwrap();
        drop(client);

        let err = accept_request(&mut server, Bytes::new(), &test_clients())
            .await
            .unwrap_err();
        assert!(matches!(err, VlessError::Protocol(_)));
    }

    struct Fragmented {
        chunks: std::collections::VecDeque<Vec<u8>>,
    }

    impl tokio::io::AsyncRead for Fragmented {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if let Some(chunk) = self.chunks.pop_front() {
                let taken = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..taken]);
                if taken < chunk.len() {
                    self.chunks.push_front(chunk[taken..].to_vec());
                }
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn fragmented(total: &[u8], cuts: &[usize]) -> Fragmented {
        let mut points: Vec<usize> = cuts
            .iter()
            .map(|cut| 1 + cut % total.len().max(1))
            .filter(|point| *point < total.len())
            .collect();
        points.sort_unstable();
        points.dedup();
        let mut chunks = std::collections::VecDeque::new();
        let mut start = 0;
        for point in points {
            chunks.push_back(total[start..point].to_vec());
            start = point;
        }
        chunks.push_back(total[start..].to_vec());
        Fragmented { chunks }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(96))]

        #[test]
        fn request_header_survives_arbitrary_read_fragmentation(
            address in prop_oneof![
                any::<[u8; 4]>().prop_map(Address::IPv4),
                any::<[u8; 16]>().prop_map(Address::IPv6),
                "[a-z0-9.-]{1,24}".prop_map(Address::Domain),
            ],
            port in any::<u16>(),
            payload in prop::collection::vec(any::<u8>(), 0..256),
            prefix_len in any::<usize>(),
            cuts in prop::collection::vec(0usize..4096, 0..8),
        ) {
            let request = VlessRequest {
                version: 0,
                uuid: Uuid::parse(TEST_UUID).unwrap(),
                addon: Bytes::new(),
                command: Command::Tcp,
                port,
                address: address.clone(),
            };
            let header = request.to_bytes().unwrap();
            let mut wire = BytesMut::from(&header[..]);
            wire.extend_from_slice(&payload);

            let prefix_at = prefix_len % (wire.len() + 1);
            let prefix = Bytes::copy_from_slice(&wire[..prefix_at]);
            let mut stream = fragmented(&wire[prefix_at..], &cuts);

            let accepted = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(async {
                    let accepted = accept_request(&mut stream, prefix, &test_clients()).await?;
                    let mut rest = Vec::new();
                    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut rest).await?;
                    Ok::<_, VlessError>((accepted, rest))
                })
                .expect("every fragmentation of a valid request is accepted");
            let (accepted, rest) = accepted;

            prop_assert_eq!(&accepted.destination.address, &address);
            prop_assert_eq!(accepted.destination.port, port);
            prop_assert_eq!(accepted.destination.command, Command::Tcp);
            let email = accepted.destination.user.and_then(|user| user.email);
            prop_assert_eq!(email.as_deref(), Some("alice@example.com"));
            let mut delivered = accepted.payload.to_vec();
            delivered.extend_from_slice(&rest);
            prop_assert_eq!(delivered, payload);
        }
    }

    // ---- M-10: first-block admission classification ----

    /// Build a raw first block: version byte + UUID + tail.
    fn first_block(version: u8, uuid: [u8; 16], tail: &[u8]) -> Vec<u8> {
        let mut block = Vec::with_capacity(17 + tail.len());
        block.push(version);
        block.extend_from_slice(&uuid);
        block.extend_from_slice(tail);
        block
    }

    #[test]
    fn classify_first_block_verdicts() {
        let clients = test_clients();
        let known = Uuid::parse(TEST_UUID).unwrap().0;
        let mut unknown = known;
        unknown[0] ^= 0xff;

        // Empty (silent client / EOF): the decode path, never a fallback
        // candidate.
        assert_eq!(
            clients.classify_first_block(&[]),
            FirstBlockVerdict::Admit,
            "empty block must reach the decoder"
        );

        // < 18 bytes falls back unconditionally — even a valid UUID.
        let known_short = first_block(0, known, &[]);
        assert_eq!(known_short.len(), 17);
        assert_eq!(
            clients.classify_first_block(&known_short),
            FirstBlockVerdict::Fallback
        );
        assert_eq!(
            clients.classify_first_block(&first_block(0, unknown, &[])),
            FirstBlockVerdict::Fallback
        );

        // Version 0 + unregistered UUID falls back.
        assert_eq!(
            clients.classify_first_block(&first_block(0, unknown, b"tail")),
            FirstBlockVerdict::Fallback
        );

        // Version 0 + registered UUID proceeds to full admission.
        assert_eq!(
            clients.classify_first_block(&first_block(0, known, b"tail")),
            FirstBlockVerdict::Admit
        );

        // Any non-zero version byte falls back, whatever the UUID slots hold.
        assert_eq!(
            clients.classify_first_block(&first_block(1, known, b"tail")),
            FirstBlockVerdict::Fallback
        );
    }
}
