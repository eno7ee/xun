//! Ordered reassembly of packet-up uploads (01a §10.6).
//!
//! One queue per session. `push` feeds packets (payload or — for stream-up —
//! a body reader); `read` yields bytes in `seq` order, buffering misordered
//! packets up to `max_packets` and tearing the session down (error) beyond
//! that. A stream-up reader packet, once accepted, becomes the queue's
//! exclusive tail (`Phase::ReaderTail`).
//!
//! A payload claims a channel slot or registers a parked push under the
//! admission lock. The reader claims the exclusive tail under that same
//! lock, so it cannot overtake any admitted payload.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::{Mutex, mpsc};

/// A boxed upload body reader (stream-up request body).
pub type BoxBodyReader = Box<dyn AsyncRead + Unpin + Send>;

/// One queued upload: either a fully buffered packet-up payload with its
/// sequence number, or the (single) stream-up body reader.
enum Packet {
    Payload { seq: u64, data: bytes::Bytes },
    Reader(BoxBodyReader),
}

struct Shared {
    /// Packets as they arrive, bounded by the channel capacity.
    incoming: mpsc::Receiver<Packet>,
    /// Misordered buffered packets, smallest `seq` first.
    heap: BinaryHeap<Reverse<HeapPacket>>,
    /// Current byte source: an in-order payload or the
    /// stream-up reader.
    pending: Option<Pending>,
    /// Sequence expected next.
    next_seq: u64,
    max_packets: usize,
}

enum Pending {
    Partial { seq: u64, data: bytes::Bytes },
    Reader(BoxBodyReader),
}

/// Ordering key for the reassembly heap.
#[derive(PartialEq, Eq)]
struct HeapPacket {
    seq: u64,
    data: bytes::Bytes,
}

impl Ord for HeapPacket {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.seq.cmp(&other.seq)
    }
}

impl PartialOrd for HeapPacket {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Errors that tear the session down.
/// A close without a reader packet is *not* an error — the read side maps
/// the end of its input to `Ok(0)`, the clean end-of-stream sentinel.
#[derive(Debug)]
pub enum UploadQueueError {
    /// The reassembly heap exceeded the configured packet bound
    /// ("packet queue is too large").
    Overflow,
    /// The last queue reader dropped, the exclusive tail was claimed, or
    /// a reader push would overtake a parked payload.
    PushRejected,
}

impl std::fmt::Display for UploadQueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Overflow => write!(f, "packet queue is too large"),
            Self::PushRejected => write!(f, "upload push rejected"),
        }
    }
}

impl std::error::Error for UploadQueueError {}

/// Who may still push into the queue.
///
/// Channel closure is independent of admission: dropping the last
/// [`UploadQueue`] wakes parked senders even if the phase is still open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// A reader cannot overtake a payload waiting for capacity.
    Open {
        parked: usize,
    },
    /// Exclusive but cancellable until the reader enters the channel.
    ClaimingReader,
    ReaderTail,
}

type Admission = parking_lot::Mutex<Phase>;

struct ReaderClaim<'a>(&'a Admission);

impl ReaderClaim<'_> {
    /// Publishing the reader transfers ownership irreversibly, before any
    /// HTTP response. Only an uncommitted claim can release the tail.
    fn commit(self, permit: mpsc::Permit<'_, Packet>, reader: BoxBodyReader) {
        permit.send(Packet::Reader(reader));
        *self.0.lock() = Phase::ReaderTail;
    }
}

impl Drop for ReaderClaim<'_> {
    fn drop(&mut self) {
        let mut phase = self.0.lock();
        if *phase == Phase::ClaimingReader {
            *phase = Phase::Open { parked: 0 };
        }
    }
}

/// Handle used by request handlers to feed uploads. Dropping it (all clones)
/// ends the queue's input: reads drain to a clean end.
#[derive(Clone)]
pub struct UploadQueueTx {
    tx: mpsc::Sender<Packet>,
    /// Serializes push admission without keeping the receiver alive.
    admission: Arc<Admission>,
}

/// Releases one parked-push reservation when the slow path ends, including
/// cancellation mid-`.await`. Without it the count would leak upward and
/// permanently reject every later reader push for the session.
struct ParkedPushGuard<'a>(&'a Admission);

impl Drop for ParkedPushGuard<'_> {
    fn drop(&mut self) {
        if let Phase::Open { parked } = &mut *self.0.lock() {
            *parked -= 1;
        }
    }
}

impl UploadQueueTx {
    /// Push a packet-up payload. Fails once the reader packet claimed the
    /// exclusive tail. When the bounded channel is full, this waits for
    /// capacity (backpressure); reader pushes are rejected for as long as a
    /// payload is parked here, so the exclusive tail can never overtake it.
    pub async fn push_payload(&self, seq: u64, data: bytes::Bytes) -> Result<(), UploadQueueError> {
        let _guard = {
            let mut phase = self.admission.lock();
            let Phase::Open { parked } = &mut *phase else {
                return Err(UploadQueueError::PushRejected);
            };
            match self.tx.try_reserve() {
                Ok(permit) => {
                    permit.send(Packet::Payload { seq, data });
                    return Ok(());
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    return Err(UploadQueueError::PushRejected);
                }
                Err(mpsc::error::TrySendError::Full(())) => *parked += 1,
            }
            ParkedPushGuard(&self.admission)
        };
        self.tx
            .send(Packet::Payload { seq, data })
            .await
            .map_err(|_| UploadQueueError::PushRejected)
    }

    /// Push the stream-up body reader; allowed exactly once
    /// (`Packet::Reader` → `Phase::ReaderTail`). Rejected while payload
    /// pushes are parked on a full channel: the reader is the exclusive tail
    /// and overtaking a parked payload would strand its bytes.
    pub async fn push_reader(&self, reader: BoxBodyReader) -> Result<(), UploadQueueError> {
        let claim = {
            let mut phase = self.admission.lock();
            if !matches!(*phase, Phase::Open { parked: 0 }) {
                return Err(UploadQueueError::PushRejected);
            }
            *phase = Phase::ClaimingReader;
            ReaderClaim(&self.admission)
        };
        let permit = self
            .tx
            .reserve()
            .await
            .map_err(|_| UploadQueueError::PushRejected)?;
        claim.commit(permit, reader);
        Ok(())
    }
}

/// The session's upload side as an [`AsyncRead`]: yields reassembled bytes.
///
/// `Clone` shares the same underlying state (the handle is an `Arc`); the
/// session table and accepted downloads own the receiver together. Senders
/// cannot prolong its lifetime.
#[derive(Clone)]
pub struct UploadQueue {
    shared: Arc<Mutex<Shared>>,
}

impl UploadQueue {
    /// Create the (tx, rx) pair; `max_packets` bounds the channel capacity
    /// and the reassembly heap.
    pub fn new(max_packets: usize) -> (UploadQueueTx, Self) {
        let (tx, rx) = mpsc::channel(max_packets.max(1));
        let shared = Arc::new(Mutex::new(Shared {
            incoming: rx,
            heap: BinaryHeap::new(),
            pending: None,
            next_seq: 0,
            max_packets,
        }));
        (
            UploadQueueTx {
                tx,
                admission: Arc::new(Admission::new(Phase::Open { parked: 0 })),
            },
            Self { shared },
        )
    }
}

impl AsyncRead for UploadQueue {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = match self.shared.try_lock() {
            Ok(state) => state,
            Err(_) => {
                // Contended (another read in flight): wake again later.
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        };

        loop {
            if let Some(pending) = state.pending.as_mut() {
                match pending {
                    Pending::Partial { seq, data } => {
                        let n = buf.remaining().min(data.len());
                        buf.put_slice(&data.split_to(n));
                        if data.is_empty() {
                            state.next_seq = *seq + 1;
                            state.pending = None;
                        }
                        if n == 0 {
                            continue;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    Pending::Reader(reader) => {
                        return Pin::new(&mut **reader).poll_read(cx, buf);
                    }
                }
            }

            // 2. Heap first: serve in-order packets.
            if let Some(top) = state.heap.peek() {
                let seq = top.0.seq;
                if seq < state.next_seq {
                    // Duplicate (client resent a consumed seq): drop it.
                    state.heap.pop();
                    continue;
                }
                if seq == state.next_seq {
                    let Reverse(packet) = state.heap.pop().unwrap();
                    state.pending = Some(Pending::Partial {
                        seq,
                        data: packet.data,
                    });
                    continue;
                }
                // seq > next_seq: a hole — fall through to pull more input.
            }

            // 3. Pull the next incoming packet.
            match state.incoming.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    // Every sender is gone, so a hole at the heap top can
                    // never fill and any wait would be endless — the read
                    // ends cleanly on close regardless of buffered state.
                    // Step 2 above has already served or dropped everything
                    // readable.
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Packet::Reader(reader))) => {
                    state.pending = Some(Pending::Reader(reader));
                    continue;
                }
                Poll::Ready(Some(Packet::Payload { seq, data })) => {
                    if seq < state.next_seq {
                        // Already-consumed duplicate: drop.
                        continue;
                    }
                    if seq == state.next_seq {
                        state.pending = Some(Pending::Partial { seq, data });
                        continue;
                    }
                    if state.heap.len() >= state.max_packets {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            UploadQueueError::Overflow,
                        )));
                    }
                    state.heap.push(Reverse(HeapPacket { seq, data }));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::task::Waker;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn empty_destination_leaves_payload_readable() {
        let (tx, mut queue) = UploadQueue::new(1);
        tx.push_payload(0, b"ab".as_slice().into()).await.unwrap();
        drop(tx);
        let mut cx = Context::from_waker(Waker::noop());
        for expected in b"ab" {
            assert!(matches!(
                Pin::new(&mut queue).poll_read(&mut cx, &mut ReadBuf::new(&mut [])),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(queue.read_u8().await.unwrap(), *expected);
        }
    }

    #[tokio::test]
    async fn empty_payloads_preserve_the_following_bytes() {
        let (tx, mut queue) = UploadQueue::new(3);
        for (seq, data) in [(1, &b""[..]), (0, &b""[..]), (2, &b"x"[..])] {
            tx.push_payload(seq, data.into()).await.unwrap();
        }
        drop(tx);
        let mut received = Vec::new();
        queue.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"x");
    }

    fn expected_candidates(pushes: &[(u64, Vec<u8>)], reader: Option<&[u8]>) -> Vec<Vec<u8>> {
        let mut grouped: Vec<(u64, Vec<&Vec<u8>>)> = Vec::new();
        for (seq, data) in pushes {
            match grouped.iter_mut().find(|(seen, _)| seen == seq) {
                Some((_, group)) => group.push(data),
                None => grouped.push((*seq, vec![data])),
            }
        }
        grouped.sort_by_key(|(seq, _)| *seq);
        let mut prefix_end = 0u64;
        while grouped.iter().any(|(seq, _)| *seq == prefix_end) {
            prefix_end += 1;
        }
        let mut outputs: Vec<Vec<u8>> = vec![Vec::new()];
        for (_, group) in grouped.iter().filter(|(seq, _)| *seq < prefix_end) {
            let mut next: Vec<Vec<u8>> = Vec::with_capacity(outputs.len() * group.len());
            for prefix in &outputs {
                for data in group {
                    let mut candidate = prefix.clone();
                    candidate.extend_from_slice(data);
                    next.push(candidate);
                }
            }
            outputs = next;
        }
        if let Some(tail) = reader {
            for output in &mut outputs {
                output.extend_from_slice(tail);
            }
        }
        outputs
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn arbitrary_pushes_reassemble_to_the_sorted_model(
            pushes in prop::collection::vec((0u64..4, prop::collection::vec(prop::arbitrary::any::<u8>(), 0..=4)), 0..=6),
            reader_tail in prop::option::of(prop::collection::vec(prop::arbitrary::any::<u8>(), 0..=4)),
        ) {
            let candidates = expected_candidates(&pushes, reader_tail.as_deref());
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("current-thread runtime");
            let received = runtime.block_on(async {
                let (tx, mut queue) = UploadQueue::new(8);
                for (seq, data) in &pushes {
                    tx.push_payload(*seq, data.clone().into()).await.unwrap();
                }
                if let Some(tail) = &reader_tail {
                    let reader: BoxBodyReader = Box::new(std::io::Cursor::new(tail.clone()));
                    tx.push_reader(reader).await.unwrap();
                }
                drop(tx);
                let mut received = Vec::new();
                queue.read_to_end(&mut received).await.unwrap();
                received
            });
            prop_assert!(
                candidates.contains(&received),
                "received {:?} not in candidates {:?}",
                received,
                candidates
            );
        }
    }

    #[tokio::test]
    async fn cancelled_full_queue_payload_releases_reader_admission() {
        let (tx, mut queue) = UploadQueue::new(1);
        tx.push_payload(0, b"a".as_slice().into()).await.unwrap();
        let mut pending = Box::pin(tx.push_payload(1, b"b".as_slice().into()));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(pending.as_mut().poll(&mut cx).is_pending());
        assert!(matches!(
            tx.push_reader(Box::new(tokio::io::empty())).await,
            Err(UploadQueueError::PushRejected)
        ));
        drop(pending);
        assert_eq!(queue.read_u8().await.unwrap(), b'a');
        tx.push_reader(Box::new(&b"tail"[..])).await.unwrap();
        let mut tail = Vec::new();
        queue.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"tail");
    }

    #[tokio::test]
    async fn cancelled_reader_push_rolls_phase_back_for_later_payloads() {
        let (tx, mut queue) = UploadQueue::new(1);
        tx.push_payload(1, b"b".as_slice().into()).await.unwrap();

        let reader: BoxBodyReader = Box::new(std::io::Cursor::new(b"tail".to_vec()));
        let mut cx = Context::from_waker(Waker::noop());
        let mut pending = Box::pin(tx.push_reader(reader));
        assert!(pending.as_mut().poll(&mut cx).is_pending());
        assert!(matches!(
            tx.push_payload(0, bytes::Bytes::new()).await,
            Err(UploadQueueError::PushRejected)
        ));
        drop(pending);
        let mut first = [0u8; 1];
        assert!(matches!(
            Pin::new(&mut queue).poll_read(&mut cx, &mut ReadBuf::new(&mut first)),
            Poll::Pending
        ));
        tx.push_payload(0, b"a".as_slice().into()).await.unwrap();
        drop(tx);
        let mut received = Vec::new();
        queue.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"ab");
    }

    #[tokio::test]
    async fn expected_packet_drains_a_full_reorder_heap() {
        let (tx, mut queue) = UploadQueue::new(1);
        tx.push_payload(1, b"b".as_slice().into()).await.unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            Pin::new(&mut queue)
                .poll_read(&mut cx, &mut ReadBuf::new(&mut [0]))
                .is_pending()
        );
        tx.push_payload(0, b"a".as_slice().into()).await.unwrap();
        drop(tx);
        let mut received = Vec::new();
        queue.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"ab");
    }
}
