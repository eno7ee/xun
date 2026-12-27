use super::ServerStatsCounters;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

const BATCH: u64 = 256;
const QUIET: Duration = Duration::from_secs(2);
const COOLDOWN: Duration = Duration::from_secs(10);

/// A drain observation is valid only while no further connection was accepted.
#[derive(Debug, PartialEq, Eq)]
struct IdleBatch(u64);

impl IdleBatch {
    fn still_idle(&self, stats: &ServerStatsCounters) -> bool {
        stats.connections_active.load(Ordering::Relaxed) == 0
            && stats.connections_total.load(Ordering::Relaxed) == self.0
    }

    fn trim(self, stats: &ServerStatsCounters) -> Option<u64> {
        if !self.still_idle(stats) {
            return None;
        }
        // SAFETY: glibc malloc_trim is thread-safe and takes only a byte count.
        unsafe { libc::malloc_trim(0) };
        Some(self.0)
    }
}

async fn next_idle_batch(stats: &ServerStatsCounters, previous: u64) -> IdleBatch {
    loop {
        stats.drained.notified().await;
        let batch = IdleBatch(stats.connections_total.load(Ordering::Relaxed));
        if batch.0.wrapping_sub(previous) < BATCH || !batch.still_idle(stats) {
            continue;
        }
        tokio::time::sleep(QUIET).await;
        if batch.still_idle(stats) {
            return batch;
        }
    }
}

pub(super) async fn reclaim(stats: &Arc<ServerStatsCounters>) {
    let mut previous = 0;
    loop {
        let batch = next_idle_batch(stats, previous).await;
        let counters = Arc::clone(stats);
        if let Ok(Some(total)) = tokio::task::spawn_blocking(move || batch.trim(&counters)).await {
            previous = total;
            tokio::time::sleep(COOLDOWN).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(stats: &ServerStatsCounters, total: u64) {
        stats.connections_total.store(total, Ordering::Relaxed);
        stats.connections_active.store(1, Ordering::Relaxed);
        stats.connection_finished();
    }

    #[tokio::test(start_paused = true)]
    async fn reclaim_requires_a_new_batch_and_uninterrupted_quiet() {
        let stats = ServerStatsCounters::default();
        let wait = next_idle_batch(&stats, BATCH);
        tokio::pin!(wait);
        drain(&stats, 2 * BATCH - 1);
        assert!(tokio::time::timeout(QUIET * 2, &mut wait).await.is_err());
        drain(&stats, 2 * BATCH);
        assert!(tokio::time::timeout(QUIET / 2, &mut wait).await.is_err());
        drain(&stats, 2 * BATCH + 1);
        assert!(tokio::time::timeout(QUIET, &mut wait).await.is_err());
        assert_eq!(wait.await, IdleBatch(2 * BATCH + 1));
    }

    #[tokio::test(start_paused = true)]
    async fn reclaim_waits_for_the_last_connection() {
        let stats = ServerStatsCounters::default();
        let wait = next_idle_batch(&stats, 0);
        tokio::pin!(wait);
        drain(&stats, BATCH);
        assert!(tokio::time::timeout(QUIET / 2, &mut wait).await.is_err());
        stats.connections_active.store(2, Ordering::Relaxed);
        stats.connection_finished();
        assert!(tokio::time::timeout(QUIET * 2, &mut wait).await.is_err());
        stats.connection_finished();
        assert_eq!(wait.await, IdleBatch(BATCH));
    }

    #[tokio::test(start_paused = true)]
    async fn new_activity_invalidates_a_queued_trim_without_spending_the_batch() {
        let stats = ServerStatsCounters::default();
        drain(&stats, BATCH);
        let batch = next_idle_batch(&stats, 0).await;
        drain(&stats, BATCH + 1);
        assert_eq!(batch.trim(&stats), None);
        assert_eq!(next_idle_batch(&stats, 0).await, IdleBatch(BATCH + 1));
    }
}
