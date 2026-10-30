use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use futures::StreamExt;
use kc_model::{InstanceId, JobLease, JobName, Timestamp};
use kc_storage::{ErrorKind, StorageResult, Store};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::IntervalStream;
use tokio_util::sync::CancellationToken;

/// The lease of a periodic job that one instance runs at a time.
#[derive(Clone)]
pub struct Leased {
    store: Arc<dyn Store>,
    job: JobName,
    holder: InstanceId,
    hold: TimeDelta,
    /// Whether the last round held the lease, to log when that changes.
    holding: Arc<AtomicBool>,
}

impl Leased {
    /// The lease of `job` for `holder`, taken for `hold` at a time.
    pub fn new(store: Arc<dyn Store>, job: JobName, holder: InstanceId, hold: Duration) -> Self {
        Self {
            store,
            job,
            holder,
            hold: TimeDelta::from_std(hold).unwrap_or(TimeDelta::MAX),
            holding: Arc::default(),
        }
    }

    /// Takes the lease, or renews it, for another `hold` from `now`; whether this instance holds
    /// it. Losing a race to another instance is not holding it.
    pub async fn hold(&self, now: Timestamp) -> StorageResult<bool> {
        let lease = JobLease::new(
            self.job.clone(),
            self.holder,
            now.checked_add_signed(self.hold).unwrap_or(now),
        );
        let sys = self.store.begin_system().await?;
        let held = match sys.job_leases().acquire(lease, now).await {
            Ok(true) => sys.commit().await.map(|()| true),
            Ok(false) => sys.rollback().await.map(|()| false),
            Err(err) => Err(err),
        };
        match held {
            Err(err) if matches!(err.kind(), ErrorKind::Conflict | ErrorKind::StaleVersion) => {
                Ok(false)
            }
            held => held,
        }
        .inspect(|&held| self.note(held))
    }

    /// Ends the lease if this instance holds it, so another instance takes it at its next
    /// round; whether it did.
    pub async fn release(&self) -> StorageResult<bool> {
        let sys = self.store.begin_system().await?;
        let released = sys.job_leases().release(&self.job, self.holder).await?;
        sys.commit().await?;
        self.note(false);
        Ok(released)
    }

    fn note(&self, held: bool) {
        if self.holding.swap(held, Ordering::Relaxed) != held {
            if held {
                tracing::info!(job = %self.job, instance = %self.holder, "running the job on this instance");
            } else {
                tracing::info!(job = %self.job, instance = %self.holder, "no longer running the job on this instance");
            }
        }
    }

    /// Runs `round` every `every` while this instance holds the lease, until `shutdown` is
    /// cancelled; then releases the lease once the round in progress ended.
    pub fn spawn<F, Fut>(
        self,
        every: Duration,
        shutdown: CancellationToken,
        round: F,
    ) -> JoinHandle<()>
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let rounds = self.clone();
        tokio::spawn(async move {
            IntervalStream::new(tokio::time::interval(every))
                .take_until(shutdown.cancelled_owned())
                .for_each(move |_| {
                    let lease = rounds.clone();
                    let round = round();
                    async move {
                        match lease.hold(Utc::now()).await {
                            Ok(true) => round.await,
                            Ok(false) => {}
                            Err(err) => {
                                tracing::warn!(job = %lease.job, error = %err, "cannot take the job's lease");
                            }
                        }
                    }
                })
                .await;
            if let Err(err) = self.release().await {
                tracing::warn!(job = %self.job, error = %err, "cannot release the job's lease");
            }
        })
    }
}

impl fmt::Debug for Leased {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Leased")
            .field("job", &self.job)
            .field("holder", &self.holder)
            .field("hold", &self.hold)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use kc_storage_memory::MemoryStore;

    use super::*;

    const HOLD: Duration = Duration::from_secs(60);

    fn leased(store: &MemoryStore) -> Leased {
        Leased::new(
            Arc::new(store.clone()),
            JobName::parse("purge").unwrap(),
            InstanceId::generate(),
            HOLD,
        )
    }

    #[tokio::test]
    async fn one_instance_holds_a_job_until_it_lets_go_or_stops_renewing() {
        let store = MemoryStore::new();
        let (first, second) = (leased(&store), leased(&store));
        let now = Utc::now();
        assert!(first.hold(now).await.unwrap());
        assert!(!second.hold(now).await.unwrap());
        assert!(
            first.hold(now + TimeDelta::seconds(30)).await.unwrap(),
            "renewed"
        );
        assert!(!second.hold(now + TimeDelta::seconds(60)).await.unwrap());
        assert!(
            second.hold(now + TimeDelta::seconds(90)).await.unwrap(),
            "taken once it expired"
        );
        assert!(!first.hold(now + TimeDelta::seconds(91)).await.unwrap());
        assert!(second.release().await.unwrap());
        assert!(
            first.hold(now + TimeDelta::seconds(92)).await.unwrap(),
            "taken once released"
        );
        assert!(!second.release().await.unwrap(), "not held");
    }
}
