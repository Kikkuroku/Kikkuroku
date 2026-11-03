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

    /// Waits until this instance holds the lease, trying every `every`, then runs `work` while
    /// renewing the lease every `every`, and releases it once `work` ended. Fails only when the
    /// lease cannot be taken.
    pub async fn alone<T>(
        &self,
        every: Duration,
        work: impl Future<Output = T>,
    ) -> StorageResult<T> {
        while !self.hold(Utc::now()).await? {
            tokio::time::sleep(every).await;
        }
        let renewing = self.clone();
        let renewal = tokio::spawn(async move {
            IntervalStream::new(tokio::time::interval(every))
                .skip(1)
                .for_each(|_| {
                    let lease = renewing.clone();
                    async move {
                        if let Err(err) = lease.hold(Utc::now()).await {
                            tracing::warn!(job = %lease.job, error = %err, "cannot renew the job's lease");
                        }
                    }
                })
                .await;
        });
        let outcome = work.await;
        renewal.abort();
        renewal.await.ok();
        if let Err(err) = self.release().await {
            tracing::warn!(job = %self.job, error = %err, "cannot release the job's lease");
        }
        Ok(outcome)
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
    use tokio::sync::oneshot;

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

    #[tokio::test]
    async fn work_alone_waits_for_the_holder_and_lets_go_once_done() {
        const EVERY: Duration = Duration::from_millis(10);
        let store = MemoryStore::new();
        let (first, second) = (leased(&store), leased(&store));
        let (started, first_started) = oneshot::channel();
        let (finish, first_may_finish) = oneshot::channel::<()>();
        let holding = tokio::spawn({
            let first = first.clone();
            async move {
                first
                    .alone(EVERY, async move {
                        started.send(()).unwrap();
                        first_may_finish.await.unwrap();
                    })
                    .await
            }
        });
        first_started.await.unwrap();
        let waiting = tokio::spawn(async move { second.alone(EVERY, async { "ran" }).await });
        tokio::time::sleep(EVERY * 5).await;
        assert!(!waiting.is_finished(), "waits while the lease is held");

        finish.send(()).unwrap();
        holding.await.unwrap().unwrap();
        assert_eq!(waiting.await.unwrap().unwrap(), "ran");
        assert!(first.hold(Utc::now()).await.unwrap(), "released once done");
    }
}
