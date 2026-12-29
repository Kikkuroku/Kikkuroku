use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use futures::future::{self, Either};
use futures::{StreamExt, TryStreamExt};
use kc_model::{InstanceId, JobLease, JobName, TimeDelta, Timestamp};
use kc_storage::{ErrorKind, StorageResult, Store, SystemTransaction};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_stream::wrappers::IntervalStream;
use tokio_util::sync::CancellationToken;

use super::purge::Permit;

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
            hold: TimeDelta::try_from(hold).unwrap_or(TimeDelta::MAX),
            holding: Arc::default(),
        }
    }

    /// Takes the lease, or renews it, for another `hold` from `now`; whether this instance holds
    /// it. Losing a race to another instance is not holding it.
    pub async fn hold(&self, now: Timestamp) -> StorageResult<bool> {
        let sys = self.store.begin_system().await?;
        self.held(sys, now).await
    }

    /// [`hold`](Self::hold) at the storage's time, which the instances share: their own clocks
    /// may differ by more than a lease lasts.
    async fn hold_at_storage_time(&self) -> StorageResult<bool> {
        let sys = self.store.begin_system().await?;
        let now = sys.clock().await?;
        self.held(sys, now).await
    }

    async fn held(&self, sys: Box<dyn SystemTransaction>, now: Timestamp) -> StorageResult<bool> {
        let lease = JobLease::new(
            self.job.clone(),
            self.holder,
            now.checked_add(self.hold).unwrap_or(now),
        );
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
        while !self.hold_at_storage_time().await? {
            tokio::time::sleep(every).await;
        }
        let outcome = self.renewing(every, work).await;
        if let Err(err) = self.release().await {
            tracing::warn!(job = %self.job, error = %err, "cannot release the job's lease");
        }
        Ok(outcome)
    }

    /// Runs `work`, renewing the lease every `every` until it ended.
    async fn renewing<T>(&self, every: Duration, work: impl Future<Output = T>) -> T {
        let renewal = async {
            IntervalStream::new(tokio::time::interval(every))
                .skip(1)
                .for_each(|_| async {
                    if let Err(err) = self.hold_at_storage_time().await {
                        tracing::warn!(job = %self.job, error = %err, "cannot renew the job's lease");
                    }
                })
                .await;
            std::future::pending::<T>().await
        };
        future::select(pin!(work), pin!(renewal))
            .await
            .factor_first()
            .0
    }

    /// Runs `work` for as long as this instance holds the lease, which it renews every `every`.
    /// `None` when the lease was lost first: `work` is dropped where it waits, so what it has
    /// not committed rolls back and none of its later steps run.
    async fn while_held<T>(&self, every: Duration, work: impl Future<Output = T>) -> Option<T> {
        match future::select(pin!(work), pin!(self.lost(every))).await {
            Either::Left((outcome, _)) => Some(outcome),
            Either::Right(((), _)) => None,
        }
    }

    /// Renews the lease every `every` and ends once it is lost: another instance holds it, or
    /// no renewal succeeded for as long as a lease lasts, so another instance may hold it.
    async fn lost(&self, every: Duration) {
        let lasts = Duration::try_from(self.hold).unwrap_or(Duration::MAX);
        IntervalStream::new(tokio::time::interval(every))
            .skip(1)
            .map(Ok::<_, ()>)
            .try_fold(Instant::now(), |renewed, _| async move {
                let asked = Instant::now();
                match self.hold_at_storage_time().await {
                    Ok(true) => Ok(asked),
                    Ok(false) => Err(()),
                    Err(err) => {
                        tracing::warn!(job = %self.job, error = %err, "cannot renew the job's lease");
                        if asked.duration_since(renewed) < lasts {
                            Ok(renewed)
                        } else {
                            Err(())
                        }
                    }
                }
            })
            .await
            .ok();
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

    /// Runs `round` every `every` while this instance holds the lease, renewing it every
    /// `every` while a round runs, until `shutdown` is cancelled; then releases the lease once
    /// the round in progress ended. A round whose lease is lost stops where it waits: another
    /// instance may run the job by then.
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
                        match lease.hold_at_storage_time().await {
                            Ok(true) => {
                                if lease.while_held(every, round).await.is_none() {
                                    tracing::warn!(job = %lease.job, instance = %lease.holder, "stopped the job's round: its lease was lost");
                                }
                            }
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

/// Holds while this instance still has the lease at the storage's time; asking renews it. A
/// storage that cannot be asked does not hold: the step after would fail on it too.
#[async_trait]
impl Permit for Leased {
    async fn holds(&self) -> bool {
        self.hold_at_storage_time().await.unwrap_or_else(|err| {
            tracing::warn!(job = %self.job, error = %err, "cannot renew the job's lease");
            false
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
    use kc_model::Timestamp;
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
        let now = Timestamp::now();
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
    async fn a_round_longer_than_the_lease_keeps_the_job_to_its_instance() {
        const EVERY: Duration = Duration::from_millis(50);
        const SHORT_HOLD: Duration = Duration::from_millis(150);
        let store = MemoryStore::new();
        let lease = |holder| {
            Leased::new(
                Arc::new(store.clone()),
                JobName::parse("purge").unwrap(),
                holder,
                SHORT_HOLD,
            )
        };
        let (first, second) = (lease(InstanceId::generate()), lease(InstanceId::generate()));
        let (started, round_started) = oneshot::channel();
        let started = Arc::new(tokio::sync::Mutex::new(Some(started)));
        let shutdown = CancellationToken::new();
        let job = first.spawn(EVERY, shutdown.clone(), move || {
            let started = Arc::clone(&started);
            async move {
                if let Some(started) = started.lock().await.take() {
                    started.send(()).unwrap();
                }
                std::future::pending::<()>().await;
            }
        });
        round_started.await.unwrap();

        tokio::time::sleep(SHORT_HOLD * 3).await;
        assert!(
            !second.hold(Timestamp::now()).await.unwrap(),
            "the lease is renewed while the round runs"
        );
        job.abort();
    }

    /// Tells when the round holding it ended, however it ended.
    struct Ended(Option<oneshot::Sender<()>>);

    impl Drop for Ended {
        fn drop(&mut self) {
            if let Some(ended) = self.0.take() {
                ended.send(()).ok();
            }
        }
    }

    #[tokio::test]
    async fn a_round_stops_once_another_instance_holds_its_lease() {
        const EVERY: Duration = Duration::from_millis(20);
        let store = MemoryStore::new();
        let job = JobName::parse("purge").unwrap();
        let holder = InstanceId::generate();
        let first = Leased::new(Arc::new(store.clone()), job.clone(), holder, HOLD);
        let second = leased(&store);
        let (started, round_started) = oneshot::channel();
        let (ended, round_ended) = oneshot::channel();
        let signals = Arc::new(tokio::sync::Mutex::new(Some((started, Ended(Some(ended))))));
        let running = first.spawn(EVERY, CancellationToken::new(), move || {
            let signals = Arc::clone(&signals);
            async move {
                if let Some((started, ended)) = signals.lock().await.take() {
                    started.send(()).unwrap();
                    std::future::pending::<()>().await;
                    drop(ended);
                }
            }
        });
        round_started.await.unwrap();

        let sys = store.begin_system().await.unwrap();
        assert!(sys.job_leases().release(&job, holder).await.unwrap());
        sys.commit().await.unwrap();
        assert!(second.hold(Timestamp::now()).await.unwrap(), "taken over");

        tokio::time::timeout(EVERY * 25, round_ended)
            .await
            .expect("the round stops when its lease cannot be renewed")
            .unwrap();
        running.abort();
    }

    /// A store whose system transactions fail while it is `down`.
    #[derive(Debug)]
    struct Flaky {
        inner: MemoryStore,
        down: Arc<AtomicBool>,
    }

    #[async_trait]
    impl Store for Flaky {
        async fn begin(
            &self,
            tenant: kc_model::TenantContext,
        ) -> StorageResult<Box<dyn kc_storage::TenantTransaction>> {
            self.inner.begin(tenant).await
        }

        async fn begin_system(&self) -> StorageResult<Box<dyn SystemTransaction>> {
            if self.down.load(Ordering::Relaxed) {
                Err(kc_storage::StorageError::unavailable(
                    std::io::Error::other("down"),
                ))
            } else {
                self.inner.begin_system().await
            }
        }
    }

    #[tokio::test]
    async fn a_round_outlasts_short_storage_failures_and_stops_once_the_lease_ran_out() {
        const EVERY: Duration = Duration::from_millis(20);
        const SHORT_HOLD: Duration = Duration::from_millis(400);
        let down = Arc::new(AtomicBool::new(false));
        let lease = Leased::new(
            Arc::new(Flaky {
                inner: MemoryStore::new(),
                down: Arc::clone(&down),
            }),
            JobName::parse("purge").unwrap(),
            InstanceId::generate(),
            SHORT_HOLD,
        );
        let (started, round_started) = oneshot::channel();
        let (ended, mut round_ended) = oneshot::channel();
        let signals = Arc::new(tokio::sync::Mutex::new(Some((started, Ended(Some(ended))))));
        let running = lease.spawn(EVERY, CancellationToken::new(), move || {
            let signals = Arc::clone(&signals);
            async move {
                if let Some((started, ended)) = signals.lock().await.take() {
                    started.send(()).unwrap();
                    std::future::pending::<()>().await;
                    drop(ended);
                }
            }
        });
        round_started.await.unwrap();

        down.store(true, Ordering::Relaxed);
        tokio::time::sleep(SHORT_HOLD / 4).await;
        assert!(
            round_ended.try_recv().is_err(),
            "renewals failing for less than a lease lasts stop nothing"
        );
        tokio::time::timeout(SHORT_HOLD * 3, round_ended)
            .await
            .expect("the round stops once no renewal succeeded for as long as a lease lasts")
            .unwrap();
        running.abort();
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
        assert!(
            first.hold(Timestamp::now()).await.unwrap(),
            "released once done"
        );
    }
}
