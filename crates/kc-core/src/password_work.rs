//! Password hashing (Argon2) on the blocking thread pool, a bounded number of hashes at a time
//! in the process: each holds its memory cost while it runs, so a burst of logins waits for its
//! turn instead of exhausting the memory and the blocking pool. The line is bounded in length and
//! in time: callers hold what their request holds (a database transaction) while they wait, so a
//! caller that would wait too long is told to come back instead.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use kc_crypto::{CryptoError, CryptoResult};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The limit when none is set and the CPUs the process may use cannot be counted.
const FALLBACK_LIMIT: NonZeroUsize = NonZeroUsize::MIN;

/// Callers that may wait for each permit; one more is refused at once.
const WAITING_PER_PERMIT: usize = 2;
/// Bulk work (imports hashing many passwords in one request) takes at most one permit in this
/// many, rounded up, so that logins always find the others.
const BULK_SHARE: usize = 2;
/// The longest a caller waits for a permit.
const PATIENCE: Duration = Duration::from_secs(5);

mod refusal {
    pub(super) const LINE_FULL: &str = "too many password hashes are waiting";
    pub(super) const WAITED_TOO_LONG: &str = "no password hash could start in time";
}

static WORK: OnceLock<Work> = OnceLock::new();

/// Hashes the process computes, at most `limit` at once.
struct Work {
    permits: Arc<Semaphore>,
    limit: NonZeroUsize,
    waiting: Arc<AtomicUsize>,
    /// The most callers that wait at once.
    line: usize,
    patience: Duration,
    /// The permits bulk work may hold at once.
    bulk: Arc<Semaphore>,
}

impl Work {
    fn new(limit: NonZeroUsize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(limit.get())),
            limit,
            waiting: Arc::new(AtomicUsize::new(0)),
            line: limit.get().saturating_mul(WAITING_PER_PERMIT),
            patience: PATIENCE,
            bulk: Arc::new(Semaphore::new(limit.get().div_ceil(BULK_SHARE))),
        }
    }

    fn load(&self) -> PasswordWorkLoad {
        PasswordWorkLoad {
            limit: self.limit,
            running: self
                .limit
                .get()
                .saturating_sub(self.permits.available_permits()),
            waiting: self.waiting.load(Ordering::Relaxed),
        }
    }

    async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> CryptoResult<T> {
        let permit = match Arc::clone(&self.permits).try_acquire_owned() {
            Ok(free) => free,
            Err(_) => self.awaited().await?,
        };
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        })
        .await
        .map_err(|stopped| CryptoError::internal(stopped.to_string()))
    }

    /// Runs `job` as bulk work: like [`Work::run`], once fewer bulk jobs than their share run.
    async fn run_bulk<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> CryptoResult<T> {
        let acquiring = Arc::clone(&self.bulk).acquire_owned();
        let _turn = tokio::time::timeout(self.patience, acquiring)
            .await
            .map_err(|_| CryptoError::busy(refusal::WAITED_TOO_LONG))?
            .map_err(|closed| CryptoError::internal(closed.to_string()))?;
        self.run(job).await
    }

    /// A permit once one comes free, for a caller that joins the line.
    async fn awaited(&self) -> CryptoResult<OwnedSemaphorePermit> {
        let _waiting = Waiting::join(&self.waiting, self.line)
            .ok_or_else(|| CryptoError::busy(refusal::LINE_FULL))?;
        let acquiring = Arc::clone(&self.permits).acquire_owned();
        tokio::time::timeout(self.patience, acquiring)
            .await
            .map_err(|_| CryptoError::busy(refusal::WAITED_TOO_LONG))?
            .map_err(|closed| CryptoError::internal(closed.to_string()))
    }
}

/// Counts a caller waiting for a permit, also when its future is dropped while it waits.
struct Waiting(Arc<AtomicUsize>);

impl Waiting {
    /// Counted among `waiting`, unless `line` callers wait already.
    fn join(waiting: &Arc<AtomicUsize>, line: usize) -> Option<Self> {
        let joined = Self(Arc::clone(waiting));
        let now = waiting.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        (now <= line).then_some(joined)
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The hashes the process computes at most at once, and those running and waiting now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordWorkLoad {
    pub limit: NonZeroUsize,
    pub running: usize,
    pub waiting: usize,
}

/// Sets how many password hashes the process computes at once. Takes effect only before the
/// first hash and before any other limit; returns whether it did. Unset, the limit is the
/// number of CPUs the process may use.
pub fn limit_password_work(limit: NonZeroUsize) -> bool {
    WORK.set(Work::new(limit)).is_ok()
}

fn work() -> &'static Work {
    WORK.get_or_init(|| Work::new(std::thread::available_parallelism().unwrap_or(FALLBACK_LIMIT)))
}

/// The current load of password hashing.
pub fn password_work_load() -> PasswordWorkLoad {
    work().load()
}

/// Runs `job`, hashing or verifying passwords, on the blocking thread pool once fewer hashes
/// than the limit run. The permit is held until `job` ends, also when the caller stops
/// waiting for it. Fails with `Busy`, without running `job`, when twice as many callers as
/// the limit wait already or no permit came free within five seconds, and with `Internal` when
/// `job` did not finish (it panicked).
pub async fn password_work<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
) -> CryptoResult<T> {
    work().run(job).await
}

/// Runs `job` like [`password_work`], as bulk work: one request hashing many passwords, such as
/// an import. Bulk work holds at most half of the permits at once (at least one), so a login
/// never waits behind more than that many of its hashes. Fails with `Busy` as well when no bulk
/// permit came free within five seconds.
pub async fn bulk_password_work<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
) -> CryptoResult<T> {
    work().run_bulk(job).await
}

#[cfg(test)]
mod tests {
    use std::sync::{Barrier, mpsc};
    use std::time::Duration;

    use futures::future::join_all;
    use kc_crypto::CryptoErrorKind;

    use super::*;

    const LIMIT: NonZeroUsize = NonZeroUsize::new(2).unwrap();
    const HOLD: Duration = Duration::from_millis(50);
    /// Callers per permit.
    const CROWD: usize = 3;

    #[tokio::test(flavor = "multi_thread")]
    async fn no_more_than_the_limit_hash_at_once_and_the_rest_wait() {
        let work = Arc::new(Work::new(LIMIT));
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let jobs = (0..LIMIT.get() * CROWD).map(|_| {
            let (work, running, most) =
                (Arc::clone(&work), Arc::clone(&running), Arc::clone(&most));
            async move {
                work.run(move || {
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(HOLD);
                    running.fetch_sub(1, Ordering::SeqCst);
                })
                .await
            }
        });
        let all = tokio::spawn(join_all(jobs));
        tokio::time::sleep(HOLD / 2).await;
        assert_eq!(
            work.load(),
            PasswordWorkLoad {
                limit: LIMIT,
                running: LIMIT.get(),
                waiting: LIMIT.get() * (CROWD - 1),
            }
        );
        assert!(all.await.unwrap().iter().all(Result::is_ok));
        assert_eq!(most.load(Ordering::SeqCst), LIMIT.get());
        assert_eq!(work.load().waiting, 0);
    }

    /// Jobs holding every permit of `work` until the returned senders are dropped.
    struct Held {
        release: Vec<mpsc::Sender<()>>,
        jobs: Vec<tokio::task::JoinHandle<()>>,
    }

    impl Held {
        async fn of(work: &Arc<Work>) -> Self {
            let (release, jobs) = (0..LIMIT.get())
                .map(|_| {
                    let (release, released) = mpsc::channel::<()>();
                    let work = Arc::clone(work);
                    let job = tokio::spawn(async move {
                        work.run(move || {
                            let _ = released.recv();
                        })
                        .await
                        .unwrap();
                    });
                    (release, job)
                })
                .unzip();
            while work.load().running < LIMIT.get() {
                tokio::task::yield_now().await;
            }
            Self { release, jobs }
        }

        async fn released(self) {
            drop(self.release);
            assert!(join_all(self.jobs).await.iter().all(Result::is_ok));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_caller_beyond_the_line_is_refused_at_once() {
        let work = Arc::new(Work {
            patience: Duration::from_secs(60),
            ..Work::new(LIMIT)
        });
        let held = Held::of(&work).await;
        let line: Vec<_> = (0..work.line)
            .map(|_| {
                let work = Arc::clone(&work);
                tokio::spawn(async move { work.run(|| ()).await })
            })
            .collect();
        while work.load().waiting < work.line {
            tokio::task::yield_now().await;
        }
        let refused = tokio::time::timeout(HOLD, work.run(|| ())).await.unwrap();
        assert_eq!(refused.unwrap_err().kind(), CryptoErrorKind::Busy);
        assert_eq!(work.load().waiting, work.line);
        held.released().await;
        assert!(
            join_all(line)
                .await
                .into_iter()
                .all(|job| job.is_ok_and(|ran| ran.is_ok()))
        );
        assert_eq!(work.load().waiting, 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_caller_that_waits_too_long_is_refused() {
        let work = Arc::new(Work {
            patience: HOLD,
            ..Work::new(LIMIT)
        });
        let held = Held::of(&work).await;
        let refused = tokio::time::timeout(HOLD * 20, work.run(|| ()))
            .await
            .unwrap();
        assert_eq!(refused.unwrap_err().kind(), CryptoErrorKind::Busy);
        assert_eq!(work.load().waiting, 0);
        held.released().await;
        assert_eq!(work.run(|| 7).await.unwrap(), 7);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bulk_work_leaves_permits_to_the_others() {
        let work = Arc::new(Work {
            patience: HOLD,
            ..Work::new(LIMIT)
        });
        let (release, released) = mpsc::channel::<()>();
        let bulk = {
            let work = Arc::clone(&work);
            tokio::spawn(async move {
                work.run_bulk(move || {
                    let _ = released.recv();
                })
                .await
            })
        };
        while work.load().running < 1 {
            tokio::task::yield_now().await;
        }
        let second = tokio::time::timeout(HOLD * 20, work.run_bulk(|| ()))
            .await
            .unwrap();
        assert_eq!(second.unwrap_err().kind(), CryptoErrorKind::Busy);
        assert_eq!(work.run(|| 7).await.unwrap(), 7);
        drop(release);
        assert!(bulk.await.unwrap().is_ok());
        assert_eq!(work.run_bulk(|| 8).await.unwrap(), 8);
    }

    #[tokio::test]
    async fn a_job_that_panics_is_an_error_for_its_caller() {
        let work = Work::new(LIMIT);
        let failed = work.run(|| -> u32 { panic!("argon2 failed") }).await;
        assert_eq!(failed.unwrap_err().kind(), CryptoErrorKind::Internal);
        assert_eq!(work.load().running, 0, "the permit was returned");
        assert_eq!(work.run(|| 7).await.unwrap(), 7);
    }

    #[tokio::test]
    async fn a_caller_that_stops_waiting_is_no_longer_counted() {
        let work = Arc::new(Work::new(LIMIT));
        let release = Arc::new(Barrier::new(LIMIT.get() + 1));
        let held: Vec<_> = (0..LIMIT.get())
            .map(|_| {
                let (work, release) = (Arc::clone(&work), Arc::clone(&release));
                tokio::spawn(async move { work.run(move || release.wait()).await })
            })
            .collect();
        while work.load().running < LIMIT.get() {
            tokio::task::yield_now().await;
        }
        let impatient = tokio::time::timeout(HOLD, work.run(|| ())).await;
        assert!(impatient.is_err(), "no permit was free");
        assert_eq!(work.load().waiting, 0);
        tokio::task::spawn_blocking(move || release.wait())
            .await
            .unwrap();
        assert!(
            join_all(held)
                .await
                .into_iter()
                .all(|job| job.is_ok_and(|ran| ran.is_ok()))
        );
        assert_eq!(work.load().running, 0);
    }
}
