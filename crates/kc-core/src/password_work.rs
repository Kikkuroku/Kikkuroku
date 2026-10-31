//! Password hashing (Argon2) on the blocking thread pool, a bounded number of hashes at a time
//! in the process: each holds its memory cost while it runs, so a burst of logins waits for its
//! turn instead of exhausting the memory and the blocking pool.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use kc_crypto::{CryptoError, CryptoResult};
use tokio::sync::Semaphore;

/// The limit when none is set and the CPUs the process may use cannot be counted.
const FALLBACK_LIMIT: NonZeroUsize = NonZeroUsize::MIN;

static WORK: OnceLock<Work> = OnceLock::new();

/// Hashes the process computes, at most `limit` at once.
struct Work {
    permits: Arc<Semaphore>,
    limit: NonZeroUsize,
    waiting: Arc<AtomicUsize>,
}

impl Work {
    fn new(limit: NonZeroUsize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(limit.get())),
            limit,
            waiting: Arc::new(AtomicUsize::new(0)),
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
        let waiting = Waiting::new(Arc::clone(&self.waiting));
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|closed| CryptoError::internal(closed.to_string()))?;
        drop(waiting);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        })
        .await
        .map_err(|stopped| CryptoError::internal(stopped.to_string()))
    }
}

/// Counts a caller waiting for a permit, also when its future is dropped while it waits.
struct Waiting(Arc<AtomicUsize>);

impl Waiting {
    fn new(waiting: Arc<AtomicUsize>) -> Self {
        waiting.fetch_add(1, Ordering::Relaxed);
        Self(waiting)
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
/// waiting for it. Fails with `Internal` when `job` did not finish (it panicked).
pub async fn password_work<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
) -> CryptoResult<T> {
    work().run(job).await
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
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
