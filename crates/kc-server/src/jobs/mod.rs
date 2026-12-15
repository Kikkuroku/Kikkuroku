use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use futures::{FutureExt, StreamExt};
use kc_cache::{CachedStore, Coherence};
use kc_model::{InstanceId, JobName};
use kc_storage::{StorageResult, Store};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::IntervalStream;
use tokio_util::sync::CancellationToken;

use crate::telemetry::Metrics;
use crate::theme::{self, ThemeCell};

mod claims;
mod event_outbox;
mod federation_sync;
mod lease;
mod outbox;
mod purge;

pub use self::event_outbox::{DeliveryRound, EventOutboxJob};
pub use self::federation_sync::{FederationSyncJob, FederationSyncRound};
pub use self::lease::Leased;
pub use self::outbox::{OutboxJob, OutboxRound, OutboxWaker};
pub use self::purge::{Permit, PurgeRound, Unleased, purge_all, purge_while};

/// Names of the jobs one instance runs at a time.
pub mod job {
    pub const PURGE: &str = "purge";
    /// The bootstrap and the startup import.
    pub const STARTUP: &str = "startup";
}

fn named(job: &'static str) -> JobName {
    JobName::from_builtin(job)
}

/// Rounds a job's lease lasts: an instance that stopped without releasing it is replaced after
/// at most this many rounds.
const LEASE_ROUNDS: u32 = 3;

/// How often an instance waiting for the startup's lease tries again, and its holder renews it.
const STARTUP_ROUND: Duration = Duration::from_secs(5);

/// Runs `work` on one instance at a time: `holder` waits until it holds the startup's lease,
/// keeps it while `work` runs and releases it then, so instances starting together bootstrap
/// and import one after the other.
pub async fn at_startup<T>(
    store: Arc<dyn Store>,
    holder: InstanceId,
    work: impl Future<Output = T>,
) -> StorageResult<T> {
    Leased::new(
        store,
        named(job::STARTUP),
        holder,
        STARTUP_ROUND.saturating_mul(LEASE_ROUNDS),
    )
    .alone(STARTUP_ROUND, work)
    .await
}

/// Periodically removes expired sessions, authentication sessions, single-use entries,
/// revocations, initial access tokens and events past their realm's retention, in every
/// tenant, until `shutdown` is cancelled. One instance purges at a time, `holder` while it
/// holds the purge's lease, which it renews while a round runs and between the batches it
/// removes.
pub fn spawn_purge(
    store: Arc<dyn Store>,
    holder: InstanceId,
    every: Duration,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    let lease = Leased::new(
        Arc::clone(&store),
        named(job::PURGE),
        holder,
        every.saturating_mul(LEASE_ROUNDS),
    );
    let permit = lease.clone();
    lease.spawn(every, shutdown, move || {
        let (store, permit) = (Arc::clone(&store), permit.clone());
        async move { purge::purge_round(store.as_ref(), &permit).await }
    })
}

/// Periodically drains buffered metric samples until `shutdown` is cancelled.
pub fn spawn_metrics_upkeep(
    metrics: Metrics,
    every: Duration,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    spawn_every(every, shutdown, move || {
        metrics.run_upkeep();
        std::future::ready(())
    })
}

/// Reads the operator's theme `directory` again `every` so often, swapping changed files into
/// `theme`.
pub fn spawn_theme_reload(
    theme: Arc<ThemeCell>,
    directory: PathBuf,
    every: Duration,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    spawn_every(every, shutdown, move || {
        let theme = theme.clone();
        let directory = directory.clone();
        async move { theme::reload(&theme, &directory).await }
    })
}

/// A cache that follows the invalidations of other instances.
pub trait FollowsInvalidations: Send + Sync {
    /// Applies invalidations until the bus ends the subscription.
    fn follow(&self) -> BoxFuture<'static, ()>;

    fn announce_start(&self);

    fn redeliver(&self) -> BoxFuture<'static, ()>;

    fn coherence(&self) -> Coherence;
}

impl<S: Store> FollowsInvalidations for CachedStore<S> {
    fn follow(&self) -> BoxFuture<'static, ()> {
        self.apply_invalidations().boxed()
    }

    fn announce_start(&self) {
        CachedStore::announce_start(self);
    }

    fn redeliver(&self) -> BoxFuture<'static, ()> {
        CachedStore::redeliver(self).boxed()
    }

    fn coherence(&self) -> Coherence {
        CachedStore::coherence(self)
    }
}

/// Applies the invalidations other instances publish to `cache` until `shutdown` is
/// cancelled, and sends those of `cache` the bus refused.
pub fn spawn_invalidations(
    cache: Arc<dyn FollowsInvalidations>,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    cache.announce_start();
    let following = cache.follow();
    let redelivery = spawn_every(REDELIVERY_INTERVAL, shutdown.clone(), move || {
        cache.redeliver()
    });
    tokio::spawn(
        shutdown
            .run_until_cancelled_owned(following)
            .then(|_| redelivery)
            .map(|_| ()),
    )
}

const REDELIVERY_INTERVAL: Duration = Duration::from_secs(1);

fn spawn_every<F, Fut>(every: Duration, shutdown: CancellationToken, run: F) -> JoinHandle<()>
where
    F: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(
        IntervalStream::new(tokio::time::interval(every))
            .take_until(shutdown.cancelled_owned())
            .for_each(move |_| run()),
    )
}
