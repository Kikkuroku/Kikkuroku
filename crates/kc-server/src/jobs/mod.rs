use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{TimeDelta, Utc};
use futures::future::BoxFuture;
use futures::{FutureExt, StreamExt, TryStreamExt, stream};
use kc_cache::{CachedStore, Coherence};
use kc_core::counted_since;
use kc_model::{InstanceId, JobName, Realm, SaturatingTime, Tenant, Timestamp};
use kc_storage::{Page, StorageResult, Store, TenantTransaction};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::IntervalStream;
use tokio_util::sync::CancellationToken;

use crate::telemetry::{self, Metrics};
use crate::theme::{self, ThemeCell};

mod claims;
mod event_outbox;
mod federation_sync;
mod lease;
mod outbox;

pub use self::event_outbox::{DeliveryRound, EventOutboxJob};
pub use self::federation_sync::{FederationSyncJob, FederationSyncRound};
pub use self::lease::Leased;
pub use self::outbox::{OutboxJob, OutboxRound, OutboxWaker};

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
/// holds the purge's lease.
pub fn spawn_purge(
    store: Arc<dyn Store>,
    holder: InstanceId,
    every: Duration,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    Leased::new(
        Arc::clone(&store),
        named(job::PURGE),
        holder,
        every.saturating_mul(LEASE_ROUNDS),
    )
    .spawn(every, shutdown, move || {
        let store = Arc::clone(&store);
        async move { purge_round(store.as_ref()).await }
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

async fn purge_round(store: &dyn Store) {
    let started = Instant::now();
    match purge_all(store).await {
        Ok(removed) => telemetry::purge_succeeded(removed, started.elapsed()),
        Err(err) => {
            telemetry::purge_failed(started.elapsed());
            tracing::warn!(error = %err, "purge failed");
        }
    }
}

/// One purge round over all tenants; returns how many entries were removed.
pub async fn purge_all(store: &dyn Store) -> StorageResult<u64> {
    let sys = store.begin_system().await?;
    let tenants = sys.tenants().list(Page::ALL).await?;
    sys.rollback().await?;
    stream::iter(tenants)
        .then(|tenant| async move { purge_tenant(store, &tenant).await })
        .try_fold(0_u64, |total, removed| async move {
            Ok(total.saturating_add(removed))
        })
        .await
}

async fn purge_tenant(store: &dyn Store, tenant: &Tenant) -> StorageResult<u64> {
    let now = Utc::now();
    let tx = store.begin(tenant.context()).await?;
    let expired = [
        tx.revoked_tokens().purge(now).await?,
        tx.client_initial_access().purge(now).await?,
        tx.user_sessions().purge(now).await?,
        tx.single_use().purge(now).await?,
        tx.authentication_sessions().purge(now).await?,
        tx.organization_invitations().purge(now).await?,
    ]
    .into_iter()
    .fold(0_u64, u64::saturating_add);
    let realms = tx.realms().list().await?;
    let scoped = tx.as_ref();
    let of_realms = stream::iter(realms)
        .then(|realm| async move { purge_realm(scoped, &realm, now).await })
        .try_fold(0_u64, |total, removed| async move {
            Ok(total.saturating_add(removed))
        })
        .await?;
    tx.commit().await?;
    let removed = expired.saturating_add(of_realms);
    if removed > 0 {
        tracing::debug!(tenant = %tenant.name, removed, "purged expired entries");
    }
    Ok(removed)
}

/// Removes the realm's events older than its retention, and the lockout records its brute-force
/// protection no longer counts.
async fn purge_realm(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    now: Timestamp,
) -> StorageResult<u64> {
    let events = purge_events(tx, realm, now).await?;
    let failures = match counted_since(&realm.brute_force, now) {
        Some(before) => {
            tx.login_failures()
                .purge(realm.context(), before, now)
                .await?
        }
        None => 0,
    };
    Ok(events.saturating_add(failures))
}

/// Removes events older than the realm's retention.
async fn purge_events(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    now: Timestamp,
) -> StorageResult<u64> {
    let cutoff = |retention: Option<Duration>| {
        retention
            .and_then(|retention| TimeDelta::from_std(retention).ok())
            .map(|retention| now.saturating_sub(retention))
    };
    let settings = &realm.events;
    let login = match cutoff(settings.login_events.as_ref().and_then(|s| s.expiration)) {
        Some(before) => tx.events().purge_login(realm.context(), before).await?,
        None => 0,
    };
    let admin = match cutoff(settings.admin_events.as_ref().and_then(|s| s.expiration)) {
        Some(before) => tx.events().purge_admin(realm.context(), before).await?,
        None => 0,
    };
    Ok(login.saturating_add(admin))
}
