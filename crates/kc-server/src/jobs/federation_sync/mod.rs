mod lanes;
mod schedule;
mod syncing;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use futures::{StreamExt, stream};
use kc_federation::Federations;
use kc_model::{Tenant, Timestamp};
use kc_storage::{Page, StorageResult, Store};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::IntervalStream;
use tokio_util::sync::CancellationToken;

use self::lanes::Lanes;
use crate::state::AppState;

/// Syncs running at once on an instance, each of another tenant.
const SYNCS_AT_ONCE: usize = 4;
/// The longest one sync runs unless the job is given another limit.
const DEFAULT_MAX_RUN: Duration = Duration::from_secs(30 * 60);

/// Syncs user federation providers on their schedules. Every tenant has a lane that runs its
/// due syncs one after another, each once the lane holds one of the instance's
/// [`SYNCS_AT_ONCE`] places, which are handed out in the order they were asked for: no tenant
/// holds more than one. A sync is claimed when it gets its place, by a single-use entry that
/// lives for the provider's period: one instance runs it, for no longer than the period or the
/// job's longest run, and the next is due once the entry expired.
#[derive(Clone)]
pub struct FederationSyncJob {
    store: Arc<dyn Store>,
    federations: Federations,
    max_run: Duration,
    slots: Arc<Semaphore>,
    lanes: Lanes,
    stop: CancellationToken,
}

impl fmt::Debug for FederationSyncJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FederationSyncJob")
            .field("federations", &self.federations)
            .field("max_run", &self.max_run)
            .finish_non_exhaustive()
    }
}

/// What a round did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FederationSyncRound {
    pub synced: u64,
    pub failed: u64,
}

impl FederationSyncRound {
    const SYNCED: Self = Self {
        synced: 1,
        failed: 0,
    };
    const FAILED: Self = Self {
        synced: 0,
        failed: 1,
    };

    fn and(self, other: Self) -> Self {
        Self {
            synced: self.synced.saturating_add(other.synced),
            failed: self.failed.saturating_add(other.failed),
        }
    }
}

impl FederationSyncJob {
    pub fn new(store: Arc<dyn Store>, federations: Federations) -> Self {
        Self {
            store,
            federations,
            max_run: DEFAULT_MAX_RUN,
            slots: Arc::new(Semaphore::new(SYNCS_AT_ONCE)),
            lanes: Lanes::default(),
            stop: CancellationToken::new(),
        }
    }

    /// `self` ending every sync after `max_run`, however long its period is.
    #[must_use]
    pub fn with_max_run(self, max_run: Duration) -> Self {
        Self { max_run, ..self }
    }

    /// The job with the state's store, the federations its logins use and the longest run of
    /// `jobs.federation_sync_max_run_secs`.
    pub fn for_state(state: &AppState) -> Self {
        Self::new(
            state.shared_store(),
            state.oidc().login.federations().clone(),
        )
        .with_max_run(Duration::from_secs(
            state.config().jobs.federation_sync_max_run_secs.get(),
        ))
    }

    /// Starts a round every `every` until `shutdown` is cancelled, which also stops the syncs
    /// in progress between their transactions; ends once they stopped. A round waits for no
    /// sync: it leaves out the tenants whose earlier syncs still run.
    pub fn spawn(self, every: Duration, shutdown: CancellationToken) -> JoinHandle<()> {
        let job = Self {
            stop: shutdown.clone(),
            ..self
        };
        tokio::spawn(
            IntervalStream::new(tokio::time::interval(every))
                .take_until(shutdown.cancelled_owned())
                .then(move |_| {
                    let job = job.clone();
                    async move {
                        job.start(Utc::now()).await.unwrap_or_else(|err| {
                            tracing::warn!(error = %err, "user federation sync round failed");
                            Vec::new()
                        })
                    }
                })
                .flat_map(stream::iter)
                .for_each_concurrent(None, |lane| async move {
                    lane.await.ok();
                }),
        )
    }

    /// Runs the syncs due at `now` in every tenant that has none running from an earlier
    /// round, and waits for them: a directory that stalls holds up its own tenant's syncs
    /// only, for no longer than the longest run.
    pub async fn round(&self, now: Timestamp) -> StorageResult<FederationSyncRound> {
        let lanes = self.start(now).await?;
        Ok(stream::iter(lanes)
            .then(|lane| async move {
                lane.await.unwrap_or_else(|err| {
                    tracing::warn!(error = %err, "a tenant's user federation syncs stopped");
                    FederationSyncRound::default()
                })
            })
            .fold(FederationSyncRound::default(), |round, lane| async move {
                round.and(lane)
            })
            .await)
    }

    /// Starts the lane of every tenant that has none running.
    async fn start(&self, now: Timestamp) -> StorageResult<Vec<JoinHandle<FederationSyncRound>>> {
        let sys = self.store.begin_system().await?;
        let tenants = sys.tenants().list(Page::ALL).await?;
        sys.rollback().await?;
        Ok(self
            .lanes
            .enter(tenants, |tenant| tenant.id)
            .await
            .into_iter()
            .map(|(tenant, running)| {
                let job = self.clone();
                tokio::spawn(async move {
                    let round = job
                        .stop
                        .run_until_cancelled(job.lane(&tenant, now))
                        .await
                        .unwrap_or_default();
                    drop(running);
                    round
                })
            })
            .collect())
    }

    /// Runs the tenant's syncs due at `now` one after another.
    async fn lane(&self, tenant: &Tenant, now: Timestamp) -> FederationSyncRound {
        let due = self.due_syncs(tenant, now).await.unwrap_or_else(|err| {
            tracing::warn!(tenant = %tenant.name, error = %err, "cannot read the user federation syncs due");
            Vec::new()
        });
        stream::iter(due)
            .then(|sync| async move { self.attempt(&sync, now).await })
            .fold(FederationSyncRound::default(), |round, sync| async move {
                round.and(sync)
            })
            .await
    }
}
