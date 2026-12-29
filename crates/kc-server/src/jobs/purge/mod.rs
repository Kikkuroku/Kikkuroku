mod sweep;

use std::time::Instant;

use async_trait::async_trait;
use futures::{StreamExt, stream};
use kc_model::{Tenant, Timestamp};
use kc_storage::{Page, StorageResult, Store};

use self::sweep::Sweep;
use crate::telemetry;

/// Whether a job may go on, asked between its steps.
#[async_trait]
pub trait Permit: Send + Sync {
    async fn holds(&self) -> bool;
}

/// The permit of a job nothing else runs: it always holds.
#[derive(Debug, Clone, Copy, Default)]
pub struct Unleased;

#[async_trait]
impl Permit for Unleased {
    async fn holds(&self) -> bool {
        true
    }
}

/// What a purge round did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PurgeRound {
    /// Expired entries removed.
    pub removed: u64,
    /// Tenants some of whose expired entries could not be removed; the next round tries again.
    pub failed_tenants: u64,
    /// The round ended early because its permit no longer held; the next round goes on.
    pub stopped: bool,
}

impl PurgeRound {
    fn and(self, other: Self) -> Self {
        Self {
            removed: self.removed.saturating_add(other.removed),
            failed_tenants: self.failed_tenants.saturating_add(other.failed_tenants),
            stopped: self.stopped || other.stopped,
        }
    }
}

pub(super) async fn purge_round(store: &dyn Store, permit: &dyn Permit) {
    let started = Instant::now();
    match purge_while(store, permit).await {
        Ok(round) if round.failed_tenants == 0 => {
            telemetry::purge_succeeded(round.removed, started.elapsed());
            if round.stopped {
                tracing::warn!(
                    removed = round.removed,
                    "purge stopped: the job's lease was lost"
                );
            }
        }
        Ok(round) => {
            telemetry::purge_failed(round.removed, started.elapsed());
            tracing::warn!(
                failed_tenants = round.failed_tenants,
                removed = round.removed,
                "purge failed for some tenants"
            );
        }
        Err(err) => {
            telemetry::purge_failed(0, started.elapsed());
            tracing::warn!(error = %err, "purge failed");
        }
    }
}

/// One purge round over all tenants, by a caller nothing else purges beside.
pub async fn purge_all(store: &dyn Store) -> StorageResult<PurgeRound> {
    purge_while(store, &Unleased).await
}

/// One purge round over all tenants, in batches each committed on its own, for as long as
/// `permit` holds. A tenant whose purge fails is counted and the round goes on with the next;
/// only failing to list the tenants fails the round.
pub async fn purge_while(store: &dyn Store, permit: &dyn Permit) -> StorageResult<PurgeRound> {
    let sys = store.begin_system().await?;
    let tenants = sys.tenants().list(Page::ALL).await?;
    sys.rollback().await?;
    Ok(stream::iter(tenants)
        .fold(PurgeRound::default(), |round, tenant| async move {
            if round.stopped {
                round
            } else {
                round.and(purge_tenant(store, &tenant, permit).await)
            }
        })
        .await)
}

async fn purge_tenant(store: &dyn Store, tenant: &Tenant, permit: &dyn Permit) -> PurgeRound {
    let now = Timestamp::now();
    let round = stream::iter(Sweep::ALL)
        .fold(PurgeRound::default(), |round, sweep| async move {
            if round.stopped {
                return round;
            }
            match sweep.all(store, tenant, now, permit).await {
                Ok(swept) => PurgeRound {
                    removed: round.removed.saturating_add(swept.removed),
                    stopped: swept.stopped,
                    ..round
                },
                Err(err) => {
                    tracing::warn!(tenant = %tenant.name, ?sweep, error = %err, "purge failed");
                    PurgeRound {
                        failed_tenants: 1,
                        ..round
                    }
                }
            }
        })
        .await;
    if round.removed > 0 {
        tracing::debug!(tenant = %tenant.name, removed = round.removed, "purged expired entries");
    }
    round
}
