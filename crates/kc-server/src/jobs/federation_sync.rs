use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use kc_federation::{Federations, SyncMode};
use kc_model::vocabulary::component;
use kc_model::{Component, ProviderId, Realm, SaturatingTime, SingleUseEntry, Tenant, Timestamp};
use kc_storage::{ComponentQuery, ErrorKind, Page, StorageResult, Store};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::spawn_every;
use crate::state::AppState;

/// Names of the single-use entries claiming syncs: `federation-sync:<provider>:<mode>`.
mod vocabulary {
    pub(super) const CLAIM_PREFIX: &str = "federation-sync";
    pub(super) const CLAIM_SEPARATOR: &str = ":";
    pub(super) const FULL: &str = "full";
    pub(super) const CHANGED: &str = "changed";
}

/// A changed-users sync reads the changes of this many periods: a late round misses none.
const CHANGED_PERIODS: i32 = 2;

/// Syncs user federation providers on their schedules. A due sync is claimed by a single-use
/// entry that lives for the provider's period: one instance runs it, and the next is due once
/// the entry expired.
#[derive(Clone)]
pub struct FederationSyncJob {
    store: Arc<dyn Store>,
    federations: Federations,
}

impl fmt::Debug for FederationSyncJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FederationSyncJob")
            .field("federations", &self.federations)
            .finish_non_exhaustive()
    }
}

/// What a round did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FederationSyncRound {
    pub synced: u64,
    pub failed: u64,
}

impl FederationSyncJob {
    pub fn new(store: Arc<dyn Store>, federations: Federations) -> Self {
        Self { store, federations }
    }

    /// The job with the state's store and the federations its logins use.
    pub fn for_state(state: &AppState) -> Self {
        Self::new(
            state.shared_store(),
            state.oidc().login.federations().clone(),
        )
    }

    /// Runs rounds every `every` until `shutdown` is cancelled, which also stops a sync in
    /// progress between its transactions.
    pub fn spawn(self, every: Duration, shutdown: CancellationToken) -> JoinHandle<()> {
        let stop = shutdown.clone();
        spawn_every(every, shutdown, move || {
            let job = self.clone();
            let stop = stop.clone();
            async move {
                if let Some(Err(err)) = stop.run_until_cancelled(job.round(Utc::now())).await {
                    tracing::warn!(error = %err, "user federation sync round failed");
                }
            }
        })
    }

    /// Runs the syncs due at `now` in every realm of every tenant.
    pub async fn round(&self, now: Timestamp) -> StorageResult<FederationSyncRound> {
        let sys = self.store.begin_system().await?;
        let tenants = sys.tenants().list(Page::ALL).await?;
        sys.rollback().await?;
        let mut round = FederationSyncRound::default();
        for tenant in tenants {
            let tx = self.store.begin(tenant.context()).await?;
            let realms = tx.realms().list().await?;
            tx.rollback().await?;
            for realm in realms {
                round = self.realm_round(&tenant, &realm, now, round).await?;
            }
        }
        Ok(round)
    }

    async fn realm_round(
        &self,
        tenant: &Tenant,
        realm: &Realm,
        now: Timestamp,
        round: FederationSyncRound,
    ) -> StorageResult<FederationSyncRound> {
        let provider_type = ProviderId::from_builtin(component::USER_FEDERATION);
        let tx = self.store.begin(tenant.context()).await?;
        let providers = tx
            .components()
            .list(
                realm.context(),
                &ComponentQuery {
                    provider_type: Some(provider_type),
                    ..ComponentQuery::default()
                },
            )
            .await?;
        tx.rollback().await?;
        let mut round = round;
        for provider in providers {
            for (mode, name, period) in self.due(&provider, now) {
                if !self.claimed(realm, &provider, name, period, now).await? {
                    continue;
                }
                round = match self
                    .federations
                    .sync(self.store.as_ref(), realm, provider.id, mode, now)
                    .await
                {
                    Ok(outcome) => {
                        tracing::info!(provider = %provider.name, mode = name, added = outcome.added, refreshed = outcome.refreshed, removed = outcome.removed, failed = outcome.failed, "user federation synced");
                        FederationSyncRound {
                            synced: round.synced + 1,
                            ..round
                        }
                    }
                    Err(err) => {
                        tracing::warn!(provider = %provider.name, mode = name, error = %err, "user federation sync failed");
                        FederationSyncRound {
                            failed: round.failed + 1,
                            ..round
                        }
                    }
                };
            }
        }
        Ok(round)
    }

    /// The syncs `provider` schedules, with their names and periods; none when it is disabled.
    fn due(&self, provider: &Component, now: Timestamp) -> Vec<(SyncMode, &'static str, Duration)> {
        let Some(settings) = self
            .federations
            .settings(provider)
            .filter(|settings| settings.enabled)
        else {
            return Vec::new();
        };
        let changed = settings.sync.changed_every.and_then(|period| {
            let lookback = TimeDelta::from_std(period)
                .ok()?
                .checked_mul(CHANGED_PERIODS)
                .unwrap_or(TimeDelta::MAX);
            Some((
                SyncMode::Changed {
                    since: now.saturating_sub(lookback),
                },
                vocabulary::CHANGED,
                period,
            ))
        });
        let full = settings
            .sync
            .full_every
            .map(|period| (SyncMode::Full, vocabulary::FULL, period));
        full.into_iter().chain(changed).collect()
    }

    /// Whether this instance claimed the sync `name` of `provider` until `period` passed.
    async fn claimed(
        &self,
        realm: &Realm,
        provider: &Component,
        name: &str,
        period: Duration,
        now: Timestamp,
    ) -> StorageResult<bool> {
        let Ok(period) = TimeDelta::from_std(period) else {
            return Ok(false);
        };
        let key = [vocabulary::CLAIM_PREFIX, &provider.id.to_string(), name]
            .join(vocabulary::CLAIM_SEPARATOR);
        let tx = self.store.begin(realm.context().tenant()).await?;
        let claimed = tx
            .single_use()
            .put_if_absent(
                SingleUseEntry::new(realm.context(), key, now.saturating_add(period)),
                now,
            )
            .await?;
        match tx.commit().await {
            Ok(()) => Ok(claimed),
            Err(err) if matches!(err.kind(), ErrorKind::Duplicate | ErrorKind::Conflict) => {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }
}
