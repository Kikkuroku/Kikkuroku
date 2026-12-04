use std::time::Duration;

use chrono::TimeDelta;
use futures::{FutureExt, StreamExt, TryStreamExt, stream};
use kc_federation::SyncMode;
use kc_model::vocabulary::component;
use kc_model::{Component, ProviderId, Realm, SaturatingTime, SingleUseEntry, Tenant, Timestamp};
use kc_storage::{ComponentQuery, ErrorKind, StorageResult};

use super::FederationSyncJob;

/// Names of the single-use entries claiming syncs: `federation-sync:<provider>:<mode>`.
mod vocabulary {
    pub(super) const CLAIM_PREFIX: &str = "federation-sync";
    pub(super) const CLAIM_SEPARATOR: &str = ":";
    pub(super) const FULL: &str = "full";
    pub(super) const CHANGED: &str = "changed";
}

/// A changed-users sync reads the changes of this many periods: a late round misses none.
const CHANGED_PERIODS: i32 = 2;

/// A sync a provider schedules, not yet claimed.
pub(super) struct Due {
    pub(super) realm: Realm,
    pub(super) provider: Component,
    pub(super) mode: SyncMode,
    pub(super) name: &'static str,
    pub(super) period: Duration,
}

impl FederationSyncJob {
    /// The syncs the enabled providers of the tenant's realms schedule, whether or not an
    /// instance holds their claims.
    pub(super) async fn due_syncs(
        &self,
        tenant: &Tenant,
        now: Timestamp,
    ) -> StorageResult<Vec<Due>> {
        let provider_type = ProviderId::from_builtin(component::USER_FEDERATION);
        let query = ComponentQuery {
            provider_type: Some(provider_type),
            ..ComponentQuery::default()
        };
        let tx = self.store.begin(tenant.context()).await?;
        let realms = tx.realms().list().await?;
        let listed: Vec<(Realm, Vec<Component>)> = stream::iter(realms)
            .then(|realm| {
                let providers = tx.components().list(realm.context(), &query);
                async move { providers.await.map(|providers| (realm, providers)) }.boxed()
            })
            .try_collect()
            .await?;
        tx.rollback().await?;
        Ok(listed
            .into_iter()
            .flat_map(|(realm, providers)| {
                providers
                    .into_iter()
                    .flat_map(|provider| self.scheduled(&realm, &provider, now))
                    .collect::<Vec<Due>>()
            })
            .collect())
    }

    /// The syncs `provider` schedules; none when it is disabled.
    fn scheduled(&self, realm: &Realm, provider: &Component, now: Timestamp) -> Vec<Due> {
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
        full.into_iter()
            .chain(changed)
            .map(|(mode, name, period)| Due {
                realm: realm.clone(),
                provider: provider.clone(),
                mode,
                name,
                period,
            })
            .collect()
    }

    /// Whether this instance claimed `sync` until its period passed: it was due and no other
    /// instance took it first.
    pub(super) async fn claimed(&self, sync: &Due, now: Timestamp) -> StorageResult<bool> {
        let Ok(period) = TimeDelta::from_std(sync.period) else {
            return Ok(false);
        };
        let key = [
            vocabulary::CLAIM_PREFIX,
            &sync.provider.id.to_string(),
            sync.name,
        ]
        .join(vocabulary::CLAIM_SEPARATOR);
        let context = sync.realm.context();
        let tx = self.store.begin(context.tenant()).await?;
        let claimed = tx
            .single_use()
            .put_if_absent(
                SingleUseEntry::new(context, key, now.saturating_add(period)),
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
