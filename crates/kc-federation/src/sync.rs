use std::collections::BTreeSet;

use kc_model::{ComponentId, Realm, Timestamp, User, UserOrigin};
use kc_storage::{OriginFilter, Page, Store, UserQuery};

use crate::error::{FederationError, FederationErrorKind, FederationResult};
use crate::federations::{Federations, configured, imported};
use crate::provider::FederatedUser;
use crate::vocabulary::{SYNC_BATCH, SYNC_PAGE};

/// Which of a provider's users a sync reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    /// Every user; the copies of users the provider no longer has are deleted.
    Full,
    /// The users the provider changed since then.
    Changed { since: Timestamp },
}

/// What a sync did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    /// Users imported for the first time.
    pub added: u64,
    /// Imported copies refreshed.
    pub refreshed: u64,
    /// Imported copies deleted, their users gone from the provider.
    pub removed: u64,
    /// Users that could not be imported, e.g. clashing with another user of the realm.
    pub failed: u64,
}

impl SyncOutcome {
    fn plus(self, other: Self) -> Self {
        Self {
            added: self.added + other.added,
            refreshed: self.refreshed + other.refreshed,
            removed: self.removed + other.removed,
            failed: self.failed + other.failed,
        }
    }
}

impl Federations {
    /// Imports or refreshes the users of `provider` that `mode` reads, a batch per
    /// transaction; a full sync then deletes the copies of the provider's other users.
    pub async fn sync(
        &self,
        store: &dyn Store,
        realm: &Realm,
        provider: ComponentId,
        mode: SyncMode,
        now: Timestamp,
    ) -> FederationResult<SyncOutcome> {
        let tenant = realm.context().tenant();
        let tx = store.begin(tenant).await?;
        let component = tx
            .components()
            .get(realm.context(), provider)
            .await?
            .ok_or_else(|| {
                FederationError::new(FederationErrorKind::Misconfigured, "no such provider")
            })?;
        let (kind, settings) = self.known(&component).ok_or_else(|| {
            FederationError::new(
                FederationErrorKind::Misconfigured,
                format!("no {} user federation is installed", component.provider()),
            )
        })?;
        if !settings.enabled {
            return Err(FederationError::new(
                FederationErrorKind::Misconfigured,
                "the provider is disabled",
            ));
        }
        let provider = configured(tx.as_ref(), realm, component, settings).await?;
        tx.rollback().await?;
        let since = match mode {
            SyncMode::Full => None,
            SyncMode::Changed { since } => Some(since),
        };
        let users = kind.users(provider.provider(), since).await?;
        let mut outcome = SyncOutcome::default();
        for batch in users.chunks(SYNC_BATCH) {
            let tx = store.begin(tenant).await?;
            let mut done = SyncOutcome::default();
            for found in batch {
                done = match imported(tx.as_ref(), realm, &provider, found.clone(), now).await {
                    Ok((_, true)) => done.plus(SyncOutcome {
                        added: 1,
                        ..SyncOutcome::default()
                    }),
                    Ok((_, false)) => done.plus(SyncOutcome {
                        refreshed: 1,
                        ..SyncOutcome::default()
                    }),
                    Err(err) if err.kind() == FederationErrorKind::Conflict => {
                        tracing::warn!(provider = %provider.component.name, user = %found.username, error = %err, "federated user not imported");
                        done.plus(SyncOutcome {
                            failed: 1,
                            ..SyncOutcome::default()
                        })
                    }
                    Err(err) => return Err(err),
                };
            }
            tx.commit().await?;
            outcome = outcome.plus(done);
        }
        if mode == SyncMode::Full {
            let removed = removed_absent(store, realm, provider.component.id, &users).await?;
            outcome = outcome.plus(SyncOutcome {
                removed,
                ..SyncOutcome::default()
            });
        }
        Ok(outcome)
    }
}

/// Deletes the users imported from `provider` that are not among `present`; returns how many.
async fn removed_absent(
    store: &dyn Store,
    realm: &Realm,
    provider: ComponentId,
    present: &[FederatedUser],
) -> FederationResult<u64> {
    let present: BTreeSet<&str> = present
        .iter()
        .map(|user| user.external_id.as_str())
        .collect();
    let tenant = realm.context().tenant();
    let mut after = None;
    let mut removed = 0;
    loop {
        let tx = store.begin(tenant).await?;
        let query = UserQuery {
            origin: Some(OriginFilter::FederatedBy(provider)),
            after: after.clone(),
            ..UserQuery::default()
        };
        let page = tx
            .users()
            .search(realm.context(), &query, Page::first(SYNC_PAGE))
            .await?;
        let Some(last) = page.last() else {
            tx.rollback().await?;
            return Ok(removed);
        };
        after = Some(last.username.clone());
        let absent: Vec<&User> = page
            .iter()
            .filter(|user| match &user.origin {
                UserOrigin::Federated(link) => !present.contains(link.external_id.as_str()),
                _ => false,
            })
            .collect();
        for user in &absent {
            tx.users().delete(realm.context(), user.id).await?;
        }
        tx.commit().await?;
        removed += u64::try_from(absent.len()).unwrap_or(u64::MAX);
    }
}
