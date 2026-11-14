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
            added: self.added.saturating_add(other.added),
            refreshed: self.refreshed.saturating_add(other.refreshed),
            removed: self.removed.saturating_add(other.removed),
            failed: self.failed.saturating_add(other.failed),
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
    handled(store, realm, provider, |user| match &user.origin {
        UserOrigin::Federated(link) if !present.contains(link.external_id.as_str()) => {
            Handling::Delete
        }
        _ => Handling::Keep,
    })
    .await
}

/// Deletes every user imported from `provider`; returns how many.
///
/// # Errors
/// Storage failures; the users of the pages handled before stay deleted.
pub async fn remove_imported(
    store: &dyn Store,
    realm: &Realm,
    provider: ComponentId,
) -> FederationResult<u64> {
    handled(store, realm, provider, |_| Handling::Delete).await
}

/// Makes every user imported from `provider` a local user of the realm, who keeps their
/// profile, grants and local credentials; returns how many.
///
/// # Errors
/// Storage failures; the users of the pages handled before stay unlinked.
pub async fn unlink_imported(
    store: &dyn Store,
    realm: &Realm,
    provider: ComponentId,
) -> FederationResult<u64> {
    handled(store, realm, provider, |_| Handling::Unlink).await
}

/// What happens to one imported user.
enum Handling {
    Keep,
    Delete,
    Unlink,
}

/// Goes through the users imported from `provider`, a page per transaction, deleting or
/// unlinking those `handle` says; returns how many it changed.
async fn handled(
    store: &dyn Store,
    realm: &Realm,
    provider: ComponentId,
    handle: impl Fn(&User) -> Handling,
) -> FederationResult<u64> {
    let tenant = realm.context().tenant();
    let mut after = None;
    let mut changed = 0;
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
            return Ok(changed);
        };
        after = Some(last.username.clone());
        for user in &page {
            match handle(user) {
                Handling::Keep => continue,
                Handling::Delete => {
                    tx.users().delete(realm.context(), user.id).await?;
                }
                Handling::Unlink => {
                    tx.users()
                        .update(User {
                            origin: UserOrigin::Local,
                            ..user.clone()
                        })
                        .await?;
                }
            }
            changed = changed.saturating_add(1);
        }
        tx.commit().await?;
    }
}
