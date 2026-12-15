use std::time::Duration;

use chrono::TimeDelta;
use futures::{FutureExt, StreamExt, TryStreamExt, stream};
use kc_core::counted_since;
use kc_model::{Realm, SaturatingTime, Tenant, Timestamp};
use kc_storage::{StorageResult, Store, TenantTransaction};

use super::Permit;

/// Rows of one kind a purge removes in one transaction: a statement and its locks stay short
/// however many rows wait.
pub(super) const PURGE_BATCH: u64 = 1000;
/// Batches of one kind and tenant in one round. What is left waits for the next round, so one
/// tenant's backlog does not keep a round from the tenants after it.
pub(super) const BATCHES_PER_ROUND: u32 = 100;

/// What one batch removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Batch {
    removed: u64,
    /// A kind gave up as many rows as it may in one batch: more may wait.
    full: bool,
}

impl Batch {
    fn of(removed: u64) -> Self {
        Self {
            removed,
            full: removed >= PURGE_BATCH,
        }
    }

    fn and(self, other: Self) -> Self {
        Self {
            removed: self.removed.saturating_add(other.removed),
            full: self.full || other.full,
        }
    }
}

/// What a sweep removed for a tenant in a round.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Swept {
    pub(super) removed: u64,
    /// The job may not go on: the rest of the round is left to whoever may.
    pub(super) stopped: bool,
}

/// What of a tenant is purged in transactions of its own, so one kind that cannot be removed
/// keeps no other from being removed.
#[derive(Debug, Clone, Copy)]
pub(super) enum Sweep {
    RevokedTokens,
    InitialAccess,
    UserSessions,
    SingleUse,
    AuthenticationSessions,
    Invitations,
    /// Per realm: events past their retention and lockout records no longer counted.
    Realms,
}

impl Sweep {
    pub(super) const ALL: [Self; 7] = [
        Self::RevokedTokens,
        Self::InitialAccess,
        Self::UserSessions,
        Self::SingleUse,
        Self::AuthenticationSessions,
        Self::Invitations,
        Self::Realms,
    ];

    async fn run(self, tx: &dyn TenantTransaction, now: Timestamp) -> StorageResult<Batch> {
        let limit = PURGE_BATCH;
        Ok(match self {
            Self::RevokedTokens => Batch::of(tx.revoked_tokens().purge(now, limit).await?),
            Self::InitialAccess => Batch::of(tx.client_initial_access().purge(now, limit).await?),
            Self::UserSessions => Batch::of(tx.user_sessions().purge(now, limit).await?),
            Self::SingleUse => Batch::of(tx.single_use().purge(now, limit).await?),
            Self::AuthenticationSessions => {
                Batch::of(tx.authentication_sessions().purge(now, limit).await?)
            }
            Self::Invitations => Batch::of(tx.organization_invitations().purge(now, limit).await?),
            Self::Realms => purge_realms(tx, now).await?,
        })
    }

    /// Removes one batch for `tenant` and commits it.
    async fn batch(
        self,
        store: &dyn Store,
        tenant: &Tenant,
        now: Timestamp,
    ) -> StorageResult<Batch> {
        let tx = store.begin(tenant.context()).await?;
        let batch = self.run(tx.as_ref(), now).await?;
        tx.commit().await?;
        Ok(batch)
    }

    /// Removes batch after batch for `tenant`, each in a transaction of its own, until none is
    /// full, the round's share is used up, or `permit` no longer holds: it is asked between
    /// batches.
    pub(super) async fn all(
        self,
        store: &dyn Store,
        tenant: &Tenant,
        now: Timestamp,
        permit: &dyn Permit,
    ) -> StorageResult<Swept> {
        stream::try_unfold(Some(0_u32), |next| {
            async move {
                let Some(done) = next else {
                    return Ok(None);
                };
                if done > 0 && !permit.holds().await {
                    return Ok(Some((
                        Swept {
                            removed: 0,
                            stopped: true,
                        },
                        None,
                    )));
                }
                let batch = self.batch(store, tenant, now).await?;
                let done = done.saturating_add(1);
                let following = (batch.full && done < BATCHES_PER_ROUND).then_some(done);
                Ok(Some((
                    Swept {
                        removed: batch.removed,
                        stopped: false,
                    },
                    following,
                )))
            }
            .boxed()
        })
        .try_fold(Swept::default(), |swept, batch| async move {
            Ok(Swept {
                removed: swept.removed.saturating_add(batch.removed),
                stopped: swept.stopped || batch.stopped,
            })
        })
        .await
    }
}

async fn purge_realms(tx: &dyn TenantTransaction, now: Timestamp) -> StorageResult<Batch> {
    let realms = tx.realms().list().await?;
    stream::iter(realms)
        .then(|realm| async move { purge_realm(tx, &realm, now).await }.boxed())
        .try_fold(Batch::default(), |total, batch| async move {
            Ok(total.and(batch))
        })
        .await
}

/// Removes the realm's events older than its retention, and the lockout records its brute-force
/// protection no longer counts.
async fn purge_realm(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    now: Timestamp,
) -> StorageResult<Batch> {
    let cutoff = |retention: Option<Duration>| {
        retention
            .and_then(|retention| TimeDelta::from_std(retention).ok())
            .map(|retention| now.saturating_sub(retention))
    };
    let settings = &realm.events;
    let login = match cutoff(settings.login_events.as_ref().and_then(|s| s.expiration)) {
        Some(before) => {
            tx.events()
                .purge_login(realm.context(), before, PURGE_BATCH)
                .await?
        }
        None => 0,
    };
    let admin = match cutoff(settings.admin_events.as_ref().and_then(|s| s.expiration)) {
        Some(before) => {
            tx.events()
                .purge_admin(realm.context(), before, PURGE_BATCH)
                .await?
        }
        None => 0,
    };
    let failures = match counted_since(&realm.brute_force, now) {
        Some(before) => {
            tx.login_failures()
                .purge(realm.context(), before, now, PURGE_BATCH)
                .await?
        }
        None => 0,
    };
    Ok(Batch::of(login)
        .and(Batch::of(admin))
        .and(Batch::of(failures)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_batch_is_full_when_a_kind_gave_up_as_many_rows_as_it_may() {
        assert!(!Batch::of(PURGE_BATCH - 1).full);
        assert!(Batch::of(PURGE_BATCH).full);
        let sum = Batch::of(PURGE_BATCH - 1).and(Batch::of(PURGE_BATCH - 1));
        assert_eq!(sum.removed, 2 * PURGE_BATCH - 2);
        assert!(
            !sum.full,
            "two kinds that each ran dry leave nothing waiting"
        );
        assert!(Batch::of(1).and(Batch::of(PURGE_BATCH)).full);
    }
}
