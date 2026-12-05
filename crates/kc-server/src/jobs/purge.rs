use std::time::{Duration, Instant};

use chrono::{TimeDelta, Utc};
use futures::{FutureExt, StreamExt, TryStreamExt, stream};
use kc_core::counted_since;
use kc_model::{Realm, SaturatingTime, Tenant, Timestamp};
use kc_storage::{Page, StorageResult, Store, TenantTransaction};

use crate::telemetry;

/// What a purge round did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PurgeRound {
    /// Expired entries removed.
    pub removed: u64,
    /// Tenants some of whose expired entries could not be removed; the next round tries again.
    pub failed_tenants: u64,
}

impl PurgeRound {
    fn and(self, other: Self) -> Self {
        Self {
            removed: self.removed.saturating_add(other.removed),
            failed_tenants: self.failed_tenants.saturating_add(other.failed_tenants),
        }
    }
}

/// What of a tenant is purged in a transaction of its own, so one kind that cannot be removed
/// keeps no other from being removed.
#[derive(Debug, Clone, Copy)]
enum Sweep {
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
    const ALL: [Self; 7] = [
        Self::RevokedTokens,
        Self::InitialAccess,
        Self::UserSessions,
        Self::SingleUse,
        Self::AuthenticationSessions,
        Self::Invitations,
        Self::Realms,
    ];

    async fn run(self, tx: &dyn TenantTransaction, now: Timestamp) -> StorageResult<u64> {
        match self {
            Self::RevokedTokens => tx.revoked_tokens().purge(now).await,
            Self::InitialAccess => tx.client_initial_access().purge(now).await,
            Self::UserSessions => tx.user_sessions().purge(now).await,
            Self::SingleUse => tx.single_use().purge(now).await,
            Self::AuthenticationSessions => tx.authentication_sessions().purge(now).await,
            Self::Invitations => tx.organization_invitations().purge(now).await,
            Self::Realms => purge_realms(tx, now).await,
        }
    }

    /// Runs the sweep for `tenant` and commits it.
    async fn alone(self, store: &dyn Store, tenant: &Tenant, now: Timestamp) -> StorageResult<u64> {
        let tx = store.begin(tenant.context()).await?;
        let removed = self.run(tx.as_ref(), now).await?;
        tx.commit().await?;
        Ok(removed)
    }
}

pub(super) async fn purge_round(store: &dyn Store) {
    let started = Instant::now();
    match purge_all(store).await {
        Ok(round) if round.failed_tenants == 0 => {
            telemetry::purge_succeeded(round.removed, started.elapsed());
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

/// One purge round over all tenants. A tenant whose purge fails is counted and the round goes
/// on with the next; only failing to list the tenants fails the round.
pub async fn purge_all(store: &dyn Store) -> StorageResult<PurgeRound> {
    let sys = store.begin_system().await?;
    let tenants = sys.tenants().list(Page::ALL).await?;
    sys.rollback().await?;
    Ok(stream::iter(tenants)
        .then(|tenant| async move { purge_tenant(store, &tenant).await }.boxed())
        .fold(PurgeRound::default(), |round, tenant| async move {
            round.and(tenant)
        })
        .await)
}

async fn purge_tenant(store: &dyn Store, tenant: &Tenant) -> PurgeRound {
    let now = Utc::now();
    let (removed, failed) = stream::iter(Sweep::ALL)
        .then(|sweep| {
            async move {
                sweep.alone(store, tenant, now).await.inspect_err(|err| {
                    tracing::warn!(tenant = %tenant.name, ?sweep, error = %err, "purge failed");
                })
            }
            .boxed()
        })
        .fold((0_u64, false), |(removed, failed), swept| async move {
            match swept {
                Ok(more) => (removed.saturating_add(more), failed),
                Err(_) => (removed, true),
            }
        })
        .await;
    if removed > 0 {
        tracing::debug!(tenant = %tenant.name, removed, "purged expired entries");
    }
    PurgeRound {
        removed,
        failed_tenants: u64::from(failed),
    }
}

async fn purge_realms(tx: &dyn TenantTransaction, now: Timestamp) -> StorageResult<u64> {
    let realms = tx.realms().list().await?;
    stream::iter(realms)
        .then(|realm| async move { purge_realm(tx, &realm, now).await }.boxed())
        .try_fold(0_u64, |total, removed| async move {
            Ok(total.saturating_add(removed))
        })
        .await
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
