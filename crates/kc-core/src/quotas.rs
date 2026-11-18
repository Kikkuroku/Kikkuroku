//! How many realms, clients, users and components a tenant holds, against its quotas.

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{Quota, Quotas, Realm, RealmContext};
use kc_storage::{GuardKey, StorageResult, TenantTransaction, UserQuery};

/// The tenant holds as many of `quota` as it may: `limit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaReached {
    pub quota: Quota,
    pub limit: u64,
}

/// Whether the tenant of `tx` may hold `more` more of `quota` under `quotas`, counted within
/// `tx` after guarding the quota: of two transactions creating at once, the second fails with a
/// retryable conflict instead of passing the quota.
pub async fn within_quota(
    tx: &dyn TenantTransaction,
    quotas: Quotas,
    quota: Quota,
    more: u64,
) -> StorageResult<Result<(), QuotaReached>> {
    let Some(limit) = quotas.of(quota) else {
        return Ok(Ok(()));
    };
    tx.guard(GuardKey::Quota(quota)).await?;
    let held = Box::pin(held(tx, quota)).await?;
    Ok(if held.saturating_add(more) > limit {
        Err(QuotaReached { quota, limit })
    } else {
        Ok(())
    })
}

/// How much of each quota a tenant holds, whatever its limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub realms: u64,
    pub clients: u64,
    pub users: u64,
    pub extensions: u64,
    pub extension_module_bytes: u64,
}

impl Usage {
    #[must_use]
    pub const fn of(self, quota: Quota) -> u64 {
        match quota {
            Quota::Realms => self.realms,
            Quota::Clients => self.clients,
            Quota::Users => self.users,
            Quota::Extensions => self.extensions,
            Quota::ExtensionModuleBytes => self.extension_module_bytes,
        }
    }
}

/// How much of each quota the tenant of `tx` holds.
pub async fn usage(tx: &dyn TenantTransaction) -> StorageResult<Usage> {
    let realms = tx.realms().list().await?;
    Ok(Usage {
        realms: Box::pin(counted(tx, &realms, Quota::Realms)).await?,
        clients: Box::pin(counted(tx, &realms, Quota::Clients)).await?,
        users: Box::pin(counted(tx, &realms, Quota::Users)).await?,
        extensions: Box::pin(counted(tx, &realms, Quota::Extensions)).await?,
        extension_module_bytes: Box::pin(counted(tx, &realms, Quota::ExtensionModuleBytes)).await?,
    })
}

/// How many of `quota` the tenant of `tx` holds.
async fn held(tx: &dyn TenantTransaction, quota: Quota) -> StorageResult<u64> {
    let realms = tx.realms().list().await?;
    counted(tx, &realms, quota).await
}

/// How many of `quota` `realms` hold together.
async fn counted(tx: &dyn TenantTransaction, realms: &[Realm], quota: Quota) -> StorageResult<u64> {
    let everyone = &UserQuery::default();
    match quota {
        Quota::Realms => Ok(u64::try_from(realms.len()).unwrap_or(u64::MAX)),
        Quota::Clients => summed(realms, |realm| tx.clients().count(realm)).await,
        Quota::Users => summed(realms, |realm| tx.users().count(realm, everyone)).await,
        Quota::Extensions => summed(realms, |realm| tx.extensions().count(realm)).await,
        Quota::ExtensionModuleBytes => {
            summed(realms, |realm| tx.extensions().module_bytes(realm)).await
        }
    }
}

/// The sum of `count` over `realms`.
async fn summed<F, Fut>(realms: &[Realm], count: F) -> StorageResult<u64>
where
    F: Fn(RealmContext) -> Fut,
    Fut: Future<Output = StorageResult<u64>>,
{
    stream::iter(realms)
        .then(|realm| count(realm.context()))
        .try_fold(0_u64, |total, count| async move {
            Ok(total.saturating_add(count))
        })
        .await
}
