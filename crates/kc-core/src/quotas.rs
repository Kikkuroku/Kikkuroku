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

/// How many of `quota` the tenant of `tx` holds.
async fn held(tx: &dyn TenantTransaction, quota: Quota) -> StorageResult<u64> {
    let realms = tx.realms().list().await?;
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
async fn summed<F, Fut>(realms: Vec<Realm>, count: F) -> StorageResult<u64>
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
