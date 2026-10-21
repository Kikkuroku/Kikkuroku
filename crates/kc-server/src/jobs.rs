use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::Tenant;
use kc_storage::{Page, StorageResult, Store};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::IntervalStream;
use tokio_util::sync::CancellationToken;

/// Periodically removes expired revocations and used-up or expired initial access tokens in
/// every tenant until `shutdown` is cancelled.
pub fn spawn_purge(
    store: Arc<dyn Store>,
    every: Duration,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        IntervalStream::new(tokio::time::interval(every))
            .take_until(shutdown.cancelled_owned())
            .for_each(|_| async {
                if let Err(err) = purge_all(store.as_ref()).await {
                    tracing::warn!(error = %err, "purge failed");
                }
            })
            .await;
    })
}

/// One purge round over all tenants; returns how many entries were removed.
pub async fn purge_all(store: &dyn Store) -> StorageResult<u64> {
    let sys = store.begin_system().await?;
    let tenants = sys.tenants().list(Page::ALL).await?;
    sys.rollback().await?;
    stream::iter(tenants)
        .then(|tenant| async move { purge_tenant(store, &tenant).await })
        .try_fold(0, |total, removed| async move { Ok(total + removed) })
        .await
}

async fn purge_tenant(store: &dyn Store, tenant: &Tenant) -> StorageResult<u64> {
    let now = Utc::now();
    let tx = store.begin(tenant.context()).await?;
    let removed =
        tx.revoked_tokens().purge(now).await? + tx.client_initial_access().purge(now).await?;
    tx.commit().await?;
    if removed > 0 {
        tracing::debug!(tenant = %tenant.name, removed, "purged expired entries");
    }
    Ok(removed)
}
