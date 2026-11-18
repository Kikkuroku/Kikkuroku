//! The `admin-ui` client of every admin realm, kept as the configuration describes it.

use futures::{StreamExt, TryStreamExt, stream};
use kc_core::{AdminUi, AdminUiChange, configure_admin_ui};
use kc_model::{RealmName, Tenant};
use kc_storage::{Page, StorageResult, Store};

/// Makes the `admin-ui` client of every tenant's admin realm `admin_realm` what `ui`
/// describes, creating it in admin realms from before it existed. Idempotent: a restart with
/// the same configuration writes nothing.
pub async fn configure_admin_uis(
    store: &dyn Store,
    admin_realm: &RealmName,
    ui: &AdminUi,
) -> StorageResult<()> {
    let sys = store.begin_system().await?;
    let tenants = sys.tenants().list(Page::ALL).await?;
    sys.rollback().await?;
    let changed = stream::iter(tenants)
        .then(|tenant| configure_tenant(store, tenant, admin_realm, ui))
        .try_filter(|change| {
            std::future::ready(matches!(
                change,
                Some(AdminUiChange::Created | AdminUiChange::Updated)
            ))
        })
        .try_fold(0_usize, |changed, _| async move {
            Ok(changed.saturating_add(1))
        })
        .await?;
    if changed > 0 {
        tracing::info!(admin_realms = changed, "configured the admin UI client");
    }
    Ok(())
}

async fn configure_tenant(
    store: &dyn Store,
    tenant: Tenant,
    admin_realm: &RealmName,
    ui: &AdminUi,
) -> StorageResult<Option<AdminUiChange>> {
    let tx = store.begin(tenant.context()).await?;
    let change = match tx.realms().get_by_name(admin_realm).await? {
        Some(realm) => Some(configure_admin_ui(tx.as_ref(), realm.context(), ui).await?),
        None => None,
    };
    tx.commit().await?;
    Ok(change)
}
