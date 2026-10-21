use std::future::Future;

use kc_model::{Realm, RealmId, RealmName, Tenant, TenantContext};
use kc_storage::{StorageResult, Store, TenantTransaction};

use crate::blueprint::RealmBlueprint;

/// Creates the realm and its built-in entities within `tx`.
pub async fn create_realm(
    tx: &dyn TenantTransaction,
    blueprint: RealmBlueprint,
) -> StorageResult<Realm> {
    tx.realms().create(blueprint.unwired_realm()).await?;
    create_each(blueprint.roles, |role| tx.roles().create(role)).await?;
    create_each(blueprint.client_scopes, |scope| {
        tx.client_scopes().create(scope)
    })
    .await?;
    create_each(blueprint.flows, |flow| {
        tx.authentication_flows().create(flow)
    })
    .await?;
    create_each(blueprint.required_actions, |action| {
        tx.required_actions().create(action)
    })
    .await?;
    tx.realms().update(blueprint.realm).await
}

/// Creates a tenant together with its first realm. Spans two transactions; when the realm
/// cannot be created the tenant is deleted again and the realm error is returned.
pub async fn provision_tenant(
    store: &dyn Store,
    tenant: Tenant,
    realm_id: RealmId,
    realm_name: RealmName,
) -> StorageResult<(Tenant, Realm)> {
    let sys = store.begin_system().await?;
    let tenant = sys.tenants().create(tenant).await?;
    sys.commit().await?;
    let blueprint = RealmBlueprint::new(Realm::new(realm_id, tenant.context(), realm_name));
    match create_committed(store, tenant.context(), blueprint).await {
        Ok(realm) => Ok((tenant, realm)),
        Err(err) => {
            let _compensated = delete_tenant(store, &tenant).await;
            Err(err)
        }
    }
}

async fn create_committed(
    store: &dyn Store,
    tenant: TenantContext,
    blueprint: RealmBlueprint,
) -> StorageResult<Realm> {
    let tx = store.begin(tenant).await?;
    let realm = create_realm(tx.as_ref(), blueprint).await?;
    tx.commit().await?;
    Ok(realm)
}

async fn delete_tenant(store: &dyn Store, tenant: &Tenant) -> StorageResult<bool> {
    let sys = store.begin_system().await?;
    let deleted = sys.tenants().delete(tenant.id).await?;
    sys.commit().await?;
    Ok(deleted)
}

async fn create_each<T, F, Fut>(items: Vec<T>, create: F) -> StorageResult<()>
where
    F: Fn(T) -> Fut,
    Fut: Future<Output = StorageResult<T>>,
{
    for item in items {
        create(item).await?;
    }
    Ok(())
}
