use std::future::Future;

use kc_crypto::{CryptoResult, generate_key};
use kc_model::{
    KeyAlgorithm, Realm, RealmContext, RealmId, RealmKey, RealmKeyId, RealmName, Tenant,
    TenantContext, Timestamp,
};
use kc_storage::{StorageResult, Store, TenantTransaction};

use crate::blueprint::RealmBlueprint;

const DEFAULT_KEY_PRIORITY: i32 = 100;

/// Fresh signing keys for a new realm: RS256 for tokens, HS512 for internal tokens. Key
/// generation is CPU-bound and runs on the blocking thread pool.
pub async fn default_keys(
    realm: RealmContext,
    created_at: Timestamp,
) -> CryptoResult<Vec<RealmKey>> {
    tokio::task::spawn_blocking(move || {
        [KeyAlgorithm::Rs256, KeyAlgorithm::Hs512]
            .into_iter()
            .map(|algorithm| {
                generate_key(RealmKeyId::generate(), realm, algorithm, created_at)
                    .map(|key| key.with_priority(DEFAULT_KEY_PRIORITY))
            })
            .collect()
    })
    .await
    .unwrap_or_else(|panic| std::panic::resume_unwind(panic.into_panic()))
}

/// Creates the realm, its built-in entities and `keys` within `tx`.
pub async fn create_realm(
    tx: &dyn TenantTransaction,
    blueprint: RealmBlueprint,
    keys: Vec<RealmKey>,
) -> StorageResult<Realm> {
    tx.realms().create(blueprint.unwired_realm()).await?;
    create_each(keys, |key| tx.keys().create(key)).await?;
    create_each(blueprint.clients, |client| tx.clients().create(client)).await?;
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
    keys: Vec<RealmKey>,
) -> StorageResult<(Tenant, Realm)> {
    let sys = store.begin_system().await?;
    let tenant = sys.tenants().create(tenant).await?;
    sys.commit().await?;
    let blueprint = RealmBlueprint::new(Realm::new(realm_id, tenant.context(), realm_name));
    match create_committed(store, tenant.context(), blueprint, keys).await {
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
    keys: Vec<RealmKey>,
) -> StorageResult<Realm> {
    let tx = store.begin(tenant).await?;
    let realm = create_realm(tx.as_ref(), blueprint, keys).await?;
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
