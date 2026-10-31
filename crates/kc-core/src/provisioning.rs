use std::future::Future;

use kc_crypto::{CryptoError, CryptoResult, generate_key, random_token};
use kc_model::vocabulary::management;
use kc_model::{
    Credential, EncryptionAlgorithm, KeyAlgorithm, Realm, RealmContext, RealmId, RealmKey,
    RealmKeyAlgorithm, RealmKeyId, RealmName, Tenant, Timestamp, User,
};
use kc_storage::{StorageError, StorageResult, Store, TenantTransaction};

use crate::blueprint::{RealmBlueprint, built_in_client_role};
use crate::keys::DEFAULT_KEY_PRIORITY;

/// Fresh keys for a new realm: RS256 for tokens, HS512 for internal tokens, RSA-OAEP for what
/// is encrypted for the realm. Key generation is CPU-bound and runs on the blocking thread
/// pool.
pub async fn default_keys(
    realm: RealmContext,
    created_at: Timestamp,
) -> CryptoResult<Vec<RealmKey>> {
    tokio::task::spawn_blocking(move || {
        [
            KeyAlgorithm::Rs256.into(),
            KeyAlgorithm::Hs512.into(),
            EncryptionAlgorithm::RsaOaep.into(),
        ]
        .into_iter()
        .map(|algorithm: RealmKeyAlgorithm| {
            generate_key(RealmKeyId::generate(), realm, algorithm, created_at)
                .map(|key| key.with_priority(DEFAULT_KEY_PRIORITY))
        })
        .collect()
    })
    .await
    .map_err(|stopped| CryptoError::internal(stopped.to_string()))?
}

/// The bytes of a realm's identifier secret.
const IDENTIFIER_SECRET_BYTES: usize = 32;

/// Creates the realm, its built-in entities and `keys` within `tx`; a realm without an
/// identifier secret gets a fresh one.
pub async fn create_realm(
    tx: &dyn TenantTransaction,
    blueprint: RealmBlueprint,
    keys: Vec<RealmKey>,
) -> StorageResult<Realm> {
    let blueprint = match blueprint.realm.identifier_secret {
        Some(_) => blueprint,
        None => RealmBlueprint {
            realm: blueprint.realm.clone().with_identifier_secret(
                random_token(IDENTIFIER_SECRET_BYTES).map_err(StorageError::backend)?,
            ),
            ..blueprint
        },
    };
    tx.realms().create(blueprint.unwired_realm()).await?;
    create_each(keys, |key| tx.keys().create(key)).await?;
    create_each(blueprint.unwired_clients(), |client| {
        tx.clients().create(client)
    })
    .await?;
    create_each(blueprint.roles, |role| tx.roles().create(role)).await?;
    create_each(blueprint.client_scopes, |scope| {
        tx.client_scopes().create(scope)
    })
    .await?;
    create_each(
        blueprint
            .clients
            .into_iter()
            .filter(|client| !client.client_scopes.is_empty())
            .collect(),
        |client| tx.clients().update(client),
    )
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

/// A new tenant with its first realm, usually its admin realm, and optionally the realm's first
/// administrator.
#[derive(Debug, Clone)]
pub struct TenantProvisioning {
    pub tenant: Tenant,
    pub realm: RealmBlueprint,
    pub keys: Vec<RealmKey>,
    pub admin: Option<FirstAdmin>,
}

/// A user holding `realm-admin` in the realm it belongs to, with a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstAdmin {
    pub user: User,
    pub password: Credential,
}

/// Creates a tenant together with its first realm. Spans two transactions; when the realm
/// cannot be created the tenant is deleted again and the realm error is returned.
pub async fn provision(
    store: &dyn Store,
    provisioning: TenantProvisioning,
) -> StorageResult<(Tenant, Realm)> {
    let TenantProvisioning {
        tenant,
        realm,
        keys,
        admin,
    } = provisioning;
    let sys = store.begin_system().await?;
    let tenant = sys.tenants().create(tenant).await?;
    sys.commit().await?;
    match Box::pin(create_committed(store, &tenant, realm, keys, admin)).await {
        Ok(realm) => Ok((tenant, realm)),
        Err(err) => {
            let _compensated = delete_tenant(store, &tenant).await;
            Err(err)
        }
    }
}

/// [`provision`] with a realm administering itself and no administrator.
pub async fn provision_tenant(
    store: &dyn Store,
    tenant: Tenant,
    realm_id: RealmId,
    realm_name: RealmName,
    keys: Vec<RealmKey>,
) -> StorageResult<(Tenant, Realm)> {
    let realm = Realm::new(realm_id, tenant.context(), realm_name);
    let provisioning = TenantProvisioning {
        tenant,
        realm: RealmBlueprint::new(realm),
        keys,
        admin: None,
    };
    Box::pin(provision(store, provisioning)).await
}

/// Stores `admin` in `realm` and grants it `realm-admin`.
pub async fn appoint_admin(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    admin: FirstAdmin,
) -> StorageResult<User> {
    let FirstAdmin { user, password } = admin;
    let user = tx.users().create(user).await?;
    tx.credentials().create(password).await?;
    let realm_admin = built_in_client_role(
        realm.id,
        management::CLIENT_ID,
        management::role::REALM_ADMIN,
    );
    tx.users()
        .grant_role(realm.context(), user.id, realm_admin)
        .await?;
    Ok(user)
}

async fn create_committed(
    store: &dyn Store,
    tenant: &Tenant,
    blueprint: RealmBlueprint,
    keys: Vec<RealmKey>,
    admin: Option<FirstAdmin>,
) -> StorageResult<Realm> {
    let tx = store.begin(tenant.context()).await?;
    let realm = create_realm(tx.as_ref(), blueprint, keys).await?;
    if let Some(admin) = admin {
        appoint_admin(tx.as_ref(), &realm, admin).await?;
    }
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
