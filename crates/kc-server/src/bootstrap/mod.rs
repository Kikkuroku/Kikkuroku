mod admin;
mod administrators;
mod client;
mod error;
mod holders;
#[cfg(test)]
mod tests;

use kc_core::{Administration, RealmBlueprint, TenantProvisioning, default_keys, provision};
use kc_model::{Realm, RealmId, RealmName, Tenant, TenantId, TenantName, Timestamp};
use kc_storage::Store;

pub use self::error::BootstrapError;
use crate::config::BootstrapConfig;

pub const MASTER_REALM: &str = "master";
const SYSTEM_TENANT_DISPLAY_NAME: &str = "System";

/// Ensures the system tenant with its `master` realm, which administers every tenant, exists.
/// The configured initial administrator and admin client are created only while that realm has
/// no administrator at all: once it has one, the configured credentials create nothing, whatever
/// became of the accounts they once created. Idempotent.
pub async fn bootstrap(
    store: &dyn Store,
    system_tenant: &TenantName,
    config: &BootstrapConfig,
    now: Timestamp,
) -> Result<(Tenant, Realm), BootstrapError> {
    let master = RealmName::from_builtin(MASTER_REALM);
    let (tenant, realm) = if let Some(found) = existing(store, system_tenant, &master).await? {
        found
    } else {
        let tenant = Tenant::new(TenantId::generate(), system_tenant.clone(), now)
            .with_display_name(SYSTEM_TENANT_DISPLAY_NAME);
        let realm = Realm::new(RealmId::generate(), tenant.context(), master);
        tracing::info!(tenant = %system_tenant, "provisioning the system tenant");
        let provisioning = TenantProvisioning {
            keys: default_keys(realm.context(), now).await?,
            realm: RealmBlueprint::administering(realm, Administration::AllTenants),
            admin: None,
            tenant,
        };
        provision(store, provisioning).await?
    };
    if let Some(admin_client) = &config.admin_client {
        client::refuse_built_in(admin_client)?;
    }
    let installation = administrators::installation(store, &realm).await?;
    if let (Some(username), Some(password)) = (&config.admin_username, &config.admin_password) {
        admin::create(store, &realm, installation, username, password, now).await?;
    }
    if let Some(admin_client) = &config.admin_client {
        client::create(store, &realm, installation, admin_client, now).await?;
    }
    Ok((tenant, realm))
}

async fn existing(
    store: &dyn Store,
    tenant: &TenantName,
    realm: &RealmName,
) -> Result<Option<(Tenant, Realm)>, BootstrapError> {
    let sys = store.begin_system().await?;
    let found = sys.tenants().get_by_name(tenant).await?;
    sys.rollback().await?;
    match found {
        None => Ok(None),
        Some(tenant) => {
            let tx = store.begin(tenant.context()).await?;
            let realm = tx.realms().get_by_name(realm).await?;
            tx.rollback().await?;
            Ok(realm.map(|realm| (tenant, realm)))
        }
    }
}
