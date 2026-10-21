use std::error::Error;
use std::fmt;

use kc_core::{built_in_client_role, default_keys, provision_tenant};
use kc_crypto::{CryptoError, PasswordHashing};
use kc_model::vocabulary::management;
use kc_model::{
    Credential, CredentialData, CredentialId, Realm, RealmId, RealmName, Secret, Tenant, TenantId,
    TenantName, Timestamp, User, UserId, Username,
};
use kc_storage::{StorageError, Store};

use crate::config::BootstrapConfig;

pub const MASTER_REALM: &str = "master";
const SYSTEM_TENANT_DISPLAY_NAME: &str = "System";

/// Ensures the system tenant with its `master` realm exists and, when configured, creates the
/// initial administrator. Idempotent.
#[expect(clippy::missing_panics_doc, reason = "the master realm name is valid")]
pub async fn bootstrap(
    store: &dyn Store,
    system_tenant: &TenantName,
    config: &BootstrapConfig,
    now: Timestamp,
) -> Result<(Tenant, Realm), BootstrapError> {
    let master = RealmName::parse(MASTER_REALM).expect("valid realm name");
    let (tenant, realm) = if let Some(found) = existing(store, system_tenant, &master).await? {
        found
    } else {
        {
            let tenant = Tenant::new(TenantId::generate(), system_tenant.clone(), now)
                .with_display_name(SYSTEM_TENANT_DISPLAY_NAME);
            let realm_id = RealmId::generate();
            let keys = default_keys(tenant.context().realm(realm_id), now).await?;
            tracing::info!(tenant = %system_tenant, "provisioning the system tenant");
            provision_tenant(store, tenant, realm_id, master, keys).await?
        }
    };
    if let (Some(username), Some(password)) = (&config.admin_username, &config.admin_password) {
        create_admin(store, &realm, username, password, now).await?;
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

async fn create_admin(
    store: &dyn Store,
    realm: &Realm,
    username: &Username,
    password: &Secret,
    now: Timestamp,
) -> Result<(), BootstrapError> {
    let tx = store.begin(realm.context().tenant()).await?;
    if tx
        .users()
        .get_by_username(realm.context(), username)
        .await?
        .is_some()
    {
        return Ok(tx.rollback().await?);
    }
    let password = password.clone();
    let hash =
        tokio::task::spawn_blocking(move || PasswordHashing::default().hash(password.expose()))
            .await
            .map_err(|e| BootstrapError(Box::new(e)))??;
    let admin = tx
        .users()
        .create(User::new(
            UserId::generate(),
            realm.context(),
            username.clone(),
            now,
        ))
        .await?;
    let credential = Credential::new(
        CredentialId::generate(),
        realm.context(),
        admin.id,
        CredentialData::Password(hash),
        now,
    );
    tx.credentials().create(credential).await?;
    tx.users()
        .grant_role(
            realm.context(),
            admin.id,
            built_in_client_role(
                realm.id,
                management::CLIENT_ID,
                management::role::REALM_ADMIN,
            ),
        )
        .await?;
    tx.commit().await?;
    tracing::info!(%username, "created the initial administrator");
    Ok(())
}

#[derive(Debug)]
pub struct BootstrapError(Box<dyn Error + Send + Sync>);

impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bootstrap failed: {}", self.0)
    }
}

impl Error for BootstrapError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

impl From<StorageError> for BootstrapError {
    fn from(err: StorageError) -> Self {
        Self(Box::new(err))
    }
}

impl From<CryptoError> for BootstrapError {
    fn from(err: CryptoError) -> Self {
        Self(Box::new(err))
    }
}
