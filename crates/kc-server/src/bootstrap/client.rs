use std::collections::BTreeSet;

use kc_core::{built_in_client_role, built_in_scope, service_account};
use kc_crypto::hash_secret;
use kc_model::vocabulary::{admin_cli, admin_ui, management, scope};
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, GrantType, OidcSettings, Realm,
    ScopeBinding, StoredSecret, Timestamp, UserId,
};
use kc_storage::Store;

use super::BootstrapError;
use super::administrators::Installation;
use crate::config::AdminClientConfig;

const BUILT_IN_ADMIN_CLIENT: &str = "the bootstrap admin client cannot use a built-in client id";
const SECRET_SETTING: &str = "bootstrap.admin_client.secret";

pub(super) fn refuse_built_in(config: &AdminClientConfig) -> Result<(), BootstrapError> {
    if [
        management::CLIENT_ID,
        admin_cli::CLIENT_ID,
        admin_ui::CLIENT_ID,
    ]
    .contains(&config.client_id.as_str())
    {
        Err(BootstrapError(BUILT_IN_ADMIN_CLIENT.into()))
    } else {
        Ok(())
    }
}

/// Creates the admin client of an installation nobody administered when this start began.
pub(super) async fn create(
    store: &dyn Store,
    realm: &Realm,
    installation: Installation,
    AdminClientConfig { client_id, secret }: &AdminClientConfig,
    now: Timestamp,
) -> Result<(), BootstrapError> {
    let tx = store.begin(realm.context().tenant()).await?;
    let taken = tx
        .clients()
        .get_by_client_id(realm.context(), client_id)
        .await?
        .is_some();
    if taken || installation == Installation::Administered {
        installation.warn_of_leftover(SECRET_SETTING);
        return Ok(tx.rollback().await?);
    }
    let client = tx
        .clients()
        .create(
            Client::new(ClientId::generate(), realm.context(), client_id.clone())
                .with_oidc(OidcSettings {
                    grant_types: BTreeSet::from([GrantType::ClientCredentials]),
                    ..OidcSettings::default()
                })
                .with_scope(
                    built_in_scope(realm.id, scope::ADMIN_API),
                    ScopeBinding::Default,
                )
                .with_full_scope()
                .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
                    StoredSecret {
                        hash: hash_secret(secret.expose()),
                        expires_at: None,
                    },
                ))),
        )
        .await?;
    let account = service_account(realm.context(), &client, UserId::generate(), now)
        .map_err(|err| BootstrapError(Box::new(err)))?;
    let account = tx.users().create(account).await?;
    tx.users()
        .grant_role(
            realm.context(),
            account.id,
            built_in_client_role(
                realm.id,
                management::CLIENT_ID,
                management::role::REALM_ADMIN,
            ),
        )
        .await?;
    tx.commit().await?;
    tracing::info!(%client_id, "created the bootstrap admin client");
    Ok(())
}
