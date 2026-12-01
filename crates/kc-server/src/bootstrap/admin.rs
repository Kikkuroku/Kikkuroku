use kc_core::{FirstAdmin, appoint_admin, hash_password};
use kc_crypto::PasswordHashing;
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{
    Alias, Credential, CredentialData, CredentialId, Realm, Secret, Timestamp, User, UserId,
    Username,
};
use kc_storage::Store;

use super::BootstrapError;
use super::administrators::Installation;

const PASSWORD_SETTING: &str = "bootstrap.admin_password";

/// Creates the initial administrator of an installation nobody administers yet. The configured
/// password signs in once: the account has to choose its own at the first login.
pub(super) async fn create(
    store: &dyn Store,
    realm: &Realm,
    installation: Installation,
    username: &Username,
    password: &Secret,
    now: Timestamp,
) -> Result<(), BootstrapError> {
    let tx = store.begin(realm.context().tenant()).await?;
    let taken = tx
        .users()
        .get_by_username(realm.context(), username)
        .await?
        .is_some();
    if taken || installation == Installation::Administered {
        installation.warn_of_leftover(PASSWORD_SETTING);
        return Ok(tx.rollback().await?);
    }
    let hash = hash_password(PasswordHashing::default(), password.expose().to_owned()).await?;
    let user = User::new(UserId::generate(), realm.context(), username.clone(), now)
        .with_required_action(Alias::from_builtin(UPDATE_PASSWORD));
    let admin = FirstAdmin {
        password: Credential::new(
            CredentialId::generate(),
            realm.context(),
            user.id,
            CredentialData::Password(hash),
            now,
        ),
        user,
    };
    appoint_admin(tx.as_ref(), realm, admin).await?;
    tx.commit().await?;
    tracing::info!(%username, "created the initial administrator");
    Ok(())
}
