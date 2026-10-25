use kc_model::realm::EmailUsage;
use kc_model::vocabulary::attribute;
use kc_model::{Realm, User};
use kc_storage::{StorageResult, TenantTransaction};

use super::error::{FieldError, FieldErrorKind};

/// The username and e-mail address of `user` that other users of `realm` have, as errors on
/// those attributes; an e-mail address only where the realm wants addresses unique. Realms
/// using e-mail addresses as usernames report a taken username on the e-mail address.
pub async fn taken_identities(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    user: &User,
) -> StorageResult<Vec<FieldError>> {
    let context = realm.context();
    let users = tx.users();
    let other = |found: Option<User>| found.is_some_and(|found| found.id != user.id);
    let username_taken = other(users.get_by_username(context, &user.username).await?);
    let email_taken = match user.email_address() {
        Some(address) if realm.login.email.requires_unique_email() => {
            other(users.get_by_email(context, address).await?)
        }
        _ => false,
    };
    let email_is_username = realm.login.email == EmailUsage::AsUsername;
    let in_use = |name: &str| FieldError::new(name, FieldErrorKind::AlreadyInUse);
    Ok([
        (username_taken && !email_is_username).then(|| in_use(attribute::USERNAME)),
        (email_taken || (username_taken && email_is_username)).then(|| in_use(attribute::EMAIL)),
    ]
    .into_iter()
    .flatten()
    .collect())
}
