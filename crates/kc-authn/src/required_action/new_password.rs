use kc_core::{PolicyViolation, password_work};
use kc_crypto::PasswordHashing;
use kc_model::{
    Credential, CredentialData, CredentialId, RealmScoped, SecretHash, Timestamp, User,
};
use kc_storage::TenantTransaction;

use crate::error::{AuthError, AuthResult};
use crate::form::Form;
use crate::vocabulary::field;

/// Why a new password is not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PasswordProblem {
    Missing,
    /// The confirmation differs.
    Mismatch,
    Policy(Vec<PolicyViolation>),
}

/// The password in the `name` field of `form`, when the confirmation field repeats it.
pub(crate) fn confirmed_password<'f>(
    form: &'f Form,
    name: &str,
) -> Result<&'f str, PasswordProblem> {
    let password = form
        .raw(name)
        .filter(|value| !value.is_empty())
        .ok_or(PasswordProblem::Missing)?;
    if form.raw(field::PASSWORD_CONFIRM) == Some(password) {
        Ok(password)
    } else {
        Err(PasswordProblem::Mismatch)
    }
}

/// Makes `password` the password of `user`, replacing the one they had.
pub(crate) async fn store_password(
    tx: &dyn TenantTransaction,
    user: &User,
    password: &str,
    now: Timestamp,
) -> AuthResult<()> {
    let hash = hash(password.to_owned()).await?;
    let realm = user.realm_context();
    let credentials = tx.credentials();
    let existing = credentials
        .list_for_user(realm, user.id)
        .await?
        .into_iter()
        .find(|credential| matches!(credential.data, CredentialData::Password(_)));
    match existing {
        Some(credential) => {
            credentials
                .update(Credential {
                    data: CredentialData::Password(hash),
                    ..credential
                })
                .await?
        }
        None => {
            credentials
                .create(Credential::new(
                    CredentialId::generate(),
                    realm,
                    user.id,
                    CredentialData::Password(hash),
                    now,
                ))
                .await?
        }
    };
    Ok(())
}

/// Argon2 off the async workers ([`password_work`]).
pub(crate) async fn hash(password: String) -> AuthResult<SecretHash> {
    password_work(move || PasswordHashing::default().hash(&password))
        .await?
        .map_err(AuthError::from)
}
