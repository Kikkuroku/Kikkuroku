use kc_core::password_work;
use kc_crypto::{HashVerifiers, PasswordHashing};
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{Alias, Credential, CredentialData, SecretHash, User};

use crate::engine::FlowContext;
use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::required_action::hash_password;

/// Verified for unknown users so that the response time does not reveal which usernames
/// exist.
const TIMING_DECOY: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Zb1K4fWvhYqXY0vG0Vb0bWv0E8K1Q1rD1ekn3bqzQjM";

pub(crate) async fn password_credential(
    ctx: &FlowContext<'_>,
    user: &User,
) -> AuthResult<Option<Credential>> {
    Ok(ctx
        .tx
        .credentials()
        .list_for_user(ctx.realm.context(), user.id)
        .await?
        .into_iter()
        .find(|credential| password_of(credential).is_some()))
}

pub(super) fn password_of(credential: &Credential) -> Option<&SecretHash> {
    match &credential.data {
        CredentialData::Password(hash) => Some(hash),
        _ => None,
    }
}

/// Whether the hash of `credential` was made with outdated parameters.
pub(super) fn outdated(credential: &Credential) -> bool {
    password_of(credential).is_some_and(|hash| PasswordHashing::default().needs_rehash(hash))
}

/// `user` with `update-password` among their required actions, stored.
pub(super) async fn require_new_password(ctx: &FlowContext<'_>, user: User) -> AuthResult<User> {
    let update_password = Alias::parse(UPDATE_PASSWORD)
        .map_err(|err| AuthError::new(AuthErrorKind::Internal, err))?;
    if user.required_actions.contains(&update_password) {
        return Ok(user);
    }
    let required_actions = user
        .required_actions
        .iter()
        .cloned()
        .chain([update_password])
        .collect();
    Ok(ctx
        .tx
        .users()
        .update(User {
            required_actions,
            ..user
        })
        .await?)
}

/// Replaces a hash made with outdated parameters once the password is known to be right. When a
/// concurrent login rewrites the credential first, its hash stays and this login goes on.
pub(super) async fn rehash(
    ctx: &FlowContext<'_>,
    credential: Credential,
    password: &str,
) -> AuthResult<()> {
    let hash = hash_password(password.to_owned()).await?;
    let updated = Credential {
        data: CredentialData::Password(hash),
        ..credential
    };
    match ctx.tx.credentials().update(updated).await {
        Err(err) if !err.is_retryable() => Err(err.into()),
        _ => Ok(()),
    }
}

pub(super) fn decoy() -> AuthResult<SecretHash> {
    SecretHash::from_phc(TIMING_DECOY).map_err(|err| AuthError::new(AuthErrorKind::Internal, err))
}

/// Checks `password` against `hash` off the async workers ([`password_work`]).
pub(super) async fn verify(
    verifiers: &HashVerifiers,
    hash: SecretHash,
    password: String,
) -> AuthResult<bool> {
    let verifiers = verifiers.clone();
    password_work(move || verifiers.verify(&hash, &password))
        .await
        .map_err(AuthError::from)
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_model::{CredentialId, RealmId, TenantContext, TenantId, UserId};

    use super::*;

    #[tokio::test]
    async fn the_decoy_is_a_hash_no_password_matches() {
        let decoy = decoy().unwrap();
        assert!(
            !verify(
                &HashVerifiers::default(),
                decoy.clone(),
                "password".to_owned()
            )
            .await
            .unwrap()
        );
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let credential = Credential::new(
            CredentialId::generate(),
            realm,
            UserId::generate(),
            CredentialData::Password(decoy),
            Utc::now(),
        );
        assert!(password_of(&credential).is_some());
        assert!(!outdated(&credential));
    }
}
