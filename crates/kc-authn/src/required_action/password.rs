use async_trait::async_trait;
use kc_core::{PolicyViolation, password_violations};
use kc_crypto::PasswordHashing;
use kc_model::realm::PasswordPolicy;
use kc_model::{
    Credential, CredentialData, CredentialId, RealmScoped, SecretHash, Timestamp, User,
};
use kc_storage::TenantTransaction;

use super::{ActionContext, ActionOutcome, RequiredActionProvider};
use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::form::Form;
use crate::outcome::{Message, Page};
use crate::vocabulary::field;

/// Sets a new password that satisfies the realm's password policy.
#[derive(Debug, Clone, Copy, Default)]
pub struct UpdatePassword;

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

/// The [confirmed password](confirmed_password) in the `name` field of `form`, when it
/// satisfies `policy` for `user`.
pub(crate) fn new_password<'f>(
    form: &'f Form,
    name: &str,
    policy: &PasswordPolicy,
    user: &User,
) -> Result<&'f str, PasswordProblem> {
    let password = confirmed_password(form, name)?;
    let violations = password_violations(policy, password, user);
    if violations.is_empty() {
        Ok(password)
    } else {
        Err(PasswordProblem::Policy(violations))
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

fn page(message: Option<Message>, violations: Vec<PolicyViolation>) -> ActionOutcome {
    ActionOutcome::page(Page::UpdatePassword {
        message,
        violations,
    })
}

#[async_trait]
impl RequiredActionProvider for UpdatePassword {
    async fn challenge(&self, _: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        Ok(page(None, Vec::new()))
    }

    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
        let policy = &ctx.flow.realm.credentials.password;
        match new_password(form, field::PASSWORD_NEW, policy, ctx.user) {
            Ok(password) => {
                store_password(ctx.flow.tx, ctx.user, password, ctx.flow.request.now).await?;
                Ok(ActionOutcome::Completed)
            }
            Err(PasswordProblem::Missing) => Ok(page(Some(Message::MissingPassword), Vec::new())),
            Err(PasswordProblem::Mismatch) => Ok(page(Some(Message::PasswordMismatch), Vec::new())),
            Err(PasswordProblem::Policy(violations)) => {
                Ok(page(Some(Message::PasswordPolicy), violations))
            }
        }
    }
}

/// Argon2 off the async workers.
pub(crate) async fn hash(password: String) -> AuthResult<SecretHash> {
    tokio::task::spawn_blocking(move || PasswordHashing::default().hash(&password))
        .await
        .map_err(|err| AuthError::new(AuthErrorKind::Internal, err))?
        .map_err(AuthError::from)
}
