use async_trait::async_trait;
use kc_core::{PasswordChange, PasswordChangeError, PolicyViolation, change_password};
use kc_crypto::PasswordHashing;
use kc_model::{
    Credential, CredentialData, CredentialId, RealmScoped, SecretHash, Timestamp, User,
};
use kc_storage::TenantTransaction;

use kc_model::{CredentialKind, EventKind};

use super::{ActionContext, ActionEvent, ActionOutcome, CredentialAction, RequiredActionProvider};
use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::form::Form;
use crate::outcome::{Message, Page};
use crate::vocabulary::{event_detail, field};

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
    fn initiated_by_applications(&self) -> bool {
        true
    }

    fn credential_action(&self) -> Option<CredentialAction> {
        Some(CredentialAction::SetsUp(CredentialKind::Password))
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        let message = ctx
            .locked()
            .await?
            .password
            .then_some(Message::PasswordReadOnly);
        Ok(page(message, Vec::new()))
    }

    /// A password the user's federation provider owns is not changed; the action stays
    /// pending.
    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
        if ctx.locked().await?.password {
            return Ok(page(Some(Message::PasswordReadOnly), Vec::new()));
        }
        let password = match confirmed_password(form, field::PASSWORD_NEW) {
            Ok(password) => password,
            Err(PasswordProblem::Missing) => {
                return Ok(page(Some(Message::MissingPassword), Vec::new()));
            }
            Err(PasswordProblem::Mismatch) => {
                return Ok(page(Some(Message::PasswordMismatch), Vec::new()));
            }
            Err(PasswordProblem::Policy(violations)) => {
                return Ok(page(Some(Message::PasswordPolicy), violations));
            }
        };
        let change = PasswordChange {
            policy: &ctx.flow.realm.credentials.password,
            hashing: PasswordHashing::default(),
            now: ctx.flow.request.now,
        };
        match change_password(ctx.flow.tx, ctx.user, password, change).await {
            Ok(Ok(())) => Ok(ActionOutcome::CompletedWith(
                ActionEvent::new(EventKind::UpdatePassword).with_detail(
                    event_detail::CREDENTIAL_TYPE,
                    CredentialKind::Password.as_str(),
                ),
            )),
            Ok(Err(violations)) => Ok(page(Some(Message::PasswordPolicy), violations)),
            Err(PasswordChangeError::Storage(err)) => Err(err.into()),
            Err(PasswordChangeError::Hashing(err)) => Err(err.into()),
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
