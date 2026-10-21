use async_trait::async_trait;
use kc_core::password_violations;
use kc_crypto::PasswordHashing;
use kc_model::{Credential, CredentialData, CredentialId, SecretHash};

use super::{ActionContext, ActionOutcome, RequiredActionProvider};
use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::form::Form;
use crate::outcome::{Message, Page};
use crate::vocabulary::field;

/// Sets a new password that satisfies the realm's password policy.
#[derive(Debug, Clone, Copy, Default)]
pub struct UpdatePassword;

fn page(message: Option<Message>, violations: Vec<kc_core::PolicyViolation>) -> ActionOutcome {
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
        let Some(password) = form
            .raw(field::PASSWORD_NEW)
            .filter(|value| !value.is_empty())
        else {
            return Ok(page(Some(Message::MissingPassword), Vec::new()));
        };
        if form.raw(field::PASSWORD_CONFIRM) != Some(password) {
            return Ok(page(Some(Message::PasswordMismatch), Vec::new()));
        }
        let violations =
            password_violations(&ctx.flow.realm.credentials.password, password, ctx.user);
        if !violations.is_empty() {
            return Ok(page(Some(Message::PasswordPolicy), violations));
        }
        let hash = hash(password.to_owned()).await?;
        let realm = ctx.flow.realm.context();
        let credentials = ctx.flow.tx.credentials();
        let existing = credentials
            .list_for_user(realm, ctx.user.id)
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
                        ctx.user.id,
                        CredentialData::Password(hash),
                        ctx.flow.request.now,
                    ))
                    .await?
            }
        };
        Ok(ActionOutcome::Completed)
    }
}

/// Argon2 off the async workers.
async fn hash(password: String) -> AuthResult<SecretHash> {
    tokio::task::spawn_blocking(move || PasswordHashing::default().hash(&password))
        .await
        .map_err(|err| AuthError::new(AuthErrorKind::Internal, err))?
        .map_err(AuthError::from)
}
