use std::fmt;

use async_trait::async_trait;
use kc_model::{CredentialKind, User};

use super::lookup::find_user;
use super::password_check::check_password;
use super::webauthn::{
    conditional_passkey, passkey_verified, signed_in_with_passkey, verify_assertion,
};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Message, Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::{field, label, note};
use crate::webauthn::{Role, Verifier, answers_ceremony};

/// The username (or e-mail) and password form; with passkeys enabled in the realm it also
/// takes a passkey offered by the browser's autofill.
#[derive(Clone)]
pub struct UsernamePasswordForm {
    verifier: Verifier,
}

impl UsernamePasswordForm {
    pub fn new(verifier: Verifier) -> Self {
        Self { verifier }
    }
}

#[async_trait]
impl Authenticator for UsernamePasswordForm {
    fn requires_user(&self) -> bool {
        false
    }

    fn credential_kind(&self) -> Option<CredentialKind> {
        Some(CredentialKind::Password)
    }

    fn label(&self) -> Option<&'static str> {
        Some(label::PASSWORD)
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        if signed_in_with_passkey(ctx) {
            return Ok(Outcome::Success(None));
        }
        login_page(ctx, username_hint(ctx), None).await
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        if ctx.realm.credentials.passkeys_enabled && answers_ceremony(form) {
            return match verify_assertion(ctx, self.verifier.as_ref(), Role::Passkey, None, form)
                .await?
            {
                Ok(user) => Ok(passkey_verified(user)),
                Err(refusal) => {
                    let page = login_page(ctx, None, Some(refusal.message)).await?;
                    Ok(refusal.then(page))
                }
            };
        }
        let Some(username) = form.get(field::USERNAME) else {
            return login_page(ctx, None, Some(Message::MissingUsername)).await;
        };
        let Some(password) = submitted_password(form) else {
            return login_page(
                ctx,
                Some(username.to_owned()),
                Some(Message::MissingPassword),
            )
            .await;
        };
        let user = find_user(ctx, username).await?;
        match check_password(&ctx.outer(), user, password).await? {
            Ok(user) => Ok(password_verified(user)),
            Err(refusal) => {
                let page =
                    login_page(ctx, Some(username.to_owned()), Some(refusal.message)).await?;
                Ok(refusal.then(page))
            }
        }
    }
}

/// The name to fill in: the client's `login_hint`, else the name the user gave a step that
/// passed them on.
pub(super) fn username_hint(ctx: &StepContext<'_>) -> Option<String> {
    ctx.session
        .request
        .login_hint
        .clone()
        .or_else(|| ctx.session.notes.get(note::USERNAME_HINT).cloned())
}

async fn login_page(
    ctx: &StepContext<'_>,
    username: Option<String>,
    message: Option<Message>,
) -> AuthResult<Outcome> {
    let (passkey, notes) = conditional_passkey(ctx).await?;
    Ok(Outcome::Challenge {
        page: Page::Login {
            username,
            message,
            passkey,
        },
        notes,
    })
}

impl fmt::Debug for UsernamePasswordForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UsernamePasswordForm")
            .finish_non_exhaustive()
    }
}

pub(super) fn password_verified(user: User) -> Outcome {
    Outcome::Verified {
        user: Some(user),
        kind: CredentialKind::Password,
    }
}

pub(super) fn submitted_password(form: &Form) -> Option<&str> {
    form.raw(field::PASSWORD)
        .filter(|password| !password.is_empty())
}
