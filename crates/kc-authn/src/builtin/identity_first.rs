use std::fmt;

use async_trait::async_trait;
use kc_model::{CredentialKind, User};

use super::lookup::find_user;
use super::password::{password_verified, submitted_password};
use super::password_check::check_password;
use super::stored_password::password_credential;
use super::webauthn::{
    conditional_passkey, passkey_verified, signed_in_with_passkey, verify_assertion,
};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Failure, Message, Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::{field, label, note};
use crate::webauthn::{Role, Verifier, answers_ceremony};

/// Asks who is signing in, pre-filled with the client's `login_hint`; skipped when an earlier
/// step identified the user. Names nobody has are answered like known ones. With passkeys
/// enabled in the realm it also takes a passkey offered by the browser's autofill.
#[derive(Clone)]
pub struct UsernameForm {
    verifier: Verifier,
}

impl UsernameForm {
    pub fn new(verifier: Verifier) -> Self {
        Self { verifier }
    }
}

#[async_trait]
impl Authenticator for UsernameForm {
    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        match ctx.user {
            Some(_) => Ok(Outcome::Success(None)),
            None => username_page(ctx, ctx.session.request.login_hint.clone(), None).await,
        }
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        if ctx.realm.credentials.passkeys_enabled && answers_ceremony(form) {
            return match verify_assertion(ctx, self.verifier.as_ref(), Role::Passkey, None, form)
                .await?
            {
                Ok(user) => Ok(passkey_verified(user)),
                Err(refusal) => {
                    let page = username_page(ctx, None, Some(refusal.message)).await?;
                    Ok(refusal.then(page))
                }
            };
        }
        let Some(username) = form.get(field::USERNAME) else {
            return username_page(ctx, None, Some(Message::MissingUsername)).await;
        };
        Ok(Outcome::Identified {
            username: username.to_owned(),
            user: find_user(ctx, username).await?,
        })
    }
}

async fn username_page(
    ctx: &StepContext<'_>,
    username: Option<String>,
    message: Option<Message>,
) -> AuthResult<Outcome> {
    let (passkey, notes) = conditional_passkey(ctx).await?;
    Ok(Outcome::Challenge {
        page: Page::Username {
            username,
            message,
            passkey,
        },
        notes,
    })
}

impl fmt::Debug for UsernameForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UsernameForm").finish_non_exhaustive()
    }
}

/// Asks for the password of the user an earlier step identified, or of the name they gave
/// when it names nobody; such passwords are rejected the way wrong ones are. Skipped after a
/// passkey signed the user in.
#[derive(Debug, Clone, Copy, Default)]
pub struct PasswordForm;

#[async_trait]
impl Authenticator for PasswordForm {
    /// Also runs for names nobody has, so that they cannot be told apart from known ones.
    fn requires_user(&self) -> bool {
        false
    }

    fn credential_kind(&self) -> Option<CredentialKind> {
        Some(CredentialKind::Password)
    }

    fn label(&self) -> Option<&'static str> {
        Some(label::PASSWORD)
    }

    async fn configured_for(&self, ctx: &StepContext<'_>, user: &User) -> AuthResult<bool> {
        Ok(password_credential(&ctx.outer(), user).await?.is_some())
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        if signed_in_with_passkey(ctx) {
            return Ok(Outcome::Success(None));
        }
        let page = given_name(ctx).map(|username| password_page(username, None));
        Ok(page.unwrap_or(Outcome::Failure(Failure::UnknownUser)))
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        let Some(username) = given_name(ctx) else {
            return Ok(Outcome::Failure(Failure::UnknownUser));
        };
        let retry = |message| password_page(username.clone(), Some(message));
        let Some(password) = submitted_password(form) else {
            return Ok(retry(Message::MissingPassword));
        };
        Ok(check_password(&ctx.outer(), ctx.user.cloned(), password)
            .await?
            .map_or_else(
                |refusal| {
                    let page = retry(refusal.message);
                    refusal.then(page)
                },
                password_verified,
            ))
    }
}

/// The name the user gave, else the name of the user an earlier step identified.
fn given_name(ctx: &StepContext<'_>) -> Option<String> {
    ctx.session
        .notes
        .get(note::ATTEMPTED_USERNAME)
        .cloned()
        .or_else(|| ctx.user.map(|user| user.username.to_string()))
}

fn password_page(username: String, message: Option<Message>) -> Outcome {
    Outcome::page(Page::Password { username, message })
}
