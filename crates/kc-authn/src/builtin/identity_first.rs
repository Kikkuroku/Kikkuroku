use async_trait::async_trait;
use kc_model::User;

use super::password::{check_password, find_user, password_hash, submitted_password};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Failure, Message, Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::{field, note};

/// Asks who is signing in, pre-filled with the client's `login_hint`; skipped when an earlier
/// step identified the user. Names nobody has are answered like known ones.
#[derive(Debug, Clone, Copy, Default)]
pub struct UsernameForm;

#[async_trait]
impl Authenticator for UsernameForm {
    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        Ok(match ctx.user {
            Some(_) => Outcome::Success(None),
            None => username_page(ctx.session.request.login_hint.clone(), None),
        })
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        let Some(username) = form.get(field::USERNAME) else {
            return Ok(username_page(None, Some(Message::MissingUsername)));
        };
        Ok(Outcome::Identified {
            username: username.to_owned(),
            user: find_user(ctx, username).await?,
        })
    }
}

fn username_page(username: Option<String>, message: Option<Message>) -> Outcome {
    Outcome::Challenge(Page::Username { username, message })
}

/// Asks for the password of the user an earlier step identified, or of the name they gave
/// when it names nobody; such passwords are rejected the way wrong ones are.
#[derive(Debug, Clone, Copy, Default)]
pub struct PasswordForm;

#[async_trait]
impl Authenticator for PasswordForm {
    /// Also runs for names nobody has, so that they cannot be told apart from known ones.
    fn requires_user(&self) -> bool {
        false
    }

    async fn configured_for(&self, ctx: &StepContext<'_>, user: &User) -> AuthResult<bool> {
        Ok(password_hash(ctx, user).await?.is_some())
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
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
        Ok(check_password(ctx, ctx.user.cloned(), password)
            .await?
            .map_or_else(retry, |user| Outcome::Success(Some(user))))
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
    Outcome::Challenge(Page::Password { username, message })
}
