use async_trait::async_trait;
use futures::{TryStreamExt, stream};
use kc_model::vocabulary::required_action;
use kc_model::{Alias, CredentialData, StepStatus, User};

use super::password::find_user;
use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::form::Form;
use crate::notification::Notification;
use crate::outcome::{Message, Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::{field, note};

/// Asks whose credentials to reset; skipped when the user is known already. Names nobody has
/// and disabled users go on like everybody else, as nobody, so the answer never tells whether
/// an account exists.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResetCredentialsChooseUser;

#[async_trait]
impl Authenticator for ResetCredentialsChooseUser {
    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        Ok(match ctx.user {
            Some(_) => Outcome::Success(None),
            None => choose_page(ctx.session.request.login_hint.clone(), None),
        })
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        let Some(username) = form.get(field::USERNAME) else {
            return Ok(choose_page(None, Some(Message::MissingUsername)));
        };
        Ok(Outcome::Identified {
            username: username.to_owned(),
            user: find_user(ctx, username).await?.filter(|user| user.enabled),
        })
    }
}

fn choose_page(username: Option<String>, message: Option<Message>) -> Outcome {
    Outcome::Challenge(Page::ResetCredentials { username, message })
}

/// Sends a link to the user's e-mail address and succeeds once the link was opened for this
/// login. Everybody sees the same page, also when nobody has the given name or the user has no
/// address; the e-mail goes out only the first time the page is shown.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResetCredentialEmail;

#[async_trait]
impl Authenticator for ResetCredentialEmail {
    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let Some(user) = ctx.user else {
            return Ok(Outcome::Challenge(Page::EmailSent));
        };
        if link_opened(ctx, user) {
            return Ok(Outcome::Success(None));
        }
        let shown_before = ctx.session.progress.status(ctx.step.id) == Some(StepStatus::Challenged);
        Ok(match user.email_address().filter(|_| !shown_before) {
            Some(address) => Outcome::Notify {
                page: Page::EmailSent,
                notification: Notification::ResetCredentials {
                    user: user.id,
                    address: address.clone(),
                },
            },
            None => Outcome::Challenge(Page::EmailSent),
        })
    }

    async fn action(&self, ctx: &StepContext<'_>, _: &Form) -> AuthResult<Outcome> {
        Ok(match ctx.user {
            Some(user) if link_opened(ctx, user) => Outcome::Success(None),
            _ => Outcome::Challenge(Page::EmailSent),
        })
    }
}

/// Whether the e-mail link sent to `user` was opened for this login.
fn link_opened(ctx: &StepContext<'_>, user: &User) -> bool {
    ctx.session.notes.get(note::LINK_USER) == Some(&user.id.to_string())
}

/// Makes the user choose a new password before the login finishes (`update-password`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ResetPassword;

#[async_trait]
impl Authenticator for ResetPassword {
    fn requires_user(&self) -> bool {
        true
    }

    async fn authenticate(&self, _: &StepContext<'_>) -> AuthResult<Outcome> {
        required(required_action::UPDATE_PASSWORD)
    }

    async fn action(&self, ctx: &StepContext<'_>, _: &Form) -> AuthResult<Outcome> {
        self.authenticate(ctx).await
    }
}

/// Removes the user's OTP credentials and makes them register a new code generator before the
/// login finishes (`configure-totp`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ResetOtp;

#[async_trait]
impl Authenticator for ResetOtp {
    fn requires_user(&self) -> bool {
        true
    }

    async fn configured_for(&self, ctx: &StepContext<'_>, user: &User) -> AuthResult<bool> {
        Ok(ctx
            .tx
            .credentials()
            .list_for_user(ctx.realm.context(), user.id)
            .await?
            .iter()
            .any(|credential| matches!(credential.data, CredentialData::Otp(_))))
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let Some(user) = ctx.user else {
            return Ok(Outcome::Attempted);
        };
        let realm = ctx.realm.context();
        let credentials = ctx.tx.credentials();
        let otp = credentials
            .list_for_user(realm, user.id)
            .await?
            .into_iter()
            .filter(|credential| matches!(credential.data, CredentialData::Otp(_)))
            .map(Ok);
        stream::iter(otp)
            .try_for_each(|credential| async move {
                credentials.delete(realm, credential.id).await.map(|_| ())
            })
            .await?;
        required(required_action::CONFIGURE_TOTP)
    }

    async fn action(&self, ctx: &StepContext<'_>, _: &Form) -> AuthResult<Outcome> {
        self.authenticate(ctx).await
    }
}

fn required(action: &str) -> AuthResult<Outcome> {
    Alias::parse(action)
        .map(Outcome::Require)
        .map_err(|err| AuthError::new(AuthErrorKind::Internal, err))
}
