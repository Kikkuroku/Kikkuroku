use async_trait::async_trait;
use kc_authn::vocabulary::note as authn_note;
use kc_authn::{AuthResult, Authenticator, Form, Notification, Outcome, Page, StepContext};
use kc_model::{StepStatus, User};

use super::existing::provider_name;
use super::{outside, running};

/// Proves the account the identity is to be linked to belongs to the user by e-mail: sends a
/// link to the account's address, once per login, and succeeds once the link was opened for
/// this login. Passes when the account has no verified address or the realm sends no e-mail:
/// an address the account only claims proves nothing about who owns the account.
#[derive(Debug, Clone, Copy, Default)]
pub struct EmailVerification;

#[async_trait]
impl Authenticator for EmailVerification {
    fn requires_user(&self) -> bool {
        true
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let Some(first) = running(ctx) else {
            return Ok(outside());
        };
        let Some(user) = ctx.user else {
            return Ok(Outcome::Attempted);
        };
        if link_opened(ctx, user) {
            return Ok(Outcome::Success(None));
        }
        let verified = user
            .email
            .as_ref()
            .filter(|email| email.verified && ctx.realm.email.is_some());
        let Some(address) = verified.map(|email| &email.address) else {
            return Ok(Outcome::Attempted);
        };
        let provider = provider_name(ctx, &first).await?;
        let page = Page::LinkEmailSent {
            provider: provider.clone(),
            address: address.clone(),
        };
        let shown_before = ctx.session.progress.status(ctx.step.id) == Some(StepStatus::Challenged);
        Ok(if shown_before {
            Outcome::page(page)
        } else {
            Outcome::Notify {
                notification: Notification::LinkAccount {
                    user: user.id,
                    address: address.clone(),
                    provider,
                },
                page,
            }
        })
    }

    async fn action(&self, ctx: &StepContext<'_>, _: &Form) -> AuthResult<Outcome> {
        self.authenticate(ctx).await
    }
}

/// Whether the e-mail link sent to `user` was opened for this login.
fn link_opened(ctx: &StepContext<'_>, user: &User) -> bool {
    ctx.session.notes.get(authn_note::LINK_USER) == Some(&user.id.to_string())
}
