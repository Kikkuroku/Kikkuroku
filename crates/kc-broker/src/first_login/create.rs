use async_trait::async_trait;
use kc_authn::{AuthResult, Authenticator, Failure, Form, Message, Outcome, Page, StepContext};
use kc_core::within_quota;
use kc_model::{Quota, UserId};

use super::existing::{existing_account, release_claim};
use super::{noted, outside, running};
use crate::accounts;
use crate::profile::{new_user, username};
use crate::vocabulary::BROKERED_USER;

/// Creates the account and links the identity to it, unless an account has the profile's
/// e-mail or username: then it passes, remembering that account for later steps. An e-mail
/// address the provider proved (trusted and verified) is first taken off an account that only
/// claims it; an account that cannot be without the address keeps it and collides. A writable
/// federation provider taking new users gets an entry for the account. Fails without a valid
/// username; shows an error page while the tenant holds as many users as its quota allows, and
/// tries again on every answer to it.
#[derive(Debug, Clone, Copy, Default)]
pub struct CreateUserIfUnique;

#[async_trait]
impl Authenticator for CreateUserIfUnique {
    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let Some(first) = running(ctx) else {
            return Ok(outside());
        };
        let released = release_claim(ctx, &first).await?;
        let recorded = |outcome| match released.clone() {
            Some(event) => Outcome::Recording {
                event,
                then: Box::new(outcome),
            },
            None => outcome,
        };
        if let Some((_, existing)) = existing_account(ctx, &first).await? {
            return Ok(recorded(Outcome::Passed {
                notes: noted(&first.with_existing(existing))?,
            }));
        }
        let Some(username) = username(&first.profile, &first.identity) else {
            return Ok(recorded(Outcome::Failure(Failure::NotAuthenticated)));
        };
        let user = new_user(
            UserId::derived(ctx.session.id, BROKERED_USER),
            ctx.realm.context(),
            username,
            &first.profile,
            ctx.request.now,
        );
        if within_quota(ctx.tx, ctx.quotas, Quota::Users, 1)
            .await?
            .is_err()
        {
            return Ok(recorded(Outcome::page(Page::Error {
                message: Message::RegistrationNotAllowed,
            })));
        }
        let user = ctx.federation.adopt(ctx.tx, ctx.realm, user).await?;
        let user =
            accounts::create(ctx.tx, ctx.realm, &first.identity, user, &first.profile).await?;
        Ok(recorded(Outcome::Success(Some(user))))
    }

    async fn action(&self, ctx: &StepContext<'_>, _: &Form) -> AuthResult<Outcome> {
        self.authenticate(ctx).await
    }
}
