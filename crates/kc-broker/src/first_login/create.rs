use async_trait::async_trait;
use kc_authn::{AuthResult, Authenticator, Failure, Form, Message, Outcome, Page, StepContext};
use kc_core::within_quota;
use kc_model::{Quota, UserId};

use super::existing::existing_account;
use super::{noted, outside, running};
use crate::accounts;
use crate::profile::{new_user, username};
use crate::vocabulary::BROKERED_USER;

/// Creates the account and links the identity to it, unless an account has the profile's
/// e-mail or username: then it passes, remembering that account for later steps. A writable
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
        if let Some((_, existing)) = existing_account(ctx, &first).await? {
            return Ok(Outcome::Passed {
                notes: noted(&first.with_existing(existing))?,
            });
        }
        let Some(username) = username(&first.profile, &first.identity) else {
            return Ok(Outcome::Failure(Failure::NotAuthenticated));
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
            return Ok(Outcome::page(Page::Error {
                message: Message::RegistrationNotAllowed,
            }));
        }
        let user = ctx.federation.adopt(ctx.tx, ctx.realm, user).await?;
        let user =
            accounts::create(ctx.tx, ctx.realm, &first.identity, user, &first.profile).await?;
        Ok(Outcome::Success(Some(user)))
    }

    async fn action(&self, ctx: &StepContext<'_>, _: &Form) -> AuthResult<Outcome> {
        self.authenticate(ctx).await
    }
}
