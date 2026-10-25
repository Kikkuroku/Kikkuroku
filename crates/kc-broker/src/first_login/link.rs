use async_trait::async_trait;
use kc_authn::{AuthResult, Authenticator, Form, Outcome, Page, StepContext};

use super::existing::{duplicate, existing_account, linkable, provider_name, same_verified_email};
use super::{FirstLogin, noted, outside, running};
use crate::vocabulary::first_login::field;

/// Links the identity to the account with the same e-mail without asking, when the e-mail is
/// verified on both sides: by the account, and by a provider whose e-mails the realm trusts.
/// Passes otherwise.
#[derive(Debug, Clone, Copy, Default)]
pub struct AutoLink;

#[async_trait]
impl Authenticator for AutoLink {
    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let Some(first) = running(ctx) else {
            return Ok(outside());
        };
        let Some((user, _)) = existing_account(ctx, &first)
            .await?
            .filter(|(user, _)| same_verified_email(user, &first))
        else {
            return Ok(Outcome::Attempted);
        };
        Ok(match linkable(ctx, &first, user).await? {
            Ok(user) => Outcome::Success(Some(user)),
            Err(failure) => Outcome::Failure(failure),
        })
    }

    async fn action(&self, ctx: &StepContext<'_>, _: &Form) -> AuthResult<Outcome> {
        self.authenticate(ctx).await
    }
}

/// Tells the user that an account with the same e-mail or username exists and asks what to do:
/// link the identity to it, which identifies its user for the steps proving the account theirs,
/// or review the profile again, which starts the flow over. Passes when no account collides.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConfirmLink;

#[async_trait]
impl Authenticator for ConfirmLink {
    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let Some(first) = running(ctx) else {
            return Ok(outside());
        };
        page(ctx, &first).await
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        let Some(first) = running(ctx) else {
            return Ok(outside());
        };
        match form.get(field::SUBMIT_ACTION) {
            Some(field::LINK_ACCOUNT) => match existing_account(ctx, &first).await? {
                Some((user, _)) => Ok(match linkable(ctx, &first, user).await? {
                    Ok(user) => Outcome::Success(Some(user)),
                    Err(failure) => Outcome::Failure(failure),
                }),
                None => Ok(Outcome::Attempted),
            },
            Some(field::REVIEW_PROFILE) => Ok(Outcome::Restart {
                notes: noted(&first.reviewing())?,
            }),
            _ => page(ctx, &first).await,
        }
    }
}

/// The page about the colliding account; accounts that cannot take the identity fail.
async fn page(ctx: &StepContext<'_>, first: &FirstLogin) -> AuthResult<Outcome> {
    let Some((user, existing)) = existing_account(ctx, first).await? else {
        return Ok(Outcome::Attempted);
    };
    Ok(match linkable(ctx, first, user).await? {
        Ok(user) => Outcome::page(Page::ConfirmLink {
            provider: provider_name(ctx, first).await?,
            duplicate: duplicate(&user, existing),
        }),
        Err(failure) => Outcome::Failure(failure),
    })
}
