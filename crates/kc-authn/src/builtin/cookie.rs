use async_trait::async_trait;
use chrono::TimeDelta;
use kc_model::{Prompt, UserSession};

use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::Outcome;
use crate::provider::{Authenticator, StepContext};

/// Signs the user in with the browser's single sign-on session, unless the client asks to
/// authenticate again (`prompt=login`) or the session is older than `max_age`.
#[derive(Debug, Clone, Copy, Default)]
pub struct CookieAuthenticator;

#[async_trait]
impl Authenticator for CookieAuthenticator {
    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let request = &ctx.session.request;
        let fresh = |sso: &&UserSession| {
            request.max_age.is_none_or(|max_age| {
                TimeDelta::from_std(max_age)
                    .is_ok_and(|max_age| ctx.request.now - sso.started_at <= max_age)
            })
        };
        let Some(sso) = ctx
            .request
            .sso
            .as_ref()
            .filter(|_| !request.prompt.contains(&Prompt::Login))
            .filter(fresh)
        else {
            return Ok(Outcome::Attempted);
        };
        Ok(ctx
            .tx
            .users()
            .get(ctx.realm.context(), sso.user_id)
            .await?
            .filter(|user| user.enabled)
            .map_or(Outcome::Attempted, |user| Outcome::Success(Some(user))))
    }

    async fn action(&self, ctx: &StepContext<'_>, _: &Form) -> AuthResult<Outcome> {
        self.authenticate(ctx).await
    }
}
