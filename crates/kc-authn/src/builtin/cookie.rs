use async_trait::async_trait;

use crate::error::AuthResult;
use crate::form::Form;
use crate::level::{FlowLevels, SsoDecision};
use crate::outcome::Outcome;
use crate::provider::{Authenticator, StepContext};

/// Signs the user in with the browser's single sign-on session. A session below the requested
/// level identifies the user for the steps that step up; `prompt=login` and sessions older than
/// `max_age` make the user authenticate again.
#[derive(Debug, Clone, Copy, Default)]
pub struct CookieAuthenticator;

#[async_trait]
impl Authenticator for CookieAuthenticator {
    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let Some(sso) = ctx.request.sso.as_ref() else {
            return Ok(Outcome::Attempted);
        };
        let levels = FlowLevels::of(ctx.flow, ctx.registry)?;
        let decision = SsoDecision::of(
            &ctx.session.request,
            ctx.session.requested_level,
            sso,
            &levels,
            ctx.request.now,
        );
        if decision == SsoDecision::Reauthenticate {
            return Ok(Outcome::Attempted);
        }
        let user = ctx
            .tx
            .users()
            .get(ctx.realm.context(), sso.user_id)
            .await?
            .filter(|user| user.enabled);
        let user = match user {
            Some(user) => ctx
                .federation
                .recheck(ctx.tx, ctx.realm, &user, ctx.request.now)
                .await?
                .then_some(user),
            None => None,
        };
        Ok(match (user, decision) {
            (None, _) => Outcome::Attempted,
            (Some(user), SsoDecision::StepUp { .. }) => Outcome::Recognized(user),
            (Some(user), _) => Outcome::Success(Some(user)),
        })
    }

    async fn action(&self, ctx: &StepContext<'_>, _: &Form) -> AuthResult<Outcome> {
        self.authenticate(ctx).await
    }
}
