use kc_model::{AuthenticationSession, User};

use super::super::registry::RequiredActions;
use crate::engine::FlowContext;
use crate::error::AuthResult;
use crate::level::Standing;

use super::{Progress, Running};

impl RequiredActions {
    /// Whether [`RequiredActions::run`] would run an action for `user` in the login of
    /// `session`: one of their own, one the flow added or one its provider triggers. Nothing
    /// is run or shown.
    pub async fn due(
        &self,
        ctx: FlowContext<'_>,
        standing: &Standing,
        session: &AuthenticationSession,
        user: &User,
    ) -> AuthResult<bool> {
        let defined = ctx.tx.required_actions().list(ctx.realm.context()).await?;
        let installed = self
            .with_installed(ctx.tx, ctx.realm.context(), &defined)
            .await?;
        let actions = installed.as_ref().unwrap_or(self);
        let running = Running {
            ctx,
            standing,
            defined,
        };
        Ok(actions
            .pending(&running, session, user, &Progress::default())
            .await?
            .is_some())
    }
}
