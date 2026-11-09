use kc_model::{AuthenticationFlow, AuthenticationSession};

use crate::component::with_realm_steps;
use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::form::Form;
use crate::outcome::{Failure, Page};

use super::another_way::Choice;

use super::state::State;
use super::walk::{Level, Pause, Purpose, Scope};
use super::{FlowContext, FlowEngine, FlowResult, Run};

const RESTARTED_TWICE: &str = "the flow started over twice in one run";

impl FlowEngine {
    pub(super) async fn execute(
        &self,
        ctx: FlowContext<'_>,
        flow: &AuthenticationFlow,
        session: AuthenticationSession,
        answer: Option<Form>,
        purpose: Purpose,
    ) -> AuthResult<Run> {
        let Some(realms) = &self.realms else {
            return Box::pin(self.steps(ctx, flow, session, answer, purpose)).await;
        };
        let registry = with_realm_steps(
            &self.registry,
            realms.as_ref(),
            ctx.tx,
            ctx.realm.context(),
            &flow.steps,
        )
        .await?;
        let engine = Self {
            registry,
            realms: None,
        };
        Box::pin(engine.steps(ctx, flow, session, answer, purpose)).await
    }

    /// Runs `flow` with the registry's steps.
    async fn steps(
        &self,
        ctx: FlowContext<'_>,
        flow: &AuthenticationFlow,
        session: AuthenticationSession,
        answer: Option<Form>,
        purpose: Purpose,
    ) -> AuthResult<Run> {
        let user = match session.user_id {
            Some(id) => ctx.tx.users().get(ctx.realm.context(), id).await?,
            None => None,
        };
        let state = State {
            session,
            user,
            answer,
            notifications: Vec::new(),
            events: Vec::new(),
            ending: Vec::new(),
            rejected: None,
        };
        let scope = Scope { outer: ctx, flow };
        let state = match self.another_way(scope, state).await? {
            Choice::Continue(state) => state,
            Choice::Listed(state, options) => {
                return Ok(Run {
                    session: state.session,
                    result: FlowResult::Challenge(Page::SelectAuthenticator { options }),
                    notifications: state.notifications,
                    events: state.events,
                    ending: state.ending,
                    another_way: false,
                    rejected: state.rejected,
                });
            }
        };
        let (state, level) = match self.level(scope, &flow.steps, state).await? {
            (state, Level::Restart) => self.level(scope, &flow.steps, state.restarted()).await?,
            ran => ran,
        };
        let result = match (level, purpose) {
            (Level::Succeeded, _) | (Level::Skipped, Purpose::Confirm) => {
                state.user.clone().map_or(
                    FlowResult::Failed(Failure::UnknownUser),
                    FlowResult::Authenticated,
                )
            }
            (Level::Unsuccessful | Level::Skipped, _) => {
                FlowResult::Failed(Failure::NotAuthenticated)
            }
            (Level::Paused(Pause::Page(page)), _) => FlowResult::Challenge(page),
            (Level::Paused(Pause::Redirect(redirect)), _) => FlowResult::Redirect(redirect),
            (Level::Failed(failure), _) => FlowResult::Failed(failure),
            (Level::Restart, _) => {
                return Err(AuthError::new(AuthErrorKind::Internal, RESTARTED_TWICE));
            }
        };
        let another_way = matches!(result, FlowResult::Challenge(_))
            && !self.options(scope, &state).await?.is_empty();
        Ok(Run {
            session: state.session,
            result,
            notifications: state.notifications,
            events: state.events,
            ending: state.ending,
            another_way,
            rejected: state.rejected,
        })
    }
}
