use futures::{StreamExt, stream};
use kc_model::{FlowStep, Requirement, StepAction, StepStatus};

use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::outcome::FormError;
use crate::provider::{FormPage, Provider};

use super::FlowEngine;
use super::after_outcome::challenged;
use super::state::State;
use super::step::unknown;
use super::walk::{Next, Scope, Target};

impl FlowEngine {
    /// Shows the form; once every required action accepts the answer, they act on it in step
    /// order, else the form shows again with what is wrong.
    pub(super) async fn form(
        &self,
        ctx: Scope<'_>,
        target: Target<'_>,
        steps: &[FlowStep],
        page: &dyn FormPage,
        state: State,
    ) -> AuthResult<(State, Next)> {
        let actions = steps
            .iter()
            .filter(|step| step.requirement == Requirement::Required)
            .map(|step| match &step.action {
                StepAction::Authenticator { provider, config } => {
                    match self.registry.get(provider) {
                        Some(Provider::FormAction(action)) => Ok((
                            Target {
                                step,
                                siblings: steps,
                                config: config.as_ref(),
                            },
                            action.as_ref(),
                        )),
                        _ => Err(unknown(provider)),
                    }
                }
                StepAction::SubFlow(sub_flow) => Err(AuthError::new(
                    AuthErrorKind::UnknownProvider,
                    sub_flow.name.clone(),
                )),
            })
            .collect::<AuthResult<Vec<_>>>()?;
        let step = target.step;
        let (state, answer) = state.take_answer(step);
        let Some(form) = answer else {
            let shown = page.page(&self.context(ctx, target, &state), None, Vec::new());
            return Ok(challenged(state, step, shown));
        };
        let form = &form;
        let state_ref = &state;
        let errors = stream::iter(&actions)
            .fold(
                Ok(Vec::new()),
                |found, (action_target, action)| async move {
                    let found: Vec<FormError> = found?;
                    let more = action
                        .validate(&self.context(ctx, *action_target, state_ref), form)
                        .await?;
                    Ok::<_, AuthError>(found.into_iter().chain(more).collect())
                },
            )
            .await?;
        if !errors.is_empty() {
            let shown = page.page(&self.context(ctx, target, &state), Some(form), errors);
            return Ok(challenged(state, step, shown));
        }
        let state = stream::iter(actions)
            .fold(Ok(state), |state, (action_target, action)| async move {
                let state = state?;
                let user = action
                    .success(&self.context(ctx, action_target, &state), form)
                    .await?;
                Ok::<_, AuthError>(state.with_user(user))
            })
            .await?;
        Ok((
            state
                .with_status(step, StepStatus::Success)
                .waiting_at(None),
            Next::Continue,
        ))
    }
}
