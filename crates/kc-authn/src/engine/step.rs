use kc_model::{Alias, FlowStep, ProviderId, Requirement, StepAction, StepStatus, SubFlow};

use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::outcome::Failure;
use crate::provider::{Authenticator, Provider};

use super::FlowEngine;
use super::after_outcome::after_outcome;
use super::state::State;
use super::walk::{Level, Next, Scope, Target};

pub(super) fn unknown(provider: &ProviderId) -> AuthError {
    AuthError::new(AuthErrorKind::UnknownProvider, provider.to_string())
}

impl FlowEngine {
    pub(super) async fn step(
        &self,
        ctx: Scope<'_>,
        siblings: &[FlowStep],
        step: &FlowStep,
        state: State,
    ) -> AuthResult<(State, Next)> {
        if state.status(step).is_some_and(StepStatus::is_processed) {
            return Ok((state, Next::Continue));
        }
        match &step.action {
            StepAction::SubFlow(SubFlow {
                form: Some(form),
                steps,
                ..
            }) => match self.registry.get(form) {
                Some(Provider::Form(page)) => {
                    let target = Target {
                        step,
                        siblings,
                        config: None,
                    };
                    self.form(ctx, target, steps, page.as_ref(), state).await
                }
                _ => Err(unknown(form)),
            },
            StepAction::SubFlow(sub_flow) => {
                let (state, level) = self.level(ctx, &sub_flow.steps, state).await?;
                Ok(match level {
                    Level::Succeeded => (
                        self.with_reached_levels(sub_flow, state, ctx.outer.request.now)?
                            .with_status(step, StepStatus::Success),
                        Next::Continue,
                    ),
                    Level::Unsuccessful | Level::Skipped => {
                        (state.with_status(step, StepStatus::Failed), Next::Continue)
                    }
                    Level::Paused(pause) => (
                        state.with_status(step, StepStatus::Challenged),
                        Next::Paused(pause),
                    ),
                    Level::Failed(failure) => (
                        state.with_status(step, StepStatus::Failed),
                        Next::Failed(failure),
                    ),
                    Level::Restart => (state, Next::Restart),
                })
            }
            StepAction::Authenticator { provider, config } => match self.registry.get(provider) {
                Some(Provider::Authenticator(authenticator)) => {
                    let target = Target {
                        step,
                        siblings,
                        config: config.as_ref(),
                    };
                    self.authenticator(ctx, target, authenticator.as_ref(), state)
                        .await
                }
                Some(Provider::Condition(_)) => Ok((state, Next::Continue)),
                Some(Provider::Form(_) | Provider::FormAction(_)) | None => Err(unknown(provider)),
            },
        }
    }

    async fn authenticator(
        &self,
        ctx: Scope<'_>,
        target: Target<'_>,
        authenticator: &dyn Authenticator,
        state: State,
    ) -> AuthResult<(State, Next)> {
        let step = target.step;
        if authenticator.requires_user() {
            let Some(user) = state.user.as_ref() else {
                return Ok((
                    state.with_status(step, StepStatus::Failed),
                    Next::Failed(Failure::UnknownUser),
                ));
            };
            let configured = authenticator
                .configured_for(&self.context(ctx, target, &state), user)
                .await?;
            if !configured {
                let setup = authenticator
                    .setup_action()
                    .filter(|_| step.requirement == Requirement::Required)
                    .and_then(|action| Alias::parse(action).ok());
                return Ok(match setup {
                    Some(action) => (
                        state
                            .with_status(step, StepStatus::SetupRequired)
                            .with_required_action(action),
                        Next::Continue,
                    ),
                    None => (
                        state.with_status(step, StepStatus::Failed),
                        Next::Failed(Failure::CredentialSetupRequired),
                    ),
                });
            }
        }
        let (state, answer) = state.take_answer(step);
        let outcome = match &answer {
            Some(form) => {
                authenticator
                    .action(&self.context(ctx, target, &state), form)
                    .await?
            }
            None => {
                authenticator
                    .authenticate(&self.context(ctx, target, &state))
                    .await?
            }
        };
        Ok(after_outcome(state, step, outcome))
    }
}
