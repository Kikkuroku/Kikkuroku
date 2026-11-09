use kc_model::{FlowStep, Requirement, StepAction, StepStatus};

use crate::error::AuthResult;

use super::state::State;
use super::walk::{Level, Next, Scope};
use super::{BoxFuture, FlowEngine};

impl FlowEngine {
    /// A level whose required steps were all skipped is skipped as a whole.
    pub(super) fn required<'a>(
        &'a self,
        ctx: Scope<'a>,
        siblings: &'a [FlowStep],
        remaining: &'a [FlowStep],
        state: State,
        ran_any: bool,
    ) -> BoxFuture<'a, AuthResult<(State, Level)>> {
        Box::pin(async move {
            let Some((step, rest)) = remaining
                .iter()
                .position(|step| self.is_required(step))
                .and_then(|index| remaining.get(index..))
                .and_then(<[_]>::split_first)
            else {
                let level = if ran_any {
                    Level::Succeeded
                } else {
                    Level::Skipped
                };
                return Ok((state, level));
            };
            let unprocessed = state
                .status(step)
                .is_none_or(|status| !status.is_processed());
            let (state, skipped) = if step.requirement == Requirement::Conditional && unprocessed {
                self.conditions_unmet(ctx, step, state).await?
            } else {
                (state, false)
            };
            if skipped {
                return self.required(ctx, siblings, rest, state, ran_any).await;
            }
            match self.step(ctx, siblings, step, state).await? {
                (state, Next::Paused(pause)) => Ok((state, Level::Paused(pause))),
                (state, Next::Failed(failure)) => Ok((state, Level::Failed(failure))),
                (state, Next::Restart) => Ok((state, Level::Restart)),
                (state, Next::Continue) if !state.satisfied(step) => {
                    Ok((state, Level::Unsuccessful))
                }
                (state, Next::Continue) => self.required(ctx, siblings, rest, state, true).await,
            }
        })
    }

    /// Tries `remaining`, alternatives among `siblings`, in turn until one succeeds or shows a
    /// page.
    pub(super) fn alternatives<'a>(
        &'a self,
        ctx: Scope<'a>,
        siblings: &'a [FlowStep],
        remaining: Vec<&'a FlowStep>,
        state: State,
    ) -> BoxFuture<'a, AuthResult<(State, Level)>> {
        Box::pin(async move {
            let Some((step, rest)) = remaining.split_first() else {
                return Ok((state, Level::Unsuccessful));
            };
            let (step, rest) = (*step, rest.to_vec());
            match self.step(ctx, siblings, step, state).await? {
                (state, Next::Paused(pause)) => Ok((state, Level::Paused(pause))),
                (state, Next::Restart) => Ok((state, Level::Restart)),
                (state, Next::Continue) if state.satisfied(step) => Ok((state, Level::Succeeded)),
                (state, Next::Failed(_)) => {
                    let state = state.with_status(step, StepStatus::Attempted);
                    self.alternatives(ctx, siblings, rest, state).await
                }
                (state, Next::Continue) => self.alternatives(ctx, siblings, rest, state).await,
            }
        })
    }

    pub(super) fn is_condition(&self, step: &FlowStep) -> bool {
        match &step.action {
            StepAction::Authenticator { provider, .. } => self.registry.is_condition(provider),
            StepAction::SubFlow(_) => false,
        }
    }

    pub(super) fn is_required(&self, step: &FlowStep) -> bool {
        matches!(
            step.requirement,
            Requirement::Required | Requirement::Conditional
        ) && !self.is_condition(step)
    }

    pub(super) fn is_alternative(&self, step: &FlowStep) -> bool {
        step.requirement == Requirement::Alternative && !self.is_condition(step)
    }
}
