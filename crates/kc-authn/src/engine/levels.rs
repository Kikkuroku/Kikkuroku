use kc_model::{FlowStep, StepAction, StepStatus, SubFlow, Timestamp};

use crate::error::AuthResult;
use crate::provider::Provider;

use super::state::State;
use super::walk::{Level, Scope};
use super::{BoxFuture, FlowEngine};

impl FlowEngine {
    pub(super) fn level<'a>(
        &'a self,
        ctx: Scope<'a>,
        steps: &'a [FlowStep],
        state: State,
    ) -> BoxFuture<'a, AuthResult<(State, Level)>> {
        Box::pin(async move {
            if steps.iter().any(|step| self.is_required(step)) {
                self.required(ctx, steps, steps, state, false).await
            } else if steps
                .iter()
                .any(|step| self.is_alternative(step) && state.satisfied(step))
            {
                Ok((state, Level::Succeeded))
            } else if !steps.iter().any(|step| self.is_alternative(step)) {
                Ok((state, Level::Skipped))
            } else {
                let alternatives = Self::chosen_first(
                    steps.iter().filter(|step| self.is_alternative(step)),
                    state.session.progress.chosen,
                );
                self.alternatives(ctx, steps, alternatives, state).await
            }
        })
    }

    /// Records the levels guarded by the conditions of a succeeded sub-flow that matched.
    pub(super) fn with_reached_levels(
        &self,
        sub_flow: &SubFlow,
        state: State,
        now: Timestamp,
    ) -> AuthResult<State> {
        let guards = sub_flow
            .steps
            .iter()
            .filter(|step| state.status(step) == Some(StepStatus::ConditionTrue))
            .filter_map(|step| match &step.action {
                StepAction::Authenticator { provider, config } => match self.registry.get(provider)
                {
                    Some(Provider::Condition(condition)) => Some(condition.level(config.as_ref())),
                    _ => None,
                },
                StepAction::SubFlow(_) => None,
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(guards
            .into_iter()
            .flatten()
            .fold(state, |state, guard| state.with_level(guard.level, now)))
    }
}
