use futures::{StreamExt, stream};
use kc_model::{FlowStep, Requirement, StepAction, StepStatus};

use crate::error::AuthResult;
use crate::provider::{Provider, StepContext};

use super::state::State;
use super::walk::{Scope, Target};
use super::{FlowContext, FlowEngine};

impl FlowEngine {
    /// Whether a conditional sub-flow is off: it has no enabled condition or one does not
    /// match. Records each condition's result.
    pub(super) async fn conditions_unmet(
        &self,
        ctx: Scope<'_>,
        step: &FlowStep,
        state: State,
    ) -> AuthResult<(State, bool)> {
        let StepAction::SubFlow(sub_flow) = &step.action else {
            return Ok((state, false));
        };
        let conditions: Vec<_> = sub_flow
            .steps
            .iter()
            .filter(|step| step.requirement != Requirement::Disabled)
            .filter_map(|step| match &step.action {
                StepAction::Authenticator { provider, config } => match self.registry.get(provider)
                {
                    Some(Provider::Condition(condition)) => Some((step, config, condition)),
                    _ => None,
                },
                StepAction::SubFlow(_) => None,
            })
            .collect();
        if conditions.is_empty() {
            return Ok((state, true));
        }
        stream::iter(conditions)
            .fold(
                Ok((state, false)),
                |acc, (condition_step, config, condition)| async move {
                    let (state, unmet) = acc?;
                    let target = Target {
                        step: condition_step,
                        siblings: &sub_flow.steps,
                        config: config.as_ref(),
                    };
                    let matches = condition
                        .matches(&self.context(ctx, target, &state))
                        .await?;
                    let status = if matches {
                        StepStatus::ConditionTrue
                    } else {
                        StepStatus::ConditionFalse
                    };
                    Ok((state.with_status(condition_step, status), unmet || !matches))
                },
            )
            .await
    }

    pub(super) fn context<'a>(
        &'a self,
        ctx: Scope<'a>,
        target: Target<'a>,
        state: &'a State,
    ) -> StepContext<'a> {
        StepContext {
            tx: ctx.outer.tx,
            realm: ctx.outer.realm,
            client: ctx.outer.client,
            request: ctx.outer.request,
            scopes: ctx.outer.scopes,
            validators: ctx.outer.validators,
            federation: ctx.outer.federation,
            verifiers: ctx.outer.verifiers,
            breaches: ctx.outer.breaches,
            quotas: ctx.outer.quotas,
            flow: ctx.flow,
            session: &state.session,
            user: state.user.as_ref(),
            step: target.step,
            siblings: target.siblings,
            config: target.config,
            registry: &self.registry,
        }
    }
}

impl<'a> StepContext<'a> {
    /// What the flow the step belongs to runs against.
    pub fn outer(&self) -> FlowContext<'a> {
        FlowContext {
            tx: self.tx,
            realm: self.realm,
            client: self.client,
            request: self.request,
            scopes: self.scopes,
            validators: self.validators,
            federation: self.federation,
            verifiers: self.verifiers,
            breaches: self.breaches,
            quotas: self.quotas,
        }
    }
}
