use async_trait::async_trait;
use futures::{StreamExt, stream};
use kc_model::{Requirement, StepAction};

use crate::error::AuthResult;
use crate::provider::{Condition, Provider, StepContext};

/// Matches when the user is set up for every other enabled authenticator of the sub-flow.
#[derive(Debug, Clone, Copy, Default)]
pub struct UserConfigured;

#[async_trait]
impl Condition for UserConfigured {
    async fn matches(&self, ctx: &StepContext<'_>) -> AuthResult<bool> {
        let Some(user) = ctx.user else {
            return Ok(false);
        };
        let checks: Vec<_> = ctx
            .siblings
            .iter()
            .filter(|step| step.id != ctx.step.id && step.requirement != Requirement::Disabled)
            .filter_map(|step| match &step.action {
                StepAction::Authenticator { provider, config } => {
                    match ctx.registry.get(provider) {
                        Some(Provider::Authenticator(authenticator)) => {
                            Some((step, config, authenticator))
                        }
                        _ => None,
                    }
                }
                StepAction::SubFlow(_) => None,
            })
            .collect();
        stream::iter(checks)
            .fold(Ok(true), |acc, (step, config, authenticator)| async move {
                if !acc? {
                    return Ok(false);
                }
                let sibling = StepContext {
                    step,
                    config: config.as_ref(),
                    ..*ctx
                };
                authenticator.configured_for(&sibling, user).await
            })
            .await
    }
}
