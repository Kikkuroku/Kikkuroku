use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, future, stream};
use kc_model::{FlowStep, Requirement, StepAction, StringMap, User};

use crate::error::AuthResult;
use crate::provider::{Authenticator, Condition, Provider, StepContext};

/// Matches when the user is set up for every other required authenticator of the sub-flow or,
/// when none is required, for one of its alternatives; a sub-flow with neither matches.
#[derive(Debug, Clone, Copy, Default)]
pub struct UserConfigured;

#[async_trait]
impl Condition for UserConfigured {
    async fn matches(&self, ctx: &StepContext<'_>) -> AuthResult<bool> {
        let Some(user) = ctx.user else {
            return Ok(false);
        };
        let authenticators = ctx
            .siblings
            .iter()
            .filter(|step| step.id != ctx.step.id)
            .filter_map(|step| match &step.action {
                StepAction::Authenticator { provider, config } => {
                    match ctx.registry.get(provider) {
                        Some(Provider::Authenticator(authenticator)) => Some((
                            step.requirement,
                            (step, config.as_ref(), authenticator.as_ref()),
                        )),
                        _ => None,
                    }
                }
                StepAction::SubFlow(_) => None,
            });
        match wanted(authenticators) {
            Wanted::All(steps) => {
                stream::iter(steps)
                    .then(|step| configured(ctx, user, step))
                    .try_all(future::ready)
                    .await
            }
            Wanted::Any(steps) => {
                stream::iter(steps)
                    .then(|step| configured(ctx, user, step))
                    .try_any(future::ready)
                    .await
            }
        }
    }
}

async fn configured(
    ctx: &StepContext<'_>,
    user: &User,
    (step, config, authenticator): (&FlowStep, Option<&StringMap>, &dyn Authenticator),
) -> AuthResult<bool> {
    let sibling = StepContext {
        step,
        config,
        ..*ctx
    };
    authenticator.configured_for(&sibling, user).await
}

/// Which of a sub-flow's authenticators the user must be set up for.
#[derive(Debug, PartialEq, Eq)]
enum Wanted<T> {
    All(Vec<T>),
    Any(Vec<T>),
}

/// The required authenticators, all of them; else the alternatives, one of them. Disabled and
/// conditional ones never count.
fn wanted<T>(steps: impl IntoIterator<Item = (Requirement, T)>) -> Wanted<T> {
    let (required, alternatives): (Vec<_>, Vec<_>) = steps
        .into_iter()
        .filter(|(requirement, _)| {
            matches!(
                requirement,
                Requirement::Required | Requirement::Alternative
            )
        })
        .partition(|(requirement, _)| *requirement == Requirement::Required);
    let unwrapped =
        |steps: Vec<(Requirement, T)>| steps.into_iter().map(|(_, step)| step).collect();
    if required.is_empty() && !alternatives.is_empty() {
        Wanted::Any(unwrapped(alternatives))
    } else {
        Wanted::All(unwrapped(required))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Requirement::{Alternative, Conditional, Disabled, Required};

    #[test]
    fn required_authenticators_count_before_alternatives() {
        assert_eq!(
            wanted([(Required, 1), (Alternative, 2), (Required, 3)]),
            Wanted::All(vec![1, 3])
        );
        assert_eq!(
            wanted([(Alternative, 1), (Disabled, 2), (Alternative, 3)]),
            Wanted::Any(vec![1, 3])
        );
        assert_eq!(
            wanted([(Disabled, 1), (Conditional, 2)]),
            Wanted::All(Vec::new()),
            "nothing to be set up for matches"
        );
    }
}
