use std::collections::BTreeSet;
use std::future::ready;
use std::sync::Arc;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{FlowStep, ProviderId, RealmContext, Requirement, StepAction};
use kc_storage::TenantTransaction;

use super::{ActionComponent, ComponentAuthenticator, StepComponent};
use crate::error::{AuthError, AuthResult};
use crate::provider::{Provider, Registry};

/// The step components realms install, found by the name a flow step gives.
#[async_trait]
pub trait RealmSteps: Send + Sync {
    /// The step component `realm` installed as `name`; `None` when it installed none of that
    /// name, a disabled one, or one that decides no steps.
    async fn step(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> AuthResult<Option<Arc<dyn StepComponent>>>;
}

/// The required action components realms install, found by the provider a realm's action
/// names.
#[async_trait]
pub trait RealmActions: Send + Sync {
    /// The required action component `realm` installed as `name`; `None` when it installed
    /// none of that name, a disabled one, or one that performs no required action.
    async fn action(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> AuthResult<Option<Arc<dyn ActionComponent>>>;
}

impl Registry {
    /// The providers the enabled steps of `steps` and of their sub-flows name that the registry
    /// lacks.
    pub fn lacking<'a>(&self, steps: &'a [FlowStep]) -> BTreeSet<&'a ProviderId> {
        steps
            .iter()
            .filter(|step| step.requirement != Requirement::Disabled)
            .flat_map(|step| match &step.action {
                StepAction::Authenticator { provider, .. } => self
                    .get(provider)
                    .is_none()
                    .then_some(provider)
                    .into_iter()
                    .collect(),
                StepAction::SubFlow(sub_flow) => self.lacking(&sub_flow.steps),
            })
            .collect()
    }

    /// The registry with each of `steps` as a flow step under its name.
    #[must_use]
    pub fn with_steps(
        self,
        steps: impl IntoIterator<Item = (ProviderId, Arc<dyn StepComponent>)>,
    ) -> Self {
        steps.into_iter().fold(self, |registry, (name, step)| {
            let step = ComponentAuthenticator::new(step);
            registry.with(name, Provider::Authenticator(Arc::new(step)))
        })
    }
}

/// `registry` with the steps of `steps` it lacks, as `realm` installed them; `registry` itself
/// when it lacks none. Steps of names `realm` did not install stay unknown.
pub(crate) async fn with_realm_steps(
    registry: &Arc<Registry>,
    realms: &dyn RealmSteps,
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    steps: &[FlowStep],
) -> AuthResult<Arc<Registry>> {
    let missing = registry.lacking(steps);
    if missing.is_empty() {
        return Ok(Arc::clone(registry));
    }
    let found: Vec<(ProviderId, Arc<dyn StepComponent>)> = stream::iter(missing)
        .then(|name| async move {
            let step = realms.step(tx, realm, name).await?;
            Ok::<_, AuthError>(step.map(|step| (name.clone(), step)))
        })
        .try_filter_map(|found| ready(Ok(found)))
        .try_collect()
        .await?;
    Ok(Arc::new(Registry::clone(registry).with_steps(found)))
}

#[cfg(test)]
mod tests {
    use kc_model::{FlowStepId, SubFlow};

    use super::*;
    use crate::builtin;

    fn step(provider: &str, requirement: Requirement) -> FlowStep {
        FlowStep::authenticator(
            FlowStepId::generate(),
            requirement,
            ProviderId::parse(provider).unwrap(),
        )
    }

    #[test]
    fn registries_lack_the_providers_enabled_steps_name_in_sub_flows_too() {
        let registry = builtin::built_in();
        let steps = [
            step(
                kc_model::vocabulary::authenticator::USERNAME_PASSWORD_FORM,
                Requirement::Required,
            ),
            step("vendor-otp", Requirement::Required),
            step("retired", Requirement::Disabled),
            FlowStep::sub_flow(
                FlowStepId::generate(),
                Requirement::Conditional,
                SubFlow::new("second", [step("push-approval", Requirement::Alternative)]),
            ),
        ];
        let lacking: Vec<&str> = registry
            .lacking(&steps)
            .into_iter()
            .map(ProviderId::as_str)
            .collect();
        assert_eq!(lacking, ["push-approval", "vendor-otp"]);
    }
}
