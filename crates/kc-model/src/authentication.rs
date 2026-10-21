use serde::{Deserialize, Serialize};

use crate::StringMap;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{AuthenticationFlowId, FlowStepId, RealmId, TenantId};
use crate::names::{Alias, ProviderId};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationFlow {
    pub id: AuthenticationFlowId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub alias: Alias,
    pub description: Option<String>,
    pub kind: FlowKind,
    /// Created by the server; not editable through the admin API.
    pub built_in: bool,
    pub steps: Vec<FlowStep>,
}

impl AuthenticationFlow {
    #[must_use]
    pub fn new(
        id: AuthenticationFlowId,
        realm: RealmContext,
        alias: Alias,
        kind: FlowKind,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            alias,
            description: None,
            kind,
            built_in: false,
            steps: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_steps(self, steps: impl IntoIterator<Item = FlowStep>) -> Self {
        Self {
            steps: self.steps.into_iter().chain(steps).collect(),
            ..self
        }
    }

    #[must_use]
    pub fn built_in(self) -> Self {
        Self {
            built_in: true,
            ..self
        }
    }

    /// All steps, depth-first.
    pub fn walk(&self) -> impl Iterator<Item = &FlowStep> {
        walk(&self.steps)
    }
}

fn walk(steps: &[FlowStep]) -> Box<dyn Iterator<Item = &FlowStep> + '_> {
    Box::new(steps.iter().flat_map(|step| {
        let children = match &step.action {
            StepAction::SubFlow(sub_flow) => walk(&sub_flow.steps),
            StepAction::Authenticator { .. } => Box::new(std::iter::empty()),
        };
        std::iter::once(step).chain(children)
    }))
}

impl_realm_scoped!(AuthenticationFlow => AuthenticationFlow);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowKind {
    #[default]
    User,
    Client,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowStep {
    pub id: FlowStepId,
    pub requirement: Requirement,
    pub action: StepAction,
}

impl FlowStep {
    #[must_use]
    pub const fn new(id: FlowStepId, requirement: Requirement, action: StepAction) -> Self {
        Self {
            id,
            requirement,
            action,
        }
    }

    #[must_use]
    pub fn authenticator(id: FlowStepId, requirement: Requirement, provider: ProviderId) -> Self {
        Self::new(
            id,
            requirement,
            StepAction::Authenticator {
                provider,
                config: None,
            },
        )
    }

    #[must_use]
    pub fn sub_flow(id: FlowStepId, requirement: Requirement, sub_flow: SubFlow) -> Self {
        Self::new(id, requirement, StepAction::SubFlow(sub_flow))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepAction {
    Authenticator {
        provider: ProviderId,
        config: Option<StringMap>,
    },
    SubFlow(SubFlow),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubFlow {
    pub name: String,
    /// Renders the sub-flow's steps as a single form (e.g. registration).
    pub form: Option<ProviderId>,
    pub steps: Vec<FlowStep>,
}

impl SubFlow {
    #[must_use]
    pub fn new(name: impl Into<String>, steps: impl IntoIterator<Item = FlowStep>) -> Self {
        Self {
            name: name.into(),
            form: None,
            steps: steps.into_iter().collect(),
        }
    }

    #[must_use]
    pub fn rendered_by(self, form: ProviderId) -> Self {
        Self {
            form: Some(form),
            ..self
        }
    }
}

/// Semantics within one level of a flow: all `Required` steps must succeed; if there are none,
/// one `Alternative` must. `Conditional` sub-flows run only when their condition steps succeed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Requirement {
    Required,
    Alternative,
    Conditional,
    #[default]
    Disabled,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::TenantContext;

    #[test]
    fn walk_visits_nested_steps_depth_first() {
        let provider = |name: &str| ProviderId::parse(name).unwrap();
        let step = |name: &str| {
            FlowStep::authenticator(
                FlowStepId::generate(),
                Requirement::Required,
                provider(name),
            )
        };
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let flow = AuthenticationFlow::new(
            AuthenticationFlowId::generate(),
            realm,
            Alias::parse("browser").unwrap(),
            FlowKind::User,
        )
        .with_steps([
            step("auth-cookie"),
            FlowStep::sub_flow(
                FlowStepId::generate(),
                Requirement::Alternative,
                SubFlow::new(
                    "forms",
                    [step("auth-username-password-form"), step("auth-otp-form")],
                ),
            ),
        ]);
        let visited: Vec<String> = flow
            .walk()
            .map(|step| match &step.action {
                StepAction::Authenticator { provider, .. } => provider.to_string(),
                StepAction::SubFlow(sub_flow) => sub_flow.name.clone(),
            })
            .collect();
        assert_eq!(
            visited,
            [
                "auth-cookie",
                "forms",
                "auth-username-password-form",
                "auth-otp-form"
            ]
        );
    }
}
