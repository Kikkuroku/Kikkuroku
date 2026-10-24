use std::collections::BTreeSet;

use kc_authn::{Provider, Registry};
use kc_model::realm::FlowBindings;
use kc_model::{
    Alias, AuthenticationFlow, AuthenticationFlowId, FlowKind, FlowStep, FlowStepId, ProviderId,
    RequiredAction, Requirement, StepAction, StringMap, SubFlow,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{FieldError, FieldErrors, validated};
use crate::vocabulary::field;

const REPEATED_STEP: &str = "a step id appears more than once";
const DEFAULT_DISABLED: &str = "a disabled action cannot be a default action";

/// An authentication flow with its steps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FlowRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<AuthenticationFlowId>,
    pub alias: Alias,
    #[serde(default)]
    pub description: Option<String>,
    /// Read-only: flows created through the API authenticate users.
    #[serde(default)]
    pub kind: FlowKindRepresentation,
    /// Read-only: built-in flows cannot be changed or deleted, only copied.
    #[serde(default)]
    pub built_in: bool,
    #[serde(default)]
    pub steps: Vec<StepRepresentation>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FlowKindRepresentation {
    #[default]
    User,
    /// Client authentication; built in only.
    Client,
}

/// Within one level, every `required` step must succeed, or else one `alternative` step;
/// `conditional` sub-flows run when their conditions hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RequirementRepresentation {
    Required,
    Alternative,
    Conditional,
    Disabled,
}

/// A step: an authenticator (or a condition, or a form action), or a sub-flow with steps of its
/// own. A step sent back with its `id` keeps it, so logins in progress keep their place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum StepRepresentation {
    Authenticator {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<FlowStepId>,
        requirement: RequirementRepresentation,
        provider: ProviderId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        config: Option<StringMap>,
    },
    SubFlow {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<FlowStepId>,
        requirement: RequirementRepresentation,
        name: String,
        /// Renders the sub-flow's form actions as one page.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        form: Option<ProviderId>,
        #[serde(default)]
        steps: Vec<StepRepresentation>,
    },
}

/// A copy of a flow under another alias.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FlowCopy {
    pub alias: Alias,
    #[serde(default)]
    pub description: Option<String>,
}

/// The flows the realm runs, by id; unset: none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FlowBindingsRepresentation {
    #[serde(default)]
    pub browser: Option<AuthenticationFlowId>,
    #[serde(default)]
    pub registration: Option<AuthenticationFlowId>,
    #[serde(default)]
    pub reset_credentials: Option<AuthenticationFlowId>,
    /// A client authentication flow.
    #[serde(default)]
    pub client_authentication: Option<AuthenticationFlowId>,
    #[serde(default)]
    pub first_broker_login: Option<AuthenticationFlowId>,
}

/// A required action of the realm. The alias, name and provider are read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RequiredActionRepresentation {
    pub alias: Alias,
    pub name: String,
    pub provider: ProviderId,
    pub enabled: bool,
    /// Assigned to every new user.
    pub default_action: bool,
    /// Lower runs first.
    pub priority: i32,
    #[serde(default, skip_serializing_if = "StringMap::is_empty")]
    pub config: StringMap,
}

/// What can change about a required action.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequiredActionChange {
    pub enabled: bool,
    #[serde(default)]
    pub default_action: bool,
    pub priority: i32,
    #[serde(default)]
    pub config: StringMap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKindRepresentation {
    Authenticator,
    Condition,
    /// Renders a sub-flow (its `form`).
    Form,
    /// A step of a sub-flow rendered by a form.
    FormAction,
}

/// A flow step provider the server offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProviderRepresentation {
    pub id: ProviderId,
    pub kind: ProviderKindRepresentation,
}

impl From<&AuthenticationFlow> for FlowRepresentation {
    fn from(flow: &AuthenticationFlow) -> Self {
        Self {
            id: Some(flow.id),
            alias: flow.alias.clone(),
            description: flow.description.clone(),
            kind: match flow.kind {
                FlowKind::User => FlowKindRepresentation::User,
                FlowKind::Client => FlowKindRepresentation::Client,
            },
            built_in: flow.built_in,
            steps: flow.steps.iter().map(StepRepresentation::from).collect(),
        }
    }
}

impl From<&FlowStep> for StepRepresentation {
    fn from(step: &FlowStep) -> Self {
        let requirement = step.requirement.into();
        match &step.action {
            StepAction::Authenticator { provider, config } => Self::Authenticator {
                id: Some(step.id),
                requirement,
                provider: provider.clone(),
                config: config.clone(),
            },
            StepAction::SubFlow(sub_flow) => Self::SubFlow {
                id: Some(step.id),
                requirement,
                name: sub_flow.name.clone(),
                form: sub_flow.form.clone(),
                steps: sub_flow.steps.iter().map(Self::from).collect(),
            },
        }
    }
}

impl FlowRepresentation {
    /// `base` with this alias, description and steps; steps without an id get one from `fresh`.
    pub fn apply(
        self,
        base: &AuthenticationFlow,
        fresh: &mut impl FnMut() -> FlowStepId,
    ) -> Result<AuthenticationFlow, FieldErrors> {
        let given: Vec<FlowStepId> = self
            .steps
            .iter()
            .flat_map(StepRepresentation::ids)
            .collect();
        let unique: BTreeSet<&FlowStepId> = given.iter().collect();
        let errors =
            (unique.len() != given.len()).then(|| FieldError::new(field::STEPS, REPEATED_STEP));
        let steps = self
            .steps
            .into_iter()
            .map(|step| step.into_step(fresh))
            .collect();
        validated(
            AuthenticationFlow {
                alias: self.alias,
                description: self.description,
                steps,
                ..*base
            },
            errors,
        )
    }
}

impl StepRepresentation {
    /// The ids given for this step and the steps below it.
    fn ids(&self) -> Vec<FlowStepId> {
        match self {
            Self::Authenticator { id, .. } => id.iter().copied().collect(),
            Self::SubFlow { id, steps, .. } => id
                .iter()
                .copied()
                .chain(steps.iter().flat_map(Self::ids))
                .collect(),
        }
    }

    fn into_step(self, fresh: &mut impl FnMut() -> FlowStepId) -> FlowStep {
        match self {
            Self::Authenticator {
                id,
                requirement,
                provider,
                config,
            } => FlowStep::new(
                id.unwrap_or_else(&mut *fresh),
                requirement.into(),
                StepAction::Authenticator { provider, config },
            ),
            Self::SubFlow {
                id,
                requirement,
                name,
                form,
                steps,
            } => {
                let id = id.unwrap_or_else(&mut *fresh);
                let steps = steps
                    .into_iter()
                    .map(|step| step.into_step(fresh))
                    .collect();
                FlowStep::new(
                    id,
                    requirement.into(),
                    StepAction::SubFlow(SubFlow { name, form, steps }),
                )
            }
        }
    }
}

/// `steps` with fresh ids throughout, for a copy.
pub fn renumbered(steps: &[FlowStep], fresh: &mut impl FnMut() -> FlowStepId) -> Vec<FlowStep> {
    steps
        .iter()
        .map(|step| {
            let action = match &step.action {
                StepAction::SubFlow(sub_flow) => StepAction::SubFlow(SubFlow {
                    steps: renumbered(&sub_flow.steps, fresh),
                    ..sub_flow.clone()
                }),
                StepAction::Authenticator { .. } => step.action.clone(),
            };
            FlowStep::new(fresh(), step.requirement, action)
        })
        .collect()
}

impl From<Requirement> for RequirementRepresentation {
    fn from(requirement: Requirement) -> Self {
        match requirement {
            Requirement::Required => Self::Required,
            Requirement::Alternative => Self::Alternative,
            Requirement::Conditional => Self::Conditional,
            Requirement::Disabled => Self::Disabled,
        }
    }
}

impl From<RequirementRepresentation> for Requirement {
    fn from(requirement: RequirementRepresentation) -> Self {
        match requirement {
            RequirementRepresentation::Required => Self::Required,
            RequirementRepresentation::Alternative => Self::Alternative,
            RequirementRepresentation::Conditional => Self::Conditional,
            RequirementRepresentation::Disabled => Self::Disabled,
        }
    }
}

impl From<&FlowBindings> for FlowBindingsRepresentation {
    fn from(bindings: &FlowBindings) -> Self {
        Self {
            browser: bindings.browser,
            registration: bindings.registration,
            reset_credentials: bindings.reset_credentials,
            client_authentication: bindings.client_authentication,
            first_broker_login: bindings.first_broker_login,
        }
    }
}

impl From<FlowBindingsRepresentation> for FlowBindings {
    fn from(bindings: FlowBindingsRepresentation) -> Self {
        Self {
            browser: bindings.browser,
            registration: bindings.registration,
            reset_credentials: bindings.reset_credentials,
            client_authentication: bindings.client_authentication,
            first_broker_login: bindings.first_broker_login,
        }
    }
}

impl FlowBindingsRepresentation {
    /// Each binding with its member and the kind of flow it takes.
    #[must_use]
    pub fn members(&self) -> [(&'static str, Option<AuthenticationFlowId>, FlowKind); 5] {
        [
            (field::BROWSER, self.browser, FlowKind::User),
            (field::REGISTRATION, self.registration, FlowKind::User),
            (
                field::RESET_CREDENTIALS,
                self.reset_credentials,
                FlowKind::User,
            ),
            (
                field::CLIENT_AUTHENTICATION,
                self.client_authentication,
                FlowKind::Client,
            ),
            (
                field::FIRST_BROKER_LOGIN,
                self.first_broker_login,
                FlowKind::User,
            ),
        ]
    }
}

impl From<&RequiredAction> for RequiredActionRepresentation {
    fn from(action: &RequiredAction) -> Self {
        Self {
            alias: action.alias.clone(),
            name: action.name.clone(),
            provider: action.provider.clone(),
            enabled: action.enabled,
            default_action: action.default_action,
            priority: action.priority,
            config: action.config.clone(),
        }
    }
}

impl RequiredActionChange {
    pub fn apply(self, action: RequiredAction) -> Result<RequiredAction, FieldErrors> {
        let errors = (self.default_action && !self.enabled)
            .then(|| FieldError::new(field::DEFAULT_ACTION, DEFAULT_DISABLED));
        validated(
            RequiredAction {
                enabled: self.enabled,
                default_action: self.default_action,
                priority: self.priority,
                config: self.config,
                ..action
            },
            errors,
        )
    }
}

impl ProviderRepresentation {
    /// Every provider of `registry`, by id.
    #[must_use]
    pub fn all(registry: &Registry) -> Vec<Self> {
        registry
            .providers()
            .map(|(id, provider)| Self {
                id: id.clone(),
                kind: match provider {
                    Provider::Authenticator(_) => ProviderKindRepresentation::Authenticator,
                    Provider::Condition(_) => ProviderKindRepresentation::Condition,
                    Provider::Form(_) => ProviderKindRepresentation::Form,
                    Provider::FormAction(_) => ProviderKindRepresentation::FormAction,
                },
            })
            .collect()
    }
}
