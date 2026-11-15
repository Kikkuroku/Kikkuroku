use std::collections::BTreeSet;

use kc_model::validation::{Refused, Validated, validated};
use kc_model::{
    Alias, AuthenticationFlow, AuthenticationFlowId, FlowKind, FlowStep, FlowStepId, Invalid,
    StepAction, SubFlow,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::vocabulary::field;

use super::{FlowKindRepresentation, StepRepresentation};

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

impl FlowRepresentation {
    /// `base` with this alias, description and steps; steps without an id get one from `fresh`.
    pub fn apply(
        self,
        base: &AuthenticationFlow,
        fresh: &mut impl FnMut() -> FlowStepId,
    ) -> Validated<AuthenticationFlow> {
        let given: Vec<FlowStepId> = self
            .steps
            .iter()
            .flat_map(StepRepresentation::ids)
            .collect();
        let unique: BTreeSet<&FlowStepId> = given.iter().collect();
        let errors =
            (unique.len() != given.len()).then(|| Refused::new(field::STEPS, Invalid::Duplicate));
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
