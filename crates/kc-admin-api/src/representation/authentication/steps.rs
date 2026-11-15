use kc_model::{FlowStep, FlowStepId, ProviderId, StepAction, StringMap, SubFlow};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::RequirementRepresentation;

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

impl StepRepresentation {
    /// The ids given for this step and the steps below it.
    pub(super) fn ids(&self) -> Vec<FlowStepId> {
        match self {
            Self::Authenticator { id, .. } => id.iter().copied().collect(),
            Self::SubFlow { id, steps, .. } => id
                .iter()
                .copied()
                .chain(steps.iter().flat_map(Self::ids))
                .collect(),
        }
    }

    pub(super) fn into_step(self, fresh: &mut impl FnMut() -> FlowStepId) -> FlowStep {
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
