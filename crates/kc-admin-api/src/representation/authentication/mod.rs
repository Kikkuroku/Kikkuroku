mod bindings;
mod flows;
mod providers;
mod steps;

use kc_model::{Alias, Requirement};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use self::bindings::FlowBindingsRepresentation;
pub use self::flows::{FlowRepresentation, renumbered};
pub use self::providers::{ProviderKindRepresentation, ProviderRepresentation};
pub use self::steps::StepRepresentation;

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

/// A copy of a flow under another alias.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FlowCopy {
    pub alias: Alias,
    #[serde(default)]
    pub description: Option<String>,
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
