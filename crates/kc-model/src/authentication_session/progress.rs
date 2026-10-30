use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::credential::CredentialKind;
use crate::ids::FlowStepId;

/// Where a session is in its authentication flow.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowProgress {
    pub statuses: BTreeMap<FlowStepId, StepStatus>,
    /// The step whose page is shown, when the flow waits for the user.
    pub current: Option<FlowStepId>,
    /// The kinds of credentials the user proved to have in this session.
    #[serde(default)]
    pub verified: BTreeSet<CredentialKind>,
    /// The alternative the user chose to authenticate with instead ("try another way"); the
    /// flow tries it before the other alternatives of its level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen: Option<FlowStepId>,
}

impl FlowProgress {
    #[must_use]
    pub fn with_status(self, step: FlowStepId, status: StepStatus) -> Self {
        Self {
            statuses: self
                .statuses
                .into_iter()
                .filter(|(existing, _)| *existing != step)
                .chain([(step, status)])
                .collect(),
            ..self
        }
    }

    #[must_use]
    pub fn waiting_at(self, step: Option<FlowStepId>) -> Self {
        Self {
            current: step,
            ..self
        }
    }

    /// The progress once the user chose the alternative `step`; `within`, the step and the
    /// steps of its sub-flow, run again from the start.
    #[must_use]
    pub fn choosing(self, step: FlowStepId, within: &BTreeSet<FlowStepId>) -> Self {
        Self {
            statuses: self
                .statuses
                .into_iter()
                .filter(|(id, _)| !within.contains(id))
                .collect(),
            chosen: Some(step),
            ..self
        }
    }

    #[must_use]
    pub fn with_verified(self, kind: CredentialKind) -> Self {
        Self {
            verified: self.verified.into_iter().chain([kind]).collect(),
            ..self
        }
    }

    pub fn status(&self, step: FlowStepId) -> Option<StepStatus> {
        self.statuses.get(&step).copied()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Success,
    Failed,
    /// Waiting for the user's answer to the step's page.
    Challenged,
    /// Tried without success; the flow moved on.
    Attempted,
    Skipped,
    /// Not configured for the user; a required action sets it up.
    SetupRequired,
    ConditionTrue,
    ConditionFalse,
}

impl StepStatus {
    /// The step does not run again.
    pub const fn is_processed(self) -> bool {
        matches!(
            self,
            Self::Success | Self::Failed | Self::Skipped | Self::SetupRequired
        )
    }

    pub const fn is_satisfied(self) -> bool {
        matches!(self, Self::Success | Self::SetupRequired)
    }
}
