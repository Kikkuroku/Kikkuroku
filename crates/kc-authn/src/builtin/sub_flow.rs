use async_trait::async_trait;
use kc_model::vocabulary::authenticator::{check_result, config};
use kc_model::{StepAction, StepStatus, StringMap};

use crate::config::{ConfigEntries, ConfigError, StepConfig, check_config};
use crate::error::AuthResult;
use crate::provider::{Condition, StepContext};

/// Matches when a sub-flow of the running flow with the configured name succeeded (`executed`,
/// the default) or when none did (`not-executed`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SubFlowExecuted;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expectation {
    Executed,
    NotExecuted,
}

impl Expectation {
    fn parse(raw: &str) -> Result<Self, ()> {
        match raw {
            check_result::EXECUTED => Ok(Self::Executed),
            check_result::NOT_EXECUTED => Ok(Self::NotExecuted),
            _ => Err(()),
        }
    }

    const fn holds(self, executed: bool) -> bool {
        match self {
            Self::Executed => executed,
            Self::NotExecuted => !executed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SubFlowConfig {
    sub_flow: String,
    expectation: Expectation,
}

impl StepConfig for SubFlowConfig {
    fn parse(config: Option<&StringMap>) -> Result<Self, ConfigError> {
        let entries = ConfigEntries::of(config);
        Ok(Self {
            sub_flow: entries.required(config::SUB_FLOW)?.to_owned(),
            expectation: entries
                .parsed(config::CHECK_RESULT, Expectation::parse)?
                .unwrap_or(Expectation::Executed),
        })
    }
}

#[async_trait]
impl Condition for SubFlowExecuted {
    fn check_config(&self, config: Option<&StringMap>) -> Result<(), ConfigError> {
        check_config::<SubFlowConfig>(config)
    }

    async fn matches(&self, ctx: &StepContext<'_>) -> AuthResult<bool> {
        let config = SubFlowConfig::parse(ctx.config)?;
        let executed = ctx
            .flow
            .walk()
            .filter(|step| {
                matches!(&step.action, StepAction::SubFlow(sub_flow) if sub_flow.name == config.sub_flow)
            })
            .any(|step| ctx.session.progress.status(step.id) == Some(StepStatus::Success));
        Ok(config.expectation.holds(executed))
    }
}
