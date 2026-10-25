use async_trait::async_trait;
use kc_model::vocabulary::authenticator::config;
use kc_model::{MessageKey, StringMap};

use crate::config::{ConfigEntries, ConfigError, StepConfig, check_config};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Failure, Outcome};
use crate::provider::{Authenticator, StepContext};

/// Always succeeds; ends a conditional sub-flow that grants access.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAccess;

#[async_trait]
impl Authenticator for AllowAccess {
    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, _: &StepContext<'_>) -> AuthResult<Outcome> {
        Ok(Outcome::Success(None))
    }

    async fn action(&self, _: &StepContext<'_>, _: &Form) -> AuthResult<Outcome> {
        Ok(Outcome::Success(None))
    }
}

/// Always fails the flow, showing the configured `error_message` or the default
/// access-denied message.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAccess;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DenyAccessConfig {
    message: Option<MessageKey>,
}

impl StepConfig for DenyAccessConfig {
    fn parse(config: Option<&StringMap>) -> Result<Self, ConfigError> {
        Ok(Self {
            message: ConfigEntries::of(config).parsed(config::ERROR_MESSAGE, MessageKey::parse)?,
        })
    }
}

#[async_trait]
impl Authenticator for DenyAccess {
    fn check_config(&self, config: Option<&StringMap>) -> Result<(), ConfigError> {
        check_config::<DenyAccessConfig>(config)
    }

    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let config = DenyAccessConfig::parse(ctx.config)?;
        Ok(Outcome::Failure(Failure::AccessDenied(config.message)))
    }

    async fn action(&self, ctx: &StepContext<'_>, _: &Form) -> AuthResult<Outcome> {
        self.authenticate(ctx).await
    }
}
