use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::vocabulary::authenticator::config;
use kc_model::{CredentialKind, StringMap};
use serde_json::Value;

use crate::config::{ConfigEntries, ConfigError, StepConfig, check_config};
use crate::error::AuthResult;
use crate::provider::{Condition, StepContext};
use crate::vocabulary::CONFIG_LIST_SEPARATOR;

/// Matches when the user proved one of the credential kinds listed in `credentials` earlier in
/// the flow (`included`, the default), or none of them.
#[derive(Debug, Clone, Copy, Default)]
pub struct CredentialPresence;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CredentialConfig {
    kinds: BTreeSet<CredentialKind>,
    included: bool,
}

impl StepConfig for CredentialConfig {
    fn parse(config: Option<&StringMap>) -> Result<Self, ConfigError> {
        let entries = ConfigEntries::of(config);
        let kinds = entries
            .required(config::CREDENTIALS)?
            .split(CONFIG_LIST_SEPARATOR)
            .map(|kind| {
                serde_json::from_value(Value::String(kind.trim().to_owned()))
                    .map_err(|_| ConfigError::invalid(config::CREDENTIALS))
            })
            .collect::<Result<_, _>>()?;
        let included = entries.flag(config::INCLUDED, true)?;
        Ok(Self { kinds, included })
    }
}

#[async_trait]
impl Condition for CredentialPresence {
    fn check_config(&self, config: Option<&StringMap>) -> Result<(), ConfigError> {
        check_config::<CredentialConfig>(config)
    }

    async fn matches(&self, ctx: &StepContext<'_>) -> AuthResult<bool> {
        let config = CredentialConfig::parse(ctx.config)?;
        if ctx.user.is_none() {
            return Ok(false);
        }
        let used = !ctx.session.progress.verified.is_disjoint(&config.kinds);
        Ok(used == config.included)
    }
}
