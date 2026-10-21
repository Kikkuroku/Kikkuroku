use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::vocabulary::authenticator::config;
use kc_model::{CredentialKind, StringMap};
use serde_json::Value;

use crate::config::{ConfigEntries, ConfigError, StepConfig};
use crate::error::AuthResult;
use crate::provider::{Condition, StepContext};
use crate::vocabulary::CONFIG_LIST_SEPARATOR;

/// Matches when the user has (`included`, the default) or lacks one of the credential kinds
/// listed in `credentials`.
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
    async fn matches(&self, ctx: &StepContext<'_>) -> AuthResult<bool> {
        let config = CredentialConfig::parse(ctx.config)?;
        let Some(user) = ctx.user else {
            return Ok(false);
        };
        let has = ctx
            .tx
            .credentials()
            .list_for_user(ctx.realm.context(), user.id)
            .await?
            .iter()
            .any(|credential| config.kinds.contains(&credential.data.kind()));
        Ok(has == config.included)
    }
}
