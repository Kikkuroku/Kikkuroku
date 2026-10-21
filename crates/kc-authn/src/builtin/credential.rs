use async_trait::async_trait;
use kc_model::CredentialKind;
use kc_model::vocabulary::authenticator::config;
use kc_model::vocabulary::config_value;
use serde_json::Value;

use crate::error::AuthResult;
use crate::provider::{Condition, StepContext};
use crate::vocabulary::CONFIG_LIST_SEPARATOR;

/// Matches when the user has (`included`, the default) or lacks one of the credential kinds
/// listed in `credentials`.
#[derive(Debug, Clone, Copy, Default)]
pub struct CredentialPresence;

#[async_trait]
impl Condition for CredentialPresence {
    async fn matches(&self, ctx: &StepContext<'_>) -> AuthResult<bool> {
        let Some(user) = ctx.user else {
            return Ok(false);
        };
        let setting = |key: &str| ctx.config.and_then(|config| config.get(key));
        let kinds: Vec<CredentialKind> = setting(config::CREDENTIALS)
            .into_iter()
            .flat_map(|kinds| kinds.split(CONFIG_LIST_SEPARATOR))
            .filter_map(|kind| serde_json::from_value(Value::String(kind.to_owned())).ok())
            .collect();
        let included = setting(config::INCLUDED).is_none_or(|value| value == config_value::TRUE);
        let has = ctx
            .tx
            .credentials()
            .list_for_user(ctx.realm.context(), user.id)
            .await?
            .iter()
            .any(|credential| kinds.contains(&credential.data.kind()));
        Ok(has == included)
    }
}
