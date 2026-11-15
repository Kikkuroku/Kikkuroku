use async_trait::async_trait;
use kc_model::vocabulary::authenticator::config;
use kc_model::vocabulary::separator;
use kc_model::{ScopeBinding, ScopeName, StringMap};

use crate::config::{ConfigEntries, ConfigError, StepConfig, check_config};
use crate::error::AuthResult;
use crate::provider::{Condition, StepContext};

/// Matches when the client requests the client scope - one of its default scopes, or an
/// optional one named in the request's `scope` - or, with `negate`, when it does not.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClientScopeRequested;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClientScopeConfig {
    scope: ScopeName,
    negate: bool,
}

impl StepConfig for ClientScopeConfig {
    fn parse(config: Option<&StringMap>) -> Result<Self, ConfigError> {
        let entries = ConfigEntries::of(config);
        Ok(Self {
            scope: entries.required_parsed(config::CLIENT_SCOPE, ScopeName::parse)?,
            negate: entries.flag(config::NEGATE, false)?,
        })
    }
}

#[async_trait]
impl Condition for ClientScopeRequested {
    fn check_config(&self, config: Option<&StringMap>) -> Result<(), ConfigError> {
        check_config::<ClientScopeConfig>(config)
    }

    async fn matches(&self, ctx: &StepContext<'_>) -> AuthResult<bool> {
        let config = ClientScopeConfig::parse(ctx.config)?;
        let scope = ctx
            .tx
            .client_scopes()
            .get_by_name(ctx.realm.context(), &config.scope)
            .await?;
        let named = || {
            ctx.session
                .request
                .oidc()
                .and_then(|oidc| oidc.scope.as_ref())
                .into_iter()
                .flat_map(|scope| scope.split(separator::SPACE_DELIMITED))
                .any(|name| config.scope == name)
        };
        let requested = scope
            .and_then(|scope| ctx.client.client_scopes.get(&scope.id))
            .is_some_and(|binding| match binding {
                ScopeBinding::Default => true,
                ScopeBinding::Optional => named(),
            });
        Ok(requested != config.negate)
    }
}
