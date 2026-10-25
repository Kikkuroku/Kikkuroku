use async_trait::async_trait;
use kc_model::vocabulary::authenticator::config;
use kc_model::{Alias, StringMap};

use crate::config::{ConfigEntries, ConfigError, StepConfig, check_config};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Outcome, Redirect};
use crate::provider::{Authenticator, StepContext};

/// Sends the browser to the identity provider the client names with `kc_idp_hint`, else to
/// the configured `default_provider`. Unknown, disabled and link-only providers are skipped.
#[derive(Debug, Clone, Copy, Default)]
pub struct IdentityProviderRedirector;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RedirectorConfig {
    default_provider: Option<Alias>,
}

impl StepConfig for RedirectorConfig {
    fn parse(config: Option<&StringMap>) -> Result<Self, ConfigError> {
        Ok(Self {
            default_provider: ConfigEntries::of(config)
                .parsed(config::DEFAULT_PROVIDER, Alias::parse)?,
        })
    }
}

#[async_trait]
impl Authenticator for IdentityProviderRedirector {
    fn check_config(&self, config: Option<&StringMap>) -> Result<(), ConfigError> {
        check_config::<RedirectorConfig>(config)
    }

    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let config = RedirectorConfig::parse(ctx.config)?;
        let Some(alias) = ctx
            .session
            .request
            .idp_hint
            .clone()
            .or(config.default_provider)
        else {
            return Ok(Outcome::Attempted);
        };
        let usable = ctx
            .tx
            .identity_providers()
            .get_by_alias(ctx.realm.context(), &alias)
            .await?
            .is_some_and(|provider| provider.allows_login());
        Ok(if usable {
            Outcome::Redirect(Redirect::IdentityProvider(alias))
        } else {
            Outcome::Attempted
        })
    }

    async fn action(&self, ctx: &StepContext<'_>, _: &Form) -> AuthResult<Outcome> {
        self.authenticate(ctx).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(value: &str) -> StringMap {
        [(config::DEFAULT_PROVIDER.to_owned(), value.to_owned())].into()
    }

    #[test]
    fn the_default_provider_is_an_alias() {
        assert_eq!(
            RedirectorConfig::parse(Some(&config("corp"))),
            Ok(RedirectorConfig {
                default_provider: Some("corp".parse().unwrap())
            })
        );
        assert_eq!(
            RedirectorConfig::parse(None),
            Ok(RedirectorConfig {
                default_provider: None
            })
        );
        assert_eq!(
            RedirectorConfig::parse(Some(&config("a b"))),
            Err(ConfigError::invalid(config::DEFAULT_PROVIDER))
        );
    }
}
