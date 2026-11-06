use std::time::Duration;

use async_trait::async_trait;
use kc_model::duration::hours;
use kc_model::vocabulary::authenticator::config;
use kc_model::{AuthenticationLevel, StringMap};

use crate::config::{ConfigEntries, ConfigError, StepConfig, check_config};
use crate::error::AuthResult;
use crate::level::{LevelGuard, previous_levels};
use crate::provider::{Condition, StepContext};

/// How long a level counts for later logins when the condition names no `max_age`.
const DEFAULT_MAX_AGE: Duration = hours(10);

/// Guards a level of authentication: its sub-flow runs until the login reached a first level,
/// then for levels up to the requested one that neither this login nor, within `max_age`, the
/// browser's single sign-on session reached. When the sub-flow succeeds, the login reached
/// `level`.
#[derive(Debug, Clone, Copy, Default)]
pub struct LevelOfAuthentication;

impl StepConfig for LevelGuard {
    fn parse(config: Option<&StringMap>) -> Result<Self, ConfigError> {
        let entries = ConfigEntries::of(config);
        let level = entries
            .required_parsed(config::LEVEL, str::parse::<AuthenticationLevel>)
            .and_then(|level| {
                (level > AuthenticationLevel::SINGLE_SIGN_ON)
                    .then_some(level)
                    .ok_or(ConfigError::invalid(config::LEVEL))
            })?;
        let max_age = entries
            .parsed(config::MAX_AGE, str::parse::<u64>)?
            .map_or(DEFAULT_MAX_AGE, Duration::from_secs);
        Ok(Self { level, max_age })
    }
}

#[async_trait]
impl Condition for LevelOfAuthentication {
    fn check_config(&self, config: Option<&StringMap>) -> Result<(), ConfigError> {
        check_config::<LevelGuard>(config)
    }

    async fn matches(&self, ctx: &StepContext<'_>) -> AuthResult<bool> {
        let guard = LevelGuard::parse(ctx.config)?;
        let now = ctx.request.now;
        Ok(guard.needed(
            ctx.session.requested_level,
            previous_levels(ctx.request.sso.as_ref(), ctx.session, now),
            &ctx.session.assurance.levels,
            now,
        ))
    }

    fn level(&self, config: Option<&StringMap>) -> Result<Option<LevelGuard>, ConfigError> {
        LevelGuard::parse(config).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigErrorKind;

    fn config(entries: &[(&str, &str)]) -> StringMap {
        entries
            .iter()
            .map(|&(key, value)| (key.to_owned(), value.to_owned()))
            .collect()
    }

    #[test]
    fn levels_start_at_one_and_max_ages_default_to_ten_hours() {
        let guard = LevelGuard::parse(Some(&config(&[(config::LEVEL, "2")]))).unwrap();
        assert_eq!(guard.level, AuthenticationLevel::new(2));
        assert_eq!(guard.max_age, DEFAULT_MAX_AGE);
        let short = LevelGuard::parse(Some(&config(&[
            (config::LEVEL, "1"),
            (config::MAX_AGE, "0"),
        ])))
        .unwrap();
        assert_eq!(short.max_age, Duration::ZERO);
        let zero = LevelGuard::parse(Some(&config(&[(config::LEVEL, "0")])));
        assert_eq!(zero.unwrap_err().kind(), ConfigErrorKind::Invalid);
        let missing = LevelGuard::parse(None);
        assert_eq!(missing.unwrap_err().kind(), ConfigErrorKind::Missing);
        let negative = LevelGuard::parse(Some(&config(&[
            (config::LEVEL, "1"),
            (config::MAX_AGE, "-5"),
        ])));
        assert_eq!(negative.unwrap_err().key(), Some(config::MAX_AGE));
    }
}
