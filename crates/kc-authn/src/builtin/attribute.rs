use async_trait::async_trait;
use kc_model::vocabulary::attribute;
use kc_model::vocabulary::authenticator::config;
use kc_model::{AttributeName, Email, StringMap, User};
use regex::Regex;

use crate::config::{ConfigEntries, ConfigError, StepConfig, check_config};
use crate::error::AuthResult;
use crate::provider::{Condition, StepContext};

/// Matches when one of the user's values of the attribute is the expected value, or matches it
/// as a whole with `regex` — or, with `negate`, when none does.
#[derive(Debug, Clone, Copy, Default)]
pub struct UserAttribute;

#[derive(Debug, Clone)]
enum Expected {
    Value(String),
    Pattern(Regex),
}

impl Expected {
    fn accepts(&self, value: &str) -> bool {
        match self {
            Self::Value(expected) => expected == value,
            Self::Pattern(pattern) => pattern.is_match(value),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct UserAttributeConfig {
    attribute: AttributeName,
    expected: Expected,
    negate: bool,
}

impl StepConfig for UserAttributeConfig {
    fn parse(config: Option<&StringMap>) -> Result<Self, ConfigError> {
        let entries = ConfigEntries::of(config);
        let value = entries.required(config::EXPECTED_VALUE)?;
        let expected = if entries.flag(config::REGEX, false)? {
            Regex::new(&anchored(value))
                .map(Expected::Pattern)
                .map_err(|_| ConfigError::invalid(config::EXPECTED_VALUE))?
        } else {
            Expected::Value(value.to_owned())
        };
        Ok(Self {
            attribute: entries.required_parsed(config::ATTRIBUTE, AttributeName::parse)?,
            expected,
            negate: entries.flag(config::NEGATE, false)?,
        })
    }
}

/// The whole value has to match.
fn anchored(pattern: &str) -> String {
    const START: &str = "^(?:";
    const END: &str = ")$";
    [START, pattern, END].concat()
}

/// The values of `name`; the built-in profile attributes are read from the user's fields.
fn values<'a>(user: &'a User, name: &AttributeName) -> Vec<&'a str> {
    match name.as_str() {
        attribute::USERNAME => vec![user.username.as_str()],
        attribute::EMAIL => user
            .email_address()
            .map(Email::as_str)
            .into_iter()
            .collect(),
        attribute::FIRST_NAME => user.first_name.as_deref().into_iter().collect(),
        attribute::LAST_NAME => user.last_name.as_deref().into_iter().collect(),
        custom => user
            .attributes
            .get(custom)
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect(),
    }
}

#[async_trait]
impl Condition for UserAttribute {
    fn check_config(&self, config: Option<&StringMap>) -> Result<(), ConfigError> {
        check_config::<UserAttributeConfig>(config)
    }

    async fn matches(&self, ctx: &StepContext<'_>) -> AuthResult<bool> {
        let config = UserAttributeConfig::parse(ctx.config)?;
        let Some(user) = ctx.user else {
            return Ok(false);
        };
        let found = values(user, &config.attribute)
            .into_iter()
            .any(|value| config.expected.accepts(value));
        Ok(found != config.negate)
    }
}
