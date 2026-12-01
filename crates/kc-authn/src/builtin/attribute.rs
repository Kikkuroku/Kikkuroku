use async_trait::async_trait;
use futures::future::try_join_all;
use kc_model::vocabulary::attribute;
use kc_model::vocabulary::authenticator::config;
use kc_model::{Alias, AttributeName, Email, Organization, StringMap, User};
use regex::Regex;

use crate::config::{ConfigEntries, ConfigError, StepConfig, check_config};
use crate::error::AuthResult;
use crate::provider::{Condition, StepContext};
use crate::vocabulary::note;

/// Matches when one of the user's values of the attribute is the expected value, or matches it
/// as a whole with `regex` - or, with `negate`, when none does.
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

/// Which attribute to look at and what it must hold.
#[derive(Debug, Clone)]
pub(crate) struct AttributeMatch {
    attribute: AttributeName,
    expected: Expected,
    negate: bool,
}

impl AttributeMatch {
    /// Whether one of `values` is the expected one, or with `negate`, none is.
    fn holds<'a>(&self, mut values: impl Iterator<Item = &'a str>) -> bool {
        values.any(|value| self.expected.accepts(value)) != self.negate
    }
}

impl StepConfig for AttributeMatch {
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
        check_config::<AttributeMatch>(config)
    }

    async fn matches(&self, ctx: &StepContext<'_>) -> AuthResult<bool> {
        let config = AttributeMatch::parse(ctx.config)?;
        let Some(user) = ctx.user else {
            return Ok(false);
        };
        Ok(config.holds(values(user, &config.attribute).into_iter()))
    }
}

/// Like [`UserAttribute`], on the attributes of an organization: the one the login is for
/// when its user is a member of it or not known yet, else the user's. Matches no organization
/// while the realm has organizations off, or when there is none to look at.
#[derive(Debug, Clone, Copy, Default)]
pub struct OrganizationAttribute;

#[async_trait]
impl Condition for OrganizationAttribute {
    fn check_config(&self, config: Option<&StringMap>) -> Result<(), ConfigError> {
        check_config::<AttributeMatch>(config)
    }

    async fn matches(&self, ctx: &StepContext<'_>) -> AuthResult<bool> {
        let config = AttributeMatch::parse(ctx.config)?;
        let organizations = organizations(ctx).await?;
        Ok(organizations.iter().any(|organization| {
            let values = organization
                .attributes
                .get(config.attribute.as_str())
                .into_iter()
                .flatten()
                .map(String::as_str);
            config.holds(values)
        }))
    }
}

/// The organizations whose attributes decide. Before the user is known: the enabled one the
/// login names. Once known: the user's enabled organizations, narrowed to the named one only
/// when the user is a member of it, so the name a browser gave never replaces the user's own.
async fn organizations(ctx: &StepContext<'_>) -> AuthResult<Vec<Organization>> {
    if !ctx.realm.organizations_enabled {
        return Ok(Vec::new());
    }
    let realm = ctx.realm.context();
    let repository = ctx.tx.organizations();
    let named = [note::ORGANIZATION, note::ORGANIZATION_HINT]
        .into_iter()
        .find_map(|note| ctx.session.notes.get(note))
        .and_then(|alias| Alias::parse(alias).ok());
    let enabled = |organization: &Organization| organization.enabled;
    match (named, ctx.user) {
        (Some(alias), None) => Ok(repository
            .get_by_alias(realm, &alias)
            .await?
            .into_iter()
            .filter(enabled)
            .collect()),
        (named, Some(user)) => {
            let memberships = repository.memberships_of(realm, user.id).await?;
            let own: Vec<Organization> = try_join_all(
                memberships
                    .iter()
                    .map(|member| repository.get(realm, member.organization_id)),
            )
            .await?
            .into_iter()
            .flatten()
            .filter(enabled)
            .collect();
            let chosen = named.and_then(|alias| {
                own.iter()
                    .find(|organization| organization.alias == alias)
                    .cloned()
            });
            Ok(chosen.map_or(own, |organization| vec![organization]))
        }
        (None, None) => Ok(Vec::new()),
    }
}
