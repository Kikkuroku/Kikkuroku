use std::fmt;

use regex::Regex;
use serde::{Deserialize, Serialize};

use super::provider::LdapAttribute;
use crate::error::ValidationError;
use crate::names::{AttributeName, ClientIdentifier};
use crate::vocabulary::{attribute, component::membership};

/// Translates the names of the directory groups a user belongs to into roles, groups or
/// attribute values of the realm: each name by the first of `rules` matching it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapMembership {
    /// The user entry's attribute listing their groups, e.g. `memberOf`.
    pub membership_attribute: LdapAttribute,
    /// The attribute of a group's distinguished name, in its first relative name, holding the
    /// group's name, e.g. `cn`; a value that is no distinguished name is the name itself.
    pub name_attribute: LdapAttribute,
    /// Tried in order.
    pub rules: Vec<NameRule>,
    pub target: MembershipTarget,
    #[serde(default)]
    pub selection: Selection,
}

/// How one group name, or the names a pattern matches, translate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "match", rename_all = "snake_case")]
pub enum NameRule {
    /// The group called exactly `name` translates to `target`.
    Exact { name: String, target: String },
    /// A name the whole of `pattern` matches translates to `template`, whose references to
    /// the pattern's captures (`$1`, `${1}`, `$name`, `${name}`; `$$` for `$`) are filled from
    /// the match; a capture that matched nothing fills in empty.
    Pattern {
        pattern: NamePattern,
        template: String,
    },
}

/// A regular expression (the `regex` crate's syntax) for whole group names.
#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NamePattern {
    source: String,
    regex: Regex,
}

impl NamePattern {
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        if raw.is_empty() {
            return Err(ValidationError::empty(membership::FIELD_PATTERN));
        }
        let anchored = [membership::ANCHOR_START, raw, membership::ANCHOR_END].concat();
        Regex::new(&anchored)
            .map(|regex| Self {
                source: raw.to_owned(),
                regex,
            })
            .map_err(|err| ValidationError::malformed(membership::FIELD_PATTERN, err.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// The pattern, anchored to match whole names only.
    pub fn regex(&self) -> &Regex {
        &self.regex
    }
}

impl PartialEq for NamePattern {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Eq for NamePattern {}

impl fmt::Debug for NamePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("NamePattern").field(&self.source).finish()
    }
}

impl TryFrom<String> for NamePattern {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<NamePattern> for String {
    fn from(value: NamePattern) -> Self {
        value.source
    }
}

/// What the translated names name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MembershipTarget {
    /// Realm roles by name.
    RealmRole,
    /// Roles of the client with this `client_id`, by name.
    ClientRole { client: ClientIdentifier },
    /// Groups by path, e.g. `/parent/child`.
    Group,
    /// Values of the user attribute `attribute`.
    Attribute { attribute: AttributeName },
}

/// Which translations the user gets.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Selection {
    /// Every one.
    #[default]
    All,
    /// That of the earliest rule matching one of the user's groups; among the names that
    /// rule matches, the first by name.
    First,
}

impl LdapMembership {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.rules.is_empty() {
            return Err(ValidationError::empty(membership::FIELD_RULES));
        }
        if self.rules.iter().any(|rule| match rule {
            NameRule::Exact { name, target } => name.is_empty() || target.is_empty(),
            NameRule::Pattern { template, .. } => template.is_empty(),
        }) {
            return Err(ValidationError::empty(membership::FIELD_TRANSLATION));
        }
        match &self.target {
            MembershipTarget::Attribute { attribute: name }
                if name.as_str() == attribute::USERNAME =>
            {
                Err(ValidationError::reserved(membership::FIELD_TARGET))
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn membership(rules: Vec<NameRule>, target: MembershipTarget) -> LdapMembership {
        LdapMembership {
            membership_attribute: LdapAttribute::parse("memberOf").unwrap(),
            name_attribute: LdapAttribute::parse("cn").unwrap(),
            rules,
            target,
            selection: Selection::All,
        }
    }

    fn pattern(raw: &str, template: &str) -> NameRule {
        NameRule::Pattern {
            pattern: NamePattern::parse(raw).unwrap(),
            template: template.to_owned(),
        }
    }

    #[test]
    fn patterns_compile_anchored_at_both_ends() {
        let pattern = NamePattern::parse("APP_(.+)_GS").unwrap();
        assert!(pattern.regex().is_match("APP_Admin_GS"));
        assert!(!pattern.regex().is_match("X_APP_Admin_GS_Y"));
        assert_eq!(pattern.as_str(), "APP_(.+)_GS");
        assert!(NamePattern::parse("APP_(.+_GS").is_err());
        assert!(NamePattern::parse("").is_err());
        let json = serde_json::to_string(&pattern).unwrap();
        assert_eq!(serde_json::from_str::<NamePattern>(&json).unwrap(), pattern);
    }

    #[test]
    fn memberships_need_rules_translations_and_a_settable_target() {
        let roles = MembershipTarget::RealmRole;
        assert!(
            membership(vec![pattern("(.+)", "$1")], roles.clone())
                .validate()
                .is_ok()
        );
        assert!(membership(Vec::new(), roles.clone()).validate().is_err());
        assert!(
            membership(vec![pattern("(.+)", "")], roles.clone())
                .validate()
                .is_err()
        );
        let exact = |name: &str, target: &str| NameRule::Exact {
            name: name.to_owned(),
            target: target.to_owned(),
        };
        assert!(
            membership(vec![exact("", "x")], roles.clone())
                .validate()
                .is_err()
        );
        assert!(membership(vec![exact("x", "")], roles).validate().is_err());
        let username = MembershipTarget::Attribute {
            attribute: AttributeName::parse(attribute::USERNAME).unwrap(),
        };
        assert!(
            membership(vec![exact("x", "y")], username)
                .validate()
                .is_err()
        );
    }
}
