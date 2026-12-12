use std::fmt;

use regex::Regex;
use serde::{Deserialize, Serialize};

use super::ldap::LdapDn;
use super::provider::{LdapAttribute, LdapScope};
use crate::error::ValidationError;
use crate::names::{AttributeName, ClientIdentifier};
use crate::vocabulary::{attribute, component::membership};

/// Translates the names of the directory groups a user belongs to into roles, groups or
/// attribute values of the realm: each name by the first of `rules` matching it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapMembership {
    /// Where the names of the user's groups come from.
    pub source: MembershipSource,
    /// Tried in order.
    pub rules: Vec<NameRule>,
    pub target: MembershipTarget,
    #[serde(default)]
    pub selection: Selection,
    #[serde(default)]
    pub edits: MembershipEdits,
}

/// Where changes of the realm to the memberships a mapper translates go.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipEdits {
    /// They stay in the realm; the directory's memberships come back at the next refresh.
    #[default]
    Realm,
    /// They go to the group entries of a writable provider: a role or group an exact rule
    /// translates to is granted by adding the user to that rule's directory group, and taken
    /// by removing them from every such group. Translations of patterns stay in the realm.
    Directory,
}

/// Where a membership mapper finds the names of a user's groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "from", rename_all = "snake_case")]
pub enum MembershipSource {
    /// An attribute of the user's entry listing their groups' distinguished names, e.g.
    /// `memberOf`. Only the groups below `groups_dn`, within `groups_scope`, count; such a
    /// group's name is `name_attribute` of its first relative name. A mapper without
    /// `groups_dn` does not validate and names no group.
    UserAttribute {
        attribute: LdapAttribute,
        name_attribute: LdapAttribute,
        #[serde(default)]
        groups_dn: Option<LdapDn>,
        #[serde(default)]
        groups_scope: LdapScope,
    },
    /// Group entries naming the user; a group's name is its `name_attribute`.
    GroupEntries(GroupEntries),
}

/// The group entries a membership mapper searches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupEntries {
    /// The base of group searches.
    pub dn: LdapDn,
    #[serde(default)]
    pub scope: LdapScope,
    /// Classes every group entry has, e.g. `groupOfNames`; at least one.
    pub object_classes: Vec<LdapAttribute>,
    /// The groups' attribute naming their members, e.g. `member` or `memberUid`.
    pub member_attribute: LdapAttribute,
    pub member: GroupMember,
    pub name_attribute: LdapAttribute,
    #[serde(default)]
    pub nesting: Nesting,
}

/// How a group names its members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum GroupMember {
    /// By distinguished name (`member`, `uniqueMember`).
    Dn,
    /// By a value of the user's entry, e.g. `uid` for `memberUid`.
    Attribute { attribute: LdapAttribute },
}

/// Which groups a user is in.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Nesting {
    /// The groups naming the user.
    #[default]
    Direct,
    /// Those and every group containing them, through Active Directory's transitive
    /// membership rule (`LDAP_MATCHING_RULE_IN_CHAIN`); members by distinguished name only.
    Transitive,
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

/// A regular expression (the `regex` crate's syntax) matching whole values, such as group names
/// or claim values.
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
        if let MembershipSource::GroupEntries(groups) = &self.source {
            if groups.object_classes.is_empty() {
                return Err(ValidationError::empty(membership::FIELD_OBJECT_CLASSES));
            }
            if groups.nesting == Nesting::Transitive && groups.member != GroupMember::Dn {
                return Err(ValidationError::malformed(
                    membership::FIELD_NESTING,
                    "transitive memberships name members by distinguished name",
                ));
            }
        }
        if matches!(
            self.source,
            MembershipSource::UserAttribute {
                groups_dn: None,
                ..
            }
        ) {
            return Err(ValidationError::empty(membership::FIELD_GROUPS_DN));
        }
        if self.edits == MembershipEdits::Directory
            && (!matches!(self.source, MembershipSource::GroupEntries(_))
                || matches!(self.target, MembershipTarget::Attribute { .. }))
        {
            return Err(ValidationError::malformed(
                membership::FIELD_EDITS,
                "the directory takes edits of roles and groups read from group entries",
            ));
        }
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
            source: MembershipSource::UserAttribute {
                attribute: LdapAttribute::parse("memberOf").unwrap(),
                name_attribute: LdapAttribute::parse("cn").unwrap(),
                groups_dn: LdapDn::parse("ou=groups,dc=example,dc=org").ok(),
                groups_scope: LdapScope::Subtree,
            },
            rules,
            target,
            selection: Selection::All,
            edits: MembershipEdits::Realm,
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

#[cfg(test)]
mod source_tests {
    use super::*;

    fn groups(member: GroupMember, nesting: Nesting) -> LdapMembership {
        let attribute = |name: &str| LdapAttribute::parse(name).unwrap();
        LdapMembership {
            source: MembershipSource::GroupEntries(GroupEntries {
                dn: LdapDn::parse("ou=groups,dc=example").unwrap(),
                scope: LdapScope::Subtree,
                object_classes: vec![attribute("groupOfNames")],
                member_attribute: attribute("member"),
                member,
                name_attribute: attribute("cn"),
                nesting,
            }),
            rules: vec![NameRule::Exact {
                name: "admins".to_owned(),
                target: "admin".to_owned(),
            }],
            target: MembershipTarget::RealmRole,
            selection: Selection::All,
            edits: MembershipEdits::Realm,
        }
    }

    #[test]
    fn transitive_memberships_name_members_by_distinguished_name() {
        assert!(
            groups(GroupMember::Dn, Nesting::Transitive)
                .validate()
                .is_ok()
        );
        let by_uid = GroupMember::Attribute {
            attribute: LdapAttribute::parse("uid").unwrap(),
        };
        assert!(groups(by_uid.clone(), Nesting::Direct).validate().is_ok());
        assert!(groups(by_uid, Nesting::Transitive).validate().is_err());
        let mut classless = groups(GroupMember::Dn, Nesting::Direct);
        if let MembershipSource::GroupEntries(groups) = &mut classless.source {
            groups.object_classes.clear();
        }
        assert!(classless.validate().is_err());
    }

    #[test]
    fn directories_take_edits_of_roles_and_groups_read_from_group_entries() {
        let editing = |membership: LdapMembership| LdapMembership {
            edits: MembershipEdits::Directory,
            ..membership
        };
        assert!(
            editing(groups(GroupMember::Dn, Nesting::Direct))
                .validate()
                .is_ok()
        );
        let attribute = MembershipTarget::Attribute {
            attribute: AttributeName::parse("department").unwrap(),
        };
        assert!(
            editing(LdapMembership {
                target: attribute,
                ..groups(GroupMember::Dn, Nesting::Direct)
            })
            .validate()
            .is_err()
        );
        let member_of = LdapMembership {
            source: MembershipSource::UserAttribute {
                attribute: LdapAttribute::parse("memberOf").unwrap(),
                name_attribute: LdapAttribute::parse("cn").unwrap(),
                groups_dn: LdapDn::parse("ou=groups,dc=example,dc=org").ok(),
                groups_scope: LdapScope::Subtree,
            },
            ..groups(GroupMember::Dn, Nesting::Direct)
        };
        assert!(member_of.clone().validate().is_ok());
        assert!(editing(member_of.clone()).validate().is_err());
        let without_base = LdapMembership {
            source: MembershipSource::UserAttribute {
                attribute: LdapAttribute::parse("memberOf").unwrap(),
                name_attribute: LdapAttribute::parse("cn").unwrap(),
                groups_dn: None,
                groups_scope: LdapScope::Subtree,
            },
            ..member_of
        };
        assert!(
            without_base.validate().is_err(),
            "the groups of a user attribute need a base"
        );
    }
}
