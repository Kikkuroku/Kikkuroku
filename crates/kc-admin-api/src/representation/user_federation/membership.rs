use kc_model::{
    AttributeName, ClientIdentifier, GroupEntries, GroupMember, LdapAttribute, LdapDn, LdapScope,
    MembershipSource, NamePattern, Nesting,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Where a membership mapper finds the names of a user's groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "from",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum MembershipSourceRepresentation {
    /// An attribute of the user's entry listing their groups' distinguished names, e.g.
    /// `memberOf`. Only the groups below `groupsDn` count, each named by `nameAttribute` of
    /// its first relative name.
    UserAttribute {
        attribute: LdapAttribute,
        name_attribute: LdapAttribute,
        /// Required. Absent only on a mapper stored before it existed, which names no group
        /// until it is given one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        groups_dn: Option<LdapDn>,
        /// `one_level`: only the groups directly below `groupsDn`.
        #[serde(default)]
        groups_scope: LdapScope,
    },
    /// Group entries naming the user, each named by its `nameAttribute`.
    GroupEntries {
        dn: LdapDn,
        #[serde(default)]
        scope: LdapScope,
        /// At least one.
        object_classes: Vec<LdapAttribute>,
        /// The groups' attribute naming their members, e.g. `member` or `memberUid`.
        member_attribute: LdapAttribute,
        member: GroupMemberRepresentation,
        name_attribute: LdapAttribute,
        /// `transitive`: also the groups containing them (Active Directory), for members by
        /// distinguished name.
        #[serde(default)]
        nesting: Nesting,
    },
}

/// How a group names its members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub enum GroupMemberRepresentation {
    Dn,
    /// By this attribute of the user's entry, e.g. `uid`.
    Attribute {
        attribute: LdapAttribute,
    },
}

impl From<MembershipSource> for MembershipSourceRepresentation {
    fn from(source: MembershipSource) -> Self {
        match source {
            MembershipSource::UserAttribute {
                attribute,
                name_attribute,
                groups_dn,
                groups_scope,
            } => Self::UserAttribute {
                attribute,
                name_attribute,
                groups_dn,
                groups_scope,
            },
            MembershipSource::GroupEntries(groups) => Self::GroupEntries {
                dn: groups.dn,
                scope: groups.scope,
                object_classes: groups.object_classes,
                member_attribute: groups.member_attribute,
                member: match groups.member {
                    GroupMember::Dn => GroupMemberRepresentation::Dn,
                    GroupMember::Attribute { attribute } => {
                        GroupMemberRepresentation::Attribute { attribute }
                    }
                },
                name_attribute: groups.name_attribute,
                nesting: groups.nesting,
            },
        }
    }
}

impl From<MembershipSourceRepresentation> for MembershipSource {
    fn from(source: MembershipSourceRepresentation) -> Self {
        match source {
            MembershipSourceRepresentation::UserAttribute {
                attribute,
                name_attribute,
                groups_dn,
                groups_scope,
            } => Self::UserAttribute {
                attribute,
                name_attribute,
                groups_dn,
                groups_scope,
            },
            MembershipSourceRepresentation::GroupEntries {
                dn,
                scope,
                object_classes,
                member_attribute,
                member,
                name_attribute,
                nesting,
            } => Self::GroupEntries(GroupEntries {
                dn,
                scope,
                object_classes,
                member_attribute,
                member: match member {
                    GroupMemberRepresentation::Dn => GroupMember::Dn,
                    GroupMemberRepresentation::Attribute { attribute } => {
                        GroupMember::Attribute { attribute }
                    }
                },
                name_attribute,
                nesting,
            }),
        }
    }
}

/// How group names translate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "match", rename_all = "snake_case", deny_unknown_fields)]
pub enum NameRuleRepresentation {
    /// The group called exactly `name` translates to `target`.
    Exact { name: String, target: String },
    /// A name the whole `pattern` matches translates to `template`, with `$1` or `${name}`
    /// filled from its captures.
    Pattern {
        pattern: NamePattern,
        template: String,
    },
}

/// What translated names name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum MembershipTargetRepresentation {
    RealmRole,
    /// Roles of the client with this `clientId`.
    ClientRole {
        client: ClientIdentifier,
    },
    /// Groups by path, e.g. `/parent/child`.
    Group,
    Attribute {
        attribute: AttributeName,
    },
}
