use std::collections::BTreeMap;

use kc_model::{Alias, ComponentId, CredentialKind, GroupId, OrganizationId, RoleId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::UserRepresentation;

/// Users to find; every given criterion must match.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserCriteria {
    /// Case-insensitive part of the username, e-mail, first or last name.
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
    /// The name filters match whole values instead of parts.
    #[serde(default)]
    pub exact: bool,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub email_verified: Option<bool>,
    /// Attribute values the user must have, by attribute name.
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    /// Include service accounts.
    #[serde(default)]
    pub service_accounts: bool,
    #[serde(default)]
    pub role: Option<RoleCriterion>,
    #[serde(default)]
    pub group: Option<GroupCriterion>,
    /// Linked to the identity provider with this alias.
    #[serde(default)]
    pub identity_provider: Option<Alias>,
    #[serde(default)]
    pub organization: Option<OrganizationId>,
    /// Holds a credential of this kind.
    #[serde(default)]
    pub credential: Option<CredentialKind>,
    /// Imported from this user storage component.
    #[serde(default)]
    pub federation: Option<ComponentId>,
}

/// Users holding a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleCriterion {
    pub id: RoleId,
    #[serde(default)]
    pub holding: RoleHoldingRepresentation,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RoleHoldingRepresentation {
    /// Mapped to the user.
    #[default]
    Direct,
    /// Mapped to the user or a group of theirs, directly or through composites, or part of the
    /// realm's default role.
    Effective,
}

/// Members of a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupCriterion {
    pub id: GroupId,
    #[serde(default)]
    pub members: GroupMembersRepresentation,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupMembersRepresentation {
    #[default]
    Direct,
    /// Members of the group and of every group below it.
    Subtree,
}

/// One page of the users a query finds, by username.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserQueryPage {
    pub items: Vec<UserRepresentation>,
    /// Continues the listing after this page; absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}
