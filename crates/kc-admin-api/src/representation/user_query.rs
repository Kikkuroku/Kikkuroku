use std::collections::BTreeMap;

use kc_core::Reference;
use kc_model::{Alias, ComponentId, CredentialKind, FieldPath, GroupId, OrganizationId, RoleId};
use kc_storage::OriginFilter;
use schemars::JsonSchema;
use serde::Deserialize;

use crate::vocabulary::field;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<RoleCriterion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupCriterion>,
    /// Linked to the identity provider with this alias.
    #[serde(default)]
    pub identity_provider: Option<Alias>,
    #[serde(default)]
    pub organization: Option<OrganizationId>,
    /// Holds a credential of this kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<OriginCriterion>,
}

/// Where users come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum OriginCriterion {
    /// Created in the realm: neither imported nor service accounts.
    Local,
    /// Imported from the user federation provider `component`, or from any.
    Federated {
        #[serde(default)]
        component: Option<ComponentId>,
    },
}

impl From<OriginCriterion> for OriginFilter {
    fn from(criterion: OriginCriterion) -> Self {
        match criterion {
            OriginCriterion::Local => Self::Local,
            OriginCriterion::Federated { component: None } => Self::Federated,
            OriginCriterion::Federated {
                component: Some(component),
            } => Self::FederatedBy(component),
        }
    }
}

impl UserCriteria {
    /// The entities the criteria name, at their members.
    pub fn references(&self) -> Vec<(FieldPath, Reference)> {
        let federation = match self.origin {
            Some(OriginCriterion::Federated {
                component: Some(component),
            }) => Some((
                FieldPath::member(field::ORIGIN).at(field::COMPONENT),
                Reference::Component(component),
            )),
            _ => None,
        };
        [
            self.role
                .as_ref()
                .map(|role| (field::ROLE, Reference::Role(role.id))),
            self.group
                .as_ref()
                .map(|group| (field::GROUP, Reference::Group(group.id))),
            self.identity_provider.as_ref().map(|alias| {
                (
                    field::IDENTITY_PROVIDER,
                    Reference::IdentityProviderAlias(alias.clone()),
                )
            }),
            self.organization
                .map(|id| (field::ORGANIZATION, Reference::Organization(id))),
        ]
        .into_iter()
        .flatten()
        .map(|(member, reference)| (FieldPath::member(member), reference))
        .chain(federation)
        .collect()
    }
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
