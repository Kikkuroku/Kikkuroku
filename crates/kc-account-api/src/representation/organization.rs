use std::collections::BTreeSet;

use kc_model::{
    Alias, DomainName, MembershipType, Organization, OrganizationAdmin, OrganizationId,
    OrganizationMember,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// An organization the user is a member of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationRepresentation {
    pub id: OrganizationId,
    pub name: String,
    pub alias: Alias,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub enabled: bool,
    pub domains: BTreeSet<DomainName>,
    pub membership_type: MembershipType,
    /// What the user administers in the organization, if anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<OrganizationAdmin>,
}

impl OrganizationRepresentation {
    pub(crate) fn of(organization: &Organization, member: &OrganizationMember) -> Self {
        Self {
            id: organization.id,
            name: organization.name.clone(),
            alias: organization.alias.clone(),
            description: organization.description.clone(),
            enabled: organization.enabled,
            domains: organization.domains.keys().cloned().collect(),
            membership_type: member.membership_type,
            admin: member.admin,
        }
    }
}
