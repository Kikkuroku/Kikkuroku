use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::Attributes;
use crate::context::{RealmContext, RealmScoped, impl_realm_scoped};
use crate::ids::{GroupId, OrganizationId, RealmId, RoleId, TenantId};
use crate::names::GroupName;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: GroupId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub parent_id: Option<GroupId>,
    /// Set for groups of an organization; subgroups share their parent's organization.
    pub organization_id: Option<OrganizationId>,
    pub name: GroupName,
    pub description: Option<String>,
    pub attributes: Attributes,
    /// Roles granted to members of this group and of its subgroups.
    pub role_mappings: BTreeSet<RoleId>,
}

impl Group {
    /// A top-level realm group.
    #[must_use]
    pub fn new(id: GroupId, realm: RealmContext, name: GroupName) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            parent_id: None,
            organization_id: None,
            name,
            description: None,
            attributes: Attributes::new(),
            role_mappings: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn child_of(parent: &Self, id: GroupId, name: GroupName) -> Self {
        Self {
            parent_id: Some(parent.id),
            organization_id: parent.organization_id,
            ..Self::new(id, parent.realm_context(), name)
        }
    }

    #[must_use]
    pub fn in_organization(self, organization: OrganizationId) -> Self {
        Self {
            organization_id: Some(organization),
            ..self
        }
    }

    #[must_use]
    pub fn with_roles(self, roles: impl IntoIterator<Item = RoleId>) -> Self {
        let role_mappings = self.role_mappings.into_iter().chain(roles).collect();
        Self {
            role_mappings,
            ..self
        }
    }
}

impl_realm_scoped!(Group => Group);
