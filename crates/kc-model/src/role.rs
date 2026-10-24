use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::Attributes;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{ClientId, RealmId, RoleId, TenantId};
use crate::names::RoleName;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleContainer {
    Realm,
    Client(ClientId),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub id: RoleId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub container: RoleContainer,
    pub name: RoleName,
    pub description: Option<String>,
    /// Directly contained roles. Cycles are allowed; expansion tracks visited roles.
    pub composites: BTreeSet<RoleId>,
    /// Roles the role's holders may hand out and whose holders they may administer, together
    /// with the roles those supervise in turn. Only consulted for admins acting through
    /// fine-grained permissions.
    pub supervises: BTreeSet<RoleId>,
    pub attributes: Attributes,
}

impl Role {
    #[must_use]
    pub fn new(id: RoleId, realm: RealmContext, container: RoleContainer, name: RoleName) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            container,
            name,
            description: None,
            composites: BTreeSet::new(),
            supervises: BTreeSet::new(),
            attributes: Attributes::new(),
        }
    }

    #[must_use]
    pub fn realm_role(id: RoleId, realm: RealmContext, name: RoleName) -> Self {
        Self::new(id, realm, RoleContainer::Realm, name)
    }

    #[must_use]
    pub fn client_role(id: RoleId, realm: RealmContext, client: ClientId, name: RoleName) -> Self {
        Self::new(id, realm, RoleContainer::Client(client), name)
    }

    #[must_use]
    pub fn with_description(self, description: impl Into<String>) -> Self {
        Self {
            description: Some(description.into()),
            ..self
        }
    }

    #[must_use]
    pub fn with_composites(self, roles: impl IntoIterator<Item = RoleId>) -> Self {
        let composites = self.composites.into_iter().chain(roles).collect();
        Self { composites, ..self }
    }

    #[must_use]
    pub fn with_supervised(self, roles: impl IntoIterator<Item = RoleId>) -> Self {
        let supervises = self.supervises.into_iter().chain(roles).collect();
        Self { supervises, ..self }
    }

    pub fn is_composite(&self) -> bool {
        !self.composites.is_empty()
    }
}

impl_realm_scoped!(Role => Role);
