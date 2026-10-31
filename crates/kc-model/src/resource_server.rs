//! Clients acting as resource servers: the resources they protect, the scopes of access to them,
//! and the permissions saying which policies decide about that access.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::authz::{DecisionStrategy, PolicyOwner};
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{
    ClientId, PolicyId, RealmId, ResourceId, ResourcePermissionId, ResourceScopeId, TenantId,
};
use crate::names::{PermissionName, ResourceName, ResourceScopeName, ResourceType, ResourceUri};

/// How a resource server's permissions apply.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Enforcement {
    /// Access no permission grants is denied.
    #[default]
    Enforcing,
    /// Access no permission covers is granted; the permissions decide the rest.
    Permissive,
    /// Every access is granted.
    Disabled,
}

/// Whether a resource server may manage its resources through the resource registration
/// endpoint.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceRegistration {
    #[default]
    Allowed,
    Refused,
}

/// The settings of a client acting as resource server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct ResourceServer {
    pub enforcement: Enforcement,
    /// How the decisions of the permissions covering the same access combine.
    pub strategy: DecisionStrategy,
    pub registration: ResourceRegistration,
}

/// A client of a realm acting as resource server: what its resources, scopes, permissions and
/// policies belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServerContext {
    realm: RealmContext,
    server: ClientId,
}

impl ServerContext {
    pub const fn new(realm: RealmContext, server: ClientId) -> Self {
        Self { realm, server }
    }

    pub const fn realm(self) -> RealmContext {
        self.realm
    }

    pub const fn server(self) -> ClientId {
        self.server
    }

    /// The owner of the server's policies.
    pub const fn owner(self) -> PolicyOwner {
        PolicyOwner::ResourceServer(self.server)
    }
}

/// Something a resource server protects, with the scopes of access to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub id: ResourceId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub server: ClientId,
    pub name: ResourceName,
    pub display_name: Option<String>,
    /// Groups resources for permissions about every resource of the type.
    pub kind: Option<ResourceType>,
    pub uris: BTreeSet<ResourceUri>,
    pub scopes: BTreeSet<ResourceScopeId>,
    pub icon_uri: Option<Url>,
    pub attributes: BTreeMap<String, Vec<String>>,
}

impl Resource {
    #[must_use]
    pub fn new(id: ResourceId, server: ServerContext, name: ResourceName) -> Self {
        Self {
            id,
            tenant_id: server.realm().tenant_id(),
            realm_id: server.realm().realm_id(),
            server: server.server(),
            name,
            display_name: None,
            kind: None,
            uris: BTreeSet::new(),
            scopes: BTreeSet::new(),
            icon_uri: None,
            attributes: BTreeMap::new(),
        }
    }

    pub const fn context(&self) -> ServerContext {
        server_context(self.tenant_id, self.realm_id, self.server)
    }

    #[must_use]
    pub fn with_kind(self, kind: ResourceType) -> Self {
        Self {
            kind: Some(kind),
            ..self
        }
    }

    #[must_use]
    pub fn with_scopes(self, scopes: impl IntoIterator<Item = ResourceScopeId>) -> Self {
        Self {
            scopes: scopes.into_iter().collect(),
            ..self
        }
    }

    #[must_use]
    pub fn with_uris(self, uris: impl IntoIterator<Item = ResourceUri>) -> Self {
        Self {
            uris: uris.into_iter().collect(),
            ..self
        }
    }
}

impl_realm_scoped!(Resource => Resource);

/// A kind of access to resources, e.g. `view` or `delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceScope {
    pub id: ResourceScopeId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub server: ClientId,
    pub name: ResourceScopeName,
    pub display_name: Option<String>,
    pub icon_uri: Option<Url>,
}

impl ResourceScope {
    #[must_use]
    pub const fn new(id: ResourceScopeId, server: ServerContext, name: ResourceScopeName) -> Self {
        Self {
            id,
            tenant_id: server.realm().tenant_id(),
            realm_id: server.realm().realm_id(),
            server: server.server(),
            name,
            display_name: None,
            icon_uri: None,
        }
    }

    pub const fn context(&self) -> ServerContext {
        server_context(self.tenant_id, self.realm_id, self.server)
    }
}

impl_realm_scoped!(ResourceScope => ResourceScope);

/// Which resources of its server a permission is about.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceSelection {
    /// Every resource, present and future.
    All,
    /// These resources; ids of resources deleted since are ignored.
    Only(BTreeSet<ResourceId>),
    /// Every resource of the type, present and future.
    OfType(ResourceType),
}

impl ResourceSelection {
    pub fn covers(&self, resource: &Resource) -> bool {
        match self {
            Self::All => true,
            Self::Only(ids) => ids.contains(&resource.id),
            Self::OfType(kind) => resource.kind.as_ref() == Some(kind),
        }
    }
}

/// The access a permission is about.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protects {
    /// The selected resources, with every scope of access to them.
    Resources(ResourceSelection),
    /// These scopes of access to the selected resources; ids of scopes deleted since are
    /// ignored.
    Scopes {
        scopes: BTreeSet<ResourceScopeId>,
        resources: ResourceSelection,
    },
}

/// A permission of a resource server: the access it protects is granted when its policies,
/// combined by its strategy, permit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcePermission {
    pub id: ResourcePermissionId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub server: ClientId,
    pub name: PermissionName,
    pub description: Option<String>,
    pub protects: Protects,
    pub policies: BTreeSet<PolicyId>,
    pub strategy: DecisionStrategy,
}

impl ResourcePermission {
    #[must_use]
    pub fn new(
        id: ResourcePermissionId,
        server: ServerContext,
        name: PermissionName,
        protects: Protects,
        policies: impl IntoIterator<Item = PolicyId>,
    ) -> Self {
        Self {
            id,
            tenant_id: server.realm().tenant_id(),
            realm_id: server.realm().realm_id(),
            server: server.server(),
            name,
            description: None,
            protects,
            policies: policies.into_iter().collect(),
            strategy: DecisionStrategy::Unanimous,
        }
    }

    pub const fn context(&self) -> ServerContext {
        server_context(self.tenant_id, self.realm_id, self.server)
    }

    #[must_use]
    pub fn with_strategy(self, strategy: DecisionStrategy) -> Self {
        Self { strategy, ..self }
    }
}

impl_realm_scoped!(ResourcePermission => ResourcePermission);

const fn server_context(tenant: TenantId, realm: RealmId, server: ClientId) -> ServerContext {
    ServerContext::new(
        crate::context::TenantContext::new(tenant).realm(realm),
        server,
    )
}
