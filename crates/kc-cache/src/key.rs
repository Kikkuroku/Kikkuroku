use kc_model::authz::PolicyOwner;
use kc_model::{
    Alias, AuthenticationFlowId, ClientId, ClientIdentifier, ClientScopeId, ComponentId,
    DomainName, GroupId, IdentityProviderId, IdentityProviderMapperId, Locale, OrganizationId,
    ProviderId, RealmId, RealmKeyId, RealmName, RequiredActionId, RoleContainer, RoleId, RoleName,
    ScopeName, TenantId, TenantName, UserId, Username,
};
use kc_storage::ComponentQuery;

use crate::epochs::{EpochScope, Epochs};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Lookup {
    Tenant(TenantId),
    TenantByName(TenantName),
    TenantByDomain(DomainName),
    Realm(RealmId),
    RealmByName(RealmName),
    Realms,
    Client(ClientId),
    ClientByClientId(ClientIdentifier),
    ClientScope(ClientScopeId),
    ClientScopeByName(ScopeName),
    ClientScopes,
    Role(RoleId),
    RoleByName(RoleContainer, RoleName),
    RolesOf(RoleContainer, u32, Option<u32>),
    User(UserId),
    UserByUsername(Username),
    ServiceAccount(ClientId),
    UserRoles(UserId),
    UserGroups(UserId),
    UserOrganizations(UserId),
    NotRevoked(String),
    ResourceScopesOf(ClientId),
    ResourcesOf(ClientId),
    ResourcePermissionsOf(ClientId),
    PoliciesOf(PolicyOwner),
    Group(GroupId),
    IdentityProvider(IdentityProviderId),
    IdentityProviderByAlias(Alias),
    IdentityProviderMapper(IdentityProviderMapperId),
    IdentityProviderMappersOf(Alias),
    IdentityProviderMappers,
    Organization(OrganizationId),
    OrganizationByAlias(Alias),
    OrganizationByDomain(DomainName),
    Flow(AuthenticationFlowId),
    FlowByAlias(Alias),
    Flows,
    RequiredAction(RequiredActionId),
    RequiredActionByAlias(Alias),
    RequiredActions,
    Component(ComponentId),
    Components(ComponentQuery),
    Extension(ProviderId),
    Extensions,
    Texts(Locale),
    Locales,
    Key(RealmKeyId),
    KeyByKid(String),
    Keys,
}

/// A lookup within a scope: where its one cached value is kept. The value type is determined
/// by `lookup`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Slot {
    scope: EpochScope,
    lookup: Lookup,
}

impl Slot {
    pub(crate) const fn scope(&self) -> EpochScope {
        self.scope
    }
}

/// A lookup within a scope at fixed epochs: only a value read at these epochs answers it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    slot: Slot,
    epochs: Vec<u64>,
}

impl CacheKey {
    pub(crate) const fn slot(&self) -> &Slot {
        &self.slot
    }

    /// The epochs of the scope's chain, outermost first.
    pub(crate) fn epochs(&self) -> &[u64] {
        &self.epochs
    }

    pub(crate) fn into_parts(self) -> (Slot, Vec<u64>) {
        (self.slot, self.epochs)
    }

    /// The key of `lookup` in `scope` for a transaction that began at `begin`, or `None` when
    /// the cache must be bypassed: an epoch of the scope moved since, so cached entries could
    /// be older than the transaction's snapshot.
    pub(crate) fn at(
        begin: &Epochs,
        current: &Epochs,
        scope: EpochScope,
        lookup: Lookup,
    ) -> Option<Self> {
        let chain = scope.chain();
        let epochs: Vec<u64> = chain.iter().map(|&scope| begin.of(scope)).collect();
        chain
            .iter()
            .zip(&epochs)
            .all(|(&scope, &epoch)| current.of(scope) == epoch)
            .then_some(Self {
                slot: Slot { scope, lookup },
                epochs,
            })
    }
}
