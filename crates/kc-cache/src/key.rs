use kc_model::{
    Alias, AuthenticationFlowId, ClientId, ClientIdentifier, ClientScopeId, ComponentId,
    DomainName, GroupId, IdentityProviderId, IdentityProviderMapperId, Locale, OrganizationId,
    RealmId, RealmKeyId, RealmName, RequiredActionId, RoleContainer, RoleId, RoleName, ScopeName,
    TenantId, TenantName,
};
use kc_storage::ComponentQuery;

use crate::epochs::EpochScope;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Lookup {
    Tenant(TenantId),
    TenantByName(TenantName),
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
    Texts(Locale),
    Locales,
    Key(RealmKeyId),
    KeyByKid(String),
    Keys,
}

/// A lookup within a scope at fixed epochs; the value type is determined by `lookup`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    pub(crate) scope: EpochScope,
    pub(crate) epochs: Vec<u64>,
    pub(crate) lookup: Lookup,
}
