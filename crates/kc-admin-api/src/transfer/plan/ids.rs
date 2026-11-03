//! Ids of imported entities, derived from their realm (or owner) and natural key: the same
//! document imported twice yields the same ids, and an entity whose id is its derived one is
//! known to come from an import.

use kc_model::{
    AdminPermissionId, Alias, ClientId, ClientIdentifier, ClientScopeId, CredentialId, GroupId,
    GroupName, IdentityProviderId, IdentityProviderMapperId, MapperName, OrganizationId,
    PermissionName, PolicyId, PolicyName, ProviderId, RealmExtensionId, RealmId, ResourceId,
    ResourceName, ResourcePermissionId, ResourceScopeId, ResourceScopeName, RoleContainer, RoleId,
    RoleName, ScopeName, UserId, Username,
};

use crate::vocabulary::derivation;

pub(super) fn scope(realm: RealmId, name: &ScopeName) -> ClientScopeId {
    ClientScopeId::derived(realm, &named(derivation::CLIENT_SCOPE, name.as_str()))
}

/// A realm role, or a role of the client `container` names.
pub(super) fn role(realm: RealmId, container: RoleContainer, name: &RoleName) -> RoleId {
    match container {
        RoleContainer::Realm => {
            RoleId::derived(realm, &named(derivation::REALM_ROLE, name.as_str()))
        }
        RoleContainer::Client(client) => {
            RoleId::derived(client, &named(derivation::CLIENT_ROLE, name.as_str()))
        }
    }
}

pub(super) fn client(realm: RealmId, client_id: &ClientIdentifier) -> ClientId {
    ClientId::derived(realm, &named(derivation::CLIENT, client_id.as_str()))
}

/// A group below `parent`, or a top-level group of the realm or of `organization`.
pub(super) fn group(
    realm: RealmId,
    organization: Option<OrganizationId>,
    parent: Option<GroupId>,
    name: &GroupName,
) -> GroupId {
    let owner = parent
        .map(|parent| *parent.as_uuid())
        .or_else(|| organization.map(|organization| *organization.as_uuid()))
        .unwrap_or(*realm.as_uuid());
    GroupId::derived(owner, &named(derivation::GROUP, name.as_str()))
}

pub(super) fn user(realm: RealmId, username: &Username) -> UserId {
    UserId::derived(realm, &named(derivation::USER, username.as_str()))
}

pub(super) fn service_account(client: ClientId) -> UserId {
    UserId::derived(client, derivation::SERVICE_ACCOUNT)
}

pub(super) fn password(user: UserId) -> CredentialId {
    CredentialId::derived(user, derivation::PASSWORD)
}

pub(super) fn policy(realm: RealmId, name: &PolicyName) -> PolicyId {
    PolicyId::derived(realm, &named(derivation::POLICY, name.as_str()))
}

pub(super) fn permission(realm: RealmId, name: &PermissionName) -> AdminPermissionId {
    AdminPermissionId::derived(realm, &named(derivation::PERMISSION, name.as_str()))
}

/// A scope of the resource server `server`.
pub(super) fn resource_scope(server: ClientId, name: &ResourceScopeName) -> ResourceScopeId {
    ResourceScopeId::derived(server, &named(derivation::RESOURCE_SCOPE, name.as_str()))
}

pub(super) fn resource(server: ClientId, name: &ResourceName) -> ResourceId {
    ResourceId::derived(server, &named(derivation::RESOURCE, name.as_str()))
}

/// A policy of the resource server `server`.
pub(super) fn server_policy(server: ClientId, name: &PolicyName) -> PolicyId {
    PolicyId::derived(server, &named(derivation::SERVER_POLICY, name.as_str()))
}

pub(super) fn resource_permission(server: ClientId, name: &PermissionName) -> ResourcePermissionId {
    ResourcePermissionId::derived(
        server,
        &named(derivation::RESOURCE_PERMISSION, name.as_str()),
    )
}

pub(super) fn identity_provider(realm: RealmId, alias: &Alias) -> IdentityProviderId {
    IdentityProviderId::derived(realm, &named(derivation::IDENTITY_PROVIDER, alias.as_str()))
}

pub(super) fn identity_provider_mapper(
    provider: IdentityProviderId,
    name: &MapperName,
) -> IdentityProviderMapperId {
    IdentityProviderMapperId::derived(
        provider,
        &named(derivation::IDENTITY_PROVIDER_MAPPER, name.as_str()),
    )
}

pub(super) fn organization(realm: RealmId, alias: &Alias) -> OrganizationId {
    OrganizationId::derived(realm, &named(derivation::ORGANIZATION, alias.as_str()))
}

pub(super) fn extension(realm: RealmId, name: &ProviderId) -> RealmExtensionId {
    RealmExtensionId::derived(realm, &named(derivation::EXTENSION, name.as_str()))
}

fn named(namespace: &str, key: &str) -> String {
    [namespace, derivation::SEPARATOR, key].concat()
}
