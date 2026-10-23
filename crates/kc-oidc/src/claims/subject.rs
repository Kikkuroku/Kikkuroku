use std::collections::{BTreeMap, BTreeSet};

use futures::{StreamExt, TryStreamExt, stream};
use kc_core::group_roles;
use kc_model::{
    Audience, Client, ClientId, ClientIdentifier, GroupId, Mapping, Organization,
    OrganizationDetail, ProtocolMapper, RealmContext, RoleContainer, RoleId, User, UserSession,
};
use kc_storage::{StorageResult, TenantTransaction};

use super::mapper::RoleGrant;
use crate::organization::OrganizationSelection;

/// Everything mappers read: who a token is about, for which client, with which roles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenSubject {
    pub user: User,
    /// `None` for tokens without a user session (client credentials).
    pub session: Option<UserSession>,
    pub client: Client,
    pub roles: Vec<GrantedRole>,
    /// Paths of the realm groups the user is a direct member of.
    pub groups: Vec<String>,
    /// The enabled organizations of the user the token is about.
    pub organizations: Vec<SubjectOrganization>,
    /// Identifiers of the clients that audience mappers name.
    pub audiences: BTreeMap<ClientId, ClientIdentifier>,
    pub acr: Option<String>,
}

/// An organization a token is about, with what the user has in it. Groups and roles are
/// loaded only when a mapper shows them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectOrganization {
    pub organization: Organization,
    /// Paths of the organization's groups the user is a direct member of.
    pub groups: Vec<String>,
    /// The token's roles that the organization's groups grant.
    pub roles: Vec<GrantedRole>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantedRole {
    pub id: RoleId,
    /// The role name, or the name a [`RoleRename`](kc_model::RoleRename) gives it.
    pub name: String,
    pub owner: RoleOwner,
}

impl GrantedRole {
    /// The owning client, for client roles.
    pub fn client(&self) -> Option<(&ClientIdentifier, ClientId)> {
        match &self.owner {
            RoleOwner::Client { id, client_id } => Some((client_id, *id)),
            RoleOwner::Realm => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleOwner {
    Realm,
    Client {
        id: ClientId,
        client_id: ClientIdentifier,
    },
}

/// What [`TokenSubject::load`] starts from.
#[derive(Debug, Clone, Copy)]
pub struct SubjectRequest<'a> {
    pub user: &'a User,
    pub session: Option<&'a UserSession>,
    pub client: &'a Client,
    pub acr: Option<&'a str>,
    pub grant: &'a RoleGrant,
    /// The mappers that will run; data no mapper reads is not loaded.
    pub mappers: &'a [&'a ProtocolMapper],
    /// The organizations the login chose for the token.
    pub organizations: &'a OrganizationSelection,
}

impl TokenSubject {
    pub async fn load(
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        request: SubjectRequest<'_>,
    ) -> StorageResult<Self> {
        let needs = |wanted: fn(&Mapping) -> bool| {
            request.mappers.iter().any(|mapper| wanted(&mapper.mapping))
        };
        let roles = granted_roles(tx, realm, request.grant).await?;
        let groups = if needs(|m| matches!(m, Mapping::Groups(_))) {
            group_paths(tx, realm, request.user).await?
        } else {
            Vec::new()
        };
        let organizations = if needs(|m| matches!(m, Mapping::Organizations(_))) {
            let shown = shown_details(request.mappers);
            let organizations =
                organizations(tx, realm, request.user, request.organizations).await?;
            with_memberships(tx, realm, request.user, organizations, &roles, &shown).await?
        } else {
            Vec::new()
        };
        let audience_clients: BTreeSet<ClientId> = request
            .mappers
            .iter()
            .filter_map(|mapper| match &mapper.mapping {
                Mapping::Audience(claim) => match claim.audience {
                    Audience::Client(id) => Some(id),
                    Audience::Custom(_) => None,
                },
                _ => None,
            })
            .collect();
        Ok(Self {
            user: request.user.clone(),
            session: request.session.cloned(),
            client: request.client.clone(),
            roles,
            groups,
            organizations,
            audiences: client_identifiers(tx, realm, audience_clients).await?,
            acr: request.acr.map(str::to_owned),
        })
    }

    pub fn realm_roles(&self) -> impl Iterator<Item = &GrantedRole> {
        self.roles
            .iter()
            .filter(|role| role.owner == RoleOwner::Realm)
    }

    /// Granted client roles, grouped by client.
    pub fn client_roles(&self) -> BTreeMap<(&ClientIdentifier, ClientId), Vec<&GrantedRole>> {
        let clients: BTreeSet<(&ClientIdentifier, ClientId)> =
            self.roles.iter().filter_map(GrantedRole::client).collect();
        clients
            .into_iter()
            .map(|client| {
                let roles = self
                    .roles
                    .iter()
                    .filter(|role| role.client() == Some(client))
                    .collect();
                (client, roles)
            })
            .collect()
    }
}

async fn granted_roles(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    grant: &RoleGrant,
) -> StorageResult<Vec<GrantedRole>> {
    let roles = tx.roles().get_many(realm, &grant.roles).await?;
    let owners: BTreeSet<ClientId> = roles
        .iter()
        .filter_map(|role| match role.container {
            RoleContainer::Client(client) => Some(client),
            RoleContainer::Realm => None,
        })
        .collect();
    let identifiers = client_identifiers(tx, realm, owners).await?;
    Ok(roles
        .into_iter()
        .filter_map(|role| {
            let owner = match role.container {
                RoleContainer::Realm => Some(RoleOwner::Realm),
                RoleContainer::Client(id) => {
                    identifiers.get(&id).map(|client_id| RoleOwner::Client {
                        id,
                        client_id: client_id.clone(),
                    })
                }
            }?;
            let name = grant
                .renamed
                .get(&role.id)
                .map_or_else(|| role.name.to_string(), ToString::to_string);
            Some(GrantedRole {
                id: role.id,
                name,
                owner,
            })
        })
        .collect())
}

async fn client_identifiers(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    clients: BTreeSet<ClientId>,
) -> StorageResult<BTreeMap<ClientId, ClientIdentifier>> {
    stream::iter(clients)
        .then(|id| async move { tx.clients().get(realm, id).await })
        .try_filter_map(
            |client| async move { Ok(client.map(|client| (client.id, client.client_id))) },
        )
        .try_collect()
        .await
}

async fn group_paths(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    user: &User,
) -> StorageResult<Vec<String>> {
    let memberships = tx.users().group_memberships(realm, user.id).await?;
    let realm_groups = tx
        .groups()
        .get_many(realm, &memberships)
        .await?
        .into_iter()
        .filter(|group| group.organization_id.is_none());
    stream::iter(realm_groups)
        .then(|group| async move { tx.groups().path(realm, group.id).await })
        .try_filter_map(|path| async move { Ok(path) })
        .try_collect()
        .await
}

async fn organizations(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    user: &User,
    selection: &OrganizationSelection,
) -> StorageResult<Vec<Organization>> {
    let memberships = tx.organizations().memberships_of(realm, user.id).await?;
    stream::iter(memberships)
        .then(|member| async move { tx.organizations().get(realm, member.organization_id).await })
        .try_filter_map(|organization| async move {
            Ok(organization
                .filter(|organization| organization.enabled && selection.keeps(organization)))
        })
        .try_collect()
        .await
}

/// The details of organizations the mappers show.
fn shown_details(mappers: &[&ProtocolMapper]) -> BTreeSet<OrganizationDetail> {
    mappers
        .iter()
        .filter_map(|mapper| match &mapper.mapping {
            Mapping::Organizations(claim) => Some(&claim.format),
            _ => None,
        })
        .flat_map(|format| {
            [OrganizationDetail::Groups, OrganizationDetail::Roles]
                .into_iter()
                .filter(|detail| format.includes(*detail))
        })
        .collect()
}

/// `organizations` with the user's groups in them and the roles of `granted` those groups
/// grant, as far as `shown` asks for them.
async fn with_memberships(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    user: &User,
    organizations: Vec<Organization>,
    granted: &[GrantedRole],
    shown: &BTreeSet<OrganizationDetail>,
) -> StorageResult<Vec<SubjectOrganization>> {
    let groups = if shown.is_empty() {
        Vec::new()
    } else {
        let memberships = tx.users().group_memberships(realm, user.id).await?;
        tx.groups().get_many(realm, &memberships).await?
    };
    stream::iter(organizations)
        .then(|organization| {
            let own: BTreeSet<GroupId> = groups
                .iter()
                .filter(|group| group.organization_id == Some(organization.id))
                .map(|group| group.id)
                .collect();
            membership(tx, realm, organization, own, granted, shown)
        })
        .try_collect()
        .await
}

async fn membership(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    organization: Organization,
    groups: BTreeSet<GroupId>,
    granted: &[GrantedRole],
    shown: &BTreeSet<OrganizationDetail>,
) -> StorageResult<SubjectOrganization> {
    let paths = if shown.contains(&OrganizationDetail::Groups) {
        stream::iter(groups.iter().copied())
            .then(|group| async move { tx.groups().path(realm, group).await })
            .try_filter_map(|path| async move { Ok(path) })
            .try_collect()
            .await?
    } else {
        Vec::new()
    };
    let roles = if shown.contains(&OrganizationDetail::Roles) {
        let ids = group_roles(tx, realm, groups).await?;
        granted
            .iter()
            .filter(|role| ids.contains(&role.id))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    Ok(SubjectOrganization {
        organization,
        groups: paths,
        roles,
    })
}
