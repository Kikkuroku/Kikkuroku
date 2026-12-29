mod memberships;
mod roles;

use std::collections::{BTreeMap, BTreeSet};

use kc_model::{
    Audience, Client, ClientId, ClientIdentifier, Mapping, Organization, ProtocolMapper,
    RealmContext, RoleId, User, UserSession,
};
use kc_storage::{StorageResult, TenantTransaction};

use super::mapper::RoleGrant;
use crate::organization::OrganizationSelection;

pub(crate) use self::memberships::organizations;
use self::memberships::{Memberships, group_paths, with_memberships};
use self::roles::{client_identifiers, granted_roles};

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

/// What a token subject holds only when a mapper reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubjectData {
    /// [`TokenSubject::groups`].
    Groups,
    /// [`TokenSubject::organizations`].
    Organizations,
    /// [`SubjectOrganization::groups`]; needs [`SubjectData::Organizations`].
    OrganizationGroups,
    /// [`SubjectOrganization::roles`]; needs [`SubjectData::Organizations`].
    OrganizationRoles,
}

/// What [`TokenSubject::load`] starts from.
#[derive(Debug, Clone, Copy)]
pub struct SubjectRequest<'a> {
    pub user: &'a User,
    pub session: Option<&'a UserSession>,
    pub client: &'a Client,
    pub acr: Option<&'a str>,
    pub grant: &'a RoleGrant,
    /// The mappers that will run; the audiences they name are loaded.
    pub mappers: &'a [&'a ProtocolMapper],
    /// What the mappers read of the subject; the rest stays empty.
    pub needs: &'a BTreeSet<SubjectData>,
    /// The organizations the login chose for the token.
    pub organizations: &'a OrganizationSelection,
}

impl TokenSubject {
    pub async fn load(
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        request: SubjectRequest<'_>,
    ) -> StorageResult<Self> {
        let needs = |data: SubjectData| request.needs.contains(&data);
        let roles = granted_roles(tx, realm, request.grant).await?;
        let groups = if needs(SubjectData::Groups) {
            group_paths(tx, realm, request.user).await?
        } else {
            Vec::new()
        };
        let organizations = if needs(SubjectData::Organizations) {
            let organizations =
                organizations(tx, realm, request.user, request.organizations).await?;
            let memberships = Memberships {
                user: request.user,
                granted: &roles,
                needs: request.needs,
            };
            with_memberships(tx, realm, organizations, memberships).await?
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
