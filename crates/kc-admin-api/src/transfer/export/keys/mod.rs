mod clients;
mod organizations;
mod policies;
mod providers;
mod users;

use std::collections::{BTreeMap, BTreeSet};

use kc_model::authz::Targets;
use kc_model::{
    Alias, AuthenticationFlowId, ClientId, ClientIdentifier, ClientScope, ClientScopeId, GroupId,
    IdentityProviderId, MapperContainer, MapperName, OrganizationId, PolicyId, PolicyName,
    ProtocolMapper, ProtocolMappers, Role, RoleContainer, RoleId, ScopeContainer, ScopeName,
    UserId, Username,
};

use super::{Contents, DanglingReference};
use crate::representation::{ClientScopeRepresentation, ProtocolMapperRepresentation};
use crate::transfer::document::{
    ClientScopeDocument, MapperDocument, RoleDocument, RoleRef, RoleRefs,
};
use crate::vocabulary::{document as member, separator};

use self::organizations::{groups_of, paths};

/// The natural keys of a realm's entities by id, and the documents built with them.
#[derive(Debug)]
pub(in crate::transfer::export) struct Keys {
    scopes: BTreeMap<ClientScopeId, ScopeName>,
    clients: BTreeMap<ClientId, ClientIdentifier>,
    roles: BTreeMap<RoleId, RoleRef>,
    groups: BTreeMap<GroupId, String>,
    users: BTreeMap<UserId, Username>,
    organizations: BTreeMap<OrganizationId, Alias>,
    /// Organizations' groups with their organization and path within it.
    organization_groups: BTreeMap<GroupId, (OrganizationId, String)>,
    policies: BTreeMap<PolicyId, PolicyName>,
    flows: BTreeMap<AuthenticationFlowId, Alias>,
    identity_providers: BTreeMap<IdentityProviderId, Alias>,
}

/// The keys `names` holds for `ids`; ids of entities deleted since are left out.
pub(in crate::transfer::export) fn keyed<I: Ord, K: Ord + Clone>(
    names: &BTreeMap<I, K>,
    ids: &BTreeSet<I>,
) -> BTreeSet<K> {
    ids.iter().filter_map(|id| names.get(id).cloned()).collect()
}

pub(super) fn keyed_targets<I: Ord, K: Ord + Clone>(
    names: &BTreeMap<I, K>,
    targets: &Targets<I>,
) -> Targets<K> {
    match targets {
        Targets::All => Targets::All,
        Targets::Only(ids) => Targets::Only(keyed(names, ids)),
    }
}

impl Keys {
    pub(in crate::transfer::export) fn of(contents: &Contents) -> Self {
        let clients: BTreeMap<ClientId, ClientIdentifier> = contents
            .clients
            .iter()
            .map(|client| (client.id, client.client_id.clone()))
            .collect();
        let roles = contents
            .roles
            .iter()
            .filter_map(|role| {
                let client = match role.container {
                    RoleContainer::Realm => None,
                    RoleContainer::Client(id) => Some(clients.get(&id)?.clone()),
                };
                let name = role.name.clone();
                Some((role.id, RoleRef { client, name }))
            })
            .collect();
        Self {
            scopes: contents
                .scopes
                .iter()
                .map(|scope| (scope.id, scope.name.clone()))
                .collect(),
            roles,
            groups: paths(&contents.groups),
            clients,
            users: contents.usernames.clone(),
            organizations: contents
                .organizations
                .iter()
                .map(|organization| (organization.id, organization.alias.clone()))
                .collect(),
            organization_groups: contents
                .organizations
                .iter()
                .flat_map(|organization| {
                    let groups = groups_of(&contents.organization_groups, organization);
                    paths(&groups)
                        .into_iter()
                        .map(|(group, path)| (group, (organization.id, path)))
                })
                .collect(),
            policies: contents
                .policies
                .iter()
                .map(|policy| (policy.id, policy.name.clone()))
                .collect(),
            flows: contents.flows.clone(),
            identity_providers: contents
                .identity_providers
                .iter()
                .map(|provider| (provider.id, provider.alias.clone()))
                .collect(),
        }
    }

    /// Roles by natural key; ids of roles that no longer exist are left out.
    pub(super) fn role_refs(&self, roles: &BTreeSet<RoleId>) -> RoleRefs {
        roles
            .iter()
            .filter_map(|id| self.roles.get(id))
            .fold(RoleRefs::default(), |refs, role| match &role.client {
                None => RoleRefs {
                    realm: refs.realm.into_iter().chain([role.name.clone()]).collect(),
                    ..refs
                },
                Some(client) => {
                    let mut clients = refs.clients;
                    clients
                        .entry(client.clone())
                        .or_default()
                        .insert(role.name.clone());
                    RoleRefs { clients, ..refs }
                }
            })
    }

    pub(super) fn mappers(
        &self,
        mappers: &ProtocolMappers,
        at: &str,
    ) -> Result<BTreeMap<MapperName, MapperDocument>, DanglingReference> {
        mappers
            .iter()
            .map(|(name, mapper)| self.mapper(name, mapper, at).map(|doc| (name.clone(), doc)))
            .collect()
    }

    fn mapper(
        &self,
        name: &MapperName,
        mapper: &ProtocolMapper,
        at: &str,
    ) -> Result<MapperDocument, DanglingReference> {
        let dangling = || DanglingReference {
            at: [at, member::PROTOCOL_MAPPERS, name.as_str()].join(separator::PATH),
        };
        ProtocolMapperRepresentation::of(name, mapper).resolve(
            |role| self.roles.get(&role).cloned().ok_or_else(dangling),
            |client| self.clients.get(&client).cloned().ok_or_else(dangling),
        )
    }

    pub(in crate::transfer::export) fn scope(
        &self,
        scope: &ClientScope,
    ) -> Result<ClientScopeDocument, DanglingReference> {
        let representation = ClientScopeRepresentation::from(scope);
        let at = [member::CLIENT_SCOPES, scope.name.as_str()].join(separator::PATH);
        Ok(ClientScopeDocument {
            name: representation.name,
            description: representation.description,
            consent: representation.consent,
            include_in_token_scope: representation.include_in_token_scope,
            parameter: representation.parameter,
            protocol_mappers: self.mappers(scope.protocol_mappers(), &at)?,
            scope_mappings: self.role_refs(scope.scope_mappings()),
        })
    }

    pub(in crate::transfer::export) fn role(&self, role: &Role) -> RoleDocument {
        RoleDocument {
            name: role.name.clone(),
            description: role.description.clone(),
            attributes: role.attributes.clone(),
            composites: self.role_refs(&role.composites),
            supervises: self.role_refs(&role.supervises),
        }
    }
}
