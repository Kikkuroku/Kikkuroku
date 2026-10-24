use std::collections::{BTreeMap, BTreeSet};

use kc_model::{
    Client, ClientAuthentication, ClientId, ClientIdentifier, ClientScope, ClientScopeId, Group,
    GroupId, MapperContainer, MapperName, ProtocolMapper, ProtocolMappers, Role, RoleContainer,
    RoleId, ScopeContainer, ScopeName,
};

use super::{Contents, DanglingReference, Secrets, UserContents};
use crate::representation::{
    ClientAuthenticationRepresentation, ClientRepresentation, ClientScopeRepresentation,
    ProtocolMapperRepresentation,
};
use crate::transfer::document::{
    ClientAuthenticationDocument, ClientDocument, ClientScopeDocument, GroupDocument,
    HashedPassword, HashedSecret, MapperDocument, PasswordDocument, RoleDocument, RoleRef,
    RoleRefs, SecretDocument, UserDocument,
};
use crate::transfer::snapshot::{display_path, group_paths};
use crate::vocabulary::{document as member, separator};

/// The natural keys of a realm's entities by id, and the documents built with them.
pub(super) struct Keys {
    scopes: BTreeMap<ClientScopeId, ScopeName>,
    clients: BTreeMap<ClientId, ClientIdentifier>,
    roles: BTreeMap<RoleId, RoleRef>,
    groups: BTreeMap<GroupId, String>,
}

impl Keys {
    pub(super) fn of(contents: &Contents) -> Self {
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
        }
    }

    /// Roles by natural key; ids of roles that no longer exist are left out.
    fn role_refs(&self, roles: &BTreeSet<RoleId>) -> RoleRefs {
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

    fn mappers(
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

    pub(super) fn scope(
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

    pub(super) fn role(&self, role: &Role) -> RoleDocument {
        RoleDocument {
            name: role.name.clone(),
            description: role.description.clone(),
            attributes: role.attributes.clone(),
            composites: self.role_refs(&role.composites),
            supervises: self.role_refs(&role.supervises),
        }
    }

    pub(super) fn client(
        &self,
        client: &Client,
        roles: Vec<RoleDocument>,
        account: Option<&BTreeSet<RoleId>>,
        secrets: Secrets,
    ) -> Result<ClientDocument, DanglingReference> {
        let representation = ClientRepresentation::from(client);
        let at = [member::CLIENTS, client.client_id.as_str()].join(separator::PATH);
        let client_scopes = client
            .client_scopes
            .iter()
            .filter_map(|(id, binding)| Some((self.scopes.get(id)?.clone(), (*binding).into())))
            .collect();
        Ok(ClientDocument {
            client_id: representation.client_id,
            name: representation.name,
            description: representation.description,
            enabled: representation.enabled,
            authentication: authentication(client, representation.authentication, secrets),
            oidc: representation.oidc,
            root_url: representation.root_url,
            home_url: representation.home_url,
            consent_required: representation.consent_required,
            full_scope_allowed: representation.full_scope_allowed,
            client_scopes: Some(client_scopes),
            protocol_mappers: self.mappers(client.protocol_mappers(), &at)?,
            scope_mappings: self.role_refs(client.scope_mappings()),
            roles,
            service_account_roles: account
                .map(|roles| self.role_refs(roles))
                .unwrap_or_default(),
        })
    }

    /// The tree of the groups below `parent`, by name.
    pub(super) fn groups(&self, groups: &[Group], parent: Option<GroupId>) -> Vec<GroupDocument> {
        let children: BTreeMap<_, &Group> = groups
            .iter()
            .filter(|group| group.parent_id == parent)
            .map(|group| (group.name.clone(), group))
            .collect();
        children
            .into_values()
            .map(|group| GroupDocument {
                name: group.name.clone(),
                description: group.description.clone(),
                attributes: group.attributes.clone(),
                roles: self.role_refs(&group.role_mappings),
                sub_groups: self.groups(groups, Some(group.id)),
            })
            .collect()
    }

    pub(super) fn user(&self, contents: &UserContents) -> UserDocument {
        let UserContents {
            user,
            roles,
            groups,
            password,
        } = contents;
        UserDocument {
            username: user.username.clone(),
            email: user.email_address().map(ToString::to_string),
            email_verified: user.email.as_ref().is_some_and(|email| email.verified),
            first_name: user.first_name.clone(),
            last_name: user.last_name.clone(),
            enabled: user.enabled,
            attributes: user.attributes.clone(),
            required_actions: user.required_actions.clone(),
            password: password.clone().map(|hash| {
                PasswordDocument::Hashed(HashedPassword {
                    hash,
                    temporary: false,
                })
            }),
            roles: self.role_refs(roles),
            groups: groups
                .iter()
                .filter_map(|id| self.groups.get(id).cloned())
                .collect(),
        }
    }
}

fn authentication(
    client: &Client,
    representation: ClientAuthenticationRepresentation,
    secrets: Secrets,
) -> ClientAuthenticationDocument {
    match (representation, &client.authentication, secrets) {
        (ClientAuthenticationRepresentation::Public, ..) => ClientAuthenticationDocument::Public,
        (ClientAuthenticationRepresentation::PrivateKeyJwt { jwks_uri, jwks }, ..) => {
            ClientAuthenticationDocument::PrivateKeyJwt { jwks_uri, jwks }
        }
        (_, ClientAuthentication::ClientSecret(secret), Secrets::Hashed) => {
            ClientAuthenticationDocument::ClientSecret {
                secret: Some(SecretDocument::Hashed(HashedSecret {
                    hash: secret.current.hash.clone(),
                })),
            }
        }
        (ClientAuthenticationRepresentation::ClientSecret { .. }, ..) => {
            ClientAuthenticationDocument::ClientSecret { secret: None }
        }
    }
}

/// `/a/b` of every group whose ancestors are all among `groups`.
fn paths(groups: &[Group]) -> BTreeMap<GroupId, String> {
    group_paths(groups.to_vec())
        .into_iter()
        .map(|(path, group)| (group.id, display_path(&path)))
        .collect()
}
