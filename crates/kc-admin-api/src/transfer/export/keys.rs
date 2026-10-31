use std::collections::{BTreeMap, BTreeSet};

use kc_model::authz::{
    AdminPermission, Grant, GroupTargets, Policy, PolicyRule, RoleRequirement, ScopeRequirement,
    Targets,
};
use kc_model::{
    Alias, AuthenticationFlowId, Client, ClientAuthentication, ClientId, ClientIdentifier,
    ClientScope, ClientScopeId, Group, GroupId, IdentityProvider, IdentityProviderId,
    IdentityProviderMapper, MapperContainer, MapperName, Organization, OrganizationId, PolicyId,
    PolicyName, ProtocolMapper, ProtocolMappers, ProviderClientAuthentication, Role, RoleContainer,
    RoleId, ScopeContainer, ScopeName, Secret, UserId, Username,
};

use super::{Contents, DanglingReference, Secrets, UserContents};
use crate::representation::{
    ClientAuthenticationRepresentation, ClientRepresentation, ClientScopeRepresentation,
    IdpMappingRepresentation, ProtocolMapperRepresentation, ProviderConfigRepresentation,
};
use crate::transfer::document::{
    AuthorizationDocument, ClientAuthenticationDocument, ClientDocument, ClientScopeDocument,
    FederatedIdentityDocument, GrantDocument, GroupDocument, GroupTargetsDocument, HashedPassword,
    HashedSecret, IdentityProviderDocument, IdpMapperDocument, MapperDocument, MembershipDocument,
    OrganizationDocument, OrganizationDomainDocument, PasswordDocument, PermissionDocument,
    PolicyDocument, ProviderAuthenticationDocument, RoleDocument, RoleRef, RoleRefs, RuleDocument,
    SecretDocument, UserDocument,
};
use crate::transfer::snapshot::{display_path, group_paths};
use crate::vocabulary::{document as member, separator};

/// The natural keys of a realm's entities by id, and the documents built with them.
#[derive(Debug)]
pub(super) struct Keys {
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
pub(super) fn keyed<I: Ord, K: Ord + Clone>(
    names: &BTreeMap<I, K>,
    ids: &BTreeSet<I>,
) -> BTreeSet<K> {
    ids.iter().filter_map(|id| names.get(id).cloned()).collect()
}

fn keyed_targets<I: Ord, K: Ord + Clone>(
    names: &BTreeMap<I, K>,
    targets: &Targets<I>,
) -> Targets<K> {
    match targets {
        Targets::All => Targets::All,
        Targets::Only(ids) => Targets::Only(keyed(names, ids)),
    }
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

    /// `organization` with `groups`, the realm's organization groups; identity providers by
    /// alias.
    pub(super) fn organization(
        &self,
        organization: &Organization,
        groups: &[Group],
    ) -> Result<OrganizationDocument, DanglingReference> {
        let at = [member::ORGANIZATIONS, organization.alias.as_str()].join(separator::PATH);
        let provider = |id: &IdentityProviderId, path: &[&str]| {
            self.identity_providers
                .get(id)
                .cloned()
                .ok_or_else(|| DanglingReference {
                    at: [at.as_str()]
                        .into_iter()
                        .chain(path.iter().copied())
                        .collect::<Vec<_>>()
                        .join(separator::PATH),
                })
        };
        let identity_providers = organization
            .identity_providers
            .iter()
            .map(|(id, link)| {
                provider(id, &[member::IDENTITY_PROVIDERS]).map(|alias| (alias, link.into()))
            })
            .collect::<Result<_, _>>()?;
        let domains = organization
            .domains
            .iter()
            .map(|(name, domain)| {
                domain
                    .identity_provider
                    .map(|id| provider(&id, &[member::DOMAINS, name.as_str()]))
                    .transpose()
                    .map(|identity_provider| {
                        let document = OrganizationDomainDocument {
                            verified: domain.verified,
                            identity_provider,
                            auto_redirect: domain.auto_redirect,
                        };
                        (name.clone(), document)
                    })
            })
            .collect::<Result<_, _>>()?;
        Ok(OrganizationDocument {
            alias: organization.alias.clone(),
            name: organization.name.clone(),
            enabled: organization.enabled,
            description: organization.description.clone(),
            redirect_url: organization.redirect_url.clone(),
            attributes: organization.attributes.clone(),
            domains,
            identity_providers,
            groups: self.groups(&groups_of(groups, organization), None),
        })
    }

    pub(super) fn identity_provider<'m>(
        &self,
        provider: &IdentityProvider,
        mappers: impl Iterator<Item = &'m IdentityProviderMapper>,
        secrets: Secrets,
    ) -> Result<IdentityProviderDocument, DanglingReference> {
        let at = [member::IDENTITY_PROVIDERS, provider.alias.as_str()].join(separator::PATH);
        let flow = |flow: Option<AuthenticationFlowId>, name: &str| {
            flow.map(|id| {
                self.flows
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| DanglingReference {
                        at: [at.as_str(), name].join(separator::PATH),
                    })
            })
            .transpose()
        };
        let mappers = mappers
            .map(|mapper| {
                let dangling = || DanglingReference {
                    at: [at.as_str(), member::MAPPERS, mapper.name.as_str()].join(separator::PATH),
                };
                IdpMappingRepresentation::from(&mapper.mapping)
                    .resolve(
                        |role| self.roles.get(&role).cloned().ok_or_else(dangling),
                        |group| self.groups.get(&group).cloned().ok_or_else(dangling),
                    )
                    .map(|mapping| {
                        let document = IdpMapperDocument {
                            mapping,
                            sync_mode: mapper.sync_mode,
                        };
                        (mapper.name.clone(), document)
                    })
            })
            .collect::<Result<_, _>>()?;
        Ok(IdentityProviderDocument {
            alias: provider.alias.clone(),
            display_name: provider.display_name.clone(),
            enabled: provider.enabled,
            trust_email: provider.trust_email,
            store_token: provider.store_token,
            visibility: provider.visibility,
            sync_mode: provider.sync_mode,
            admin_roles: provider.admin_roles,
            first_broker_login_flow: flow(
                provider.first_broker_login_flow,
                member::FIRST_BROKER_LOGIN_FLOW,
            )?,
            post_broker_login_flow: flow(
                provider.post_broker_login_flow,
                member::POST_BROKER_LOGIN_FLOW,
            )?,
            config: ProviderConfigRepresentation::of(&provider.config, |authentication| {
                provider_authentication(authentication, secrets)
            }),
            mappers,
        })
    }

    pub(super) fn policy(&self, policy: &Policy) -> PolicyDocument {
        let rule = match &policy.rule {
            PolicyRule::Users(users) => RuleDocument::Users(keyed(&self.users, users)),
            PolicyRule::Clients(clients) => RuleDocument::Clients(keyed(&self.clients, clients)),
            PolicyRule::Roles(roles) => {
                let of = |wanted: RoleRequirement| {
                    let ids = roles
                        .iter()
                        .filter(|(_, requirement)| **requirement == wanted)
                        .map(|(id, _)| *id)
                        .collect();
                    self.role_refs(&ids)
                };
                RuleDocument::Roles {
                    required: of(RoleRequirement::Required),
                    optional: of(RoleRequirement::Optional),
                }
            }
            PolicyRule::Groups(groups) => RuleDocument::Groups(
                groups
                    .iter()
                    .filter_map(|(id, reach)| Some((self.groups.get(id)?.clone(), *reach)))
                    .collect(),
            ),
            PolicyRule::ClientScopes(scopes) => {
                let of = |wanted: ScopeRequirement| {
                    let ids = scopes
                        .iter()
                        .filter(|(_, requirement)| **requirement == wanted)
                        .map(|(id, _)| *id)
                        .collect();
                    keyed(&self.scopes, &ids)
                };
                RuleDocument::ClientScopes {
                    required: of(ScopeRequirement::Required),
                    optional: of(ScopeRequirement::Optional),
                }
            }
            PolicyRule::Organizations(organizations) => {
                RuleDocument::Organizations(keyed(&self.organizations, organizations))
            }
            PolicyRule::Claim(claim) => RuleDocument::Claim(claim.clone()),
            PolicyRule::Time(window) => RuleDocument::Time(*window),
            PolicyRule::Aggregate { policies, strategy } => RuleDocument::Aggregate {
                policies: keyed(&self.policies, policies),
                strategy: *strategy,
            },
        };
        PolicyDocument {
            name: policy.name.clone(),
            description: policy.description.clone(),
            logic: policy.logic,
            rule,
        }
    }

    pub(super) fn permission(&self, permission: &AdminPermission) -> PermissionDocument {
        let grant = match &permission.grant {
            Grant::Users { targets, access } => GrantDocument::Users {
                targets: keyed_targets(&self.users, targets),
                access: access.clone(),
            },
            Grant::Groups { targets, access } => GrantDocument::Groups {
                targets: match targets {
                    GroupTargets::All => GroupTargetsDocument::All,
                    GroupTargets::Only(ids) => GroupTargetsDocument::Only(keyed(&self.groups, ids)),
                    GroupTargets::Subtrees(ids) => {
                        GroupTargetsDocument::Subtrees(keyed(&self.groups, ids))
                    }
                },
                access: access.clone(),
            },
            Grant::Clients { targets, access } => GrantDocument::Clients {
                targets: keyed_targets(&self.clients, targets),
                access: access.clone(),
            },
            Grant::Roles { targets, access } => GrantDocument::Roles {
                targets: keyed_targets(&self.roles, targets),
                access: access.clone(),
            },
            Grant::Organizations { targets, access } => GrantDocument::Organizations {
                targets: keyed_targets(&self.organizations, targets),
                access: access.clone(),
            },
        };
        PermissionDocument {
            name: permission.name.clone(),
            description: permission.description.clone(),
            grant,
            effect: permission.effect,
            policies: keyed(&self.policies, &permission.policies),
            strategy: permission.strategy,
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
        authorization: Option<AuthorizationDocument>,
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
            saml: representation.saml,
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
            authorization,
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
            links,
            consents,
            memberships,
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
            federated_identities: links
                .iter()
                .map(|link| {
                    let document = FederatedIdentityDocument {
                        user_id: link.subject.clone(),
                        user_name: link.username.clone(),
                    };
                    (link.identity_provider.clone(), document)
                })
                .collect(),
            consents: consents
                .iter()
                .filter_map(|consent| {
                    let client = self.clients.get(&consent.client_id)?.clone();
                    Some((client, keyed(&self.scopes, &consent.scopes)))
                })
                .collect(),
            organizations: memberships
                .iter()
                .filter_map(|membership| {
                    let organization = membership.organization_id;
                    let alias = self.organizations.get(&organization)?.clone();
                    let groups = groups
                        .iter()
                        .filter_map(|id| self.organization_groups.get(id))
                        .filter(|(owner, _)| *owner == organization)
                        .map(|(_, path)| path.clone())
                        .collect();
                    let document = MembershipDocument {
                        membership_type: membership.membership_type.into(),
                        admin: membership.admin.map(Into::into),
                        groups,
                    };
                    Some((alias, document))
                })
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
        (ClientAuthenticationRepresentation::TlsClientAuth { identity }, ..) => {
            ClientAuthenticationDocument::TlsClientAuth { identity }
        }
        (ClientAuthenticationRepresentation::SelfSignedTlsClientAuth { jwks_uri, jwks }, ..) => {
            ClientAuthenticationDocument::SelfSignedTlsClientAuth { jwks_uri, jwks }
        }
        (_, ClientAuthentication::ClientSecret(secret), Secrets::Included) => {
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

/// How the realm authenticates to an identity provider, with the secret when `secrets` says so.
fn provider_authentication(
    authentication: &ProviderClientAuthentication,
    secrets: Secrets,
) -> ProviderAuthenticationDocument {
    let shown = |secret: &Secret| (secrets == Secrets::Included).then(|| secret.clone());
    match authentication {
        ProviderClientAuthentication::ClientSecretBasic { secret } => {
            ProviderAuthenticationDocument::ClientSecretBasic {
                secret: shown(secret),
            }
        }
        ProviderClientAuthentication::ClientSecretPost { secret } => {
            ProviderAuthenticationDocument::ClientSecretPost {
                secret: shown(secret),
            }
        }
        ProviderClientAuthentication::PrivateKeyJwt { algorithm } => {
            ProviderAuthenticationDocument::PrivateKeyJwt {
                algorithm: *algorithm,
            }
        }
        ProviderClientAuthentication::SignedClientSecret {
            issuer,
            key_id,
            private_key,
        } => ProviderAuthenticationDocument::SignedClientSecret {
            issuer: issuer.clone(),
            key_id: key_id.clone(),
            private_key: shown(private_key),
        },
    }
}

/// The groups of `organization` among `groups`.
fn groups_of(groups: &[Group], organization: &Organization) -> Vec<Group> {
    groups
        .iter()
        .filter(|group| group.organization_id == Some(organization.id))
        .cloned()
        .collect()
}

/// `/a/b` of every group whose ancestors are all among `groups`.
fn paths(groups: &[Group]) -> BTreeMap<GroupId, String> {
    group_paths(groups.to_vec())
        .into_iter()
        .map(|(path, group)| (group.id, display_path(&path)))
        .collect()
}
