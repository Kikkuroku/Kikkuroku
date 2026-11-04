use kc_core::user_profile::ValidatorRegistry;
use std::collections::BTreeSet;

use kc_broker::Presets;
use kc_core::user_profile::{NewUser, ProfileTarget};
use kc_core::{password_violations, service_account};
use kc_crypto::{HashVerifiers, verifiable_secret_hash};
use kc_model::resource_server::ServerContext;
use kc_model::validation::{FieldPath, Refusals, Refused, Validated, all, both, validated, within};
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{
    Alias, Client, ClientAuthentication, ClientId, ClientScope, ClientScopeId, ClientSecret,
    Credential, CredentialData, FederatedIdentity, GrantType, Group, GroupId, Invalid,
    MapperContainer, OrganizationMember, Realm, RealmContext, Role, RoleContainer, RoleId,
    ScopeContainer, Secret, SecretHash, StoredSecret, Timestamp, User, UserConsent, UserId,
};

use super::authorization::PlannedAuthorization;
use super::ids;
use super::names::Names;
use super::select::GroupInput;
use super::written::{Outcome, Written};
use crate::representation::{
    ClientRepresentation, ClientScopeRepresentation, FederatedIdentityRepresentation,
    GroupRepresentation, RoleRepresentation, UserRepresentation,
};
use crate::transfer::document::{
    AuthorizationDocument, ClientDocument, ClientScopeDocument, HashedPassword, PasswordDocument,
    PlainPassword, RoleDocument, UserDocument,
};
use crate::transfer::snapshot::{GroupPath, RoleKey, Snapshot};
use crate::violation::Refusal;
use crate::vocabulary::document as member;

/// What the planner builds from: the realm before the import, every name after it, and the
/// time of the import.
pub(super) struct Context<'a> {
    pub(super) snapshot: &'a Snapshot,
    pub(super) names: Names,
    pub(super) presets: &'a Presets,
    pub(super) validators: &'a ValidatorRegistry,
    /// What imported password hashes have to be checkable with.
    pub(super) verifiers: &'a HashVerifiers,
    /// Whether the realm has organizations on once the import is done.
    pub(super) organizations_enabled: bool,
    pub(super) now: Timestamp,
}

impl Context<'_> {
    fn realm(&self) -> RealmContext {
        self.snapshot.realm.context()
    }
}

pub(super) enum PlannedPassword {
    Hashed(Credential),
    Plain(Secret),
}

pub(super) struct PlannedClient {
    pub(super) client: Written<Client>,
    pub(super) roles: Vec<Written<Role>>,
    pub(super) service_account: Option<PlannedServiceAccount>,
    pub(super) authorization: PlannedAuthorization,
}

impl PlannedClient {
    /// The client's outcome; changing only its service account's roles or its resource
    /// server updates it too.
    pub(super) fn outcome(&self) -> Outcome {
        let account_changes = self
            .service_account
            .as_ref()
            .is_some_and(PlannedServiceAccount::changes);
        match self.client.outcome() {
            Outcome::Unchanged if account_changes || self.authorization.changes() => {
                Outcome::Updated
            }
            outcome => outcome,
        }
    }
}

/// The service account of a client using the client credentials grant.
pub(super) enum PlannedServiceAccount {
    /// The client has none yet.
    New {
        user: Box<User>,
        roles: BTreeSet<RoleId>,
    },
    /// The client's account, with the roles it gains and loses.
    Held {
        user: UserId,
        grants: BTreeSet<RoleId>,
        revokes: BTreeSet<RoleId>,
    },
}

impl PlannedServiceAccount {
    fn changes(&self) -> bool {
        match self {
            Self::New { .. } => true,
            Self::Held {
                grants, revokes, ..
            } => !grants.is_empty() || !revokes.is_empty(),
        }
    }
}

pub(super) struct PlannedGroup {
    pub(super) group: Written<Group>,
    pub(super) path: GroupPath,
}

pub(super) struct PlannedUser {
    pub(super) user: User,
    pub(super) password: Option<PlannedPassword>,
    pub(super) roles: BTreeSet<RoleId>,
    pub(super) memberships: Vec<OrganizationMember>,
    /// Groups of the realm and of the user's organizations.
    pub(super) groups: BTreeSet<GroupId>,
    pub(super) links: Vec<FederatedIdentity>,
    pub(super) consents: Vec<UserConsent>,
}

impl Context<'_> {
    pub(super) fn scope(
        &self,
        field: &FieldPath,
        document: &ClientScopeDocument,
    ) -> Validated<Written<ClientScope>> {
        let current = self.snapshot.scopes.get(&document.name).cloned();
        let base = current.clone().unwrap_or_else(|| {
            let id = self
                .names
                .scopes
                .get(&document.name)
                .copied()
                .unwrap_or_else(ClientScopeId::generate);
            ClientScope::new(id, self.realm(), document.name.clone())
        });
        let scope = ClientScopeRepresentation {
            id: None,
            name: document.name.clone(),
            description: document.description.clone(),
            consent: document.consent.clone(),
            include_in_token_scope: document.include_in_token_scope,
            parameter: document.parameter,
        }
        .apply(base);
        both(
            self.names.mappers(
                &document.protocol_mappers,
                &field.at(member::PROTOCOL_MAPPERS),
            ),
            self.names
                .roles(&document.scope_mappings, &field.at(member::SCOPE_MAPPINGS)),
        )
        .map(|(mappers, scope_mappings)| {
            let unlinked = scope.with_protocol_mappers(mappers);
            Written {
                complete: unlinked.clone().with_scope_mappings(scope_mappings),
                bare: unlinked,
                current,
            }
        })
    }

    /// The role `key` names, held by `container`.
    pub(super) fn role(
        &self,
        field: &FieldPath,
        document: &RoleDocument,
        key: &RoleKey,
        container: RoleContainer,
    ) -> Validated<Written<Role>> {
        let current = self.snapshot.roles.get(key).cloned();
        let base = current.clone().unwrap_or_else(|| {
            let id = self
                .names
                .roles
                .get(key)
                .copied()
                .unwrap_or_else(RoleId::generate);
            Role::new(id, self.realm(), container, document.name.clone())
        });
        let unlinked = RoleRepresentation {
            id: None,
            name: document.name.clone(),
            description: document.description.clone(),
            attributes: document.attributes.clone(),
            client: None,
            composite: false,
        }
        .apply(base);
        let composites = self
            .names
            .roles(&document.composites, &field.at(member::COMPOSITES));
        let supervises = self
            .names
            .roles(&document.supervises, &field.at(member::SUPERVISES));
        both(composites, supervises).map(|(composites, supervises)| Written {
            complete: Role {
                composites,
                supervises,
                ..unlinked.clone()
            },
            bare: unlinked,
            current,
        })
    }

    pub(super) fn client(
        &self,
        field: &FieldPath,
        document: &ClientDocument,
        roles: &[(FieldPath, &RoleDocument)],
    ) -> Validated<PlannedClient> {
        let current = self.snapshot.clients.get(&document.client_id).cloned();
        let base = current
            .clone()
            .unwrap_or_else(|| self.client_base(document));
        let id = base.id;
        let scopes = document
            .client_scopes
            .as_ref()
            .map(|scopes| {
                let at = field.at(member::CLIENT_SCOPES);
                all(scopes
                    .iter()
                    .map(|(name, binding)| self.names.scope(name, &at).map(|id| (id, *binding))))
                .map(|scopes| scopes.into_iter().collect())
            })
            .transpose();
        let hash = document.authentication.secret_hash();
        let representation = ClientRepresentation {
            id: None,
            client_id: document.client_id.clone(),
            name: document.name.clone(),
            description: document.description.clone(),
            enabled: document.enabled,
            authentication: document.authentication.representation(),
            oidc: document.oidc.clone(),
            saml: document.saml.clone(),
            root_url: document.root_url.clone(),
            home_url: document.home_url.clone(),
            consent_required: document.consent_required,
            full_scope_allowed: document.full_scope_allowed,
            client_scopes: scopes.clone().ok().flatten(),
            browser_flow: base.browser_flow,
            revoked_before: base.revoked_before,
        };
        let applied = verified(field, hash).and_then(|()| {
            representation
                .apply(base, hash)
                .map(|applied| match hash {
                    Some(hash) => applied.with_authentication(stored_secret(hash)),
                    None => applied,
                })
                .map_err(|errors| within(field, errors))
        });
        let service_account = applied
            .as_ref()
            .ok()
            .map(|client| self.service_account(field, document, client))
            .transpose()
            .map(Option::flatten);
        let mappers = self.names.mappers(
            &document.protocol_mappers,
            &field.at(member::PROTOCOL_MAPPERS),
        );
        let scope_mappings = self
            .names
            .roles(&document.scope_mappings, &field.at(member::SCOPE_MAPPINGS));
        let roles = all(roles.iter().map(|(role_field, role)| {
            let key = (Some(document.client_id.clone()), role.name.clone());
            self.role(role_field, role, &key, RoleContainer::Client(id))
        }));
        let authorization = self.client_authorization(field, document, id);
        let (((_, applied), (service_account, mappers)), ((scope_mappings, roles), authorization)) =
            both(
                both(both(scopes, applied), both(service_account, mappers)),
                both(both(scope_mappings, roles), authorization),
            )?;
        let unlinked = applied.with_protocol_mappers(mappers).with_authorization(
            document
                .authorization
                .as_ref()
                .map(AuthorizationDocument::settings),
        );
        Ok(PlannedClient {
            client: Written {
                complete: unlinked.clone().with_scope_mappings(scope_mappings),
                bare: unlinked,
                current,
            },
            roles,
            service_account,
            authorization,
        })
    }

    /// The authorization of the client `id` as `document` describes it, replacing what its
    /// resource server held; only OpenID Connect clients have one.
    fn client_authorization(
        &self,
        field: &FieldPath,
        document: &ClientDocument,
        id: ClientId,
    ) -> Validated<PlannedAuthorization> {
        let at = field.at(member::AUTHORIZATION);
        if document.saml.is_some() && document.authorization.is_some() {
            return Err(vec![Refused::new(at, Refusal::NotOpenIdConnect)]);
        }
        let held = self.snapshot.servers.get(&id).cloned().unwrap_or_default();
        self.authorization(
            &at,
            ServerContext::new(self.realm(), id),
            &document.authorization.clone().unwrap_or_default(),
            &held,
        )
    }

    /// A new client with the realm's default client scopes, as the admin API creates one.
    fn client_base(&self, document: &ClientDocument) -> Client {
        let id = self
            .names
            .clients
            .get(&document.client_id)
            .copied()
            .unwrap_or_else(ClientId::generate);
        self.snapshot.realm.defaults.client_scopes.iter().fold(
            Client::new(id, self.realm(), document.client_id.clone()),
            |client, (scope, binding): (&ClientScopeId, _)| client.with_scope(*scope, *binding),
        )
    }

    fn service_account(
        &self,
        field: &FieldPath,
        document: &ClientDocument,
        client: &Client,
    ) -> Validated<Option<PlannedServiceAccount>> {
        let at = field.at(member::SERVICE_ACCOUNT_ROLES);
        let uses_grant = client
            .oidc()
            .is_some_and(|oidc| oidc.grant_types.contains(&GrantType::ClientCredentials));
        if !uses_grant {
            return if document.service_account_roles.is_empty() {
                Ok(None)
            } else {
                Err(vec![Refused::new(at, Refusal::NoServiceAccount)])
            };
        }
        let roles = self.names.roles(&document.service_account_roles, &at);
        if let Some(held) = self.snapshot.service_accounts.get(&client.id) {
            return roles.map(|roles| {
                Some(PlannedServiceAccount::Held {
                    user: held.user,
                    grants: roles.difference(&held.roles).copied().collect(),
                    revokes: held.roles.difference(&roles).copied().collect(),
                })
            });
        }
        let id = ids::service_account(client.id);
        let user = service_account(self.realm(), client, id, self.now)
            .map_err(|err| vec![Refused::new(field.at(member::CLIENT_ID), err)]);
        both(user, roles).map(|(user, roles)| {
            Some(PlannedServiceAccount::New {
                user: Box::new(user),
                roles,
            })
        })
    }

    pub(super) fn group(&self, input: &GroupInput<'_>) -> Validated<PlannedGroup> {
        let current = input.current.clone();
        let base = current.clone().unwrap_or_else(|| Group {
            organization_id: input.organization,
            ..Group::new(input.id, self.realm(), input.document.name.clone())
        });
        let group = GroupRepresentation {
            id: None,
            name: input.document.name.clone(),
            description: input.document.description.clone(),
            parent_id: input.parent,
            organization_id: None,
            attributes: input.document.attributes.clone(),
            path: None,
        }
        .apply(base);
        self.names
            .roles(&input.document.roles, &input.field.at(member::ROLES))
            .map(|role_mappings| PlannedGroup {
                group: Written::whole(
                    Group {
                        role_mappings,
                        ..group
                    },
                    current,
                ),
                path: input.path.clone(),
            })
    }

    pub(super) fn user(
        &self,
        field: &FieldPath,
        document: &UserDocument,
    ) -> Validated<PlannedUser> {
        let id = ids::user(self.snapshot.realm.id, &document.username);
        let user = representation(document)
            .apply(
                imported_target(&self.snapshot.realm, document, self.now),
                &self.snapshot.realm,
                &self.snapshot.enabled_actions,
                (self.validators, &BTreeSet::new()),
            )
            .map_err(|errors| within(field, errors));
        let password_field = field.at(member::PASSWORD);
        let password = match (&document.password, &user) {
            (None, _) | (Some(PasswordDocument::Plain(_)), Err(_)) => Ok(None),
            (Some(PasswordDocument::Hashed(hashed)), _) => {
                self.hashed_password(&password_field, id, hashed).map(Some)
            }
            (Some(PasswordDocument::Plain(plain)), Ok(user)) => {
                self.plain_password(&password_field, user, plain).map(Some)
            }
        };
        let roles = self.names.roles(&document.roles, &field.at(member::ROLES));
        let groups_field = field.at(member::GROUPS);
        let groups = all(document
            .groups
            .iter()
            .map(|raw| self.names.group_at(raw, &groups_field)));
        let links = self.links(&field.at(member::FEDERATED_IDENTITIES), id, document);
        let consents = self.consents(&field.at(member::CONSENTS), id, document);
        let memberships = self.memberships(&field.at(member::ORGANIZATIONS), id, document);
        let (((user, password), (roles, groups)), ((links, consents), memberships)) = both(
            both(both(user, password), both(roles, groups)),
            both(both(links, consents), memberships),
        )?;
        let organization_groups = memberships
            .iter()
            .flat_map(|(_, groups)| groups.iter().copied());
        Ok(PlannedUser {
            user,
            password,
            roles,
            groups: groups.into_iter().chain(organization_groups).collect(),
            memberships: memberships.into_iter().map(|(member, _)| member).collect(),
            links,
            consents,
        })
    }

    /// The memberships of the user `id`, each with the organization's groups the user joins.
    fn memberships(
        &self,
        field: &FieldPath,
        id: UserId,
        document: &UserDocument,
    ) -> Validated<Vec<(OrganizationMember, BTreeSet<GroupId>)>> {
        all(document.organizations.iter().map(|(alias, membership)| {
            let at = field.at(alias.as_str());
            let groups_at = at.at(member::GROUPS);
            let groups = all(membership
                .groups
                .iter()
                .map(|raw| self.names.organization_group_at(alias, raw, &groups_at)));
            both(self.names.organization(alias, &at), groups).map(|(organization, groups)| {
                let member =
                    OrganizationMember::new(organization, id, membership.membership_type.into())
                        .with_admin(membership.admin.map(Into::into));
                (member, groups.into_iter().collect())
            })
        }))
    }

    /// The links of the user `id` to its accounts at identity providers.
    fn links(
        &self,
        field: &FieldPath,
        id: UserId,
        document: &UserDocument,
    ) -> Validated<Vec<FederatedIdentity>> {
        all(document.federated_identities.iter().map(|(alias, link)| {
            let at = field.at(alias.as_str());
            self.names.identity_provider(alias, &at).and_then(|alias| {
                FederatedIdentityRepresentation {
                    identity_provider: None,
                    user_id: link.user_id.clone(),
                    user_name: link.user_name.clone(),
                }
                .link(self.realm(), id, alias)
                .map_err(|errors| within(&at, errors))
            })
        }))
    }

    /// The consents of the user `id`, granted at the time of the import.
    fn consents(
        &self,
        field: &FieldPath,
        id: UserId,
        document: &UserDocument,
    ) -> Validated<Vec<UserConsent>> {
        all(document.consents.iter().map(|(client, scopes)| {
            let at = field.at(client.as_str());
            let client = self.names.client_at(client, &at);
            let scopes = all(scopes.iter().map(|scope| self.names.scope(scope, &at)));
            both(client, scopes).map(|(client, scopes)| {
                UserConsent::new(self.realm(), id, client, self.now).granting(scopes, self.now)
            })
        }))
    }
}

impl Context<'_> {
    fn hashed_password(
        &self,
        field: &FieldPath,
        user: UserId,
        hashed: &HashedPassword,
    ) -> Validated<PlannedPassword> {
        if self.verifiers.accepts(&hashed.hash) {
            Ok(PlannedPassword::Hashed(Credential::new(
                ids::password(user),
                self.realm(),
                user,
                CredentialData::Password(hashed.hash.clone()),
                self.now,
            )))
        } else {
            Err(vec![Refused::new(
                field.at(member::HASH),
                Refusal::UnsupportedPasswordHash,
            )])
        }
    }

    /// A password the realm's policy accepts for `user`, hashed when the import is applied.
    fn plain_password(
        &self,
        field: &FieldPath,
        user: &User,
        plain: &PlainPassword,
    ) -> Validated<PlannedPassword> {
        let at = field.at(member::VALUE);
        let password = plain.value.expose();
        let errors: Refusals = password
            .is_empty()
            .then(|| Refused::new(&at, Refusal::MissingPassword))
            .into_iter()
            .chain(
                password_violations(&self.snapshot.realm.credentials.password, password, user)
                    .into_iter()
                    .map(|violation| Refused::new(&at, violation)),
            )
            .collect();
        validated(PlannedPassword::Plain(plain.value.clone()), errors)
    }
}

/// Refuses a secret hash the server cannot check client secrets against.
fn verified(field: &FieldPath, hash: Option<&SecretHash>) -> Validated<()> {
    match hash {
        Some(hash) if !verifiable_secret_hash(hash) => Err(vec![Refused::new(
            field
                .at(member::AUTHENTICATION)
                .at(member::SECRET)
                .at(member::HASH),
            Invalid::Unsupported,
        )]),
        _ => Ok(()),
    }
}

fn stored_secret(hash: &SecretHash) -> ClientAuthentication {
    ClientAuthentication::ClientSecret(ClientSecret::new(StoredSecret {
        hash: hash.clone(),
        expires_at: None,
    }))
}

fn update_password() -> Alias {
    Alias::from_builtin(UPDATE_PASSWORD)
}

/// The admin API's representation of the user `document` describes, its temporary password
/// adding `update-password`.
pub(crate) fn representation(document: &UserDocument) -> UserRepresentation {
    let temporary = document
        .password
        .as_ref()
        .is_some_and(PasswordDocument::temporary);
    let required_actions = document
        .required_actions
        .iter()
        .cloned()
        .chain(temporary.then(update_password))
        .collect();
    UserRepresentation {
        id: None,
        username: Some(document.username.to_string()),
        email: document.email.clone(),
        email_verified: document.email_verified,
        first_name: document.first_name.clone(),
        last_name: document.last_name.clone(),
        enabled: document.enabled,
        attributes: document.attributes.clone(),
        required_actions,
        origin: None,
        created_at: None,
    }
}

/// The user an import creates from `document` in `realm`; imports never overwrite users.
pub(crate) fn imported_target<'a>(
    realm: &Realm,
    document: &UserDocument,
    now: Timestamp,
) -> ProfileTarget<'a> {
    ProfileTarget::New(NewUser {
        id: ids::user(realm.id, &document.username),
        realm: realm.context(),
        created_at: now,
    })
}
