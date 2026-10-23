use std::collections::BTreeSet;

use kc_core::user_profile::{NewUser, ProfileTarget};
use kc_core::{password_violations, service_account};
use kc_crypto::{verifiable_password_hash, verifiable_secret_hash};
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::{
    Alias, Client, ClientAuthentication, ClientScope, ClientScopeId, ClientSecret, Credential,
    CredentialData, GrantType, Group, GroupId, GroupName, MapperContainer, RealmContext, Role,
    RoleContainer, RoleId, ScopeContainer, Secret, SecretHash, StoredSecret, Timestamp, User,
    UserId,
};

use super::names::Names;
use super::select::GroupInput;
use super::written::{Outcome, Written};
use super::{both, ids, within};
use crate::error::{FieldError, FieldErrors, policy_error, validated};
use crate::representation::{
    ClientRepresentation, ClientScopeRepresentation, GroupRepresentation, RoleRepresentation,
    UserRepresentation,
};
use crate::transfer::document::{
    ClientDocument, ClientScopeDocument, HashedPassword, PasswordDocument, PlainPassword,
    RoleDocument, UserDocument,
};
use crate::transfer::snapshot::{GroupPath, RoleKey, Snapshot};
use crate::vocabulary::{document as member, message, separator};

const NO_SERVICE_ACCOUNT: &str = "the client does not use the client credentials grant";
const UNSUPPORTED_SECRET_HASH: &str = "not a client secret hash this server verifies";
const MALFORMED_GROUP_PATH: &str = "not a group path";

/// What the planner builds from: the realm before the import, every name after it, and the
/// time of the import.
pub(super) struct Context<'a> {
    pub(super) snapshot: &'a Snapshot,
    pub(super) names: Names,
    pub(super) now: Timestamp,
}

impl Context<'_> {
    fn realm(&self) -> RealmContext {
        self.snapshot.realm.context()
    }

    fn field(base: &str, member: &str) -> String {
        [base, separator::FIELD, member].concat()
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
}

impl PlannedClient {
    /// The client's outcome; changing only its service account's roles updates it too.
    pub(super) fn outcome(&self) -> Outcome {
        let account_changes = self
            .service_account
            .as_ref()
            .is_some_and(PlannedServiceAccount::changes);
        match self.client.outcome() {
            Outcome::Unchanged if account_changes => Outcome::Updated,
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
    pub(super) groups: BTreeSet<GroupId>,
}

impl Context<'_> {
    pub(super) fn scope(
        &self,
        field: &str,
        document: &ClientScopeDocument,
    ) -> Result<Written<ClientScope>, FieldErrors> {
        let current = self.snapshot.scopes.get(&document.name).cloned();
        let base = current.clone().unwrap_or_else(|| {
            let id = self.names.scopes[&document.name];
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
                &Self::field(field, member::PROTOCOL_MAPPERS),
            ),
            self.names.roles(
                &document.scope_mappings,
                &Self::field(field, member::SCOPE_MAPPINGS),
            ),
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
        field: &str,
        document: &RoleDocument,
        key: &RoleKey,
        container: RoleContainer,
    ) -> Result<Written<Role>, FieldErrors> {
        let current = self.snapshot.roles.get(key).cloned();
        let base = current.clone().unwrap_or_else(|| {
            let id = self.names.roles[key];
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
        self.names
            .roles(
                &document.composites,
                &Self::field(field, member::COMPOSITES),
            )
            .map(|composites| Written {
                complete: Role {
                    composites,
                    ..unlinked.clone()
                },
                bare: unlinked,
                current,
            })
    }

    pub(super) fn client(
        &self,
        field: &str,
        document: &ClientDocument,
        roles: &[(String, &RoleDocument)],
    ) -> Result<PlannedClient, FieldErrors> {
        let current = self.snapshot.clients.get(&document.client_id).cloned();
        let base = current
            .clone()
            .unwrap_or_else(|| self.client_base(document));
        let id = base.id;
        let scopes =
            document
                .client_scopes
                .as_ref()
                .map(|scopes| {
                    let at = Self::field(field, member::CLIENT_SCOPES);
                    super::all(scopes.iter().map(|(name, binding)| {
                        self.names.scope(name, &at).map(|id| (id, *binding))
                    }))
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
                    Some(hash) => applied.client.with_authentication(stored_secret(hash)),
                    None => applied.client,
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
            &Self::field(field, member::PROTOCOL_MAPPERS),
        );
        let scope_mappings = self.names.roles(
            &document.scope_mappings,
            &Self::field(field, member::SCOPE_MAPPINGS),
        );
        let roles = super::all(roles.iter().map(|(role_field, role)| {
            let key = (Some(document.client_id.clone()), role.name.clone());
            self.role(role_field, role, &key, RoleContainer::Client(id))
        }));
        let (((_, applied), (service_account, mappers)), (scope_mappings, roles)) = both(
            both(both(scopes, applied), both(service_account, mappers)),
            both(scope_mappings, roles),
        )?;
        let unlinked = applied.with_protocol_mappers(mappers);
        Ok(PlannedClient {
            client: Written {
                complete: unlinked.clone().with_scope_mappings(scope_mappings),
                bare: unlinked,
                current,
            },
            roles,
            service_account,
        })
    }

    /// A new client with the realm's default client scopes, as the admin API creates one.
    fn client_base(&self, document: &ClientDocument) -> Client {
        let id = self.names.clients[&document.client_id];
        self.snapshot.realm.defaults.client_scopes.iter().fold(
            Client::new(id, self.realm(), document.client_id.clone()),
            |client, (scope, binding): (&ClientScopeId, _)| client.with_scope(*scope, *binding),
        )
    }

    fn service_account(
        &self,
        field: &str,
        document: &ClientDocument,
        client: &Client,
    ) -> Result<Option<PlannedServiceAccount>, FieldErrors> {
        let at = Self::field(field, member::SERVICE_ACCOUNT_ROLES);
        let uses_grant = client
            .oidc()
            .is_some_and(|oidc| oidc.grant_types.contains(&GrantType::ClientCredentials));
        if !uses_grant {
            return if document.service_account_roles.is_empty() {
                Ok(None)
            } else {
                Err(vec![FieldError::new(at, NO_SERVICE_ACCOUNT)])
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
        let user = service_account(self.realm(), client, id, self.now).map_err(|err| {
            vec![FieldError::new(
                Self::field(field, member::CLIENT_ID),
                err.to_string(),
            )]
        });
        both(user, roles).map(|(user, roles)| {
            Some(PlannedServiceAccount::New {
                user: Box::new(user),
                roles,
            })
        })
    }

    pub(super) fn group(&self, input: &GroupInput<'_>) -> Result<PlannedGroup, FieldErrors> {
        let current = self.snapshot.groups.get(&input.path).cloned();
        let base = current
            .clone()
            .unwrap_or_else(|| Group::new(input.id, self.realm(), input.document.name.clone()));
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
            .roles(
                &input.document.roles,
                &Self::field(&input.field, member::ROLES),
            )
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
        field: &str,
        document: &UserDocument,
    ) -> Result<PlannedUser, FieldErrors> {
        let id = ids::user(self.snapshot.realm.id, &document.username);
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
        let user = UserRepresentation {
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
        .apply(
            ProfileTarget::New(NewUser {
                id,
                realm: self.realm(),
                created_at: self.now,
            }),
            &self.snapshot.realm,
            &self.snapshot.enabled_actions,
        )
        .map_err(|errors| within(field, errors));
        let password_field = Self::field(field, member::PASSWORD);
        let password = match (&document.password, &user) {
            (None, _) | (Some(PasswordDocument::Plain(_)), Err(_)) => Ok(None),
            (Some(PasswordDocument::Hashed(hashed)), _) => {
                self.hashed_password(&password_field, id, hashed).map(Some)
            }
            (Some(PasswordDocument::Plain(plain)), Ok(user)) => {
                self.plain_password(&password_field, user, plain).map(Some)
            }
        };
        let roles = self
            .names
            .roles(&document.roles, &Self::field(field, member::ROLES));
        let groups_field = Self::field(field, member::GROUPS);
        let groups = super::all(document.groups.iter().map(|raw| {
            parse_group_path(raw)
                .ok_or_else(|| {
                    vec![
                        FieldError::new(&groups_field, MALFORMED_GROUP_PATH)
                            .with_parameters([raw.clone()]),
                    ]
                })
                .and_then(|path| self.names.group(&path, raw, &groups_field))
        }));
        let ((user, password), (roles, groups)) = both(both(user, password), both(roles, groups))?;
        Ok(PlannedUser {
            user,
            password,
            roles,
            groups: groups.into_iter().collect(),
        })
    }
}

impl Context<'_> {
    fn hashed_password(
        &self,
        field: &str,
        user: UserId,
        hashed: &HashedPassword,
    ) -> Result<PlannedPassword, FieldErrors> {
        if verifiable_password_hash(&hashed.hash) {
            Ok(PlannedPassword::Hashed(Credential::new(
                ids::password(user),
                self.realm(),
                user,
                CredentialData::Password(hashed.hash.clone()),
                self.now,
            )))
        } else {
            Err(vec![FieldError::new(
                Self::field(field, member::HASH),
                message::UNSUPPORTED_PASSWORD_HASH,
            )])
        }
    }

    /// A password the realm's policy accepts for `user`, hashed when the import is applied.
    fn plain_password(
        &self,
        field: &str,
        user: &User,
        plain: &PlainPassword,
    ) -> Result<PlannedPassword, FieldErrors> {
        let at = Self::field(field, member::VALUE);
        let password = plain.value.expose();
        let errors: FieldErrors = password
            .is_empty()
            .then(|| FieldError::new(&at, message::MISSING_PASSWORD))
            .into_iter()
            .chain(
                password_violations(&self.snapshot.realm.credentials.password, password, user)
                    .into_iter()
                    .map(|violation| policy_error(&at, violation)),
            )
            .collect();
        validated(PlannedPassword::Plain(plain.value.clone()), errors)
    }
}

/// Refuses a secret hash the server cannot check client secrets against.
fn verified(field: &str, hash: Option<&SecretHash>) -> Result<(), FieldErrors> {
    match hash {
        Some(hash) if !verifiable_secret_hash(hash) => Err(vec![FieldError::new(
            [field, member::AUTHENTICATION, member::SECRET, member::HASH].join(separator::FIELD),
            UNSUPPORTED_SECRET_HASH,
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
    Alias::parse(UPDATE_PASSWORD).expect("built-in required action aliases are valid")
}

/// `/a/b` as the names from the root; `None` unless every name is valid.
fn parse_group_path(raw: &str) -> Option<GroupPath> {
    raw.strip_prefix(GROUP_PATH)?
        .split(GROUP_PATH)
        .map(|name| GroupName::parse(name).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_paths_are_names_from_the_root() {
        let path = parse_group_path("/staff/leads").unwrap();
        assert_eq!(
            path.iter().map(GroupName::as_str).collect::<Vec<_>>(),
            ["staff", "leads"]
        );
        for malformed in ["staff", "/", "/staff//leads", ""] {
            assert_eq!(parse_group_path(malformed), None, "{malformed}");
        }
    }
}
