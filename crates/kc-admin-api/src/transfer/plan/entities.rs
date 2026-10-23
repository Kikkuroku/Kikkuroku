use std::collections::BTreeSet;

use kc_core::user_profile::{NewUser, ProfileTarget};
use kc_core::{password_violations, service_account};
use kc_crypto::verifiable_password_hash;
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::{
    Alias, Client, ClientId, ClientScope, ClientScopeId, Credential, CredentialData, CredentialId,
    GrantType, Group, GroupId, GroupName, MapperContainer, RealmContext, Role, RoleContainer,
    RoleId, Secret, Timestamp, User, UserId,
};

use super::names::Names;
use super::select::GroupInput;
use super::{both, derived_name, within};
use crate::error::{FieldError, FieldErrors, policy_error, validated};
use crate::representation::{
    ClientRepresentation, ClientScopeRepresentation, GroupRepresentation, RoleRepresentation,
    UserRepresentation,
};
use crate::transfer::document::{
    ClientDocument, ClientScopeDocument, HashedPassword, PasswordDocument, PlainPassword,
    RoleDocument, UserDocument,
};
use crate::transfer::snapshot::{GroupPath, Snapshot};
use crate::vocabulary::{derivation, document as member, message, separator};

const NO_SERVICE_ACCOUNT: &str = "the client does not use the client credentials grant";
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

pub(super) struct PlannedScope {
    pub(super) scope: ClientScope,
    pub(super) scope_mappings: BTreeSet<RoleId>,
}

pub(super) struct PlannedRole {
    pub(super) role: Role,
    pub(super) composites: BTreeSet<RoleId>,
}

pub(super) struct PlannedClient {
    pub(super) client: Client,
    pub(super) scope_mappings: BTreeSet<RoleId>,
    pub(super) roles: Vec<PlannedRole>,
    pub(super) service_account: Option<PlannedServiceAccount>,
}

pub(super) struct PlannedServiceAccount {
    pub(super) user: User,
    pub(super) roles: BTreeSet<RoleId>,
}

pub(super) struct PlannedGroup {
    pub(super) group: Group,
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
    ) -> Result<PlannedScope, FieldErrors> {
        let id = self.names.scopes[&document.name];
        let scope = ClientScopeRepresentation {
            id: None,
            name: document.name.clone(),
            description: document.description.clone(),
            consent: document.consent.clone(),
            include_in_token_scope: document.include_in_token_scope,
            parameter: document.parameter,
        }
        .apply(ClientScope::new(id, self.realm(), document.name.clone()));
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
        .map(|(mappers, scope_mappings)| PlannedScope {
            scope: scope.with_protocol_mappers(mappers),
            scope_mappings,
        })
    }

    pub(super) fn role(
        &self,
        field: &str,
        document: &RoleDocument,
        id: RoleId,
        container: RoleContainer,
    ) -> Result<PlannedRole, FieldErrors> {
        let role = RoleRepresentation {
            id: None,
            name: document.name.clone(),
            description: document.description.clone(),
            attributes: document.attributes.clone(),
            client: None,
            composite: false,
        }
        .apply(Role::new(
            id,
            self.realm(),
            container,
            document.name.clone(),
        ));
        self.names
            .roles(
                &document.composites,
                &Self::field(field, member::COMPOSITES),
            )
            .map(|composites| PlannedRole { role, composites })
    }

    pub(super) fn client(
        &self,
        field: &str,
        document: &ClientDocument,
        roles: &[(String, &RoleDocument)],
    ) -> Result<PlannedClient, FieldErrors> {
        let id = self.names.clients[&document.client_id];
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
        let applied = ClientRepresentation {
            id: None,
            client_id: document.client_id.clone(),
            name: document.name.clone(),
            description: document.description.clone(),
            enabled: document.enabled,
            authentication: document.authentication.clone().into(),
            oidc: document.oidc.clone(),
            root_url: document.root_url.clone(),
            home_url: document.home_url.clone(),
            consent_required: document.consent_required,
            full_scope_allowed: document.full_scope_allowed,
            client_scopes: scopes.clone().ok().flatten(),
            browser_flow: None,
            revoked_before: None,
        }
        .apply(self.client_base(document, id), None)
        .map_err(|errors| within(field, errors));
        let service_account = applied
            .as_ref()
            .ok()
            .map(|applied| self.service_account(field, document, &applied.client))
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
            let role_id = RoleId::derived(
                id,
                &derived_name(derivation::CLIENT_ROLE, role.name.as_str()),
            );
            self.role(role_field, role, role_id, RoleContainer::Client(id))
        }));
        let (((_, applied), (service_account, mappers)), (scope_mappings, roles)) = both(
            both(both(scopes, applied), both(service_account, mappers)),
            both(scope_mappings, roles),
        )?;
        Ok(PlannedClient {
            client: applied.client.with_protocol_mappers(mappers),
            scope_mappings,
            roles,
            service_account,
        })
    }

    /// A new client with the realm's default client scopes, as the admin API creates one.
    fn client_base(&self, document: &ClientDocument, id: ClientId) -> Client {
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
        let id = UserId::derived(client.id, derivation::SERVICE_ACCOUNT);
        let user = service_account(self.realm(), client, id, self.now).map_err(|err| {
            vec![FieldError::new(
                Self::field(field, member::CLIENT_ID),
                err.to_string(),
            )]
        });
        both(user, self.names.roles(&document.service_account_roles, &at))
            .map(|(user, roles)| Some(PlannedServiceAccount { user, roles }))
    }

    pub(super) fn group(&self, input: &GroupInput<'_>) -> Result<PlannedGroup, FieldErrors> {
        let group = GroupRepresentation {
            id: None,
            name: input.document.name.clone(),
            description: input.document.description.clone(),
            parent_id: input.parent,
            organization_id: None,
            attributes: input.document.attributes.clone(),
            path: None,
        }
        .apply(Group::new(
            input.id,
            self.realm(),
            input.document.name.clone(),
        ));
        self.names
            .roles(
                &input.document.roles,
                &Self::field(&input.field, member::ROLES),
            )
            .map(|role_mappings| PlannedGroup {
                group: Group {
                    role_mappings,
                    ..group
                },
                path: input.path.clone(),
            })
    }

    pub(super) fn user(
        &self,
        field: &str,
        document: &UserDocument,
    ) -> Result<PlannedUser, FieldErrors> {
        let id = UserId::derived(
            self.snapshot.realm.id,
            &derived_name(derivation::USER, document.username.as_str()),
        );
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
                CredentialId::derived(user, derivation::PASSWORD),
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
