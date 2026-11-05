use std::collections::BTreeMap;

use kc_model::authz::{AdminPermission, Policy};
use kc_model::validation::{FieldPath, Refusals, Validated, all, both};
use kc_model::{
    Alias, ClientId, ClientIdentifier, ClientScope, GroupId, IdentityProviderId, Locale,
    LocalizedTexts, OrganizationId, PermissionName, PolicyId, PolicyName, RealmId, Role,
    RoleContainer, RoleName, ScopeName, StringMap, UserId, Username,
};

use super::authz::acyclic;
use super::entities::{Context, PlannedClient, PlannedGroup, PlannedUser};
use super::leftovers::Leftovers;
use super::names::Names;
use super::organizations::{PlannedOrganization, taken_domains};
use super::providers::PlannedProvider;
use super::select::{
    GroupInput, GroupScope, Judge, Selected, select, select_entries, select_groups,
};
use super::written::Written;
use super::{Entry, ImportStrategy, ids};
use crate::transfer::document::{
    ClientDocument, ClientScopeDocument, IdentityProviderDocument, OrganizationDocument,
    PermissionDocument, PolicyDocument, RealmDocument, RoleDocument, UserDocument,
};
use crate::transfer::snapshot::{GroupPath, Snapshot};
use crate::vocabulary::document as member;

type Chosen<'a, T> = Selected<(FieldPath, &'a T)>;

/// The document's entities the import writes, each with its field in the document.
pub(super) struct Selection<'a> {
    realm: RealmId,
    scopes: Chosen<'a, ClientScopeDocument>,
    roles: Chosen<'a, RoleDocument>,
    clients: Chosen<'a, ClientDocument>,
    /// The roles of each imported client, in the order of `clients`.
    client_roles: Vec<Chosen<'a, RoleDocument>>,
    groups: Selected<GroupInput<'a>>,
    users: Chosen<'a, UserDocument>,
    texts: Selected<(FieldPath, &'a Locale, &'a StringMap)>,
    identity_providers: Chosen<'a, IdentityProviderDocument>,
    organizations: Chosen<'a, OrganizationDocument>,
    /// The groups of each imported organization, in the order of `organizations`.
    organization_groups: Vec<Selected<GroupInput<'a>>>,
    /// Domains of imported organizations that other organizations have.
    taken_domains: Refusals,
    policies: Chosen<'a, PolicyDocument>,
    permissions: Chosen<'a, PermissionDocument>,
}

/// Every entity the import writes, built and checked.
pub(super) struct Built {
    pub(super) scopes: Vec<Written<ClientScope>>,
    pub(super) roles: Vec<Written<Role>>,
    pub(super) clients: Vec<PlannedClient>,
    pub(super) groups: Vec<PlannedGroup>,
    pub(super) users: Vec<PlannedUser>,
    pub(super) texts: Vec<Written<LocalizedTexts>>,
    pub(super) identity_providers: Vec<PlannedProvider>,
    pub(super) organizations: Vec<PlannedOrganization>,
    pub(super) policies: Vec<Written<Policy>>,
    pub(super) permissions: Vec<Written<AdminPermission>>,
}

impl<'a> Selection<'a> {
    /// The entities of `document` the import writes; fails on repeated keys and, with the
    /// `fail` strategy, on keys the realm holds.
    pub(super) fn of(
        document: &'a RealmDocument,
        snapshot: &Snapshot,
        strategy: ImportStrategy,
    ) -> Validated<Self> {
        let clients = select_clients(&document.clients, snapshot, strategy);
        let client_roles = clients
            .imported
            .iter()
            .map(|(field, client)| select_client_roles(field, client, snapshot, strategy))
            .collect();
        let organizations = select_organizations(&document.organizations, snapshot, strategy);
        let no_groups = BTreeMap::new();
        let organization_groups = organizations
            .imported
            .iter()
            .map(|(field, organization)| {
                let scope = GroupScope {
                    realm: snapshot.realm.id,
                    organization: Some((
                        &organization.alias,
                        organization_id(snapshot, &organization.alias),
                    )),
                    existing: snapshot
                        .organization_groups
                        .get(&organization.alias)
                        .unwrap_or(&no_groups),
                    strategy,
                };
                select_groups(
                    &organization.groups,
                    &field.at(member::GROUPS),
                    None,
                    &scope,
                )
            })
            .collect();
        let selection = Self {
            realm: snapshot.realm.id,
            scopes: select_scopes(&document.client_scopes, snapshot, strategy),
            roles: select_realm_roles(&document.roles, snapshot, strategy),
            clients,
            client_roles,
            groups: select_groups(
                &document.groups,
                &FieldPath::member(member::GROUPS),
                None,
                &GroupScope {
                    realm: snapshot.realm.id,
                    organization: None,
                    existing: &snapshot.groups,
                    strategy,
                },
            ),
            users: select_users(&document.users, snapshot, strategy),
            texts: select_texts(&document.localization, snapshot, strategy),
            identity_providers: select_identity_providers(
                &document.identity_providers,
                snapshot,
                strategy,
            ),
            taken_domains: taken_domains(&organizations.imported, snapshot),
            organizations,
            organization_groups,
            policies: select_policies(&document.policies, snapshot, strategy),
            permissions: select_permissions(&document.permissions, snapshot, strategy),
        };
        let errors = selection.errors();
        if errors.is_empty() {
            Ok(selection)
        } else {
            Err(errors)
        }
    }

    fn errors(&self) -> Refusals {
        self.scopes
            .errors
            .iter()
            .chain(&self.roles.errors)
            .chain(&self.clients.errors)
            .chain(
                self.client_roles
                    .iter()
                    .flat_map(|selected| &selected.errors),
            )
            .chain(&self.groups.errors)
            .chain(&self.users.errors)
            .chain(&self.texts.errors)
            .chain(&self.identity_providers.errors)
            .chain(&self.organizations.errors)
            .chain(
                self.organization_groups
                    .iter()
                    .flat_map(|selected| &selected.errors),
            )
            .chain(&self.taken_domains)
            .chain(&self.policies.errors)
            .chain(&self.permissions.errors)
            .cloned()
            .collect()
    }

    pub(super) fn skipped(&self) -> Vec<Entry> {
        self.scopes
            .skipped
            .iter()
            .chain(&self.roles.skipped)
            .chain(&self.clients.skipped)
            .chain(&self.groups.skipped)
            .chain(&self.users.skipped)
            .chain(&self.texts.skipped)
            .chain(&self.identity_providers.skipped)
            .chain(&self.organizations.skipped)
            .chain(
                self.organization_groups
                    .iter()
                    .flat_map(|selected| &selected.skipped),
            )
            .chain(&self.policies.skipped)
            .chain(&self.permissions.skipped)
            .cloned()
            .collect()
    }

    /// The realm's entities that stay and the imported ones, by natural key.
    pub(super) fn names(&self, snapshot: &Snapshot, leftovers: &Leftovers) -> Names {
        let clients: Vec<(ClientIdentifier, ClientId)> = self
            .clients
            .imported
            .iter()
            .map(|(_, client)| {
                let id = snapshot.clients.get(&client.client_id).map_or_else(
                    || ids::client(self.realm, &client.client_id),
                    |held| held.id,
                );
                (client.client_id.clone(), id)
            })
            .collect();
        let scopes = self.scopes.imported.iter().map(|(_, scope)| {
            let id = snapshot
                .scopes
                .get(&scope.name)
                .map_or_else(|| ids::scope(self.realm, &scope.name), |held| held.id);
            (scope.name.clone(), id)
        });
        let role = |client: Option<(&ClientIdentifier, ClientId)>, name: &RoleName| {
            let key = (client.map(|(client_id, _)| client_id.clone()), name.clone());
            let container =
                client.map_or(RoleContainer::Realm, |(_, id)| RoleContainer::Client(id));
            let id = snapshot
                .roles
                .get(&key)
                .map_or_else(|| ids::role(self.realm, container, name), |held| held.id);
            (key, id)
        };
        let realm_roles = self
            .roles
            .imported
            .iter()
            .map(|(_, document)| role(None, &document.name));
        let client_roles = clients
            .iter()
            .zip(&self.client_roles)
            .flat_map(|((client_id, id), roles)| {
                roles
                    .imported
                    .iter()
                    .map(move |(_, document)| role(Some((client_id, *id)), &document.name))
            })
            .collect::<Vec<_>>();
        Names {
            scopes: snapshot
                .scopes
                .iter()
                .filter(|(name, _)| leftovers.keeps_scope(name))
                .map(|(name, scope)| (name.clone(), scope.id))
                .chain(scopes)
                .collect(),
            roles: snapshot
                .roles
                .iter()
                .filter(|(key, _)| leftovers.keeps_role(key))
                .map(|(key, role)| (key.clone(), role.id))
                .chain(realm_roles)
                .chain(client_roles)
                .collect(),
            clients: snapshot
                .clients
                .iter()
                .filter(|(client_id, _)| leftovers.keeps_client(client_id))
                .map(|(client_id, client)| (client_id.clone(), client.id))
                .chain(clients)
                .collect(),
            groups: snapshot
                .groups
                .iter()
                .filter(|(path, _)| leftovers.keeps_group(path))
                .map(|(path, group)| (path.clone(), group.id))
                .chain(
                    self.groups
                        .imported
                        .iter()
                        .map(|input| (input.path.clone(), input.id)),
                )
                .collect(),
            users: self.user_names(snapshot),
            organizations: self.organization_names(snapshot),
            organization_groups: self.organization_group_names(snapshot),
            policies: self.policy_names(snapshot, leftovers),
            identity_providers: self.identity_provider_names(snapshot, leftovers),
        }
    }

    /// The realm's organizations and the imported ones, by alias.
    fn organization_names(&self, snapshot: &Snapshot) -> BTreeMap<Alias, OrganizationId> {
        snapshot
            .organizations
            .iter()
            .map(|(alias, organization)| (alias.clone(), organization.id))
            .chain(self.organizations.imported.iter().map(|(_, organization)| {
                let alias = &organization.alias;
                (alias.clone(), organization_id(snapshot, alias))
            }))
            .collect()
    }

    /// The realm's identity providers that stay and the imported ones, by alias.
    fn identity_provider_names(
        &self,
        snapshot: &Snapshot,
        leftovers: &Leftovers,
    ) -> BTreeMap<Alias, IdentityProviderId> {
        snapshot
            .identity_providers
            .iter()
            .filter(|(alias, _)| leftovers.keeps_identity_provider(alias))
            .map(|(alias, provider)| (alias.clone(), provider.id))
            .chain(
                self.identity_providers
                    .imported
                    .iter()
                    .map(|(_, provider)| {
                        let alias = &provider.alias;
                        (alias.clone(), identity_provider_id(snapshot, alias))
                    }),
            )
            .collect()
    }

    /// The groups of the organizations the realm holds and of the imported ones, by
    /// organization alias and path.
    fn organization_group_names(
        &self,
        snapshot: &Snapshot,
    ) -> BTreeMap<Alias, BTreeMap<GroupPath, GroupId>> {
        let held = snapshot.organization_groups.iter().map(|(alias, groups)| {
            let ids = groups.iter().map(|(path, group)| (path.clone(), group.id));
            (alias.clone(), ids.collect::<BTreeMap<_, _>>())
        });
        let imported = self
            .organizations
            .imported
            .iter()
            .zip(&self.organization_groups)
            .map(|((_, organization), groups)| {
                let ids = groups
                    .imported
                    .iter()
                    .map(|input| (input.path.clone(), input.id));
                (organization.alias.clone(), ids.collect::<BTreeMap<_, _>>())
            });
        held.chain(imported).fold(
            BTreeMap::new(),
            |all: BTreeMap<Alias, BTreeMap<GroupPath, GroupId>>, (alias, groups)| {
                let merged = all
                    .get(&alias)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .chain(groups)
                    .collect();
                all.into_iter().chain([(alias, merged)]).collect()
            },
        )
    }

    /// The realm's users and the imported ones, by username.
    fn user_names(&self, snapshot: &Snapshot) -> BTreeMap<Username, UserId> {
        snapshot
            .users
            .iter()
            .map(|(username, id)| (username.clone(), *id))
            .chain(
                self.users.imported.iter().map(|(_, user)| {
                    (user.username.clone(), ids::user(self.realm, &user.username))
                }),
            )
            .collect()
    }

    /// The realm's policies that stay and the imported ones, by name.
    fn policy_names(
        &self,
        snapshot: &Snapshot,
        leftovers: &Leftovers,
    ) -> BTreeMap<PolicyName, PolicyId> {
        snapshot
            .policies
            .iter()
            .filter(|(name, _)| leftovers.keeps_policy(name))
            .map(|(name, policy)| (name.clone(), policy.id))
            .chain(self.policies.imported.iter().map(|(_, policy)| {
                let id = snapshot
                    .policies
                    .get(&policy.name)
                    .map_or_else(|| ids::policy(self.realm, &policy.name), |held| held.id);
                (policy.name.clone(), id)
            }))
            .collect()
    }

    /// Every imported entity built and checked, or every error.
    pub(super) fn built(&self, context: &Context<'_>, leftovers: &Leftovers) -> Validated<Built> {
        let scopes = all(self
            .scopes
            .imported
            .iter()
            .map(|(field, scope)| context.scope(field, scope)));
        let roles = all(self.roles.imported.iter().map(|(field, role)| {
            context.role(
                field,
                role,
                &(None, role.name.clone()),
                RoleContainer::Realm,
            )
        }));
        let clients = all(self
            .clients
            .imported
            .iter()
            .zip(&self.client_roles)
            .map(|((field, client), roles)| context.client(field, client, &roles.imported)));
        let groups = all(self
            .groups
            .imported
            .iter()
            .map(|input| context.group(input)));
        let users = all(self
            .users
            .imported
            .iter()
            .map(|(field, user)| context.user(field, user)));
        let policies = all(self
            .policies
            .imported
            .iter()
            .map(|(field, policy)| context.policy(field, policy)))
        .and_then(|policies| acyclic(&policies, context.snapshot, leftovers).map(|()| policies));
        let permissions = all(self
            .permissions
            .imported
            .iter()
            .map(|(field, permission)| context.permission(field, permission)));
        let texts = all(self
            .texts
            .imported
            .iter()
            .map(|(field, locale, texts)| context.texts(field, locale, texts)));
        let identity_providers = all(self
            .identity_providers
            .imported
            .iter()
            .map(|(field, provider)| context.identity_provider(field, provider)));
        let organizations = all(self
            .organizations
            .imported
            .iter()
            .zip(&self.organization_groups)
            .map(|((field, organization), groups)| {
                let groups = all(groups.imported.iter().map(|input| context.group(input)));
                both(context.organization(field, organization), groups).map(
                    |(organization, groups)| PlannedOrganization {
                        organization,
                        groups,
                    },
                )
            }));
        let (
            ((scopes, roles), (clients, (groups, users))),
            ((texts, (identity_providers, organizations)), (policies, permissions)),
        ) = both(
            both(both(scopes, roles), both(clients, both(groups, users))),
            both(
                both(texts, both(identity_providers, organizations)),
                both(policies, permissions),
            ),
        )?;
        Ok(Built {
            scopes,
            roles,
            clients,
            groups,
            users,
            texts,
            identity_providers,
            organizations,
            policies,
            permissions,
        })
    }
}

pub(super) fn select_scopes<'a>(
    scopes: &'a [ClientScopeDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Chosen<'a, ClientScopeDocument> {
    let exists = |name: &ScopeName| snapshot.scopes.contains_key(name);
    let entry = |name: &ScopeName| Entry::ClientScope { name: name.clone() };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(
        scopes,
        &FieldPath::member(member::CLIENT_SCOPES),
        member::NAME,
        |scope| scope.name.clone(),
        &judge,
    )
}

fn select_realm_roles<'a>(
    roles: &'a [RoleDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Chosen<'a, RoleDocument> {
    let exists = |name: &RoleName| snapshot.roles.contains_key(&(None, name.clone()));
    let entry = |name: &RoleName| Entry::Role {
        client: None,
        name: name.clone(),
    };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(
        roles,
        &FieldPath::member(member::ROLES),
        member::NAME,
        |role| role.name.clone(),
        &judge,
    )
}

pub(super) fn select_clients<'a>(
    clients: &'a [ClientDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Chosen<'a, ClientDocument> {
    let exists = |client_id: &ClientIdentifier| snapshot.clients.contains_key(client_id);
    let entry = |client_id: &ClientIdentifier| Entry::Client {
        client_id: client_id.clone(),
    };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(
        clients,
        &FieldPath::member(member::CLIENTS),
        member::CLIENT_ID,
        |client| client.client_id.clone(),
        &judge,
    )
}

/// The roles of an imported client: a new client has none yet, an overwritten one's are
/// overwritten too.
fn select_client_roles<'a>(
    field: &FieldPath,
    client: &'a ClientDocument,
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Chosen<'a, RoleDocument> {
    let key = |name: &RoleName| (Some(client.client_id.clone()), name.clone());
    let exists = |name: &RoleName| snapshot.roles.contains_key(&key(name));
    let entry = |name: &RoleName| Entry::Role {
        client: Some(client.client_id.clone()),
        name: name.clone(),
    };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(
        &client.roles,
        &field.at(member::ROLES),
        member::NAME,
        |role| role.name.clone(),
        &judge,
    )
}

/// Users the realm holds are never overwritten: with `overwrite` they are skipped.
fn select_users<'a>(
    users: &'a [UserDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Chosen<'a, UserDocument> {
    let exists = |username: &Username| snapshot.users.contains_key(username);
    let entry = |username: &Username| Entry::User {
        username: username.clone(),
    };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy: match strategy {
            ImportStrategy::Overwrite => ImportStrategy::Skip,
            kept => kept,
        },
    };
    select(
        users,
        &FieldPath::member(member::USERS),
        member::USERNAME,
        |user| user.username.clone(),
        &judge,
    )
}

fn select_policies<'a>(
    policies: &'a [PolicyDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Chosen<'a, PolicyDocument> {
    let exists = |name: &PolicyName| snapshot.policies.contains_key(name);
    let entry = |name: &PolicyName| Entry::Policy { name: name.clone() };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(
        policies,
        &FieldPath::member(member::POLICIES),
        member::NAME,
        |policy| policy.name.clone(),
        &judge,
    )
}

fn select_permissions<'a>(
    permissions: &'a [PermissionDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Chosen<'a, PermissionDocument> {
    let exists = |name: &PermissionName| snapshot.permissions.contains_key(name);
    let entry = |name: &PermissionName| Entry::Permission { name: name.clone() };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(
        permissions,
        &FieldPath::member(member::PERMISSIONS),
        member::NAME,
        |permission| permission.name.clone(),
        &judge,
    )
}

fn select_texts<'a>(
    localization: &'a BTreeMap<Locale, StringMap>,
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Selected<(FieldPath, &'a Locale, &'a StringMap)> {
    let exists = |locale: &Locale| snapshot.localization.contains_key(locale);
    let entry = |locale: &Locale| Entry::Localization {
        locale: locale.clone(),
    };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select_entries(
        localization,
        &FieldPath::member(member::LOCALIZATION),
        &judge,
    )
}

pub(super) fn select_identity_providers<'a>(
    providers: &'a [IdentityProviderDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Chosen<'a, IdentityProviderDocument> {
    let exists = |alias: &Alias| snapshot.identity_providers.contains_key(alias);
    let entry = |alias: &Alias| Entry::IdentityProvider {
        alias: alias.clone(),
    };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(
        providers,
        &FieldPath::member(member::IDENTITY_PROVIDERS),
        member::ALIAS,
        |provider| provider.alias.clone(),
        &judge,
    )
}

fn select_organizations<'a>(
    organizations: &'a [OrganizationDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Chosen<'a, OrganizationDocument> {
    let exists = |alias: &Alias| snapshot.organizations.contains_key(alias);
    let entry = |alias: &Alias| Entry::Organization {
        alias: alias.clone(),
    };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(
        organizations,
        &FieldPath::member(member::ORGANIZATIONS),
        member::ALIAS,
        |organization| organization.alias.clone(),
        &judge,
    )
}

/// The id the organization `alias` has, or gets from the import.
fn organization_id(snapshot: &Snapshot, alias: &Alias) -> OrganizationId {
    snapshot.organizations.get(alias).map_or_else(
        || ids::organization(snapshot.realm.id, alias),
        |held| held.id,
    )
}

/// The id the identity provider `alias` has, or gets from the import.
fn identity_provider_id(snapshot: &Snapshot, alias: &Alias) -> IdentityProviderId {
    snapshot.identity_providers.get(alias).map_or_else(
        || ids::identity_provider(snapshot.realm.id, alias),
        |held| held.id,
    )
}
