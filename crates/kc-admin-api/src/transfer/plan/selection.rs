use std::collections::BTreeMap;

use kc_model::{
    ClientId, ClientIdentifier, ClientScopeId, RealmId, RoleContainer, RoleId, RoleName, ScopeName,
    Username,
};

use super::entities::{Context, PlannedScope};
use super::names::Names;
use super::select::{GroupInput, GroupScope, Judge, Selected, select, select_groups};
use super::steps::Planned;
use super::{Entry, ImportStrategy, all, both, derived_name};
use crate::error::FieldErrors;
use crate::transfer::document::{
    ClientDocument, ClientScopeDocument, RealmDocument, RoleDocument, UserDocument,
};
use crate::transfer::snapshot::Snapshot;
use crate::vocabulary::{derivation, document as member, separator};

type Fresh<'a, T> = Selected<(String, &'a T)>;

/// The document's entities the import creates, each with its field in the document.
pub(super) struct Selection<'a> {
    realm: RealmId,
    scopes: Fresh<'a, ClientScopeDocument>,
    roles: Fresh<'a, RoleDocument>,
    clients: Fresh<'a, ClientDocument>,
    /// The roles of each new client, in the order of `clients`.
    client_roles: Vec<Fresh<'a, RoleDocument>>,
    groups: Selected<GroupInput<'a>>,
    users: Fresh<'a, UserDocument>,
}

impl<'a> Selection<'a> {
    /// The new entities of `document`; fails on repeated keys and, unless skipping, on keys
    /// the realm holds.
    pub(super) fn of(
        document: &'a RealmDocument,
        snapshot: &Snapshot,
        strategy: ImportStrategy,
    ) -> Result<Self, FieldErrors> {
        let clients = select_clients(&document.clients, snapshot, strategy);
        let client_roles = clients
            .fresh
            .iter()
            .map(|(field, client)| select_client_roles(field, client, strategy))
            .collect();
        let selection = Self {
            realm: snapshot.realm.id,
            scopes: select_scopes(&document.client_scopes, snapshot, strategy),
            roles: select_realm_roles(&document.roles, snapshot, strategy),
            clients,
            client_roles,
            groups: select_groups(
                &document.groups,
                member::GROUPS,
                None,
                &GroupScope {
                    realm: snapshot.realm.id,
                    existing: &snapshot.groups,
                    strategy,
                },
            ),
            users: select_users(&document.users, snapshot, strategy),
        };
        let errors = selection.errors();
        if errors.is_empty() {
            Ok(selection)
        } else {
            Err(errors)
        }
    }

    fn errors(&self) -> FieldErrors {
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
            .cloned()
            .collect()
    }

    /// The realm's entities and the new ones, by natural key.
    pub(super) fn names(&self, snapshot: &Snapshot) -> Names {
        let clients = self.client_ids();
        let new_scopes = self.scopes.fresh.iter().map(|(_, scope)| {
            let name = derived_name(derivation::CLIENT_SCOPE, scope.name.as_str());
            (
                scope.name.clone(),
                ClientScopeId::derived(self.realm, &name),
            )
        });
        let new_realm_roles = self.roles.fresh.iter().map(|(_, role)| {
            let name = derived_name(derivation::REALM_ROLE, role.name.as_str());
            (
                (None, role.name.clone()),
                RoleId::derived(self.realm, &name),
            )
        });
        let new_client_roles =
            self.clients
                .fresh
                .iter()
                .zip(&self.client_roles)
                .flat_map(|((_, client), roles)| {
                    let id = clients[&client.client_id];
                    roles.fresh.iter().map(move |(_, role)| {
                        let name = derived_name(derivation::CLIENT_ROLE, role.name.as_str());
                        (
                            (Some(client.client_id.clone()), role.name.clone()),
                            RoleId::derived(id, &name),
                        )
                    })
                });
        Names {
            scopes: snapshot
                .scopes
                .clone()
                .into_iter()
                .chain(new_scopes)
                .collect(),
            clients: snapshot
                .clients
                .clone()
                .into_iter()
                .chain(clients.clone())
                .collect(),
            roles: snapshot
                .roles
                .clone()
                .into_iter()
                .chain(new_realm_roles)
                .chain(new_client_roles)
                .collect(),
            groups: snapshot
                .groups
                .clone()
                .into_iter()
                .chain(
                    self.groups
                        .fresh
                        .iter()
                        .map(|input| (input.path.clone(), input.id)),
                )
                .collect(),
        }
    }

    fn client_ids(&self) -> BTreeMap<ClientIdentifier, ClientId> {
        self.clients
            .fresh
            .iter()
            .map(|(_, client)| {
                let name = derived_name(derivation::CLIENT, client.client_id.as_str());
                (
                    client.client_id.clone(),
                    ClientId::derived(self.realm, &name),
                )
            })
            .collect()
    }

    /// Every new entity built and checked, or every error.
    pub(super) fn planned(&self, context: &Context<'_>) -> Result<Planned, FieldErrors> {
        let scopes: Result<Vec<PlannedScope>, _> = all(self
            .scopes
            .fresh
            .iter()
            .map(|(field, scope)| context.scope(field, scope)));
        let roles = all(self.roles.fresh.iter().map(|(field, role)| {
            let id = context.names.roles[&(None, role.name.clone())];
            context.role(field, role, id, RoleContainer::Realm)
        }));
        let clients = all(self
            .clients
            .fresh
            .iter()
            .zip(&self.client_roles)
            .map(|((field, client), roles)| context.client(field, client, &roles.fresh)));
        let groups = all(self.groups.fresh.iter().map(|input| context.group(input)));
        let users = all(self
            .users
            .fresh
            .iter()
            .map(|(field, user)| context.user(field, user)));
        let ((scopes, roles), (clients, (groups, users))) =
            both(both(scopes, roles), both(clients, both(groups, users)))?;
        Ok(Planned {
            scopes,
            roles,
            clients,
            groups,
            users,
        })
    }
}

fn select_scopes<'a>(
    scopes: &'a [ClientScopeDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Fresh<'a, ClientScopeDocument> {
    let exists = |name: &ScopeName| snapshot.scopes.contains_key(name);
    let entry = |name: &ScopeName| Entry::ClientScope { name: name.clone() };
    let judge = Judge {
        key_member: member::NAME,
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(
        scopes,
        member::CLIENT_SCOPES,
        |scope| scope.name.clone(),
        &judge,
    )
}

fn role_entry(name: &RoleName) -> Entry {
    Entry::Role {
        client: None,
        name: name.clone(),
    }
}

fn select_realm_roles<'a>(
    roles: &'a [RoleDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Fresh<'a, RoleDocument> {
    let exists = |name: &RoleName| snapshot.roles.contains_key(&(None, name.clone()));
    let judge = Judge {
        key_member: member::NAME,
        exists: &exists,
        entry: &role_entry,
        strategy,
    };
    select(roles, member::ROLES, |role| role.name.clone(), &judge)
}

fn select_clients<'a>(
    clients: &'a [ClientDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Fresh<'a, ClientDocument> {
    let exists = |client_id: &ClientIdentifier| snapshot.clients.contains_key(client_id);
    let entry = |client_id: &ClientIdentifier| Entry::Client {
        client_id: client_id.clone(),
    };
    let judge = Judge {
        key_member: member::CLIENT_ID,
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(
        clients,
        member::CLIENTS,
        |client| client.client_id.clone(),
        &judge,
    )
}

/// The roles of a new client: none of them exists yet, but names must not repeat.
fn select_client_roles<'a>(
    field: &str,
    client: &'a ClientDocument,
    strategy: ImportStrategy,
) -> Fresh<'a, RoleDocument> {
    let judge = Judge {
        key_member: member::NAME,
        exists: &|_: &RoleName| false,
        entry: &role_entry,
        strategy,
    };
    let at = [field, separator::FIELD, member::ROLES].concat();
    select(&client.roles, &at, |role| role.name.clone(), &judge)
}

fn select_users<'a>(
    users: &'a [UserDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Fresh<'a, UserDocument> {
    let exists = |username: &Username| snapshot.users.contains_key(username);
    let entry = |username: &Username| Entry::User {
        username: username.clone(),
    };
    let judge = Judge {
        key_member: member::USERNAME,
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(users, member::USERS, |user| user.username.clone(), &judge)
}
