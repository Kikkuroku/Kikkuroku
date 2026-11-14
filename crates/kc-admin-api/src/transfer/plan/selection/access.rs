use kc_model::validation::FieldPath;
use kc_model::{ClientIdentifier, RoleName, ScopeName};

use super::super::select::{Judge, select};
use super::super::{Entry, ImportStrategy};
use crate::transfer::document::{ClientDocument, ClientScopeDocument, RoleDocument};
use crate::transfer::snapshot::Snapshot;
use crate::vocabulary::document as member;

use super::Chosen;

pub(in crate::transfer::plan) fn select_scopes<'a>(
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

pub(super) fn select_realm_roles<'a>(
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

pub(in crate::transfer::plan) fn select_clients<'a>(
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
pub(super) fn select_client_roles<'a>(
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
