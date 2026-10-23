use std::collections::{BTreeMap, BTreeSet};

use kc_model::{
    ClientId, ClientIdentifier, ClientScopeId, GroupId, RoleContainer, RoleId, RoleName, ScopeName,
};

use super::{Entry, ImportPolicy, ImportStrategy, Pruning, Step, display_path, ids};
use crate::transfer::document::{GroupDocument, RealmDocument};
use crate::transfer::snapshot::{GroupPath, RoleKey, Snapshot};

/// The realm's entities an import deletes: created by an import, as their derived ids show, and
/// left out of the document since. Entities created otherwise always stay, and so does what the
/// document nests below an entity it skips.
#[derive(Debug, Default)]
pub(super) struct Leftovers {
    scopes: BTreeMap<ScopeName, ClientScopeId>,
    clients: BTreeMap<ClientIdentifier, ClientId>,
    /// Realm roles and roles of the clients the import overwrites.
    roles: BTreeMap<RoleKey, RoleId>,
    /// Groups whose subgroups are all deleted too.
    groups: BTreeMap<GroupPath, GroupId>,
}

impl Leftovers {
    pub(super) fn of(document: &RealmDocument, snapshot: &Snapshot, policy: ImportPolicy) -> Self {
        match policy.pruning {
            Pruning::Keep => Self::default(),
            Pruning::DeleteImported => Self {
                scopes: scopes(document, snapshot),
                clients: clients(document, snapshot),
                roles: realm_roles(document, snapshot)
                    .into_iter()
                    .chain(client_roles(document, snapshot, policy.strategy))
                    .collect(),
                groups: groups(document, snapshot, policy.strategy),
            },
        }
    }

    pub(super) fn keeps_scope(&self, name: &ScopeName) -> bool {
        !self.scopes.contains_key(name)
    }

    pub(super) fn keeps_client(&self, client_id: &ClientIdentifier) -> bool {
        !self.clients.contains_key(client_id)
    }

    /// Whether the role stays: it is not deleted, nor goes with its client.
    pub(super) fn keeps_role(&self, key: &RoleKey) -> bool {
        !self.roles.contains_key(key)
            && key
                .0
                .as_ref()
                .is_none_or(|client| self.keeps_client(client))
    }

    pub(super) fn keeps_group(&self, path: &GroupPath) -> bool {
        !self.groups.contains_key(path)
    }

    pub(super) fn entries(&self) -> Vec<Entry> {
        let scopes = self
            .scopes
            .keys()
            .map(|name| Entry::ClientScope { name: name.clone() });
        let roles = self.roles.keys().map(|(client, name)| Entry::Role {
            client: client.clone(),
            name: name.clone(),
        });
        let clients = self.clients.keys().map(|client_id| Entry::Client {
            client_id: client_id.clone(),
        });
        let groups = self.groups.keys().map(|path| Entry::Group {
            path: display_path(path),
        });
        scopes.chain(roles).chain(clients).chain(groups).collect()
    }

    /// The deletions; subgroups and the roles and service accounts of clients go along.
    pub(super) fn steps(&self) -> Vec<Step> {
        let groups = self
            .groups
            .iter()
            .filter(|(path, _)| parent(path).is_none_or(|parent| self.keeps_group(&parent)))
            .map(|(_, id)| Step::DeleteGroup(*id));
        let clients = self.clients.values().map(|id| Step::DeleteClient(*id));
        let roles = self.roles.values().map(|id| Step::DeleteRole(*id));
        let scopes = self.scopes.values().map(|id| Step::DeleteClientScope(*id));
        groups.chain(clients).chain(roles).chain(scopes).collect()
    }
}

fn scopes(document: &RealmDocument, snapshot: &Snapshot) -> BTreeMap<ScopeName, ClientScopeId> {
    let named: BTreeSet<&ScopeName> = document.client_scopes.iter().map(|s| &s.name).collect();
    snapshot
        .scopes
        .values()
        .filter(|scope| scope.id == ids::scope(snapshot.realm.id, &scope.name))
        .filter(|scope| !named.contains(&scope.name))
        .map(|scope| (scope.name.clone(), scope.id))
        .collect()
}

fn clients(document: &RealmDocument, snapshot: &Snapshot) -> BTreeMap<ClientIdentifier, ClientId> {
    let named: BTreeSet<&ClientIdentifier> =
        document.clients.iter().map(|c| &c.client_id).collect();
    snapshot
        .clients
        .values()
        .filter(|client| client.id == ids::client(snapshot.realm.id, &client.client_id))
        .filter(|client| !named.contains(&client.client_id))
        .map(|client| (client.client_id.clone(), client.id))
        .collect()
}

fn realm_roles(document: &RealmDocument, snapshot: &Snapshot) -> BTreeMap<RoleKey, RoleId> {
    let named: BTreeSet<RoleKey> = document
        .roles
        .iter()
        .map(|role| (None, role.name.clone()))
        .collect();
    snapshot
        .roles
        .iter()
        .filter(|(key, _)| key.0.is_none() && !named.contains(key))
        .filter(|(key, role)| role.id == ids::role(snapshot.realm.id, RoleContainer::Realm, &key.1))
        .map(|(key, role)| (key.clone(), role.id))
        .collect()
}

/// Roles of the clients the import overwrites; a skipped client keeps all of its roles.
fn client_roles(
    document: &RealmDocument,
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> BTreeMap<RoleKey, RoleId> {
    if strategy != ImportStrategy::Overwrite {
        return BTreeMap::new();
    }
    let overwritten: BTreeMap<&ClientIdentifier, (ClientId, BTreeSet<&RoleName>)> = document
        .clients
        .iter()
        .filter_map(|named| {
            let client = snapshot.clients.get(&named.client_id)?;
            let roles = named.roles.iter().map(|role| &role.name).collect();
            Some((&named.client_id, (client.id, roles)))
        })
        .collect();
    snapshot
        .roles
        .iter()
        .filter_map(|((client, name), role)| {
            let (owner, named) = overwritten.get(client.as_ref()?)?;
            let imported =
                role.id == ids::role(snapshot.realm.id, RoleContainer::Client(*owner), name);
            (imported && !named.contains(name)).then(|| ((client.clone(), name.clone()), role.id))
        })
        .collect()
}

/// Imported groups left out of the document, unless below a group the import skips or above a
/// group that stays.
fn groups(
    document: &RealmDocument,
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> BTreeMap<GroupPath, GroupId> {
    let named: BTreeSet<GroupPath> = paths(&document.groups, &GroupPath::new());
    let skipped: BTreeSet<&GroupPath> = if strategy == ImportStrategy::Skip {
        named
            .iter()
            .filter(|path| snapshot.groups.contains_key(*path))
            .collect()
    } else {
        BTreeSet::new()
    };
    let below_skipped =
        |path: &GroupPath| (1..path.len()).any(|depth| skipped.contains(&path[..depth].to_vec()));
    let candidates: BTreeMap<&GroupPath, GroupId> = snapshot
        .groups
        .iter()
        .filter(|(path, group)| {
            group.id == ids::group(snapshot.realm.id, group.parent_id, &group.name)
                && !named.contains(*path)
                && !below_skipped(path)
        })
        .map(|(path, group)| (path, group.id))
        .collect();
    candidates
        .iter()
        .filter(|(path, _)| {
            snapshot
                .groups
                .keys()
                .filter(|other| other.len() > path.len() && other.starts_with(path))
                .all(|below| candidates.contains_key(below))
        })
        .map(|(path, id)| ((*path).clone(), *id))
        .collect()
}

/// Every path of the tree `groups` below `parent`.
fn paths(groups: &[GroupDocument], parent: &GroupPath) -> BTreeSet<GroupPath> {
    groups
        .iter()
        .flat_map(|group| {
            let path: GroupPath = parent.iter().cloned().chain([group.name.clone()]).collect();
            let below = paths(&group.sub_groups, &path);
            [path].into_iter().chain(below)
        })
        .collect()
}

fn parent(path: &GroupPath) -> Option<GroupPath> {
    path.split_last()
        .map(|(_, parent)| parent.to_vec())
        .filter(|parent| !parent.is_empty())
}
