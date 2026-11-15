use std::collections::{BTreeMap, BTreeSet};

use kc_model::{ClientId, ClientIdentifier, GroupId, RoleContainer, RoleId, RoleName};

use super::super::{ImportStrategy, ids};
use crate::transfer::document::{GroupDocument, RealmDocument};
use crate::transfer::snapshot::{GroupPath, RoleKey, Snapshot};

/// Roles of the clients the import overwrites; a skipped client keeps all of its roles.
pub(super) fn client_roles(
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
pub(super) fn groups(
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
    let below_skipped = |path: &GroupPath| {
        (1..path.len()).any(|depth| {
            path.get(..depth)
                .is_some_and(|ancestor| skipped.contains(&ancestor.to_vec()))
        })
    };
    let candidates: BTreeMap<&GroupPath, GroupId> = snapshot
        .groups
        .iter()
        .filter(|(path, group)| {
            group.id == ids::group(snapshot.realm.id, None, group.parent_id, &group.name)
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

pub(super) fn parent(path: &GroupPath) -> Option<GroupPath> {
    path.split_last()
        .map(|(_, parent)| parent.to_vec())
        .filter(|parent| !parent.is_empty())
}
