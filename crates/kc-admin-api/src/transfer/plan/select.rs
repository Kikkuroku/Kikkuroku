use std::collections::BTreeMap;

use kc_model::validation::{FieldPath, Refusals, Refused};
use kc_model::{Alias, Group, GroupId, Invalid, OrganizationId, RealmId};

use super::{Entry, ImportStrategy, display_path, ids};
use crate::transfer::document::GroupDocument;
use crate::transfer::snapshot::GroupPath;
use crate::vocabulary::document as member;

/// Document entities split by what the import does with them.
#[derive(Debug)]
pub(super) struct Selected<I> {
    /// Written by the import: new to the realm, or replacing the realm's entity.
    pub(super) imported: Vec<I>,
    pub(super) skipped: Vec<Entry>,
    pub(super) errors: Refusals,
}

impl<I> Selected<I> {
    /// This selection followed by `other`, appended to this one's lists: folding `n` selections
    /// moves each item once.
    fn merge(self, other: Self) -> Self {
        let Self {
            mut imported,
            mut skipped,
            mut errors,
        } = self;
        imported.extend(other.imported);
        skipped.extend(other.skipped);
        errors.extend(other.errors);
        Self {
            imported,
            skipped,
            errors,
        }
    }
}

impl<I> Default for Selected<I> {
    fn default() -> Self {
        Self {
            imported: Vec::new(),
            skipped: Vec::new(),
            errors: Vec::new(),
        }
    }
}

/// How keys are judged: by the realm's entities and the import strategy.
pub(super) struct Judge<'k, K> {
    pub(super) exists: &'k dyn Fn(&K) -> bool,
    pub(super) entry: &'k dyn Fn(&K) -> Entry,
    pub(super) strategy: ImportStrategy,
}

/// What an import does with one item of a list.
enum Verdict {
    Import,
    Skip(Entry),
    Refuse(Invalid),
}

impl<K> Judge<'_, K> {
    fn verdict(&self, key: &K, repeated: bool) -> Verdict {
        if repeated {
            return Verdict::Refuse(Invalid::Duplicate);
        }
        match (self.strategy, (self.exists)(key)) {
            (_, false) | (ImportStrategy::Overwrite, true) => Verdict::Import,
            (ImportStrategy::Skip, true) => Verdict::Skip((self.entry)(key)),
            (ImportStrategy::Fail, true) => Verdict::Refuse(Invalid::Exists),
        }
    }

    /// `item` imported, skipped, or refused at `refused_at`.
    fn selected<I>(&self, key: &K, repeated: bool, item: I, refused_at: FieldPath) -> Selected<I> {
        match self.verdict(key, repeated) {
            Verdict::Import => Selected {
                imported: vec![item],
                ..Selected::default()
            },
            Verdict::Skip(entry) => Selected {
                skipped: vec![entry],
                ..Selected::default()
            },
            Verdict::Refuse(violation) => Selected {
                errors: vec![Refused::new(refused_at, violation)],
                ..Selected::default()
            },
        }
    }
}

/// The items of the list at `field` the import writes, each with its field; items the realm
/// holds are overwritten, skipped or refused by the strategy, and repeated keys are refused at
/// the key's member within the item, `key_member` (e.g. `clientId`).
pub(super) fn select<'a, T, K: Ord>(
    items: &'a [T],
    field: &FieldPath,
    key_member: &str,
    key: impl Fn(&T) -> K,
    judge: &Judge<'_, K>,
) -> Selected<(FieldPath, &'a T)> {
    let keys: Vec<K> = items.iter().map(key).collect();
    let first: BTreeMap<&K, usize> = keys
        .iter()
        .enumerate()
        .rev()
        .map(|(index, key)| (key, index))
        .collect();
    items
        .iter()
        .zip(&keys)
        .enumerate()
        .map(|(index, (item, key))| {
            let at = field.index(index);
            let refused_at = at.at(key_member);
            judge.selected(key, first.get(key) != Some(&index), (at, item), refused_at)
        })
        .fold(Selected::default(), Selected::merge)
}

/// The entries of the map at `field` the import writes, each with its field; entries the realm
/// holds are overwritten, skipped or refused by the strategy.
pub(super) fn select_entries<'a, K: Ord + AsRef<str>, V>(
    entries: &'a BTreeMap<K, V>,
    field: &FieldPath,
    judge: &Judge<'_, K>,
) -> Selected<(FieldPath, &'a K, &'a V)> {
    entries
        .iter()
        .map(|(key, value)| {
            let at = field.at(key.as_ref());
            judge.selected(key, false, (at.clone(), key, value), at)
        })
        .fold(Selected::default(), Selected::merge)
}

/// A group of the document the import writes, with the id it has or gets.
#[derive(Debug)]
pub(super) struct GroupInput<'a> {
    pub(super) field: FieldPath,
    pub(super) path: GroupPath,
    pub(super) id: GroupId,
    pub(super) parent: Option<GroupId>,
    pub(super) organization: Option<OrganizationId>,
    /// The group it replaces.
    pub(super) current: Option<Group>,
    pub(super) document: &'a GroupDocument,
}

/// Where groups are selected: the realm's or an organization's groups by path, and the import
/// strategy.
pub(super) struct GroupScope<'a> {
    pub(super) realm: RealmId,
    /// The organization the groups belong to, by alias and id; none for realm groups.
    pub(super) organization: Option<(&'a Alias, OrganizationId)>,
    pub(super) existing: &'a BTreeMap<GroupPath, Group>,
    pub(super) strategy: ImportStrategy,
}

/// The groups of the tree `groups` at `field` below `parent` the import writes, parents first.
/// A group the realm holds is overwritten, or skipped or refused with everything below it.
pub(super) fn select_groups<'a>(
    groups: &'a [GroupDocument],
    field: &FieldPath,
    parent: Option<(&GroupPath, GroupId)>,
    scope: &GroupScope<'_>,
) -> Selected<GroupInput<'a>> {
    let path_of = |group: &GroupDocument| -> GroupPath {
        parent
            .map(|(path, _)| path.clone())
            .unwrap_or_default()
            .into_iter()
            .chain([group.name.clone()])
            .collect()
    };
    let exists = |path: &GroupPath| scope.existing.contains_key(path);
    let entry = |path: &GroupPath| match scope.organization {
        None => Entry::Group {
            path: display_path(path),
        },
        Some((alias, _)) => Entry::OrganizationGroup {
            organization: alias.clone(),
            path: display_path(path),
        },
    };
    let organization = scope.organization.map(|(_, id)| id);
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy: scope.strategy,
    };
    let level = select(groups, field, member::NAME, path_of, &judge);
    let base = Selected {
        imported: Vec::new(),
        skipped: level.skipped,
        errors: level.errors,
    };
    level
        .imported
        .into_iter()
        .map(|(field, document)| {
            let path = path_of(document);
            let parent_id = parent.map(|(_, id)| id);
            let current = scope.existing.get(&path).cloned();
            let id = current.as_ref().map_or_else(
                || ids::group(scope.realm, organization, parent_id, &document.name),
                |group| group.id,
            );
            let below = select_groups(
                &document.sub_groups,
                &field.at(member::SUB_GROUPS),
                Some((&path, id)),
                scope,
            );
            let input = GroupInput {
                field,
                path,
                id,
                parent: parent_id,
                organization,
                current,
                document,
            };
            Selected {
                imported: [input].into_iter().chain(below.imported).collect(),
                skipped: below.skipped,
                errors: below.errors,
            }
        })
        .fold(base, Selected::merge)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merging_appends_without_moving_what_was_selected() {
        const ROOM: usize = 64;
        let first = Selected {
            imported: {
                let mut imported = Vec::with_capacity(ROOM);
                imported.push(1_u8);
                imported
            },
            ..Selected::default()
        };
        let kept = first.imported.as_ptr();
        let merged = first.merge(Selected {
            imported: vec![2, 3],
            ..Selected::default()
        });
        assert_eq!(merged.imported, [1, 2, 3]);
        assert_eq!(merged.imported.as_ptr(), kept);
    }
}
