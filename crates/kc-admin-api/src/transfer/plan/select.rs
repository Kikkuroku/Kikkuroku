use std::collections::BTreeMap;

use kc_model::{Group, GroupId, RealmId};

use super::{Entry, ImportStrategy, display_path, ids, indexed};
use crate::error::{FieldError, FieldErrors};
use crate::transfer::document::GroupDocument;
use crate::transfer::snapshot::GroupPath;
use crate::vocabulary::{document as member, separator};

const DUPLICATE: &str = "appears more than once in the document";
const EXISTS: &str = "already exists in the realm";

/// Document entities split by what the import does with them.
#[derive(Debug)]
pub(super) struct Selected<I> {
    /// Written by the import: new to the realm, or replacing the realm's entity.
    pub(super) imported: Vec<I>,
    pub(super) skipped: Vec<Entry>,
    pub(super) errors: FieldErrors,
}

impl<I> Selected<I> {
    fn merge(self, other: Self) -> Self {
        Self {
            imported: self.imported.into_iter().chain(other.imported).collect(),
            skipped: self.skipped.into_iter().chain(other.skipped).collect(),
            errors: self.errors.into_iter().chain(other.errors).collect(),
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

/// How the keys of a list are judged: by the realm's entities and the import strategy.
pub(super) struct Judge<'k, K> {
    /// The field of the key within an item, e.g. `clientId`.
    pub(super) key_member: &'static str,
    pub(super) exists: &'k dyn Fn(&K) -> bool,
    pub(super) entry: &'k dyn Fn(&K) -> Entry,
    pub(super) strategy: ImportStrategy,
}

/// What an import does with one item of a list.
enum Verdict {
    Import,
    Skip(Entry),
    Refuse(&'static str),
}

impl<K> Judge<'_, K> {
    fn verdict(&self, key: &K, repeated: bool) -> Verdict {
        if repeated {
            return Verdict::Refuse(DUPLICATE);
        }
        match (self.strategy, (self.exists)(key)) {
            (_, false) | (ImportStrategy::Overwrite, true) => Verdict::Import,
            (ImportStrategy::Skip, true) => Verdict::Skip((self.entry)(key)),
            (ImportStrategy::Fail, true) => Verdict::Refuse(EXISTS),
        }
    }
}

/// The items of the list at `field` the import writes, each with its field; items the realm
/// holds are overwritten, skipped or refused by the strategy, and repeated keys are refused.
pub(super) fn select<'a, T, K: Ord>(
    items: &'a [T],
    field: &str,
    key: impl Fn(&T) -> K,
    judge: &Judge<'_, K>,
) -> Selected<(String, &'a T)> {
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
            let at = indexed(field, index);
            match judge.verdict(key, first[key] != index) {
                Verdict::Import => Selected {
                    imported: vec![(at, item)],
                    ..Selected::default()
                },
                Verdict::Skip(entry) => Selected {
                    skipped: vec![entry],
                    ..Selected::default()
                },
                Verdict::Refuse(message) => Selected {
                    errors: vec![FieldError::new(
                        [at.as_str(), separator::FIELD, judge.key_member].concat(),
                        message,
                    )],
                    ..Selected::default()
                },
            }
        })
        .fold(Selected::default(), Selected::merge)
}

/// A group of the document the import writes, with the id it has or gets.
#[derive(Debug)]
pub(super) struct GroupInput<'a> {
    pub(super) field: String,
    pub(super) path: GroupPath,
    pub(super) id: GroupId,
    pub(super) parent: Option<GroupId>,
    pub(super) document: &'a GroupDocument,
}

/// Where groups are selected: the realm's groups by path and the import strategy.
pub(super) struct GroupScope<'a> {
    pub(super) realm: RealmId,
    pub(super) existing: &'a BTreeMap<GroupPath, Group>,
    pub(super) strategy: ImportStrategy,
}

/// The groups of the tree `groups` at `field` below `parent` the import writes, parents first.
/// A group the realm holds is overwritten, or skipped or refused with everything below it.
pub(super) fn select_groups<'a>(
    groups: &'a [GroupDocument],
    field: &str,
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
    let entry = |path: &GroupPath| Entry::Group {
        path: display_path(path),
    };
    let judge = Judge {
        key_member: member::NAME,
        exists: &exists,
        entry: &entry,
        strategy: scope.strategy,
    };
    let level = select(groups, field, path_of, &judge);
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
            let id = scope.existing.get(&path).map_or_else(
                || ids::group(scope.realm, parent_id, &document.name),
                |group| group.id,
            );
            let below = select_groups(
                &document.sub_groups,
                &[field.as_str(), separator::FIELD, member::SUB_GROUPS].concat(),
                Some((&path, id)),
                scope,
            );
            let input = GroupInput {
                field,
                path,
                id,
                parent: parent_id,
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
