use std::collections::BTreeMap;

use kc_model::{GroupId, RealmId};

use super::{Entry, ImportStrategy, derived_name, display_path, indexed};
use crate::error::{FieldError, FieldErrors};
use crate::transfer::document::GroupDocument;
use crate::transfer::snapshot::GroupPath;
use crate::vocabulary::{derivation, document as member};

const DUPLICATE: &str = "appears more than once in the document";
const EXISTS: &str = "already exists in the realm";

/// Document entities split by what the import does with them.
#[derive(Debug)]
pub(super) struct Selected<I> {
    /// New to the realm, to be created.
    pub(super) fresh: Vec<I>,
    pub(super) skipped: Vec<Entry>,
    pub(super) errors: FieldErrors,
}

impl<I> Selected<I> {
    fn merge(self, other: Self) -> Self {
        Self {
            fresh: self.fresh.into_iter().chain(other.fresh).collect(),
            skipped: self.skipped.into_iter().chain(other.skipped).collect(),
            errors: self.errors.into_iter().chain(other.errors).collect(),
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

/// The items of the list at `field` that are new, each with its field; items the realm holds
/// are skipped or refused by the strategy, and repeated keys are refused.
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
    let judged: Vec<(String, &T, &K, bool)> = items
        .iter()
        .zip(&keys)
        .enumerate()
        .map(|(index, (item, key))| (indexed(field, index), item, key, first[key] != index))
        .collect();
    let error = |field: &str, message: &str| {
        FieldError::new(
            [field, crate::vocabulary::separator::FIELD, judge.key_member].concat(),
            message,
        )
    };
    Selected {
        fresh: judged
            .iter()
            .filter(|(_, _, key, repeated)| !repeated && !(judge.exists)(key))
            .map(|(field, item, _, _)| (field.clone(), *item))
            .collect(),
        skipped: judged
            .iter()
            .filter(|(_, _, key, repeated)| {
                !repeated && (judge.exists)(key) && judge.strategy == ImportStrategy::Skip
            })
            .map(|(_, _, key, _)| (judge.entry)(key))
            .collect(),
        errors: judged
            .iter()
            .filter_map(|(field, _, key, repeated)| {
                if *repeated {
                    Some(error(field, DUPLICATE))
                } else {
                    ((judge.exists)(key) && judge.strategy == ImportStrategy::Fail)
                        .then(|| error(field, EXISTS))
                }
            })
            .collect(),
    }
}

/// A new group of the document, with the id it gets.
#[derive(Debug)]
pub(super) struct GroupInput<'a> {
    pub(super) field: String,
    pub(super) path: GroupPath,
    pub(super) id: GroupId,
    pub(super) parent: Option<GroupId>,
    pub(super) document: &'a GroupDocument,
}

/// Where groups are selected: the realm's group paths and the import strategy.
pub(super) struct GroupScope<'a> {
    pub(super) realm: RealmId,
    pub(super) existing: &'a BTreeMap<GroupPath, GroupId>,
    pub(super) strategy: ImportStrategy,
}

/// The new groups of the tree `groups` at `field` below `parent`, parents first. A group the
/// realm holds is skipped or refused with everything below it.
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
        fresh: Vec::new(),
        skipped: level.skipped,
        errors: level.errors,
    };
    level
        .fresh
        .into_iter()
        .map(|(field, document)| {
            let path = path_of(document);
            let id = GroupId::derived(
                parent.map_or(*scope.realm.as_uuid(), |(_, id)| *id.as_uuid()),
                &derived_name(derivation::GROUP, document.name.as_str()),
            );
            let below = select_groups(
                &document.sub_groups,
                &[
                    field.as_str(),
                    crate::vocabulary::separator::FIELD,
                    member::SUB_GROUPS,
                ]
                .concat(),
                Some((&path, id)),
                scope,
            );
            let input = GroupInput {
                field,
                path,
                id,
                parent: parent.map(|(_, id)| id),
                document,
            };
            Selected {
                fresh: [input].into_iter().chain(below.fresh).collect(),
                skipped: below.skipped,
                errors: below.errors,
            }
        })
        .fold(base, Selected::merge)
}
