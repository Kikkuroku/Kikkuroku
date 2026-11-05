//! The WebAssembly components a document installs. They are planned and written before the rest
//! of the import, whose checks of users' profiles run the realm's validators.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use kc_crypto::fingerprint;
use kc_model::validation::{FieldPath, Refused, Validated, all, within};
use kc_model::{
    ExtensionModule, ExtensionSettings, Invalid, ModuleHash, ProviderId, RealmContext,
    RealmExtension, Timestamp,
};

use super::written::{Outcome, Written};
use super::{Entries, Entry, ImportPolicy, ImportStrategy, Pruning, ids};
use crate::components::InspectedComponent;
use crate::representation::ExtensionRepresentation;
use crate::transfer::document::ExtensionModuleDocument;
use crate::vocabulary::{document as member, field};

/// A module compiled and described, or why the server does not run it.
pub(crate) type Inspection = Result<Arc<dyn InspectedComponent>, String>;

/// What planning knows of the realm's components besides the document.
pub(crate) struct Installations<'a> {
    pub(crate) realm: RealmContext,
    pub(crate) existing: &'a [RealmExtension],
    /// The document's modules by hash, verified.
    pub(crate) modules: &'a BTreeMap<ModuleHash, &'a [u8]>,
    /// The modules of written components the realm holds already.
    pub(crate) held: &'a BTreeSet<ModuleHash>,
    /// The modules of written components, inspected.
    pub(crate) inspected: &'a BTreeMap<ModuleHash, Inspection>,
    /// The document's names the server provides itself.
    pub(crate) reserved: &'a BTreeSet<ProviderId>,
}

/// What importing components writes: the modules the realm lacks, then new and changed
/// installations, then deletions.
#[derive(Debug, Default)]
pub(crate) struct PlannedExtensions {
    pub(crate) modules: Vec<ExtensionModule>,
    pub(crate) created: Vec<RealmExtension>,
    pub(crate) updated: Vec<RealmExtension>,
    pub(crate) deleted: Vec<ProviderId>,
    pub(crate) entries: Entries,
}

impl PlannedExtensions {
    /// How many more installations the realm holds once the plan is written: the ones it
    /// creates less the ones it prunes in the same transaction.
    pub(crate) fn added_installations(&self) -> usize {
        self.created.len().saturating_sub(self.deleted.len())
    }

    pub(crate) fn writes(&self) -> bool {
        !(self.modules.is_empty()
            && self.created.is_empty()
            && self.updated.is_empty()
            && self.deleted.is_empty())
    }
}

enum Decision {
    Written(Box<Written<RealmExtension>>),
    Skipped(ProviderId),
}

/// The document's modules by hash, each hash computed again from its bytes, none larger than
/// `limit`.
pub(crate) fn verified_modules(
    documents: &[ExtensionModuleDocument],
    limit: Option<usize>,
) -> Validated<BTreeMap<ModuleHash, &[u8]>> {
    all(documents.iter().enumerate().map(|(index, document)| {
        let at = FieldPath::member(member::EXTENSION_MODULES).index(index);
        let bytes = document.module.0.as_slice();
        let refused = if documents
            .iter()
            .take(index)
            .any(|earlier| earlier.hash == document.hash)
        {
            Some(Refused::new(at.at(member::HASH), Invalid::Duplicate))
        } else if let Some(max) = limit.filter(|max| bytes.len() > *max) {
            Some(Refused::new(
                at.at(member::MODULE),
                Invalid::TooLong { max },
            ))
        } else if fingerprint(bytes) != document.hash.as_str() {
            Some(malformed(at.at(member::HASH), field::HASH_MISMATCH))
        } else {
            None
        };
        refused.map_or_else(
            || Ok((document.hash.clone(), bytes)),
            |refused| Err(vec![refused]),
        )
    }))
    .map(|modules| modules.into_iter().collect())
}

/// The modules of the components `documents` write: new installations, and the realm's when
/// `strategy` overwrites them.
pub(crate) fn written_modules(
    documents: &[ExtensionRepresentation],
    existing: &[RealmExtension],
    strategy: ImportStrategy,
) -> BTreeSet<ModuleHash> {
    documents
        .iter()
        .filter(|document| {
            strategy == ImportStrategy::Overwrite
                || !existing.iter().any(|held| held.name == document.name)
        })
        .map(|document| document.module.clone())
        .collect()
}

/// Plans installing `documents` as `policy` says, at `now`. Fails with every error at once.
pub(crate) fn plan_extensions(
    documents: &[ExtensionRepresentation],
    known: &Installations<'_>,
    policy: ImportPolicy,
    now: Timestamp,
) -> Validated<PlannedExtensions> {
    let decisions = all(documents
        .iter()
        .enumerate()
        .map(|(index, document)| decide(documents, index, document, known, policy.strategy, now)))?;
    let written: Vec<&Written<RealmExtension>> = decisions
        .iter()
        .filter_map(|decision| match decision {
            Decision::Written(written) => Some(written.as_ref()),
            Decision::Skipped(_) => None,
        })
        .collect();
    let deleted = pruned(documents, known, policy.pruning);
    let entry = |name: &ProviderId| Entry::Extension { name: name.clone() };
    let with = |wanted: Outcome| -> Vec<Entry> {
        written
            .iter()
            .filter(|written| written.outcome() == wanted)
            .map(|written| entry(&written.complete.name))
            .collect()
    };
    let entries = Entries {
        created: with(Outcome::Created),
        updated: with(Outcome::Updated),
        unchanged: with(Outcome::Unchanged),
        skipped: decisions
            .iter()
            .filter_map(|decision| match decision {
                Decision::Skipped(name) => Some(entry(name)),
                Decision::Written(_) => None,
            })
            .collect(),
        deleted: deleted.iter().map(entry).collect(),
    };
    let modules: BTreeMap<&ModuleHash, ExtensionModule> = written
        .iter()
        .filter(|written| written.outcome() != Outcome::Unchanged)
        .map(|written| &written.complete.module)
        .filter(|hash| !known.held.contains(*hash))
        .filter_map(|hash| {
            let bytes = known.modules.get(hash)?;
            let module = ExtensionModule::new(known.realm, hash.clone(), bytes.to_vec(), now);
            Some((hash, module))
        })
        .collect();
    Ok(PlannedExtensions {
        modules: modules.into_values().collect(),
        created: written
            .iter()
            .filter_map(|written| written.creation())
            .collect(),
        updated: written
            .iter()
            .filter_map(|written| written.update())
            .collect(),
        deleted,
        entries,
    })
}

/// The realm's components an import created that `documents` leave out, when `pruning`
/// deletes them.
fn pruned(
    documents: &[ExtensionRepresentation],
    known: &Installations<'_>,
    pruning: Pruning,
) -> Vec<ProviderId> {
    let realm = known.realm.realm_id();
    match pruning {
        Pruning::Keep => Vec::new(),
        Pruning::DeleteImported => known
            .existing
            .iter()
            .filter(|held| {
                held.id == ids::extension(realm, &held.name)
                    && !documents.iter().any(|document| document.name == held.name)
            })
            .map(|held| held.name.clone())
            .collect(),
    }
}

fn decide(
    documents: &[ExtensionRepresentation],
    index: usize,
    document: &ExtensionRepresentation,
    known: &Installations<'_>,
    strategy: ImportStrategy,
    now: Timestamp,
) -> Validated<Decision> {
    let at = FieldPath::member(member::EXTENSIONS).index(index);
    let name = at.at(member::NAME);
    if documents
        .iter()
        .take(index)
        .any(|earlier| earlier.name == document.name)
    {
        return Err(vec![Refused::new(name, Invalid::Duplicate)]);
    }
    if known.reserved.contains(&document.name) {
        return Err(vec![malformed(name, field::SERVER_PROVIDER)]);
    }
    let existing = known
        .existing
        .iter()
        .find(|held| held.name == document.name);
    match (existing, strategy) {
        (Some(_), ImportStrategy::Fail) => Err(vec![Refused::new(name, Invalid::Exists)]),
        (Some(held), ImportStrategy::Skip) => Ok(Decision::Skipped(held.name.clone())),
        (existing, _) => {
            let component = match known.inspected.get(&document.module) {
                Some(Ok(component)) => Ok(component),
                Some(Err(reason)) => Err(vec![malformed(at.at(member::MODULE), reason)]),
                None => Err(vec![malformed(
                    at.at(member::MODULE),
                    field::MISSING_MODULE,
                )]),
            }?;
            let kept =
                existing.map_or_else(ExtensionSettings::default, |held| held.settings.clone());
            let settings = document
                .settings(component.as_ref(), &kept)
                .map_err(|refusals| within(&at, refusals))?;
            Ok(Decision::Written(Box::new(written(
                document,
                existing,
                settings,
                known.realm,
                now,
            ))))
        }
    }
}

/// The installation `document` describes, replacing `existing`; an unchanged one keeps when it
/// was last updated.
fn written(
    document: &ExtensionRepresentation,
    existing: Option<&RealmExtension>,
    settings: ExtensionSettings,
    realm: RealmContext,
    now: Timestamp,
) -> Written<RealmExtension> {
    let Some(held) = existing else {
        return Written::whole(
            RealmExtension {
                enabled: document.enabled,
                settings,
                ..RealmExtension::new(
                    ids::extension(realm.realm_id(), &document.name),
                    realm,
                    document.name.clone(),
                    document.module.clone(),
                    now,
                )
            },
            None,
        );
    };
    let overwritten = RealmExtension {
        module: document.module.clone(),
        enabled: document.enabled,
        settings,
        ..held.clone()
    };
    let complete = if overwritten == *held {
        overwritten
    } else {
        RealmExtension {
            updated_at: now,
            ..overwritten
        }
    };
    Written::whole(complete, Some(held.clone()))
}

fn malformed(at: FieldPath, reason: &str) -> Refused {
    Refused::new(
        at,
        Invalid::Malformed {
            reason: reason.to_owned(),
        },
    )
}

#[cfg(test)]
mod tests;
