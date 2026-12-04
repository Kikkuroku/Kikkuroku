use std::collections::{BTreeMap, BTreeSet};

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{ExtensionModule, ModuleHash, ProviderId, Quota, RealmContext};
use kc_storage::{StorageResult, TenantTransaction};

use super::document::RealmDocument;
use super::plan::{
    Entries, ImportPolicy, Inspection, Installations, PlannedExtensions, Pruning, plan_extensions,
    verified_modules, written_modules,
};
use super::run::ImportRun;
use crate::components::RealmComponents;
use crate::error::AdminError;
use crate::quota::admit;
use crate::scanning::admitted;

/// What installing a document's components did.
#[derive(Debug, Default)]
pub(super) struct Installed {
    pub(super) entries: Entries,
    /// Whether anything was written.
    pub(super) writes: bool,
}

/// Writes the WebAssembly components `document` installs into `realm` within `tx`, dry runs
/// included, which the caller rolls back.
pub(super) async fn install(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    document: &RealmDocument,
    policy: ImportPolicy,
    run: ImportRun<'_>,
) -> Result<Installed, AdminError> {
    if document.extensions.is_empty() && policy.pruning == Pruning::Keep {
        return Ok(Installed::default());
    }
    let components = run.components;
    let modules = verified_modules(&document.extension_modules, components.module_limit())
        .map_err(AdminError::validation)?;
    let existing = tx.extensions().list(realm).await?;
    let wanted = written_modules(&document.extensions, &existing, policy.strategy);
    let held = held(tx, realm, &wanted).await?;
    let inspected = inspected(components, realm, &wanted, &modules, &held).await;
    let reserved: BTreeSet<ProviderId> = document
        .extensions
        .iter()
        .map(|extension| extension.name.clone())
        .filter(|name| components.provides(name))
        .collect();
    let known = Installations {
        realm,
        existing: &existing,
        modules: &modules,
        held: &held.keys().cloned().collect(),
        inspected: &inspected,
        reserved: &reserved,
    };
    let planned = plan_extensions(&document.extensions, &known, policy, run.now)
        .map_err(AdminError::validation)?;
    let more = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
    admit(
        tx,
        run.quotas,
        Quota::Extensions,
        more(planned.added_installations()),
    )
    .await?;
    let bytes = planned
        .modules
        .iter()
        .map(|module| module.bytes.len())
        .sum();
    admit(tx, run.quotas, Quota::ExtensionModuleBytes, more(bytes)).await?;
    stream::iter(planned.modules.iter().map(Ok))
        .try_for_each(|module| admitted(run.scanner, &module.bytes))
        .await?;
    let writes = planned.writes();
    let entries = written(tx, realm, planned).await?;
    Ok(Installed { entries, writes })
}

/// The modules among `hashes` the realm holds.
async fn held(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    hashes: &BTreeSet<ModuleHash>,
) -> StorageResult<BTreeMap<ModuleHash, ExtensionModule>> {
    stream::iter(hashes.iter().map(Ok))
        .and_then(|hash| async move { tx.extensions().get_module(realm, hash).await })
        .try_filter_map(
            |module| async move { Ok(module.map(|module| (module.hash.clone(), module))) },
        )
        .try_collect()
        .await
}

/// Each of `hashes` the document or the realm has bytes for, compiled and described.
async fn inspected(
    components: &dyn RealmComponents,
    realm: RealmContext,
    hashes: &BTreeSet<ModuleHash>,
    modules: &BTreeMap<ModuleHash, &[u8]>,
    held: &BTreeMap<ModuleHash, ExtensionModule>,
) -> BTreeMap<ModuleHash, Inspection> {
    stream::iter(hashes)
        .filter_map(|hash| async move {
            let bytes = modules
                .get(hash)
                .map(|bytes| bytes.to_vec())
                .or_else(|| held.get(hash).map(|module| module.bytes.clone()))?;
            let inspection = components.inspect(realm.tenant_id(), hash, bytes).await;
            Some((hash.clone(), inspection))
        })
        .collect()
        .await
}

/// Writes `planned` and answers its entries.
async fn written(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    planned: PlannedExtensions,
) -> StorageResult<Entries> {
    let extensions = tx.extensions();
    stream::iter(planned.modules.into_iter().map(Ok))
        .try_for_each(|module| extensions.put_module(module))
        .await?;
    stream::iter(planned.created.into_iter().map(Ok))
        .try_for_each(|extension| async move { extensions.create(extension).await.map(drop) })
        .await?;
    stream::iter(planned.updated.into_iter().map(Ok))
        .try_for_each(|extension| async move { extensions.update(extension).await.map(drop) })
        .await?;
    stream::iter(planned.deleted.iter().map(Ok))
        .try_for_each(|name| async move { extensions.delete(realm, name).await.map(drop) })
        .await?;
    Ok(planned.entries)
}
