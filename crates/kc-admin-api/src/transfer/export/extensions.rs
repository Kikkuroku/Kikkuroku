use std::collections::BTreeSet;

use futures::{TryStreamExt, stream};
use kc_model::{ExtensionModule, ModuleHash, RealmContext, RealmExtension};
use kc_storage::{StorageResult, TenantTransaction};

use super::{Contents, Secrets, sorted};
use crate::representation::ExtensionRepresentation;
use crate::transfer::document::ExtensionModuleDocument;

/// The realm's installations, and the modules they run.
pub(super) async fn load(
    tx: &dyn TenantTransaction,
    ctx: RealmContext,
) -> StorageResult<(Vec<RealmExtension>, Vec<ExtensionModule>)> {
    let extensions = tx.extensions().list(ctx).await?;
    let hashes: BTreeSet<ModuleHash> = extensions
        .iter()
        .map(|extension| extension.module.clone())
        .collect();
    let modules = stream::iter(hashes.into_iter().map(Ok))
        .and_then(|hash| async move { tx.extensions().get_module(ctx, &hash).await })
        .try_filter_map(|module| async move { Ok(module) })
        .try_collect()
        .await?;
    Ok((extensions, modules))
}

/// The installations of `contents` by name.
pub(super) fn installations(contents: &Contents, secrets: Secrets) -> Vec<ExtensionRepresentation> {
    sorted(
        contents
            .extensions
            .iter()
            .map(|extension| document(extension, secrets))
            .collect(),
        |extension| extension.name.clone(),
    )
}

/// The modules the installations of `contents` run, by hash.
pub(super) fn modules(contents: &Contents) -> Vec<ExtensionModuleDocument> {
    sorted(
        contents
            .modules
            .iter()
            .map(ExtensionModuleDocument::from)
            .collect(),
        |module| module.hash.clone(),
    )
}

/// `extension` as its document shows it, its secret settings in plain text when secrets are
/// exported.
fn document(extension: &RealmExtension, secrets: Secrets) -> ExtensionRepresentation {
    let shown = ExtensionRepresentation::from(extension);
    match secrets {
        Secrets::Omitted => shown,
        Secrets::Included => ExtensionRepresentation {
            settings: extension.settings.plain(),
            ..shown
        },
    }
}
