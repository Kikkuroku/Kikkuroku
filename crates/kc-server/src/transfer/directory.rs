use std::collections::BTreeSet;
use std::fs::Metadata;
use std::path::{Path, PathBuf};

use futures::{StreamExt, TryStreamExt, future, stream};
use kc_admin_api::transfer::{DocumentFormat, RealmDocument};
use kc_model::Timestamp;
use kc_storage::Store;
use tokio::fs;
use tokio_stream::wrappers::ReadDirStream;

use crate::config::ImportConfig;

use super::error::TransferError;
use super::import::import_document;
use super::providers::ImportProviders;
use super::{HIDDEN_PREFIX, ImportMode, Outcome, read_document};

/// Imports every document of the configured directory, tenant by tenant and file by file in
/// name order, each in its own transaction; stops at the first failure.
pub async fn import_directory(
    store: &dyn Store,
    config: &ImportConfig,
    providers: &ImportProviders,
    now: Timestamp,
) -> Result<Vec<(String, Outcome)>, TransferError> {
    let Some(directory) = &config.directory else {
        return Ok(Vec::new());
    };
    let mode = ImportMode::at_startup(config.existing);
    let tenants = entries(directory, Wanted::Directories).await?;
    stream::iter(tenants)
        .then(|tenant_directory| async move {
            let tenant_name = tenant_directory
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let documents = entries(&tenant_directory, Wanted::Documents).await?;
            stream::iter(documents)
                .then(|path| {
                    let tenant_name = tenant_name.clone();
                    async move {
                        let document: RealmDocument = read_document(&path).await?;
                        if document.realm.name.is_none() {
                            return Err(TransferError::Unnamed(path));
                        }
                        let outcome =
                            import_document(store, &tenant_name, &document, mode, providers, now)
                                .await?;
                        outcome.log(&tenant_name);
                        Ok((tenant_name, outcome))
                    }
                })
                .try_collect::<Vec<_>>()
                .await
        })
        .try_concat()
        .await
}

/// What a startup import reads from a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wanted {
    /// Tenant directories.
    Directories,
    /// Realm documents: `.json`, `.yaml` or `.yml` files.
    Documents,
}

impl Wanted {
    fn admits(self, metadata: &Metadata, path: &Path) -> bool {
        let hidden = path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with(HIDDEN_PREFIX));
        !hidden
            && match self {
                Self::Directories => metadata.is_dir(),
                Self::Documents => metadata.is_file() && DocumentFormat::is_document(path),
            }
    }
}

/// The entries of `directory` that are `wanted`, by name; links are followed.
async fn entries(directory: &Path, wanted: Wanted) -> Result<Vec<PathBuf>, TransferError> {
    let unreadable = |error| TransferError::Read(directory.to_owned(), error);
    let read = fs::read_dir(directory).await.map_err(unreadable)?;
    let admitted: BTreeSet<PathBuf> = ReadDirStream::new(read)
        .and_then(|entry| async move {
            let path = entry.path();
            let metadata = fs::metadata(&path).await?;
            Ok(wanted.admits(&metadata, &path).then_some(path))
        })
        .try_filter_map(future::ok)
        .try_collect()
        .await
        .map_err(unreadable)?;
    Ok(admitted.into_iter().collect())
}
