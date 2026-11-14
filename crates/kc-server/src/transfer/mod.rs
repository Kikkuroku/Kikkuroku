//! Realm documents from and to files: the `import` and `export` commands and the startup import
//! directory. They write no admin events, as no admin acts.

mod directory;
mod error;
mod export;
mod import;
mod providers;
mod tenant;

use std::io;
use std::path::Path;

use kc_admin_api::transfer::{
    DocumentFormat, ImportPolicy, ImportReport, ImportStrategy, Pruning, Run,
};
use kc_model::{RealmName, Tenant, TenantName};
use kc_storage::Store;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::fs;

use crate::config::ExistingRealms;

pub use self::directory::import_directory;
pub use self::error::TransferError;
pub use self::export::{export_document, export_tenant_document};
pub use self::import::import_document;
pub use self::providers::ImportProviders;
pub use self::tenant::import_tenant_document;

/// Starts the names of entries an import directory ignores, such as those mounting tools add.
pub(super) const HIDDEN_PREFIX: &str = ".";

/// What an import does with the realm of its document when it exists, and how it creates it
/// when it does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existing {
    /// Leave it as it is.
    Skip,
    /// Import into it under this policy.
    Import(ImportPolicy),
}

/// How a document is imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportMode {
    pub existing: Existing,
    /// For a new realm: what happens to the blueprint's entities the document names.
    pub strategy: ImportStrategy,
    pub run: Run,
}

impl ImportMode {
    /// How the user batches of a document are imported once its configuration is: into the
    /// realm, never pruning, and skipping users the realm holds where the document's own
    /// entities are overwritten (users are never overwritten).
    fn for_users(self) -> Self {
        let strategy = match self.strategy {
            ImportStrategy::Overwrite => ImportStrategy::Skip,
            kept => kept,
        };
        Self {
            existing: Existing::Import(ImportPolicy {
                strategy,
                pruning: Pruning::Keep,
            }),
            strategy,
            ..self
        }
    }

    /// What a startup import does: new realms take the document's entities over the blueprint's.
    fn at_startup(existing: ExistingRealms) -> Self {
        Self {
            existing: match existing {
                ExistingRealms::Skip => Existing::Skip,
                ExistingRealms::Converge => Existing::Import(ImportPolicy {
                    strategy: ImportStrategy::Overwrite,
                    pruning: Pruning::DeleteImported,
                }),
            },
            strategy: ImportStrategy::Overwrite,
            run: Run::Write,
        }
    }
}

/// What importing one document did.
#[derive(Debug, Clone)]
pub enum Outcome {
    /// The realm existed and was left as it is.
    Skipped(RealmName),
    Imported(ImportReport),
}

impl Outcome {
    fn log(&self, tenant: &str) {
        match self {
            Self::Skipped(realm) => tracing::info!(tenant, %realm, "realm exists, import skipped"),
            Self::Imported(report) => {
                tracing::info!(tenant, realm = ?report.realm.name, "realm document imported");
            }
        }
    }
}

/// The document at `path`, a realm or a tenant document, in YAML for `.yaml` and `.yml` files
/// and JSON otherwise.
pub async fn read_document<D: DeserializeOwned>(path: &Path) -> Result<D, TransferError> {
    let bytes = fs::read(path)
        .await
        .map_err(|error| TransferError::Read(path.to_owned(), error))?;
    DocumentFormat::of_path(path)
        .parse(&bytes)
        .map_err(|error| TransferError::Parse(path.to_owned(), error))
}

/// Writes `document` to `path` in `format`.
pub async fn write_document(
    path: &Path,
    document: &impl Serialize,
    format: DocumentFormat,
) -> Result<(), TransferError> {
    let bytes = format
        .render(document)
        .map_err(|error| TransferError::Write(path.to_owned(), io::Error::other(error)))?;
    fs::write(path, bytes)
        .await
        .map_err(|error| TransferError::Write(path.to_owned(), error))
}

pub(super) async fn tenant(store: &dyn Store, name: &str) -> Result<Tenant, TransferError> {
    let unknown = || TransferError::UnknownTenant(name.to_owned());
    let parsed = TenantName::parse(name).map_err(|_| unknown())?;
    let system = store.begin_system().await?;
    let found = system.tenants().get_by_name(&parsed).await?;
    system.rollback().await?;
    found.ok_or_else(unknown)
}
