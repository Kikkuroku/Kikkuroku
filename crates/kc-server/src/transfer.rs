//! Realm documents from and to files: the `import` and `export` commands and the startup import
//! directory. They write no admin events, as no admin acts.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::fs::Metadata;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use futures::{StreamExt, TryStreamExt, future, stream};
use kc_admin_api::AdminError;
use kc_admin_api::Tenancy;
use kc_admin_api::components::{NoRealmComponents, RealmComponents};
use kc_admin_api::transfer::{
    DocumentError, DocumentFormat, ExportOptions, ImportPolicy, ImportReport, ImportRun,
    ImportStrategy, Pruning, RealmDocument, Run, TenantDocument, TenantImport, USERS_PER_IMPORT,
    export_realm, export_tenant, import_into, import_new, import_tenant,
};
use kc_broker::Presets;
use kc_core::malware::MalwareScanner;
use kc_core::user_profile::ValidatorRegistry;
use kc_crypto::{HashVerifiers, PasswordHashing};
use kc_model::{RealmName, Tenant, TenantLimits, TenantName, Timestamp};
use kc_storage::{StorageError, Store, TenantTransaction};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::fs;
use tokio_stream::wrappers::ReadDirStream;

use crate::config::{ExistingRealms, ImportConfig, ServerConfig};

/// Starts the names of entries an import directory ignores, such as those mounting tools add.
const HIDDEN_PREFIX: &str = ".";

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

/// Why a transfer failed.
#[derive(Debug)]
pub enum TransferError {
    Read(PathBuf, io::Error),
    Write(PathBuf, io::Error),
    Parse(PathBuf, DocumentError),
    UnknownTenant(String),
    UnknownRealm(String),
    /// A document without a realm name.
    Unnamed(PathBuf),
    /// A dry run of a tenant document naming a tenant that does not exist yet.
    DryRunOfNewTenant(String),
    Storage(StorageError),
    Refused(AdminError),
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(path, error) => write!(f, "cannot read {}: {error}", path.display()),
            Self::Write(path, error) => write!(f, "cannot write {}: {error}", path.display()),
            Self::Parse(path, error) => {
                write!(f, "{} is no realm document: {error}", path.display())
            }
            Self::UnknownTenant(name) => write!(f, "no tenant {name}"),
            Self::UnknownRealm(name) => write!(f, "no realm {name}"),
            Self::Unnamed(path) => write!(f, "{} names no realm", path.display()),
            Self::DryRunOfNewTenant(name) => {
                write!(f, "no tenant {name}: dry runs need an existing tenant")
            }
            Self::Storage(error) => error.fmt(f),
            Self::Refused(error) => error.fmt(f).and_then(|()| {
                error
                    .field_errors()
                    .iter()
                    .try_for_each(|refused| write!(f, "\n  {}: {}", refused.at(), refused.text()))
            }),
        }
    }
}

impl Error for TransferError {}

impl From<StorageError> for TransferError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<AdminError> for TransferError {
    fn from(error: AdminError) -> Self {
        Self::Refused(error)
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

async fn tenant(store: &dyn Store, name: &str) -> Result<Tenant, TransferError> {
    let unknown = || TransferError::UnknownTenant(name.to_owned());
    let parsed = TenantName::parse(name).map_err(|_| unknown())?;
    let system = store.begin_system().await?;
    let found = system.tenants().get_by_name(&parsed).await?;
    system.rollback().await?;
    found.ok_or_else(unknown)
}

/// What imports build identity providers from, check user profiles with and count against.
#[derive(Clone)]
pub struct ImportProviders {
    pub presets: Presets,
    pub validators: ValidatorRegistry,
    /// What imported password hashes have to be checkable with.
    pub verifiers: HashVerifiers,
    /// The limits of tenants without their own.
    pub default_limits: TenantLimits,
    /// What compiles the modules of realms' WebAssembly components.
    pub components: Arc<dyn RealmComponents>,
    /// What the modules imports write are scanned with; none leaves them unscanned.
    pub scanner: Option<Arc<dyn MalwareScanner>>,
}

impl fmt::Debug for ImportProviders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(stringify!(ImportProviders))
            .field(stringify!(presets), &self.presets)
            .field(stringify!(validators), &self.validators)
            .field(stringify!(verifiers), &self.verifiers)
            .field(stringify!(default_limits), &self.default_limits)
            .finish_non_exhaustive()
    }
}

impl Default for ImportProviders {
    /// The built-in presets, validators and password verifiers, and no realms' components.
    fn default() -> Self {
        Self {
            presets: Presets::built_in(),
            validators: ValidatorRegistry::new(),
            verifiers: HashVerifiers::built_in(),
            default_limits: TenantLimits::default(),
            components: Arc::new(NoRealmComponents),
            scanner: None,
        }
    }
}

impl ImportProviders {
    #[must_use]
    pub fn with_default_limits(self, default_limits: TenantLimits) -> Self {
        Self {
            default_limits,
            ..self
        }
    }

    #[must_use]
    pub fn with_scanner(self, scanner: Option<Arc<dyn MalwareScanner>>) -> Self {
        Self { scanner, ..self }
    }
}

/// Imports `document` into the tenant `tenant_name` as `mode` says: in one transaction, or, with
/// more than [`USERS_PER_IMPORT`] users, its configuration in one and then its users in batches
/// of that size, each in its own; a failing batch stops the import and keeps the batches before
/// it. A dry run plans everything in one transaction.
pub async fn import_document(
    store: &dyn Store,
    tenant_name: &str,
    document: &RealmDocument,
    mode: ImportMode,
    providers: &ImportProviders,
    now: Timestamp,
) -> Result<Outcome, TransferError> {
    let tenant = tenant(store, tenant_name).await?;
    if mode.run == Run::DryRun || document.users.len() <= USERS_PER_IMPORT {
        return import_once(store, &tenant, document, mode, providers, now).await;
    }
    let (configuration, batches) = document.in_batches(USERS_PER_IMPORT);
    let report = match import_once(store, &tenant, &configuration, mode, providers, now).await? {
        Outcome::Imported(report) => report,
        skipped @ Outcome::Skipped(_) => return Ok(skipped),
    };
    let tenant = &tenant;
    stream::iter(batches.iter().map(Ok))
        .try_fold(report, |report, batch| async move {
            match import_once(store, tenant, batch, mode.for_users(), providers, now).await? {
                Outcome::Imported(next) => Ok(report.followed_by(next)),
                Outcome::Skipped(_) => Ok(report),
            }
        })
        .await
        .map(Outcome::Imported)
}

/// Imports `document` into `tenant` in one transaction, as `mode` says.
async fn import_once(
    store: &dyn Store,
    tenant: &Tenant,
    document: &RealmDocument,
    mode: ImportMode,
    providers: &ImportProviders,
    now: Timestamp,
) -> Result<Outcome, TransferError> {
    let tx = store.begin(tenant.context()).await?;
    let outcome = imported(tx.as_ref(), tenant, document, mode, providers, now).await;
    match outcome {
        Ok((outcome, true)) => {
            tx.commit().await?;
            Ok(outcome)
        }
        Ok((outcome, false)) => {
            tx.rollback().await?;
            Ok(outcome)
        }
        Err(error) => {
            tx.rollback().await?;
            Err(error)
        }
    }
}

/// Imports the realms of `document`: into its tenant realm by realm, as `mode` says, when the
/// tenant exists; otherwise creates the tenant with their configuration, then imports their
/// users in batches.
pub async fn import_tenant_document(
    store: &dyn Store,
    config: &ServerConfig,
    document: &TenantDocument,
    mode: ImportMode,
    providers: &ImportProviders,
    now: Timestamp,
) -> Result<Vec<Outcome>, TransferError> {
    let name = document.tenant.name.as_str();
    let system = store.begin_system().await?;
    let existing = system.tenants().get_by_name(&document.tenant.name).await?;
    system.rollback().await?;
    if existing.is_some() {
        return stream::iter(document.realms.iter().map(Ok))
            .and_then(|realm| Box::pin(import_document(store, name, realm, mode, providers, now)))
            .try_collect()
            .await;
    }
    if mode.run == Run::DryRun {
        return Err(TransferError::DryRunOfNewTenant(name.to_owned()));
    }
    let (configurations, batches): (Vec<RealmDocument>, Vec<Vec<RealmDocument>>) = document
        .realms
        .iter()
        .map(|realm| realm.in_batches(USERS_PER_IMPORT))
        .unzip();
    let configured = TenantDocument {
        realms: configurations,
        ..document.clone()
    };
    let import = TenantImport {
        strategy: mode.strategy,
        hashing: PasswordHashing::default(),
        verifiers: &providers.verifiers,
        presets: &providers.presets,
        validators: &providers.validators,
        default_limits: providers.default_limits,
        components: providers.components.as_ref(),
        scanner: providers.scanner.as_deref(),
        now,
    };
    let tenancy = crate::admin::tenancy(config);
    let (tenant, report) = Box::pin(import_tenant(store, &tenancy, &configured, import)).await?;
    let tenant = &tenant;
    stream::iter(report.realms.into_iter().zip(batches).map(Ok))
        .and_then(|(report, batches)| async move {
            stream::iter(batches.iter().map(Ok))
                .try_fold(report, |report, batch| async move {
                    match Box::pin(import_once(
                        store,
                        tenant,
                        batch,
                        mode.for_users(),
                        providers,
                        now,
                    ))
                    .await?
                    {
                        Outcome::Imported(next) => Ok(report.followed_by(next)),
                        Outcome::Skipped(_) => Ok(report),
                    }
                })
                .await
                .map(Outcome::Imported)
        })
        .try_collect()
        .await
}

/// What importing `document` does within `tx`, and whether it wrote anything.
async fn imported(
    tx: &dyn TenantTransaction,
    tenant: &Tenant,
    document: &RealmDocument,
    mode: ImportMode,
    providers: &ImportProviders,
    now: Timestamp,
) -> Result<(Outcome, bool), TransferError> {
    let run = ImportRun {
        run: mode.run,
        hashing: PasswordHashing::default(),
        verifiers: &providers.verifiers,
        presets: &providers.presets,
        validators: &providers.validators,
        quotas: tenant.limits.over(providers.default_limits).quotas(),
        components: providers.components.as_ref(),
        scanner: providers.scanner.as_deref(),
        now,
    };
    let existing = match &document.realm.name {
        Some(name) => tx.realms().get_by_name(name).await?,
        None => None,
    };
    let done = match (existing, mode.existing) {
        (Some(realm), Existing::Skip) => return Ok((Outcome::Skipped(realm.name), false)),
        (Some(realm), Existing::Import(policy)) => {
            Box::pin(import_into(tx, realm, document, policy, run)).await?
        }
        (None, _) => {
            Box::pin(import_new(
                tx,
                tenant.context(),
                document,
                mode.strategy,
                run,
            ))
            .await?
        }
    };
    Ok((Outcome::Imported(done.report), done.changed))
}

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

/// The realm `realm` of the tenant `tenant_name` as a realm document.
pub async fn export_document(
    store: &dyn Store,
    config: &ServerConfig,
    tenant_name: &str,
    realm: &str,
    options: ExportOptions,
) -> Result<RealmDocument, TransferError> {
    let tenant = tenant(store, tenant_name).await?;
    let unknown = || TransferError::UnknownRealm(realm.to_owned());
    let name = RealmName::parse(realm).map_err(|_| unknown())?;
    let tx = store.begin(tenant.context()).await?;
    let found = tx.realms().get_by_name(&name).await?;
    let Some(found) = found else {
        tx.rollback().await?;
        return Err(unknown());
    };
    let administration = crate::admin::tenancy(config).administration(&tenant.name, &found.name);
    let document = export_realm(tx.as_ref(), found, administration, options).await;
    tx.rollback().await?;
    Ok(document?)
}

/// The tenant `tenant_name` with every realm as a tenant document.
pub async fn export_tenant_document(
    store: &dyn Store,
    config: &ServerConfig,
    tenant_name: &str,
    options: ExportOptions,
) -> Result<TenantDocument, TransferError> {
    let tenant = tenant(store, tenant_name).await?;
    let tenancy = crate::admin::tenancy(config);
    Ok(export_tenant(store, &tenancy, &tenant, options).await?)
}
