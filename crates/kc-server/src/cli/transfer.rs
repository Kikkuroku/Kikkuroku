//! Realm and tenant documents from the command line.

use std::path::PathBuf;

use clap::{Args, ValueEnum};
use kc_admin_api::transfer::{
    DocumentFormat, ExportOptions, ImportPolicy, ImportReport, ImportStrategy, Pruning,
    RealmDocument, Run, Secrets, TenantDocument, Users,
};
use kc_model::{InstanceId, Timestamp};
use serde::Serialize;

use super::{BoxError, print, write_out};
use crate::bootstrap::bootstrap;
use crate::transfer::{self, Existing, ImportMode, ImportProviders, Outcome, Overwrite};
use crate::{ServerConfig, jobs, open_storage};

#[derive(Debug, Args)]
pub(super) struct ImportArgs {
    /// The tenant, by name; without it the file is a tenant document naming its tenant, which is
    /// created with its realms unless it exists.
    #[arg(long)]
    tenant: Option<String>,
    /// The realm document, or the tenant document without `--tenant`: YAML for `.yaml` and
    /// `.yml` files, JSON otherwise.
    #[arg(long)]
    file: PathBuf,
    /// What happens to the document's entities the realm holds already.
    #[arg(long, value_enum, default_value_t)]
    strategy: Strategy,
    /// Delete what earlier imports created and the document leaves out.
    #[arg(long)]
    prune: bool,
    /// Print what the import would do without keeping anything.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
pub(super) struct ExportArgs {
    /// The tenant, by name.
    #[arg(long)]
    tenant: String,
    /// The realm, by name; without it the whole tenant as a tenant document.
    #[arg(long)]
    realm: Option<String>,
    /// Include the realm's local users with their roles and group memberships.
    #[arg(long)]
    users: bool,
    /// Include the hashes of client secrets and, with users, of passwords, and the secrets of
    /// identity providers and the secret settings of components in plain text.
    #[arg(long)]
    secrets: bool,
    /// Where to write the document, as a new file only its owner can read; standard output
    /// without it.
    #[arg(long)]
    file: Option<PathBuf>,
    /// Replace the file when it exists.
    #[arg(long, requires = "file")]
    force: bool,
    /// The document's format; without it YAML for `.yaml` and `.yml` files, JSON otherwise.
    #[arg(long, value_enum)]
    format: Option<Format>,
}

/// [`DocumentFormat`] on the command line.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum Format {
    Json,
    Yaml,
}

impl From<Format> for DocumentFormat {
    fn from(format: Format) -> Self {
        match format {
            Format::Json => Self::Json,
            Format::Yaml => Self::Yaml,
        }
    }
}

/// [`ImportStrategy`] on the command line.
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
enum Strategy {
    #[default]
    Fail,
    Skip,
    Overwrite,
}

impl From<Strategy> for ImportStrategy {
    fn from(strategy: Strategy) -> Self {
        match strategy {
            Strategy::Fail => Self::Fail,
            Strategy::Skip => Self::Skip,
            Strategy::Overwrite => Self::Overwrite,
        }
    }
}

impl ImportArgs {
    fn mode(&self) -> ImportMode {
        let strategy = ImportStrategy::from(self.strategy);
        ImportMode {
            existing: Existing::Import(ImportPolicy {
                strategy,
                pruning: if self.prune {
                    Pruning::DeleteImported
                } else {
                    Pruning::Keep
                },
            }),
            strategy,
            run: if self.dry_run {
                Run::DryRun
            } else {
                Run::Write
            },
        }
    }
}

impl ExportArgs {
    fn overwrite(&self) -> Overwrite {
        if self.force {
            Overwrite::Allowed
        } else {
            Overwrite::Refused
        }
    }

    fn format(&self) -> DocumentFormat {
        self.format.map_or_else(
            || {
                self.file
                    .as_deref()
                    .map_or(DocumentFormat::Json, DocumentFormat::of_path)
            },
            DocumentFormat::from,
        )
    }

    fn options(&self) -> ExportOptions {
        ExportOptions {
            users: if self.users {
                Users::Included
            } else {
                Users::Omitted
            },
            secrets: if self.secrets {
                Secrets::Included
            } else {
                Secrets::Omitted
            },
        }
    }
}

/// Imports one document, then prints the report.
pub(super) async fn import(
    config: ServerConfig,
    args: ImportArgs,
    providers: &ImportProviders,
) -> Result<(), BoxError> {
    let storage = open_storage(&config.storage, config.cache).await?;
    Box::pin(jobs::at_startup(
        storage.store.clone(),
        InstanceId::generate(),
        bootstrap(
            storage.store.as_ref(),
            &config.tenancy.system_tenant,
            &config.bootstrap,
            Timestamp::now(),
        ),
    ))
    .await??;
    let store = storage.store.as_ref();
    let Some(tenant) = &args.tenant else {
        let document: TenantDocument = transfer::read_document(&args.file).await?;
        let outcomes = transfer::import_tenant_document(
            store,
            &config,
            &document,
            args.mode(),
            providers,
            Timestamp::now(),
        )
        .await?;
        let reports: Vec<&ImportReport> = outcomes
            .iter()
            .filter_map(|outcome| match outcome {
                Outcome::Imported(report) => Some(report),
                Outcome::Skipped(_) => None,
            })
            .collect();
        return print(&reports).await;
    };
    let document: RealmDocument = transfer::read_document(&args.file).await?;
    let outcome = transfer::import_document(
        store,
        tenant,
        &document,
        args.mode(),
        providers,
        Timestamp::now(),
    )
    .await?;
    match outcome {
        Outcome::Imported(report) => print(&report).await,
        Outcome::Skipped(_) => Ok(()),
    }
}

/// Writes one realm, or the whole tenant, as a document to the file asked for, or prints it.
pub(super) async fn export(config: ServerConfig, args: ExportArgs) -> Result<(), BoxError> {
    let storage = open_storage(&config.storage, config.cache).await?;
    let store = storage.store.as_ref();
    let Some(realm) = &args.realm else {
        let document =
            transfer::export_tenant_document(store, &config, &args.tenant, args.options()).await?;
        return emit(&args, &document).await;
    };
    let document =
        transfer::export_document(store, &config, &args.tenant, realm, args.options()).await?;
    emit(&args, &document).await
}

/// Writes `document` to the file `args` names, or prints it without one.
async fn emit(args: &ExportArgs, document: &impl Serialize) -> Result<(), BoxError> {
    let format = args.format();
    match &args.file {
        Some(path) => Ok(transfer::write_document(path, document, format, args.overwrite()).await?),
        None => write_out(&format.render(document)?).await,
    }
}
