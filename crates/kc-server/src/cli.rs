//! The server's command line: serve, import, export, schema. The stock binary runs it without
//! extensions; servers with compiled-in extensions run [`main`] from their own binary.

use std::error::Error;
use std::future::IntoFuture;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use chrono::Utc;
use clap::{Args, Parser, Subcommand, ValueEnum};
use futures::future::OptionFuture;
use kc_admin_api::transfer::{
    DocumentFormat, ExportOptions, ImportPolicy, ImportReport, ImportStrategy, Pruning,
    RealmDocument, Run, Secrets, TenantDocument, Users, document_schema,
};
use kc_email::TrustAnchors;
use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

use crate::client_certificates::ClientCertificates;
use tokio_util::sync::CancellationToken;
use tracing_appender::non_blocking::NonBlocking;

use crate::bootstrap::bootstrap;
use crate::extension::{self, Extension, Extensions};
use crate::health::Draining;
use crate::telemetry::{Metrics, init_tracing};
use crate::transfer::{self, Existing, ImportMode, ImportProviders, Outcome};
use crate::{AppState, OidcServices, ServerConfig, app, jobs, management_app, open_storage};

type BoxError = Box<dyn Error + Send + Sync>;

/// An identity and access management server.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Serve the configured listeners, after importing the configured import directory (the
    /// default).
    Serve,
    /// Import a realm document into a tenant: create its realm, or import into the existing one.
    Import(ImportArgs),
    /// Write a realm as a realm document.
    Export(ExportArgs),
    /// Print the JSON Schema of realm documents.
    Schema,
}

#[derive(Debug, Args)]
struct ImportArgs {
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
struct ExportArgs {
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
    /// identity providers in plain text.
    #[arg(long)]
    secrets: bool,
    /// Where to write the document; standard output without it.
    #[arg(long)]
    file: Option<PathBuf>,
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

/// Runs the command line with `extensions` compiled in.
pub fn main(extensions: &[Box<dyn Extension>]) -> ExitCode {
    let command = Cli::parse().command.unwrap_or(Command::Serve);
    let started = ServerConfig::load()
        .map_err(|err| Box::new(err) as BoxError)
        .and_then(|config| {
            let (writer, _guard) = match command {
                Command::Serve => tracing_appender::non_blocking(io::stdout()),
                Command::Import(_) | Command::Export(_) | Command::Schema => {
                    tracing_appender::non_blocking(io::stderr())
                }
            };
            tokio::runtime::Runtime::new()
                .map_err(|err| Box::new(err) as BoxError)
                .and_then(|runtime| runtime.block_on(run(config, writer, command, extensions)))
        });
    match started {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(
    config: ServerConfig,
    writer: NonBlocking,
    command: Command,
    extensions: &[Box<dyn Extension>],
) -> Result<(), BoxError> {
    let tracing = init_tracing(&config.log, &config.telemetry, writer)?;
    let done = match extension::configure(&config, extensions) {
        Ok(extensions) => Box::pin(run_command(config, command, extensions)).await,
        Err(err) => Err(err.into()),
    };
    tracing.shutdown().await?;
    done
}

async fn run_command(
    config: ServerConfig,
    command: Command,
    extensions: Extensions,
) -> Result<(), BoxError> {
    match command {
        Command::Serve => Box::pin(serve(config, extensions)).await,
        Command::Import(args) => {
            Box::pin(import(config, args, &extensions.import_providers())).await
        }
        Command::Export(args) => export(config, args).await,
        Command::Schema => print(&document_schema()).await,
    }
}

/// Imports one document, then prints the report.
async fn import(
    config: ServerConfig,
    args: ImportArgs,
    providers: &ImportProviders,
) -> Result<(), BoxError> {
    let storage = open_storage(&config.storage, config.cache).await?;
    bootstrap(
        storage.store.as_ref(),
        &config.tenancy.system_tenant,
        &config.bootstrap,
        Utc::now(),
    )
    .await?;
    let store = storage.store.as_ref();
    let Some(tenant) = &args.tenant else {
        let document: TenantDocument = transfer::read_document(&args.file).await?;
        let outcomes = transfer::import_tenant_document(
            store,
            &config,
            &document,
            args.mode(),
            providers,
            Utc::now(),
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
    let outcome =
        transfer::import_document(store, tenant, &document, args.mode(), providers, Utc::now())
            .await?;
    match outcome {
        Outcome::Imported(report) => print(&report).await,
        Outcome::Skipped(_) => Ok(()),
    }
}

/// Writes one realm, or the whole tenant, as a document to the file asked for, or prints it.
async fn export(config: ServerConfig, args: ExportArgs) -> Result<(), BoxError> {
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
        Some(path) => Ok(transfer::write_document(path, document, format).await?),
        None => write_out(&format.render(document)?).await,
    }
}

/// Prints `value` as JSON on standard output.
async fn print(value: &impl Serialize) -> Result<(), BoxError> {
    write_out(&serde_json::to_vec_pretty(value)?).await
}

/// Writes `text` and a line break on standard output.
async fn write_out(text: &[u8]) -> Result<(), BoxError> {
    let mut stdout = tokio::io::stdout();
    stdout.write_all(text).await?;
    if !text.ends_with(NEWLINE) {
        stdout.write_all(NEWLINE).await?;
    }
    Ok(stdout.flush().await?)
}

/// Ends printed documents.
const NEWLINE: &[u8] = b"\n";

async fn serve(config: ServerConfig, extensions: Extensions) -> Result<(), BoxError> {
    let metrics = Metrics::install()?;
    let storage = open_storage(&config.storage, config.cache).await?;
    bootstrap(
        storage.store.as_ref(),
        &config.tenancy.system_tenant,
        &config.bootstrap,
        Utc::now(),
    )
    .await?;
    transfer::import_directory(
        storage.store.as_ref(),
        &config.import,
        &extensions.import_providers(),
        Utc::now(),
    )
    .await?;
    let metrics = metrics.sampling(&storage);
    let trust = smtp_trust(&config).await?;
    let oidc = OidcServices::trusting(&config, &extensions, trust)?;
    let oidc = match &config.client_certificates {
        Some(certificates) => OidcServices {
            client_certificates: Some(Arc::new(ClientCertificates::load(certificates).await?)),
            ..oidc
        },
        None => oidc,
    };
    let public = TcpListener::bind(config.http.bind).await?;
    let management = TcpListener::bind(config.management.bind).await?;
    tracing::info!(
        address = %config.http.bind,
        management = %config.management.bind,
        "listening"
    );

    let shutdown = CancellationToken::new();
    let purge = jobs::spawn_purge(
        storage.store.clone(),
        Duration::from_secs(config.jobs.purge_interval_secs.get()),
        shutdown.clone(),
    );
    let upkeep =
        jobs::spawn_metrics_upkeep(metrics.clone(), Metrics::UPKEEP_INTERVAL, shutdown.clone());
    let invalidations = storage
        .invalidations
        .as_deref()
        .map(|cache| jobs::spawn_invalidations(cache, shutdown.clone()));
    let stopping = config.shutdown;
    let state = AppState::new(storage.store, config)
        .with_oidc(oidc)
        .with_extensions(extensions);
    let signals = tokio::spawn(stop_on_signal(
        state.draining().clone(),
        Duration::from_secs(stopping.delay_secs),
        shutdown.clone(),
    ));
    let outbox = jobs::OutboxJob::for_state(&state).spawn(state.outbox().clone(), shutdown.clone());
    let event_outbox = jobs::EventOutboxJob::for_state(&state).spawn(shutdown.clone());
    let federation_sync = jobs::FederationSyncJob::for_state(&state).spawn(
        Duration::from_secs(state.config().jobs.federation_sync_interval_secs.get()),
        shutdown.clone(),
    );
    let drain = Duration::from_secs(stopping.timeout_secs);
    let (public, management) = tokio::join!(
        listen(public, app(state.clone()), shutdown.clone(), drain),
        listen(management, management_app(state, metrics), shutdown, drain),
    );
    purge.await?;
    upkeep.await?;
    outbox.await?;
    event_outbox.await?;
    federation_sync.await?;
    OptionFuture::from(invalidations).await.transpose()?;
    signals.await?;
    public?;
    management?;
    Ok(())
}

/// The certificate authorities of the configured PEM file, else none besides the Mozilla
/// root store.
async fn smtp_trust(config: &ServerConfig) -> Result<TrustAnchors, BoxError> {
    match &config.smtp_trust_anchors {
        Some(path) => Ok(TrustAnchors::from_pem(&tokio::fs::read(path).await?)?),
        None => Ok(TrustAnchors::default()),
    }
}

/// Serves until `shutdown` is cancelled, then lets requests in flight finish for at most
/// `drain`; cancels `shutdown` when serving stops on its own.
async fn listen(
    listener: TcpListener,
    router: Router,
    shutdown: CancellationToken,
    drain: Duration,
) -> io::Result<()> {
    let served = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown.clone().cancelled_owned())
    .into_future();
    let drained = async {
        shutdown.cancelled().await;
        tokio::time::sleep(drain).await;
    };
    let result = tokio::select! {
        served = served => served,
        () = drained => {
            tracing::warn!("requests still running when the shutdown timeout ended");
            Ok(())
        }
    };
    shutdown.cancel();
    result
}

/// On `SIGTERM` or Ctrl-C, starts draining (readiness fails), waits `delay` while still
/// serving, then cancels `shutdown`.
async fn stop_on_signal(draining: Draining, delay: Duration, shutdown: CancellationToken) {
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    let signalled = tokio::select! {
        _ = tokio::signal::ctrl_c() => true,
        () = terminate => true,
        () = shutdown.cancelled() => false,
    };
    if signalled {
        drain(&draining, delay, &shutdown).await;
    }
}

/// Starts draining and cancels `shutdown` after `delay`, or as soon as it is cancelled
/// otherwise.
async fn drain(draining: &Draining, delay: Duration, shutdown: &CancellationToken) {
    tracing::info!(delay_secs = delay.as_secs(), "shutting down");
    draining.start();
    tokio::select! {
        () = tokio::time::sleep(delay) => {}
        () = shutdown.cancelled() => {}
    }
    shutdown.cancel();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Longer than the test takes to look.
    const LONG_DELAY: Duration = Duration::from_secs(30);

    #[tokio::test]
    async fn readiness_fails_before_the_listeners_stop() {
        let draining = Draining::default();
        let shutdown = CancellationToken::new();
        let running = tokio::spawn({
            let (draining, shutdown) = (draining.clone(), shutdown.clone());
            async move { drain(&draining, LONG_DELAY, &shutdown).await }
        });
        while !draining.started() {
            tokio::task::yield_now().await;
        }
        assert!(!shutdown.is_cancelled(), "still serving during the delay");

        shutdown.cancel();
        running.await.unwrap();
    }

    #[tokio::test]
    async fn the_listeners_stop_after_the_delay() {
        let draining = Draining::default();
        let shutdown = CancellationToken::new();
        drain(&draining, Duration::ZERO, &shutdown).await;
        assert!(draining.started());
        assert!(shutdown.is_cancelled());
    }
}
