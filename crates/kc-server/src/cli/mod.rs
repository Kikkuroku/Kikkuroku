//! The server's command line: serve, import, export, schema, config-schema, openapi, migrate,
//! rekey, theme. The stock binary runs it without extensions; servers with compiled-in extensions
//! run [`main`] from their own binary.

mod migrate;
mod openapi;
mod rekey;
mod serve;
mod theme;
mod transfer;

use std::error::Error;
use std::io;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use kc_admin_api::transfer::document_schema;
use kc_crypto::x509::TrustAnchors;
use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tracing_appender::non_blocking::NonBlocking;

use self::migrate::migrate;
use self::openapi::{OpenapiArgs, openapi};
use self::rekey::{RekeyArgs, rekey};
use self::serve::serve;
use self::theme::{ThemeArgs, theme};
use self::transfer::{ExportArgs, ImportArgs, export, import};
use crate::components::{ComponentCalls, DefaultShares, RealmProviders};
use crate::config::TelemetryConfig;
use crate::extension::{self, Extension, Extensions};
use crate::telemetry::init_tracing;
use crate::transfer::ImportProviders;
use crate::{ServerConfig, components};

pub(super) type BoxError = Box<dyn Error + Send + Sync>;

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
    /// Print the JSON Schema of this configuration, every setting with its default.
    ConfigSchema,
    /// Print the OpenAPI document of the admin or the account API.
    Openapi(OpenapiArgs),
    /// Wrap the stored data keys with the current key encryption key and seal every stored
    /// secret with its tenant's newest data key.
    Rekey(RekeyArgs),
    /// Apply the database migrations of this build and exit, ahead of a rolling update of
    /// instances that verify the schema.
    Migrate,
    /// The operator's theme directory: list the built-in files, or copy some in to change them.
    Theme(ThemeArgs),
}

/// Runs the command line with `extensions` compiled in.
pub fn main(extensions: &[Box<dyn Extension>]) -> ExitCode {
    let command = Cli::parse().command.unwrap_or(Command::Serve);
    let started = ServerConfig::load()
        .map_err(|err| Box::new(err) as BoxError)
        .and_then(|config| {
            let (writer, _guard) = match command {
                Command::Serve => tracing_appender::non_blocking(io::stdout()),
                Command::Import(_)
                | Command::Export(_)
                | Command::Schema
                | Command::ConfigSchema
                | Command::Openapi(_)
                | Command::Rekey(_)
                | Command::Migrate
                | Command::Theme(_) => tracing_appender::non_blocking(io::stderr()),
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
    let anchors = collector_anchors(&config.telemetry).await?;
    let tracing = init_tracing(
        &config.log,
        &config.telemetry,
        anchors.as_deref().map(str::as_bytes),
        writer,
    )?;
    if let Some(concurrency) = config.password_hashing.concurrency {
        kc_core::limit_password_work(concurrency);
    }
    let calls = ComponentCalls::default();
    let configured = match components::load(&config, &calls).await {
        Ok(components) => {
            let all: Vec<&dyn Extension> = extensions
                .iter()
                .chain(&components)
                .map(AsRef::as_ref)
                .collect();
            extension::configure(&config, &all)
                .map(|configured| configured.with_component_calls(calls))
        }
        Err(err) => Err(err),
    };
    let done = match configured {
        Ok(extensions) => Box::pin(run_command(config, command, extensions)).await,
        Err(err) => Err(err.into()),
    };
    tracing.shutdown().await?;
    done
}

/// The PEM of `telemetry.otlp_trust_anchors`, refused unless it holds certificate authorities.
async fn collector_anchors(telemetry: &TelemetryConfig) -> Result<Option<String>, BoxError> {
    match &telemetry.otlp_trust_anchors {
        Some(path) => {
            let pem = tokio::fs::read_to_string(path).await?;
            TrustAnchors::from_pem(&pem)?;
            Ok(Some(pem))
        }
        None => Ok(None),
    }
}

/// What imports use: the extensions' providers, the realms' components, the server's default
/// limits and its malware scanner.
fn import_providers(
    config: &ServerConfig,
    realms: &RealmProviders,
    extensions: &Extensions,
) -> ImportProviders {
    realms
        .imports(extensions.import_providers())
        .with_default_limits(config.limits)
        .with_scanner(crate::malware::configured(config))
}

async fn run_command(
    config: ServerConfig,
    command: Command,
    extensions: Extensions,
) -> Result<(), BoxError> {
    match command {
        Command::Serve => Box::pin(serve(config, extensions)).await,
        Command::Import(args) => {
            let shares = Arc::new(DefaultShares(config.limits));
            let realms = components::realms(&config, &extensions, shares)?;
            let providers = import_providers(&config, &realms, &extensions);
            Box::pin(import(config, args, &providers)).await
        }
        Command::Export(args) => Box::pin(export(config, args)).await,
        Command::Schema => print(&document_schema()).await,
        Command::ConfigSchema => print(&crate::config::schema()?).await,
        Command::Openapi(args) => openapi(args).await,
        Command::Rekey(args) => rekey(config, args).await,
        Command::Migrate => migrate(config).await,
        Command::Theme(args) => theme(&config, args).await,
    }
}

/// Prints `value` as JSON on standard output.
pub(super) async fn print(value: &impl Serialize) -> Result<(), BoxError> {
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
