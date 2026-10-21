use std::error::Error;
use std::io;
use std::process::ExitCode;
use std::time::Duration;

use axum::Router;
use chrono::Utc;
use kc_server::bootstrap::bootstrap;
use kc_server::config::{LogConfig, LogFormat};
use kc_server::telemetry::Metrics;
use kc_server::{AppState, OidcServices, ServerConfig, app, jobs, management_app, open_storage};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing_appender::non_blocking::NonBlocking;
use tracing_subscriber::EnvFilter;

type BoxError = Box<dyn Error + Send + Sync>;

fn main() -> ExitCode {
    let started = ServerConfig::load()
        .map_err(|err| Box::new(err) as BoxError)
        .and_then(|config| {
            let (writer, _guard) = tracing_appender::non_blocking(std::io::stdout());
            init_tracing(&config.log, writer);
            tokio::runtime::Runtime::new()
                .map_err(|err| Box::new(err) as BoxError)
                .and_then(|runtime| runtime.block_on(run(config)))
        });
    match started {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(config: ServerConfig) -> Result<(), BoxError> {
    let metrics = Metrics::install()?;
    let storage = open_storage(&config.storage, config.cache).await?;
    bootstrap(
        storage.store.as_ref(),
        &config.tenancy.system_tenant,
        &config.bootstrap,
        Utc::now(),
    )
    .await?;
    let metrics = storage
        .cache
        .clone()
        .into_iter()
        .fold(metrics, Metrics::with_cache);
    let oidc = OidcServices::for_config(&config)?;
    let public = TcpListener::bind(config.http.bind).await?;
    let management = TcpListener::bind(config.management.bind).await?;
    tracing::info!(
        address = %config.http.bind,
        management = %config.management.bind,
        "listening"
    );

    let shutdown = CancellationToken::new();
    let signals = tokio::spawn(cancel_on_signal(shutdown.clone()));
    let purge = jobs::spawn_purge(
        storage.store.clone(),
        Duration::from_secs(config.jobs.purge_interval_secs),
        shutdown.clone(),
    );
    let upkeep =
        jobs::spawn_metrics_upkeep(metrics.clone(), Metrics::UPKEEP_INTERVAL, shutdown.clone());
    let state = AppState::new(storage.store, config).with_oidc(oidc);
    let (public, management) = tokio::join!(
        listen(public, app(state.clone()), shutdown.clone()),
        listen(management, management_app(state, metrics), shutdown),
    );
    purge.await?;
    upkeep.await?;
    signals.await?;
    public?;
    management?;
    Ok(())
}

/// Serves until `shutdown` is cancelled, and cancels it when serving stops on its own.
async fn listen(
    listener: TcpListener,
    router: Router,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let served = axum::serve(listener, router)
        .with_graceful_shutdown(shutdown.clone().cancelled_owned())
        .await;
    shutdown.cancel();
    served
}

fn init_tracing(config: &LogConfig, writer: NonBlocking) {
    let builder = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new(&config.filter))
        .with_writer(writer);
    match config.format {
        LogFormat::Plain => builder.init(),
        LogFormat::Json => builder.json().init(),
    }
}

async fn cancel_on_signal(shutdown: CancellationToken) {
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = terminate => {}
        () = shutdown.cancelled() => {}
    }
    tracing::info!("shutting down");
    shutdown.cancel();
}
