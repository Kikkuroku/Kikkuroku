use std::error::Error;
use std::io;
use std::process::ExitCode;
use std::time::Duration;

use axum::Router;
use chrono::Utc;
use futures::future::OptionFuture;
use kc_server::bootstrap::bootstrap;
use kc_server::telemetry::{Metrics, init_tracing};
use kc_server::{AppState, OidcServices, ServerConfig, app, jobs, management_app, open_storage};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing_appender::non_blocking::NonBlocking;

type BoxError = Box<dyn Error + Send + Sync>;

fn main() -> ExitCode {
    let started = ServerConfig::load()
        .map_err(|err| Box::new(err) as BoxError)
        .and_then(|config| {
            let (writer, _guard) = tracing_appender::non_blocking(std::io::stdout());
            tokio::runtime::Runtime::new()
                .map_err(|err| Box::new(err) as BoxError)
                .and_then(|runtime| runtime.block_on(run(config, writer)))
        });
    match started {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(config: ServerConfig, writer: NonBlocking) -> Result<(), BoxError> {
    let tracing = init_tracing(&config.log, &config.telemetry, writer)?;
    let served = serve(config).await;
    tracing.shutdown().await?;
    served
}

async fn serve(config: ServerConfig) -> Result<(), BoxError> {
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
    let invalidations = storage
        .invalidations
        .as_deref()
        .map(|cache| jobs::spawn_invalidations(cache, shutdown.clone()));
    let state = AppState::new(storage.store, config).with_oidc(oidc);
    let (public, management) = tokio::join!(
        listen(public, app(state.clone()), shutdown.clone()),
        listen(management, management_app(state, metrics), shutdown),
    );
    purge.await?;
    upkeep.await?;
    OptionFuture::from(invalidations).await.transpose()?;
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
