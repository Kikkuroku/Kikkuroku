use std::error::Error;
use std::process::ExitCode;
use std::time::Duration;

use chrono::Utc;
use kc_server::bootstrap::bootstrap;
use kc_server::config::{LogConfig, LogFormat};
use kc_server::{AppState, ServerConfig, app, jobs, open_store};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "server stopped");
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn Error + Send + Sync>> {
    let config = ServerConfig::load()?;
    init_tracing(&config.log);
    let store = open_store(&config.storage, config.cache).await?;
    bootstrap(
        store.as_ref(),
        &config.tenancy.system_tenant,
        &config.bootstrap,
        Utc::now(),
    )
    .await?;

    let shutdown = CancellationToken::new();
    let purge = jobs::spawn_purge(
        store.clone(),
        Duration::from_secs(config.jobs.purge_interval_secs),
        shutdown.clone(),
    );
    let listener = TcpListener::bind(config.http.bind).await?;
    tracing::info!(address = %config.http.bind, "listening");
    axum::serve(listener, app(AppState::new(store, config)))
        .with_graceful_shutdown(shutdown_signal(shutdown.clone()))
        .await?;
    shutdown.cancel();
    purge.await?;
    Ok(())
}

fn init_tracing(config: &LogConfig) {
    let builder = tracing_subscriber::fmt().with_env_filter(EnvFilter::new(&config.filter));
    match config.format {
        LogFormat::Plain => builder.init(),
        LogFormat::Json => builder.json().init(),
    }
}

async fn shutdown_signal(shutdown: CancellationToken) {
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
}
