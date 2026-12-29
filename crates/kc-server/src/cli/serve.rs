//! Serving the listeners until a signal stops the server.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use futures::future::OptionFuture;
use kc_email::TrustAnchors;
use kc_model::{InstanceId, RealmName, Timestamp};
use kc_storage::Store;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::BoxError;
use crate::admin_ui::configure_admin_uis;
use crate::bootstrap::{MASTER_REALM, bootstrap};
use crate::client_certificates::ClientCertificates;
use crate::components::{self, RealmProviders, StoredShares};
use crate::config::StorageConfig;
use crate::extension::{ExtensionError, Extensions};
use crate::health::{Draining, HealthMonitor, InstanceReporter};
use crate::jobs::FollowsInvalidations;
use crate::listener::ConnectionLimits;
use crate::telemetry::{Metrics, PoolStatistics};
use crate::theme::{self, ThemeCell};
use crate::transfer::{self, ImportProviders};
use crate::{AppState, OidcServices, ServerConfig, app, jobs, management_app, open_storage};

mod job {
    pub(super) const PURGE: &str = "purge";
    pub(super) const OUTBOX: &str = "outbox";
    pub(super) const EVENT_OUTBOX: &str = "event-outbox";
    pub(super) const FEDERATION_SYNC: &str = "federation-sync";
    pub(super) const INVALIDATIONS: &str = "invalidations";
}

/// The components realms install, each tenant's within the share its stored limits give it.
fn realm_components(
    config: &ServerConfig,
    extensions: &Extensions,
    store: Arc<dyn Store>,
) -> Result<RealmProviders, ExtensionError> {
    let shares = StoredShares::new(store, config.limits);
    components::realms(config, extensions, Arc::new(shares))
}

/// What one instance at a time does before serving: the system tenant, the startup import and
/// the admin realms' `admin-ui` client.
async fn prepare(
    store: &dyn Store,
    config: &ServerConfig,
    providers: &ImportProviders,
) -> Result<(), BoxError> {
    bootstrap(
        store,
        &config.tenancy.system_tenant,
        &config.bootstrap,
        Timestamp::now(),
    )
    .await?;
    transfer::import_directory(store, &config.import, providers, Timestamp::now()).await?;
    configure_admin_uis(
        store,
        &RealmName::from_builtin(MASTER_REALM),
        &config.admin.ui.admin_ui(),
    )
    .await?;
    Ok(())
}

/// Warns of settings that leave the server open or short of connections.
fn warn_of_risks(config: &ServerConfig) {
    if config.management.opens_metrics_to_the_network() {
        tracing::warn!(
            management = %config.management.bind,
            "the management listener is reachable from other hosts and /metrics asks for no \
             token: set management.metrics_token, or keep the port to the hosts that probe \
             and scrape it"
        );
    }
    if let StorageConfig::Postgres { pool, .. } = &config.storage
        && config.components.realms.may_hold_all(pool.max_connections)
    {
        tracing::warn!(
            connections = pool.max_connections,
            "calls of realms' components may hold every database connection at once: keep \
             storage.pool.max_connections above components.realms.concurrency plus \
             components.realms.waiting"
        );
    }
}

pub(super) async fn serve(config: ServerConfig, extensions: Extensions) -> Result<(), BoxError> {
    let metrics = Metrics::install()?;
    let storage = open_storage(&config.storage, config.cache).await?;
    let realm_components = realm_components(&config, &extensions, storage.store.clone())?;
    let instance = InstanceId::generate();
    let started_at = Timestamp::now();
    let providers = super::import_providers(&config, &realm_components, &extensions);
    Box::pin(jobs::at_startup(
        storage.store.clone(),
        instance,
        prepare(storage.store.as_ref(), &config, &providers),
    ))
    .await??;
    let metrics = metrics.sampling(&storage);
    let theme = Arc::new(theme::initial(&config.theme).await?);
    let oidc = oidc_services(&config, &extensions, theme.clone()).await?;
    let public = TcpListener::bind(config.http.bind).await?;
    let management = TcpListener::bind(config.management.bind).await?;
    tracing::info!(
        address = %config.http.bind,
        management = %config.management.bind,
        %instance,
        password_hashes = kc_core::password_work_load().limit,
        "listening"
    );
    warn_of_risks(&config);

    let shutdown = CancellationToken::new();
    let purge = jobs::spawn_purge(
        storage.store.clone(),
        instance,
        Duration::from_secs(config.jobs.purge_interval_secs.get()),
        shutdown.clone(),
    );
    let upkeep =
        jobs::spawn_metrics_upkeep(metrics.clone(), Metrics::UPKEEP_INTERVAL, shutdown.clone());
    let theme_reload = config.theme.directory.clone().map(|directory| {
        jobs::spawn_theme_reload(
            theme,
            directory,
            Duration::from_secs(config.theme.reload_interval_secs.get()),
            shutdown.clone(),
        )
    });
    let invalidations = storage
        .invalidations
        .clone()
        .map(|cache| jobs::spawn_invalidations(cache, shutdown.clone()));
    let stopping = config.shutdown;
    let state = AppState::new(storage.store, config)
        .with_oidc(oidc)
        .with_realm_components(realm_components)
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
    let reporter = InstanceReporter::new(state.shared_store(), instance, started_at);
    let monitor = monitor(
        &state,
        storage.invalidations,
        storage.pool,
        [&purge, &outbox, &event_outbox, &federation_sync],
        invalidations.as_ref(),
    )
    .with_reporter(reporter)
    .spawn(shutdown.clone());
    let drain = Duration::from_secs(stopping.timeout_secs);
    listen_on_both(public, management, state, metrics, shutdown, drain).await;
    purge.await?;
    upkeep.await?;
    outbox.await?;
    event_outbox.await?;
    federation_sync.await?;
    monitor.await?;
    OptionFuture::from(invalidations).await.transpose()?;
    OptionFuture::from(theme_reload).await.transpose()?;
    signals.await?;
    Ok(())
}

/// The protocol services `config` asks for, rendering pages with `theme`.
async fn oidc_services(
    config: &ServerConfig,
    extensions: &Extensions,
    theme: Arc<ThemeCell>,
) -> Result<OidcServices, BoxError> {
    let trust = smtp_trust(config).await?;
    let client_certificates = match &config.client_certificates {
        Some(certificates) => Some(Arc::new(
            ClientCertificates::load(certificates, &config.http.proxies).await?,
        )),
        None => None,
    };
    Ok(OidcServices {
        theme,
        client_certificates,
        ..OidcServices::trusting(config, extensions, trust)?
    })
}

/// The health monitor of the instance, watching its cache, pool and background jobs.
fn monitor(
    state: &AppState,
    followed: Option<Arc<dyn FollowsInvalidations>>,
    pool: Option<Arc<dyn PoolStatistics>>,
    [purge, outbox, events, federation]: [&JoinHandle<()>; 4],
    invalidations: Option<&JoinHandle<()>>,
) -> HealthMonitor {
    let monitor = [
        (job::PURGE, purge),
        (job::OUTBOX, outbox),
        (job::EVENT_OUTBOX, events),
        (job::FEDERATION_SYNC, federation),
    ]
    .into_iter()
    .chain(invalidations.map(|job| (job::INVALIDATIONS, job)))
    .fold(state.health_monitor(), |monitor, (name, job)| {
        monitor.with_job(name, job.abort_handle())
    });
    let monitor = followed
        .into_iter()
        .fold(monitor, HealthMonitor::with_cache);
    pool.into_iter().fold(monitor, HealthMonitor::with_pool)
}

/// The certificate authorities of the configured PEM file, else none besides the Mozilla
/// root store.
async fn smtp_trust(config: &ServerConfig) -> Result<TrustAnchors, BoxError> {
    match &config.smtp_trust_anchors {
        Some(path) => Ok(TrustAnchors::from_pem(&tokio::fs::read(path).await?)?),
        None => Ok(TrustAnchors::default()),
    }
}

/// Serves the public and the management routes of `state` until both listeners stopped.
async fn listen_on_both(
    public: TcpListener,
    management: TcpListener,
    state: AppState,
    metrics: Metrics,
    shutdown: CancellationToken,
    drain: Duration,
) {
    let limits = ConnectionLimits::from(&state.config().connections);
    let public_app = app(state.clone());
    let management_app = management_app(state, metrics);
    tokio::join!(
        listen(public, public_app, limits, shutdown.clone(), drain),
        listen(management, management_app, limits, shutdown, drain),
    );
}

/// Serves within `limits` until `shutdown` is cancelled, then lets requests in flight finish
/// for at most `drain`; cancels `shutdown` when serving stops on its own.
async fn listen(
    listener: TcpListener,
    router: Router,
    limits: ConnectionLimits,
    shutdown: CancellationToken,
    drain: Duration,
) {
    let drained = async {
        shutdown.cancelled().await;
        tokio::time::sleep(drain).await;
    };
    tokio::select! {
        () = crate::listener::serve(listener, router, limits, shutdown.clone()) => {}
        () = drained => {
            tracing::warn!("requests still running when the shutdown timeout ended");
        }
    }
    shutdown.cancel();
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
