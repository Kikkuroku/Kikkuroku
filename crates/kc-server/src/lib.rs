pub mod bootstrap;
pub mod config;
mod context;
mod error;
pub mod jobs;
mod routes;
mod state;
pub mod tenancy;

use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use kc_cache::CachedStore;
use kc_storage::{StorageResult, Store};
use kc_storage_memory::MemoryStore;
use kc_storage_postgres::PgStore;
use tower_http::trace::TraceLayer;

pub use crate::config::ServerConfig;
use crate::config::{CacheConfig, StorageConfig};
pub use crate::state::AppState;
use crate::tenancy::TenantResolution;

/// All HTTP routes of the server.
pub fn app(state: AppState) -> Router {
    let realm_routes = Router::new().route(
        "/realms/{realm}/protocol/openid-connect/certs",
        get(routes::certs),
    );
    let tenant_routes = match state.config().tenancy.resolution {
        TenantResolution::Path => Router::new().nest("/t/{tenant}", realm_routes),
        TenantResolution::Host { .. } => realm_routes,
    };
    Router::new()
        .route("/health/live", get(routes::live))
        .route("/health/ready", get(routes::ready))
        .merge(tenant_routes)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// The configured storage backend, migrated and wrapped in the cache when enabled.
pub async fn open_store(
    storage: &StorageConfig,
    cache: Option<CacheConfig>,
) -> StorageResult<Arc<dyn Store>> {
    match storage {
        StorageConfig::Memory => Ok(cached(MemoryStore::new(), cache)),
        StorageConfig::Postgres { url } => {
            let store = PgStore::connect(url.expose()).await?;
            store.migrate().await?;
            Ok(cached(store, cache))
        }
    }
}

fn cached<S: Store>(store: S, cache: Option<CacheConfig>) -> Arc<dyn Store> {
    match cache {
        Some(config) => Arc::new(CachedStore::new(store, config.into())),
        None => Arc::new(store),
    }
}
