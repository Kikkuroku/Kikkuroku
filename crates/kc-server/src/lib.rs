pub mod bootstrap;
pub mod config;
mod context;
mod error;
pub mod jobs;
mod jwks;
mod keys;
mod paths;
mod routes;
mod state;
pub mod tenancy;

use std::sync::Arc;

use axum::Router;
use axum::routing::{get, post};
use kc_cache::CachedStore;
use kc_storage::{StorageResult, Store};
use kc_storage_memory::MemoryStore;
use kc_storage_postgres::PgStore;
use tower_http::trace::TraceLayer;

pub use crate::config::ServerConfig;
use crate::config::{CacheConfig, StorageConfig};
pub use crate::jwks::HttpJwks;
pub use crate::keys::CachedKeys;
use crate::paths::{DISCOVERY, OIDC, realm_route};
use crate::routes::oidc;
pub use crate::state::{AppState, OidcServices};
use crate::tenancy::TenantResolution;

/// All HTTP routes of the server.
pub fn app(state: AppState) -> Router {
    let protocol = |path: &str| realm_route(&[OIDC, path]);
    let realm_routes = Router::new()
        .route(&realm_route(&[DISCOVERY]), get(oidc::discovery))
        .route(&protocol(paths::oidc::CERTS), get(routes::certs))
        .route(&protocol(paths::oidc::TOKEN), post(oidc::token))
        .route(
            &protocol(paths::oidc::INTROSPECT),
            post(oidc::introspection),
        )
        .route(&protocol(paths::oidc::REVOKE), post(oidc::revocation))
        .route(
            &protocol(paths::oidc::USERINFO),
            get(oidc::user_info).post(oidc::user_info),
        );
    let tenant_routes = match state.config().tenancy.resolution {
        TenantResolution::Path => Router::new().nest(paths::TENANT_SCOPE, realm_routes),
        TenantResolution::Host { .. } => realm_routes,
    };
    Router::new()
        .route(paths::HEALTH_LIVE, get(routes::live))
        .route(paths::HEALTH_READY, get(routes::ready))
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
