mod admin;
mod backchannel;
pub mod bootstrap;
pub mod config;
mod context;
mod error;
pub mod jobs;
mod jwks;
mod keys;
mod management;
mod outbound;
mod paths;
mod routes;
mod state;
pub mod telemetry;
pub mod tenancy;

use std::fmt;
use std::sync::Arc;

use axum::Router;
use axum::middleware::from_fn;
use axum::routing::{get, post};
use kc_cache::CachedStore;
use kc_storage::{StorageResult, Store};
use kc_storage_memory::MemoryStore;
#[cfg(feature = "postgres")]
use kc_storage_postgres::PgStore;
use tower_http::trace::TraceLayer;

pub use crate::backchannel::HttpBackchannelNotifier;
pub use crate::config::ServerConfig;
use crate::config::{CacheConfig, StorageConfig};
pub use crate::jwks::HttpJwks;
pub use crate::keys::CachedKeys;
pub use crate::management::management_app;
use crate::paths::{DISCOVERY, OIDC, realm_route};
use crate::routes::{cors, login, logout, oidc};
pub use crate::state::{AppState, OidcServices};
use crate::telemetry::CacheStatistics;
use crate::tenancy::TenantResolution;

/// All HTTP routes of the public listener.
pub fn app(state: AppState) -> Router {
    let protocol = |path: &str| realm_route(&[OIDC, path]);
    let realm_routes = Router::new()
        .route(&realm_route(&[DISCOVERY]), get(oidc::discovery))
        .route(&protocol(paths::oidc::CERTS), get(routes::certs))
        .route(
            &protocol(paths::oidc::TOKEN),
            post(oidc::token).options(cors::preflight),
        )
        .route(
            &protocol(paths::oidc::INTROSPECT),
            post(oidc::introspection),
        )
        .route(
            &protocol(paths::oidc::REVOKE),
            post(oidc::revocation).options(cors::preflight),
        )
        .route(
            &protocol(paths::oidc::PUSHED_REQUEST),
            post(oidc::pushed_request),
        )
        .route(
            &protocol(paths::oidc::DEVICE_AUTHORIZATION),
            post(oidc::device_authorization),
        )
        .route(&realm_route(&[paths::DEVICE]), get(login::device))
        .route(
            &protocol(paths::oidc::AUTH),
            get(login::authorize_get).post(login::authorize_post),
        )
        .route(
            &realm_route(&[paths::LOGIN_ACTIONS, paths::login_actions::AUTHENTICATE]),
            post(login::authenticate),
        )
        .route(
            &protocol(paths::oidc::LOGOUT),
            get(logout::logout_get).post(logout::logout_post),
        )
        .route(
            &realm_route(&[paths::LOGIN_ACTIONS, paths::login_actions::LOGOUT]),
            post(logout::confirm),
        )
        .route(
            &protocol(paths::oidc::USERINFO),
            get(oidc::user_info)
                .post(oidc::user_info)
                .options(cors::preflight),
        )
        .merge(admin::routes(&state));
    let tenant_routes = match state.config().tenancy.resolution {
        TenantResolution::Path => Router::new().nest(paths::TENANT_SCOPE, realm_routes),
        TenantResolution::Host { .. } => realm_routes,
    };
    let routes = if state.config().management.health_on_public_port {
        routes::health().merge(tenant_routes)
    } else {
        tenant_routes
    };
    routes
        .layer(from_fn(telemetry::http::track))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(telemetry::request_span)
                .on_response(telemetry::record_response),
        )
        .with_state(state)
}

/// An opened storage backend.
#[derive(Clone)]
pub struct Storage {
    pub store: Arc<dyn Store>,
    /// Statistics of the cache in front of `store`, when enabled.
    pub cache: Option<Arc<dyn CacheStatistics>>,
}

impl fmt::Debug for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Storage")
            .field("store", &self.store)
            .field("cached", &self.cache.is_some())
            .finish()
    }
}

/// The configured storage backend, migrated and wrapped in the cache when enabled.
#[cfg_attr(
    not(feature = "postgres"),
    expect(
        clippy::unused_async,
        reason = "only the postgres backend connects asynchronously"
    )
)]
pub async fn open_storage(
    storage: &StorageConfig,
    cache: Option<CacheConfig>,
) -> StorageResult<Storage> {
    match storage {
        StorageConfig::Memory => Ok(cached(MemoryStore::new(), cache)),
        #[cfg(feature = "postgres")]
        StorageConfig::Postgres { url } => {
            let store = PgStore::connect(url.expose()).await?;
            store.migrate().await?;
            Ok(cached(store, cache))
        }
        #[cfg(not(feature = "postgres"))]
        StorageConfig::Postgres { .. } => Err(kc_storage::StorageError::backend(PostgresDisabled)),
    }
}

/// The server was built without the `postgres` feature.
#[cfg(not(feature = "postgres"))]
#[derive(Debug)]
struct PostgresDisabled;

#[cfg(not(feature = "postgres"))]
impl std::fmt::Display for PostgresDisabled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("this build has no PostgreSQL support")
    }
}

#[cfg(not(feature = "postgres"))]
impl std::error::Error for PostgresDisabled {}

/// Like [`open_storage`], without the cache statistics.
pub async fn open_store(
    storage: &StorageConfig,
    cache: Option<CacheConfig>,
) -> StorageResult<Arc<dyn Store>> {
    open_storage(storage, cache)
        .await
        .map(|storage| storage.store)
}

fn cached<S: Store>(store: S, cache: Option<CacheConfig>) -> Storage {
    match cache {
        Some(config) => {
            let cached = Arc::new(CachedStore::new(store, config.into()));
            Storage {
                store: cached.clone(),
                cache: Some(cached),
            }
        }
        None => Storage {
            store: Arc::new(store),
            cache: None,
        },
    }
}
