mod account;
mod admin;
mod authentication_channel;
mod backchannel;
pub mod bootstrap;
pub mod cli;
pub mod client_certificates;
pub mod config;
mod context;
mod email_events;
mod error;
pub mod event_payload;
pub mod extension;
pub mod health;
mod hosts;
mod invitations;
pub mod jobs;
mod jwks;
#[cfg(feature = "postgres")]
mod key_files;
mod keys;
mod management;
mod outbound;
mod paths;
mod provider_http;
mod routes;
mod smtp_tokens;
mod state;
pub mod telemetry;
pub mod tenancy;
pub mod transfer;
mod user_mails;
pub mod webhook;

use std::fmt;
use std::sync::Arc;

use axum::Router;
use axum::middleware::{from_fn, from_fn_with_state};
use axum::routing::{get, post};
use kc_broker::vocabulary::path as broker_path;
use kc_cache::{CachedStore, InvalidationBus};
use kc_storage::{Rekeying, StorageError, StorageResult, Store};
use kc_storage_memory::MemoryStore;
#[cfg(feature = "postgres")]
use kc_storage_postgres::{PgInvalidationBus, PgStore};
use tower_http::trace::TraceLayer;

pub use crate::authentication_channel::HttpAuthenticationChannel;
pub use crate::backchannel::HttpBackchannelNotifier;
pub use crate::config::ServerConfig;
use crate::config::{CacheConfig, CacheInvalidation, StorageConfig};
pub use crate::context::{RealmBearer, RealmRequest};
pub use crate::email_events::EMAIL_LISTENER;
pub use crate::error::ApiError;
pub use crate::extension::{Extension, ExtensionConfig, ExtensionError, Extensions};
use crate::jobs::FollowsInvalidations;
pub use crate::jwks::HttpJwks;
pub use crate::keys::CachedKeys;
pub use crate::management::management_app;
use crate::paths::{DISCOVERY, OIDC, realm_route, session_route};
pub use crate::provider_http::ProviderHttp;
use crate::routes::{ciba, cors, login, logout, oidc, registration};
pub use crate::smtp_tokens::HttpSmtpTokens;
pub use crate::state::LOG_LISTENER;
pub use crate::state::{AppState, OidcServices};
#[cfg(feature = "postgres")]
use crate::telemetry::StorageMetrics;
use crate::telemetry::{CacheStatistics, PoolStatistics};
use crate::tenancy::TenantResolution;

/// All HTTP routes of the public listener.
pub fn app(state: AppState) -> Router {
    let realm_routes = browser_routes(&state).merge(machine_routes(&state));
    let tenant_routes = match state.config().tenancy.resolution {
        TenantResolution::Path => Router::new()
            .nest(paths::TENANT_SCOPE, realm_routes.clone())
            .merge(realm_routes),
        TenantResolution::Host { .. } => realm_routes,
    };
    let tenant_routes = keycloak_compat(tenant_routes, &state)
        .merge(admin::docs(&state))
        .merge(account::docs(&state));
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
        .layer(from_fn(telemetry::request_id::with_request_id))
        .with_state(state)
}

/// Where browsers enter and move through logins: sent on to the tenant's canonical domain from
/// aliases that redirect.
fn browser_routes(state: &AppState) -> Router<AppState> {
    let protocol = |path: &str| realm_route(&[OIDC, path]);
    Router::new()
        .route(&realm_route(&[DISCOVERY]), get(oidc::discovery))
        .route(&realm_route(&[paths::DEVICE]), get(login::device))
        .route(
            &protocol(paths::oidc::AUTH),
            get(login::authorize_get).post(login::authorize_post),
        )
        .route(
            &realm_route(&[paths::SAML]),
            get(routes::saml::endpoint_get).post(routes::saml::endpoint_post),
        )
        .route(
            &realm_route(&[paths::SAML, paths::saml::CLIENTS, paths::CLIENT_SEGMENT]),
            get(routes::saml::initiated),
        )
        .route(&session_route(&[]), get(login::current))
        .route(
            &session_route(&[paths::login_actions::STEP_SEGMENT]),
            post(login::authenticate),
        )
        .route(
            &session_route(&[paths::login_actions::AUTHENTICATE]),
            get(login::login_form),
        )
        .route(
            &session_route(&[paths::login_actions::REGISTRATION]),
            get(login::registration),
        )
        .route(
            &session_route(&[paths::login_actions::RESET_CREDENTIALS]),
            get(login::reset_credentials),
        )
        .route(
            &realm_route(&[kc_login::vocabulary::link::PATH]),
            get(login::action_token).post(login::action_token_confirmed),
        )
        .route(
            &protocol(paths::oidc::LOGOUT),
            get(logout::logout_get)
                .post(logout::logout_post)
                .options(cors::preflight),
        )
        .route(
            &realm_route(&[paths::LOGIN_ACTIONS, paths::login_actions::LOGOUT]),
            post(logout::confirm),
        )
        .route(
            &realm_route(&[
                broker_path::BROKER,
                paths::ALIAS_SEGMENT,
                broker_path::ENDPOINT,
            ]),
            get(login::broker_endpoint).post(login::broker_endpoint_post),
        )
        .route(
            &realm_route(&[
                broker_path::BROKER,
                paths::ALIAS_SEGMENT,
                broker_path::LOGIN,
            ]),
            get(login::broker_login),
        )
        .route(
            &realm_route(&[
                broker_path::BROKER,
                paths::ALIAS_SEGMENT,
                broker_path::LOGOUT_RESPONSE,
            ]),
            get(logout::broker_logged_out),
        )
        .route_layer(from_fn_with_state(
            state.clone(),
            routes::domains::canonical_host,
        ))
}

/// What clients and resource servers call; answered at every host of the tenant.
fn machine_routes(state: &AppState) -> Router<AppState> {
    let protocol = |path: &str| realm_route(&[OIDC, path]);
    Router::new()
        .route(&protocol(paths::oidc::CERTS), get(routes::certs))
        .route(
            &realm_route(&[paths::SAML, paths::saml::DESCRIPTOR]),
            get(routes::saml::descriptor),
        )
        .route(
            &realm_route(&[
                broker_path::BROKER,
                paths::ALIAS_SEGMENT,
                broker_path::ENDPOINT,
                paths::saml::DESCRIPTOR,
            ]),
            get(routes::broker_saml::descriptor),
        )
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
        .route(
            &protocol(paths::oidc::BACKCHANNEL_AUTHENTICATION),
            post(ciba::backchannel_authentication),
        )
        .route(
            &protocol(paths::oidc::BACKCHANNEL_CALLBACK),
            post(ciba::callback),
        )
        .route(
            &protocol(paths::oidc::HEADLESS_START),
            post(login::headless_start),
        )
        .route(
            &realm_route(&[paths::CLIENT_REGISTRATIONS]),
            post(registration::create),
        )
        .route(
            &realm_route(&[paths::CLIENT_REGISTRATIONS, paths::CLIENT_SEGMENT]),
            get(registration::get)
                .put(registration::put)
                .delete(registration::delete),
        )
        .route(
            &protocol(paths::oidc::HEADLESS_CONTINUE),
            post(login::headless_continue),
        )
        .route(
            &realm_route(&[
                broker_path::BROKER,
                paths::ALIAS_SEGMENT,
                broker_path::BACKCHANNEL_LOGOUT,
            ]),
            post(oidc::broker_backchannel_logout),
        )
        .route(
            &protocol(paths::oidc::USERINFO),
            get(oidc::user_info)
                .post(oidc::user_info)
                .options(cors::preflight),
        )
        .merge(state.extensions().realm_routes())
        .merge(admin::routes(state))
        .merge(account::routes(state))
}

/// An opened storage backend.
#[derive(Clone)]
pub struct Storage {
    pub store: Arc<dyn Store>,
    /// Statistics of the cache in front of `store`, when enabled.
    pub cache: Option<Arc<dyn CacheStatistics>>,
    /// The connections of the backend's pool, when it pools them.
    pub pool: Option<Arc<dyn PoolStatistics>>,
    /// The cache, when other instances invalidate it; run it with
    /// [`jobs::spawn_invalidations`].
    pub invalidations: Option<Arc<dyn FollowsInvalidations>>,
    /// Moves the sealed secrets onto the current keys, when the backend seals them.
    pub rekeying: Option<Arc<dyn Rekeying>>,
}

impl fmt::Debug for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Storage")
            .field("store", &self.store)
            .field("cached", &self.cache.is_some())
            .field("pooled", &self.pool.is_some())
            .field("invalidated", &self.invalidations.is_some())
            .field("sealed", &self.rekeying.is_some())
            .finish()
    }
}

/// The configured storage backend, migrated and wrapped in the cache when enabled.
pub async fn open_storage(
    storage: &StorageConfig,
    cache: Option<CacheConfig>,
) -> StorageResult<Storage> {
    let invalidation = cache.map(|cache| cache.invalidation);
    match storage {
        StorageConfig::Memory => match invalidation {
            Some(CacheInvalidation::Postgres) => {
                Err(StorageError::backend(InvalidationNeedsPostgres))
            }
            Some(CacheInvalidation::Local) | None => Ok(cached(MemoryStore::new(), cache, None)),
        },
        #[cfg(feature = "postgres")]
        StorageConfig::Postgres { url, encryption } => {
            let store = PgStore::connect(url.expose())
                .await?
                .with_observer(Arc::new(StorageMetrics));
            let store = if let Some(encryption) = encryption {
                store.with_encryption(key_files::key_encryption_keys(encryption).await?)
            } else {
                tracing::warn!(
                    "secrets are stored unencrypted: no storage.encryption key is configured"
                );
                store
            };
            let rekeying = encryption
                .is_some()
                .then(|| Arc::new(store.clone()) as Arc<dyn Rekeying>);
            store.migrate().await?;
            let bus = (invalidation == Some(CacheInvalidation::Postgres)).then(|| {
                Arc::new(PgInvalidationBus::new(store.pool().clone())) as Arc<dyn InvalidationBus>
            });
            let pool: Arc<dyn PoolStatistics> = Arc::new(store.clone());
            Ok(Storage {
                pool: Some(pool),
                rekeying,
                ..cached(store, cache, bus)
            })
        }
        #[cfg(not(feature = "postgres"))]
        StorageConfig::Postgres { .. } => Err(StorageError::backend(PostgresDisabled)),
    }
}

/// `cache.invalidation = "postgres"` without the postgres storage.
#[derive(Debug)]
struct InvalidationNeedsPostgres;

impl fmt::Display for InvalidationNeedsPostgres {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cache invalidation over PostgreSQL needs the postgres storage")
    }
}

impl std::error::Error for InvalidationNeedsPostgres {}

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

/// Like [`open_storage`], without the cache statistics and invalidations.
pub async fn open_store(
    storage: &StorageConfig,
    cache: Option<CacheConfig>,
) -> StorageResult<Arc<dyn Store>> {
    open_storage(storage, cache)
        .await
        .map(|storage| storage.store)
}

/// `store` behind the cache when enabled, publishing on `bus` when other instances follow.
fn cached<S: Store>(
    store: S,
    cache: Option<CacheConfig>,
    bus: Option<Arc<dyn InvalidationBus>>,
) -> Storage {
    match cache {
        Some(config) => {
            let followed = bus.is_some();
            let cached = Arc::new(match bus {
                Some(bus) => CachedStore::with_bus(store, config.into(), bus),
                None => CachedStore::new(store, config.into()),
            });
            let invalidations: Arc<dyn FollowsInvalidations> = cached.clone();
            Storage {
                store: cached.clone(),
                cache: Some(cached),
                pool: None,
                invalidations: followed.then_some(invalidations),
                rekeying: None,
            }
        }
        None => Storage {
            store: Arc::new(store),
            cache: None,
            pool: None,
            invalidations: None,
            rekeying: None,
        },
    }
}

/// With the `keycloak-compat` feature, also Keycloak's admin REST API, answered through the
/// native admin routes of `routes`.
#[cfg(feature = "keycloak-compat")]
fn keycloak_compat(routes: Router<AppState>, state: &AppState) -> Router<AppState> {
    let prefix = match state.config().tenancy.resolution {
        TenantResolution::Path => paths::TENANT_SCOPE,
        TenantResolution::Host { .. } => "",
    };
    let native = routes.clone().with_state(state.clone());
    routes.merge(kc_admin_compat::router(native, prefix))
}

#[cfg(not(feature = "keycloak-compat"))]
fn keycloak_compat(routes: Router<AppState>, _: &AppState) -> Router<AppState> {
    routes
}
