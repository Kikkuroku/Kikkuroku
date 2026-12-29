#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod account;
mod admin;
pub mod admin_ui;
mod answer_headers;
mod authentication_channel;
mod backchannel;
pub mod bootstrap;
mod caching;
pub mod cli;
pub mod client_certificates;
pub mod components;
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
pub mod key_encryption;
mod keys;
pub mod limits;
pub mod listener;
mod malware;
mod management;
mod outbound;
mod paths;
mod provider_http;
mod proxies;
mod pwned_passwords;
mod routes;
mod smtp_tokens;
mod state;
mod storage;
pub mod telemetry;
pub mod tenancy;
pub mod theme;
pub mod transfer;
mod transport;
mod user_mails;
pub mod webhook;

use std::sync::Arc;

use axum::Router;
use axum::extract::Request;
use axum::middleware::{from_fn, from_fn_with_state};
use axum::routing::{get, post};
use kc_broker::vocabulary::path as broker_path;
use tower_http::trace::TraceLayer;

pub use crate::authentication_channel::HttpAuthenticationChannel;
pub use crate::backchannel::HttpBackchannelNotifier;
pub use crate::config::ServerConfig;
pub use crate::context::{RealmBearer, RealmRequest};
pub use crate::email_events::EMAIL_LISTENER;
pub use crate::error::ApiError;
pub use crate::extension::{Extension, ExtensionConfig, ExtensionError, Extensions};
pub use crate::jwks::HttpJwks;
pub use crate::keys::CachedKeys;
use crate::limits::RequestClass;
pub use crate::management::management_app;
use crate::paths::{DISCOVERY, OIDC, realm_route, session_route};
pub use crate::provider_http::ProviderHttp;
use crate::routes::bodies::bounded;
use crate::routes::oidc::resource_set;
use crate::routes::{ciba, cors, login, logout, oidc, registration};
pub use crate::smtp_tokens::HttpSmtpTokens;
pub use crate::state::LOG_LISTENER;
pub use crate::state::{AppState, OidcServices};
pub use crate::storage::{Storage, open_storage, open_store};
use crate::tenancy::TenantResolution;

/// All HTTP routes of the public listener.
pub fn app(state: AppState) -> Router {
    let realm_routes = browser_routes(&state).merge(machine_routes(&state));
    let admin_routes = api(admin::routes(&state), &state, RequestClass::Admin);
    let ui = state.config().admin.ui.admin_ui();
    let open = |routes| kc_admin_api::cross_origin(routes, &ui);
    let host_routes = realm_routes.clone().merge(open(admin_routes.clone()));
    let tenant_routes = match state.config().tenancy.resolution {
        TenantResolution::Path => {
            let owned = |routes: Router<AppState>| {
                routes.route_layer(from_fn_with_state(
                    state.clone(),
                    routes::tenant_host::path_tenant_owns_host,
                ))
            };
            let named = owned(realm_routes).merge(open(owned(admin_routes)));
            Router::new()
                .nest(paths::TENANT_SCOPE, named)
                .merge(host_routes)
        }
        TenantResolution::Host { .. } => host_routes,
    };
    let tenant_routes = keycloak_compat(tenant_routes, &state)
        .merge(admin::docs(&state))
        .merge(account::docs(&state));
    let routes = if state.config().management.health_on_public_port {
        routes::health(health::Reasons::Hidden).merge(tenant_routes)
    } else {
        tenant_routes
    };
    let proxies = Arc::new(state.config().http.proxies.clone());
    routes
        .layer(answer_headers::not_framed())
        .layer(answer_headers::nosniff())
        .layer(answer_headers::strict_transport(&state.config().http))
        .layer(from_fn(telemetry::log_refusals))
        .layer(from_fn_with_state(state.clone(), proxies::client_address))
        .layer(from_fn(telemetry::http::track))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(move |request: &Request| telemetry::request_span(&proxies, request))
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
        .merge(bounded(
            Router::new()
                .route(
                    &protocol(paths::oidc::AUTH),
                    get(login::authorize_get).post(login::authorize_post),
                )
                .route(
                    &protocol(paths::oidc::LOGOUT),
                    get(logout::logout_get)
                        .post(logout::logout_post)
                        .options(cors::preflight),
                ),
        ))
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
        .route_layer(from_fn_with_state(
            (state.clone(), RequestClass::Realm),
            transport::require_tls,
        ))
        .route_layer(from_fn_with_state(
            (state.clone(), RequestClass::Realm),
            limits::limit_requests,
        ))
}

/// Where clients register themselves and resource servers their resources.
fn registration_routes() -> Router<AppState> {
    Router::new()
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
            &realm_route(&[paths::RESOURCE_SET]),
            get(resource_set::list).post(resource_set::create),
        )
        .route(
            &realm_route(&[paths::RESOURCE_SET, paths::RESOURCE_SEGMENT]),
            get(resource_set::get)
                .put(resource_set::put)
                .delete(resource_set::delete),
        )
}

/// The files login pages load: the theme's assets and the theme files of the realm's pages, and
/// the same below an organization for the pages of logins showing its theme.
fn resource_routes() -> Router<AppState> {
    use paths::resources::{DIGEST_SEGMENT, NAME_SEGMENT, ORGANIZATION_SEGMENT, ORGANIZATIONS};
    use routes::resources as files;
    let realm = |file: &str| realm_route(&[paths::RESOURCES, DIGEST_SEGMENT, file]);
    let organization = |file: &str| {
        realm_route(&[
            paths::RESOURCES,
            ORGANIZATIONS,
            ORGANIZATION_SEGMENT,
            DIGEST_SEGMENT,
            file,
        ])
    };
    let named = |name: &str| [paths::SEPARATOR, name].concat();
    let stylesheet = named(kc_theme::vocabulary::asset::REALM_STYLESHEET);
    let logo = named(kc_model::ImageSlot::Logo.as_str());
    let panel = named(kc_model::ImageSlot::Panel.as_str());
    Router::new()
        .route(&realm(NAME_SEGMENT), get(files::asset))
        .route(&realm(&stylesheet), get(files::stylesheet))
        .route(&realm(&logo), get(files::logo))
        .route(&realm(&panel), get(files::panel))
        .route(&organization(NAME_SEGMENT), get(files::asset))
        .route(
            &organization(&stylesheet),
            get(files::organization_stylesheet),
        )
        .route(&organization(&logo), get(files::organization_logo))
        .route(&organization(&panel), get(files::organization_panel))
}

/// The impersonation endpoint, when the configuration serves it.
fn impersonation_routes(state: &AppState) -> Router<AppState> {
    let routes = Router::new();
    if state.config().impersonation.endpoint {
        routes.route(
            &realm_route(&[OIDC, paths::oidc::IMPERSONATE]),
            post(oidc::impersonate),
        )
    } else {
        routes
    }
}

/// The endpoints clients and resource servers post forms to.
fn form_routes() -> Router<AppState> {
    let protocol = |path: &str| realm_route(&[OIDC, path]);
    Router::new()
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
            &protocol(paths::oidc::USERINFO),
            get(oidc::user_info)
                .post(oidc::user_info)
                .options(cors::preflight),
        )
}

/// What clients and resource servers call; answered at every host of the tenant.
fn machine_routes(state: &AppState) -> Router<AppState> {
    let protocol = |path: &str| realm_route(&[OIDC, path]);
    Router::new()
        .route(&protocol(paths::oidc::CERTS), get(routes::certs))
        .merge(resource_routes())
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
        .merge(bounded(form_routes()))
        .route(
            &protocol(paths::oidc::BACKCHANNEL_CALLBACK),
            post(ciba::callback),
        )
        .route(
            &protocol(paths::oidc::HEADLESS_START),
            post(login::headless_start).options(cors::preflight),
        )
        .merge(registration_routes())
        .merge(impersonation_routes(state))
        .route(
            &protocol(paths::oidc::HEADLESS_CONTINUE),
            post(login::headless_continue).options(cors::preflight),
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
            &realm_route(&[
                broker_path::BROKER,
                paths::ALIAS_SEGMENT,
                broker_path::TOKEN,
            ]),
            post(oidc::provider_tokens),
        )
        .merge(state.extensions().realm_routes())
        .merge(routes::component_routes())
        .route_layer(from_fn_with_state(
            (state.clone(), RequestClass::Realm),
            transport::require_tls,
        ))
        .route_layer(from_fn_with_state(
            (state.clone(), RequestClass::Realm),
            limits::limit_requests,
        ))
        .merge(api(account::routes(state), state, RequestClass::Realm))
}

/// The routes of the admin or account API: never cached, refused without the TLS their realm
/// asks for, within the tenant's rate of `class`.
fn api(routes: Router<AppState>, state: &AppState, class: RequestClass) -> Router<AppState> {
    routes
        .route_layer(caching::no_store())
        .route_layer(from_fn_with_state(
            (state.clone(), class),
            transport::require_tls,
        ))
        .route_layer(from_fn_with_state(
            (state.clone(), class),
            limits::limit_requests,
        ))
}

/// With the `keycloak-compat` feature, also Keycloak's admin REST API, answered through the
/// native admin routes of `routes`, which hold each call to the realm's TLS requirement and
/// rate as they hold the callers who ask them directly.
#[cfg(feature = "keycloak-compat")]
fn keycloak_compat(routes: Router<AppState>, state: &AppState) -> Router<AppState> {
    let prefix = match state.config().tenancy.resolution {
        TenantResolution::Path => paths::TENANT_SCOPE,
        TenantResolution::Host { .. } => "",
    };
    let native = routes.clone().with_state(state.clone());
    let carried = std::sync::Arc::new(transport::ConnectionFacts);
    routes.merge(kc_admin_compat::router(native, prefix, carried))
}

#[cfg(not(feature = "keycloak-compat"))]
fn keycloak_compat(routes: Router<AppState>, _: &AppState) -> Router<AppState> {
    routes
}
