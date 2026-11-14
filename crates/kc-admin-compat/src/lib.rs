//! Keycloak's admin REST API, for applications built against Keycloak: each route translates
//! Keycloak's paths and representations into calls of the native admin API in the same process,
//! so authorization, validation and admin events are the native ones.

#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod clients;
mod context;
mod credentials;
mod error;
mod groups;
mod import;
mod json;
mod mappings;
mod native;
mod password_policy;
mod profile;
mod realm;
mod roles;
mod users;
mod vocabulary;

use axum::Router;

pub use error::CompatError;

/// The Keycloak-style routes below `prefix` (the tenant scope when tenants come from the path,
/// else empty), answered through `native`: a router serving the native admin API below the same
/// prefix.
pub fn router<S: Clone + Send + Sync + 'static>(native: Router, prefix: &str) -> Router<S> {
    users::routes(prefix)
        .merge(credentials::routes(prefix))
        .merge(groups::routes(prefix))
        .merge(roles::routes(prefix))
        .merge(mappings::routes(prefix))
        .merge(clients::routes(prefix))
        .merge(realm::routes(prefix))
        .merge(profile::routes(prefix))
        .merge(password_policy::routes(prefix))
        .with_state(native)
}
