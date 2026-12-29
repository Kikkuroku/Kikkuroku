mod authentication;
mod authz;
mod caller;
mod client_scopes;
mod clients;
mod cluster;
mod credentials;
mod events;
mod extensions;
mod federated_identities;
mod group_owners;
mod groups;
mod identity_provider_mappers;
mod identity_providers;
mod initial_access;
mod invitations;
mod keys;
mod localization;
mod login_failures;
mod memberships;
mod organizations;
mod owners;
mod password_policy;
mod passwords;
mod permission_checks;
mod protocol_mappers;
mod realm;
mod realms;
mod required_actions;
mod resource_server;
mod roles;
mod scope_mappings;
mod sessions;
mod settings;
mod tenant_usage;
mod tenants;
mod theme;
mod transfers;
mod user_federation;
mod user_mails;
mod user_queries;
mod users;

use std::sync::Arc;

use axum::Router;
use axum::middleware::{from_fn, from_fn_with_state};
use axum::routing::any;
use kc_model::{Client, ClientScope, Organization, Realm};
use serde_json::Value;

use crate::api::Api;
use crate::error::AdminError;
use crate::operations::Operations;
use crate::state::AdminState;
use crate::vocabulary::{capture, segment, separator};

/// The admin API, below `/admin/v1/realms/{realm}`. Mount it next to the server's realm
/// routes, i.e. below the tenant prefix when tenants are resolved from the path, and let the
/// browser admin UI read its answers with [`cross_origin`](crate::cross_origin).
pub fn router<S: Clone + Send + Sync + 'static>(state: AdminState) -> Router<S> {
    let origins = Arc::new(state.tenancy().admin_ui().origins());
    let (routes, operations) = api().into_parts();
    routes
        .merge(unrouted())
        .method_not_allowed_fallback(|| async { AdminError::method_not_allowed() })
        .layer(from_fn(crate::preconditions::preconditions))
        .layer(from_fn_with_state(origins, crate::cors::preflights))
        .with_state(state.with_operations(Operations::of(&operations)))
}

/// Every path below `/admin/v1` that no operation serves.
fn unrouted() -> Router<AdminState> {
    let root = tenant_route(&[]);
    let below = [&root, separator::PATH].concat();
    [root, tenant_route(&[capture::REST]), below]
        .iter()
        .fold(Router::new(), |routes, path| {
            routes.route(path, any(|| async { AdminError::unrouted() }))
        })
}

/// The OpenAPI 3.1 document of [`router`], without servers: they depend on how the server
/// resolves tenants.
pub fn openapi() -> Result<Value, serde_json::Error> {
    crate::openapi::document(&api().into_parts().1)
}

fn api() -> Api {
    realm::routes()
        .merge(caller::routes())
        .merge(permission_checks::routes())
        .merge(realms::routes())
        .merge(transfers::routes())
        .merge(tenants::routes())
        .merge(tenant_usage::routes())
        .merge(cluster::routes())
        .merge(settings::routes())
        .merge(theme::routes())
        .merge(clients::routes())
        .merge(initial_access::routes())
        .merge(client_scopes::routes())
        .merge(protocol_mappers::routes::<Client>())
        .merge(protocol_mappers::routes::<ClientScope>())
        .merge(scope_mappings::routes::<Client>())
        .merge(scope_mappings::routes::<ClientScope>())
        .merge(roles::routes())
        .merge(users::routes())
        .merge(user_mails::routes())
        .merge(user_queries::routes())
        .merge(passwords::routes())
        .merge(password_policy::routes())
        .merge(credentials::routes())
        .merge(login_failures::routes())
        .merge(sessions::routes())
        .merge(groups::routes::<Realm>())
        .merge(memberships::routes::<Realm>())
        .merge(events::routes())
        .merge(keys::routes())
        .merge(localization::routes())
        .merge(identity_providers::routes())
        .merge(identity_provider_mappers::routes())
        .merge(extensions::routes())
        .merge(federated_identities::routes())
        .merge(user_federation::routes())
        .merge(authentication::routes())
        .merge(required_actions::routes())
        .merge(authz::routes())
        .merge(resource_server::routes())
        .merge(organizations::routes())
        .merge(invitations::routes())
        .merge(groups::routes::<Organization>())
        .merge(memberships::routes::<Organization>())
}

/// `/admin/v1/realms`.
fn realms_route() -> String {
    tenant_route(&[segment::REALMS])
}

/// `/admin/v1` followed by `parts`.
fn tenant_route(parts: &[&str]) -> String {
    [segment::ADMIN, segment::VERSION]
        .iter()
        .chain(parts)
        .flat_map(|part| [separator::PATH, part])
        .collect()
}

/// `/admin/v1/realms/{realm}` followed by `parts`.
fn realm_route(parts: &[&str]) -> String {
    [
        segment::ADMIN,
        segment::VERSION,
        segment::REALMS,
        capture::REALM,
    ]
    .iter()
    .chain(parts)
    .flat_map(|part| [separator::PATH, part])
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_live_below_the_realm() {
        assert_eq!(realm_route(&[]), "/admin/v1/realms/{realm}");
        assert_eq!(
            realm_route(&[segment::CLIENTS, capture::CLIENT]),
            "/admin/v1/realms/{realm}/clients/{client}"
        );
    }
}
