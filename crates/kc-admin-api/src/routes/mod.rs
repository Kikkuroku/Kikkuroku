mod client_scopes;
mod clients;
mod credentials;
mod events;
mod groups;
mod login_failures;
mod memberships;
mod passwords;
mod realm;
mod realms;
mod roles;
mod settings;
mod users;

use axum::Router;

use crate::state::AdminState;
use crate::vocabulary::{capture, segment, separator};

/// The admin API, below `/admin/v1/realms/{realm}`. Mount it next to the server's realm
/// routes, i.e. below the tenant prefix when tenants are resolved from the path.
pub fn router<S: Clone + Send + Sync + 'static>(state: AdminState) -> Router<S> {
    Router::new()
        .merge(realm::routes())
        .merge(realms::routes())
        .merge(settings::routes())
        .merge(clients::routes())
        .merge(client_scopes::routes())
        .merge(roles::routes())
        .merge(users::routes())
        .merge(passwords::routes())
        .merge(credentials::routes())
        .merge(login_failures::routes())
        .merge(groups::routes())
        .merge(memberships::routes())
        .merge(events::routes())
        .with_state(state)
}

/// `/admin/v1/realms`.
fn realms_route() -> String {
    [segment::ADMIN, segment::VERSION, segment::REALMS]
        .iter()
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
