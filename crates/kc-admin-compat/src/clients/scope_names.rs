//! Built-in client scopes Keycloak names otherwise than the native API.

use crate::json::{reversed, translated};
use crate::vocabulary::client::RENAMED_SCOPES;

/// The native name of the client scope Keycloak names `name`.
pub(crate) fn native_scope(name: &str) -> &str {
    translated(&RENAMED_SCOPES, name).unwrap_or(name)
}

/// Keycloak's name of the native client scope `name`.
pub(super) fn keycloak_scope(name: &str) -> &str {
    translated(&reversed(&RENAMED_SCOPES), name).unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_admin_api_scope_goes_by_keycloak_s_name_there_and_by_its_own_here() {
        assert_eq!(native_scope("kc-admin-api"), "admin-api");
        assert_eq!(keycloak_scope("admin-api"), "kc-admin-api");
        for name in ["profile", "orders"] {
            assert_eq!(native_scope(name), name);
            assert_eq!(keycloak_scope(name), name);
        }
    }
}
