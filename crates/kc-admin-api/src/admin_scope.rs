//! The realm's built-in `admin-api` client scope: a client's tokens reach the admin API only
//! while the scope is bound to the client, and only realm admins bind it or change it.

use std::collections::BTreeMap;

use kc_core::built_in_scope;
use kc_model::vocabulary::scope;
use kc_model::{ClientScopeId, RealmId, ScopeBinding};

use crate::error::AdminError;
use crate::request::AdminRequest;

/// The id of `realm`'s `admin-api` scope, whatever it is named now.
pub(crate) fn admin_api_scope(realm: RealmId) -> ClientScopeId {
    built_in_scope(realm, scope::ADMIN_API)
}

/// Whether the bindings `after` give a client `realm`'s admin API scope that `before` did not.
fn gains(
    realm: RealmId,
    before: &BTreeMap<ClientScopeId, ScopeBinding>,
    after: &BTreeMap<ClientScopeId, ScopeBinding>,
) -> bool {
    let scope = admin_api_scope(realm);
    after.contains_key(&scope) && !before.contains_key(&scope)
}

impl<P> AdminRequest<P> {
    /// Fails with 403 unless the actor administers the realm, when a client bound to the scopes
    /// `before` is bound to `after` and gains the admin API scope.
    pub(crate) fn may_bind(
        &self,
        before: &BTreeMap<ClientScopeId, ScopeBinding>,
        after: &BTreeMap<ClientScopeId, ScopeBinding>,
    ) -> Result<(), AdminError> {
        if gains(self.context().realm_id(), before, after) {
            self.only_realm_admins()
        } else {
            Ok(())
        }
    }

    /// Fails with 403 unless the actor administers the realm, when `scope` is its admin API
    /// scope.
    pub(crate) fn may_change_scope(&self, scope: ClientScopeId) -> Result<(), AdminError> {
        if scope == admin_api_scope(self.context().realm_id()) {
            self.only_realm_admins()
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_new_bindings_of_the_admin_api_scope_count() {
        let realm = RealmId::generate();
        let admin_api = BTreeMap::from([(admin_api_scope(realm), ScopeBinding::Optional)]);
        let other = BTreeMap::from([(ClientScopeId::generate(), ScopeBinding::Default)]);
        let none = BTreeMap::new();
        assert!(gains(realm, &none, &admin_api));
        assert!(gains(realm, &other, &admin_api));
        assert!(!gains(realm, &admin_api, &admin_api), "kept");
        assert!(!gains(realm, &admin_api, &none), "removed");
        assert!(!gains(realm, &none, &other));
        assert!(
            !gains(RealmId::generate(), &none, &admin_api),
            "another realm's scope"
        );
    }
}
