//! The realm's built-in `admin-api` client scope: a client's tokens reach the admin API only
//! while the scope is bound to the client, and only realm admins bind it, change it, or change
//! a client it is bound to.

use std::collections::BTreeMap;

use kc_core::built_in_scope;
use kc_model::vocabulary::scope;
use kc_model::{Client, ClientScopeId, RealmId, ScopeBinding};

use crate::error::AdminError;
use crate::request::AdminRequest;

/// The id of `realm`'s `admin-api` scope, whatever it is named now.
pub(crate) fn admin_api_scope(realm: RealmId) -> ClientScopeId {
    built_in_scope(realm, scope::ADMIN_API)
}

/// Whether tokens of `client` may reach its realm's admin API: the scope is bound to it.
pub(crate) fn reaches_admin_api(client: &Client) -> bool {
    client
        .client_scopes
        .contains_key(&admin_api_scope(client.realm_id))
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
    use kc_model::{ClientId, TenantContext, TenantId};

    use super::*;

    #[test]
    fn clients_reach_the_admin_api_of_their_realm_through_its_scope() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let client = Client::new(ClientId::generate(), realm, "portal".parse().unwrap());
        assert!(!reaches_admin_api(&client));
        let foreign = admin_api_scope(RealmId::generate());
        assert!(!reaches_admin_api(
            &client.clone().with_scope(foreign, ScopeBinding::Default)
        ));
        for binding in [ScopeBinding::Default, ScopeBinding::Optional] {
            let bound = client
                .clone()
                .with_scope(admin_api_scope(realm.realm_id()), binding);
            assert!(reaches_admin_api(&bound), "{binding:?}");
        }
    }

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
