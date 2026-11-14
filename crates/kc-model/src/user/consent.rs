use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{ClientId, ClientScopeId, RealmId, TenantId, UserId};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserConsent {
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub user_id: UserId,
    pub client_id: ClientId,
    pub scopes: BTreeSet<ClientScopeId>,
    pub granted_at: Timestamp,
    pub updated_at: Timestamp,
}

impl UserConsent {
    #[must_use]
    pub fn new(
        realm: RealmContext,
        user_id: UserId,
        client_id: ClientId,
        granted_at: Timestamp,
    ) -> Self {
        Self {
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            user_id,
            client_id,
            scopes: BTreeSet::new(),
            granted_at,
            updated_at: granted_at,
        }
    }

    #[must_use]
    pub fn granting(self, scopes: impl IntoIterator<Item = ClientScopeId>, at: Timestamp) -> Self {
        let scopes = self.scopes.into_iter().chain(scopes).collect();
        Self {
            scopes,
            updated_at: at,
            ..self
        }
    }

    /// The consent to `scopes` only, changed `at`.
    #[must_use]
    pub fn narrowed(self, scopes: BTreeSet<ClientScopeId>, at: Timestamp) -> Self {
        Self {
            scopes,
            updated_at: at,
            ..self
        }
    }
}

impl_realm_scoped!(UserConsent => UserConsent);
