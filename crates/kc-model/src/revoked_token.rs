use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{RealmId, TenantId};

/// A revoked token (`jti`), remembered until the token would have expired anyway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedToken {
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub token_id: String,
    pub expires_at: Timestamp,
}

impl RevokedToken {
    #[must_use]
    pub fn new(realm: RealmContext, token_id: impl Into<String>, expires_at: Timestamp) -> Self {
        Self {
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            token_id: token_id.into(),
            expires_at,
        }
    }
}

impl_realm_scoped!(RevokedToken => RevokedToken);
