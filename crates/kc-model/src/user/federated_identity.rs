use serde::{Deserialize, Serialize};

use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{RealmId, TenantId, UserId};
use crate::names::Alias;
use crate::secret::Secret;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederatedIdentity {
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub user_id: UserId,
    pub identity_provider: Alias,
    pub subject: String,
    pub username: Option<String>,
    pub token: Option<Secret>,
}

impl FederatedIdentity {
    #[must_use]
    pub fn new(
        realm: RealmContext,
        user_id: UserId,
        identity_provider: Alias,
        subject: impl Into<String>,
    ) -> Self {
        Self {
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            user_id,
            identity_provider,
            subject: subject.into(),
            username: None,
            token: None,
        }
    }

    #[must_use]
    pub fn with_username(self, username: impl Into<String>) -> Self {
        Self {
            username: Some(username.into()),
            ..self
        }
    }

    #[must_use]
    pub fn with_token(self, token: Secret) -> Self {
        Self {
            token: Some(token),
            ..self
        }
    }
}

impl_realm_scoped!(FederatedIdentity => FederatedIdentity);
