use serde::{Deserialize, Serialize};

use crate::StringMap;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{RealmId, RequiredActionId, TenantId};
use crate::names::{Alias, ProviderId};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredAction {
    pub id: RequiredActionId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub alias: Alias,
    pub name: String,
    pub provider: ProviderId,
    pub enabled: bool,
    /// Assigned to every new user.
    pub default_action: bool,
    /// Lower runs first.
    pub priority: i32,
    pub config: StringMap,
}

impl RequiredAction {
    #[must_use]
    pub fn new(
        id: RequiredActionId,
        realm: RealmContext,
        alias: Alias,
        name: impl Into<String>,
        provider: ProviderId,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            alias,
            name: name.into(),
            provider,
            enabled: true,
            default_action: false,
            priority: 0,
            config: StringMap::new(),
        }
    }

    #[must_use]
    pub fn with_priority(self, priority: i32) -> Self {
        Self { priority, ..self }
    }

    #[must_use]
    pub fn disabled(self) -> Self {
        Self {
            enabled: false,
            ..self
        }
    }
}

impl_realm_scoped!(RequiredAction => RequiredAction);
