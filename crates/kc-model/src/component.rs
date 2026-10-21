use serde::{Deserialize, Serialize};

use crate::Attributes;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{ComponentId, RealmId, TenantId};
use crate::names::ProviderId;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    pub id: ComponentId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub parent_id: Option<ComponentId>,
    pub name: String,
    pub provider_type: ProviderId,
    pub provider: ProviderId,
    pub config: Attributes,
}

impl Component {
    #[must_use]
    pub fn new(
        id: ComponentId,
        realm: RealmContext,
        name: impl Into<String>,
        provider_type: ProviderId,
        provider: ProviderId,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            parent_id: None,
            name: name.into(),
            provider_type,
            provider,
            config: Attributes::new(),
        }
    }

    #[must_use]
    pub fn child_of(self, parent: ComponentId) -> Self {
        Self {
            parent_id: Some(parent),
            ..self
        }
    }

    pub fn config_value(&self, key: &str) -> Option<&str> {
        self.config.get(key)?.first().map(String::as_str)
    }
}

impl_realm_scoped!(Component => Component);
