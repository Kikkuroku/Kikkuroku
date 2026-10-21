use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::context::{EntityKind, TenantContext, TenantScoped};
use crate::ids::TenantId;
use crate::names::TenantName;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tenant {
    pub id: TenantId,
    pub name: TenantName,
    pub display_name: Option<String>,
    /// A disabled tenant serves no logins or tokens in any of its realms.
    pub enabled: bool,
    pub created_at: Timestamp,
}

impl Tenant {
    #[must_use]
    pub fn new(id: TenantId, name: TenantName, created_at: Timestamp) -> Self {
        Self {
            id,
            name,
            display_name: None,
            enabled: true,
            created_at,
        }
    }

    #[must_use]
    pub fn with_display_name(self, display_name: impl Into<String>) -> Self {
        Self {
            display_name: Some(display_name.into()),
            ..self
        }
    }

    #[must_use]
    pub const fn context(&self) -> TenantContext {
        TenantContext::new(self.id)
    }
}

impl TenantScoped for Tenant {
    const KIND: EntityKind = EntityKind::Tenant;

    fn tenant_id(&self) -> TenantId {
        self.id
    }
}
