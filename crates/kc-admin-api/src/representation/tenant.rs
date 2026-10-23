use kc_model::{Secret, Tenant, TenantId, TenantName, Timestamp, Username};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::yes;
use crate::error::{FieldError, FieldErrors, validated};
use crate::vocabulary::field;

const RENAMED: &str = "tenants cannot be renamed";

/// A tenant of the installation: realms isolated from every other tenant's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<TenantId>,
    /// Part of every URL and issuer of the tenant; sending another name is an error.
    pub name: TenantName,
    #[serde(default)]
    pub display_name: Option<String>,
    /// A suspended tenant serves no logins or tokens, and its admins cannot sign in to the
    /// admin API.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<Timestamp>,
}

impl From<&Tenant> for TenantRepresentation {
    fn from(tenant: &Tenant) -> Self {
        Self {
            id: Some(tenant.id),
            name: tenant.name.clone(),
            display_name: tenant.display_name.clone(),
            enabled: tenant.enabled,
            created_at: Some(tenant.created_at),
        }
    }
}

impl TenantRepresentation {
    pub fn apply(self, tenant: Tenant) -> Result<Tenant, FieldErrors> {
        let renamed = (self.name != tenant.name).then(|| FieldError::new(field::NAME, RENAMED));
        validated(
            Tenant {
                display_name: self.display_name,
                enabled: self.enabled,
                ..tenant
            },
            renamed,
        )
    }
}

/// A tenant to create, with the first administrator of its admin realm.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewTenant {
    pub name: TenantName,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Without one, only operators administer the tenant until they appoint an administrator.
    #[serde(default)]
    pub admin: Option<TenantAdmin>,
}

impl NewTenant {
    pub fn tenant(&self, id: TenantId, now: Timestamp) -> Tenant {
        Tenant {
            display_name: self.display_name.clone(),
            enabled: self.enabled,
            ..Tenant::new(id, self.name.clone(), now)
        }
    }
}

/// A user of the new tenant's admin realm holding `realm-admin`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantAdmin {
    pub username: Username,
    /// Write-only.
    pub password: Secret,
    /// The password must be changed at the first login.
    #[serde(default = "yes")]
    pub temporary: bool,
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

    #[test]
    fn tenants_keep_their_name() {
        let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), Utc::now());
        let suspended = TenantRepresentation {
            enabled: false,
            display_name: Some("Acme".to_owned()),
            ..TenantRepresentation::from(&tenant)
        };
        let applied = suspended.clone().apply(tenant.clone()).unwrap();
        assert!(!applied.enabled);
        assert_eq!(TenantRepresentation::from(&applied), suspended);
        let renamed = TenantRepresentation {
            name: "other".parse().unwrap(),
            ..suspended
        };
        assert_eq!(renamed.apply(tenant).unwrap_err()[0].field, field::NAME);
    }
}
