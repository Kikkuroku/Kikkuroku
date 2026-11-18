use kc_core::Usage;
use kc_model::{Quota, Quotas};
use schemars::JsonSchema;
use serde::Serialize;

/// What a tenant holds against its quotas: its own limits, or the server's defaults where it
/// sets none. Creating beyond a limit is refused (409 `error-quota-reached`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TenantUsageRepresentation {
    pub realms: QuotaUsageRepresentation,
    /// The realms' built-in clients included.
    pub clients: QuotaUsageRepresentation,
    /// Service accounts not counted.
    pub users: QuotaUsageRepresentation,
    /// Installed components.
    pub extensions: QuotaUsageRepresentation,
    /// Bytes of the stored component modules.
    pub extension_module_bytes: QuotaUsageRepresentation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct QuotaUsageRepresentation {
    pub used: u64,
    /// Absent: unlimited.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
}

impl TenantUsageRepresentation {
    pub(crate) fn of(usage: Usage, quotas: Quotas) -> Self {
        let quota = |quota| QuotaUsageRepresentation {
            used: usage.of(quota),
            limit: quotas.of(quota),
        };
        Self {
            realms: quota(Quota::Realms),
            clients: quota(Quota::Clients),
            users: quota(Quota::Users),
            extensions: quota(Quota::Extensions),
            extension_module_bytes: quota(Quota::ExtensionModuleBytes),
        }
    }
}
