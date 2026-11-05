//! The tenant's quotas on what the admin API creates.

use kc_core::{QuotaReached, within_quota};
use kc_model::{Quota, Quotas};
use kc_storage::TenantTransaction;

use crate::error::AdminError;
use crate::violation::Refusal;

/// How refusals name what a quota counts.
mod vocabulary {
    pub(super) const REALMS: &str = "realms";
    pub(super) const CLIENTS: &str = "clients";
    pub(super) const USERS: &str = "users";
    pub(super) const EXTENSIONS: &str = "extensions";
    pub(super) const EXTENSION_MODULE_BYTES: &str = "extensionModuleBytes";
}

/// Refuses as a conflict unless the tenant of `tx` may hold `more` more of `quota`.
pub(crate) async fn admit(
    tx: &dyn TenantTransaction,
    quotas: Quotas,
    quota: Quota,
    more: u64,
) -> Result<(), AdminError> {
    Box::pin(within_quota(tx, quotas, quota, more))
        .await?
        .map_err(|reached| AdminError::conflict(&refusal(reached)))
}

fn refusal(reached: QuotaReached) -> Refusal {
    let quota = match reached.quota {
        Quota::Realms => vocabulary::REALMS,
        Quota::Clients => vocabulary::CLIENTS,
        Quota::Users => vocabulary::USERS,
        Quota::Extensions => vocabulary::EXTENSIONS,
        Quota::ExtensionModuleBytes => vocabulary::EXTENSION_MODULE_BYTES,
    };
    Refusal::QuotaReached {
        quota: quota.to_owned(),
    }
}
