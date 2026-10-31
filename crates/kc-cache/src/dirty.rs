use imbl::OrdSet;
use kc_model::{RealmId, TenantId};

use crate::epochs::EpochScope;

/// Scopes a transaction wrote to: they bypass the cache (read-your-writes) and are invalidated
/// on commit.
#[derive(Debug, Clone, Default)]
pub(crate) struct Dirty {
    pub(crate) tenant: bool,
    pub(crate) realms: OrdSet<RealmId>,
    pub(crate) users: OrdSet<RealmId>,
    pub(crate) revocations: OrdSet<RealmId>,
}

impl Dirty {
    pub(crate) fn scopes(&self, tenant: TenantId) -> Vec<EpochScope> {
        let realm_scopes = |realms: &OrdSet<RealmId>,
                            scope: fn(TenantId, RealmId) -> EpochScope| {
            realms
                .iter()
                .map(|&realm| scope(tenant, realm))
                .collect::<Vec<_>>()
        };
        self.tenant
            .then_some(EpochScope::Tenant(tenant))
            .into_iter()
            .chain(realm_scopes(&self.realms, EpochScope::Realm))
            .chain(realm_scopes(&self.users, EpochScope::Users))
            .chain(realm_scopes(&self.revocations, EpochScope::Revocations))
            .collect()
    }
}
