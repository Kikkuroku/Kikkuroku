use imbl::OrdMap;
use kc_model::{RealmId, TenantId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum EpochScope {
    Tenants,
    Tenant(TenantId),
    Realm(TenantId, RealmId),
}

/// Versions of every cache scope. A commit that changed data in a scope bumps its epoch, which
/// makes every cached entry of the old epoch unreachable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Epochs(OrdMap<EpochScope, u64>);

impl Epochs {
    pub(crate) fn of(&self, scope: EpochScope) -> u64 {
        self.0.get(&scope).copied().unwrap_or_default()
    }

    #[must_use]
    pub(crate) fn bumped(&self, scopes: impl IntoIterator<Item = EpochScope>) -> Self {
        Self(scopes.into_iter().fold(self.0.clone(), |epochs, scope| {
            let next = epochs.get(&scope).copied().unwrap_or_default() + 1;
            epochs.update(scope, next)
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bumping_only_touches_given_scopes() {
        let (tenant, realm) = (TenantId::generate(), RealmId::generate());
        let epochs =
            Epochs::default().bumped([EpochScope::Realm(tenant, realm), EpochScope::Tenants]);
        let again = epochs.bumped([EpochScope::Realm(tenant, realm)]);
        assert_eq!(again.of(EpochScope::Realm(tenant, realm)), 2);
        assert_eq!(again.of(EpochScope::Tenants), 1);
        assert_eq!(again.of(EpochScope::Tenant(tenant)), 0);
    }
}
