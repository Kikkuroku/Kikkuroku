use imbl::OrdMap;

use crate::bus::Invalidation;

/// Epochs are kept per invalidation scope.
pub(crate) type EpochScope = Invalidation;

impl EpochScope {
    /// The scopes whose epochs entries of this scope are keyed under, outermost first.
    pub(crate) fn chain(self) -> Vec<EpochScope> {
        match self {
            Self::All => vec![Self::All],
            Self::Tenants | Self::Tenant(_) => vec![Self::All, self],
            Self::Realm(tenant, _) | Self::Revocations(tenant, _) => {
                vec![Self::All, Self::Tenant(tenant), self]
            }
            Self::Users(tenant, realm) => vec![
                Self::All,
                Self::Tenant(tenant),
                Self::Realm(tenant, realm),
                self,
            ],
        }
    }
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
            let next = epochs
                .get(&scope)
                .copied()
                .unwrap_or_default()
                .saturating_add(1);
            epochs.update(scope, next)
        }))
    }

    /// A new epoch of [`EpochScope::All`] with every other scope back at zero: every key
    /// starts with the epoch of `All`, so no earlier key stays reachable.
    #[must_use]
    pub(crate) fn flushed(&self) -> Self {
        Self(OrdMap::unit(
            EpochScope::All,
            self.of(EpochScope::All).saturating_add(1),
        ))
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{RealmId, TenantId};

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

    #[test]
    fn flushing_moves_the_outermost_epoch_and_forgets_the_others() {
        let tenant = TenantId::generate();
        let flushed = Epochs::default()
            .bumped([EpochScope::Tenant(tenant), EpochScope::All])
            .flushed();
        assert_eq!(flushed.of(EpochScope::All), 2);
        assert_eq!(flushed.of(EpochScope::Tenant(tenant)), 0);
    }

    #[test]
    fn realm_entries_depend_on_their_tenant_and_everything() {
        let (tenant, realm) = (TenantId::generate(), RealmId::generate());
        assert_eq!(
            EpochScope::Realm(tenant, realm).chain(),
            [
                EpochScope::All,
                EpochScope::Tenant(tenant),
                EpochScope::Realm(tenant, realm)
            ]
        );
        assert_eq!(
            EpochScope::Tenants.chain(),
            [EpochScope::All, EpochScope::Tenants]
        );
    }
}
