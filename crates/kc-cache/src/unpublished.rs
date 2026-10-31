use imbl::OrdSet;

use crate::bus::Invalidation;

const MAX_HELD: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unpublished {
    Scopes(OrdSet<Invalidation>),
    Everything,
}

impl Default for Unpublished {
    fn default() -> Self {
        Self::Scopes(OrdSet::new())
    }
}

impl Unpublished {
    #[must_use]
    pub(crate) fn with(&self, scopes: impl IntoIterator<Item = Invalidation>) -> Self {
        match self {
            Self::Everything => Self::Everything,
            Self::Scopes(held) => {
                let merged = held.clone().union(scopes.into_iter().collect());
                if merged.contains(&Invalidation::All) || merged.len() > MAX_HELD {
                    Self::Everything
                } else {
                    Self::Scopes(merged)
                }
            }
        }
    }

    #[must_use]
    pub(crate) fn without(&self, published: &Self) -> Self {
        match (self, published) {
            (_, Self::Everything) => Self::default(),
            (Self::Everything, Self::Scopes(_)) => Self::Everything,
            (Self::Scopes(held), Self::Scopes(sent)) => {
                Self::Scopes(held.clone().relative_complement(sent.clone()))
            }
        }
    }

    pub(crate) fn invalidations(&self) -> Vec<Invalidation> {
        match self {
            Self::Everything => vec![Invalidation::All],
            Self::Scopes(held) => held.iter().copied().collect(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        matches!(self, Self::Scopes(held) if held.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{RealmId, TenantId};

    use super::*;

    #[test]
    fn scopes_gather_until_published() {
        let tenant = TenantId::generate();
        let realm = Invalidation::Realm(tenant, RealmId::generate());
        let users = Invalidation::Users(tenant, RealmId::generate());
        let held = Unpublished::default().with([realm]).with([users, realm]);
        assert_eq!(held.invalidations(), {
            let mut both = vec![realm, users];
            both.sort();
            both
        });
        let sent = Unpublished::default().with([realm]);
        assert_eq!(held.without(&sent).invalidations(), [users]);
        assert!(held.without(&held).is_empty());
    }

    #[test]
    fn everything_absorbs_scopes_and_too_many_scopes_become_everything() {
        let tenant = TenantId::generate();
        let everything = Unpublished::default().with([Invalidation::All]);
        assert_eq!(everything, Unpublished::Everything);
        assert_eq!(
            everything.with([Invalidation::Tenant(tenant)]),
            Unpublished::Everything
        );
        assert_eq!(
            everything.without(&Unpublished::default().with([Invalidation::Tenants])),
            Unpublished::Everything
        );
        let many = Unpublished::default()
            .with((0..=MAX_HELD).map(|_| Invalidation::Realm(tenant, RealmId::generate())));
        assert_eq!(many, Unpublished::Everything);
        assert_eq!(many.invalidations(), [Invalidation::All]);
    }
}
