use std::collections::BTreeSet;

use super::ProtocolMapper;
use super::claim::ClaimPath;
use super::mapping::{
    ClientRolesClaim, GroupsClaim, HardcodedClaim, Mapping, OrganizationsClaim, RealmRolesClaim,
    SessionNoteClaim, UserClaim,
};
use crate::vocabulary::claim;

impl Mapping {
    /// The claim a mapping of roles writes them to.
    #[must_use]
    pub const fn role_claim(&self) -> Option<&ClaimPath> {
        match self {
            Self::RealmRoles(RealmRolesClaim { claim, .. })
            | Self::ClientRoles(ClientRolesClaim { claim, .. }) => Some(claim),
            _ => None,
        }
    }

    /// The claim a mapping writes something other than roles to, at a path its author chose.
    #[must_use]
    pub const fn chosen_claim(&self) -> Option<&ClaimPath> {
        match self {
            Self::User(UserClaim { claim, .. })
            | Self::SessionNote(SessionNoteClaim { claim, .. })
            | Self::Hardcoded(HardcodedClaim { claim, .. }) => Some(&claim.path),
            Self::Groups(GroupsClaim { claim, .. })
            | Self::Organizations(OrganizationsClaim { claim, .. }) => Some(claim),
            _ => None,
        }
    }
}

/// The top-level claims a token names roles in: `realm_access`, `resource_access` and those
/// the mappings of roles in use write to. Only mappings of roles write below them, so nothing
/// else makes a token name a role its user was not granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleClaims(BTreeSet<String>);

impl RoleClaims {
    /// The role claims of tokens built by `mappers`.
    pub fn of<'a>(mappers: impl IntoIterator<Item = &'a ProtocolMapper>) -> Self {
        Self(
            [claim::REALM_ACCESS, claim::RESOURCE_ACCESS]
                .into_iter()
                .map(str::to_owned)
                .chain(
                    mappers
                        .into_iter()
                        .filter_map(|mapper| mapper.mapping.role_claim())
                        .filter_map(|path| path.segments().first().cloned()),
                )
                .collect(),
        )
    }

    /// Whether `mapping` writes something other than roles into a role claim.
    #[must_use]
    pub fn forged_by(&self, mapping: &Mapping) -> bool {
        mapping
            .chosen_claim()
            .and_then(|path| path.segments().first())
            .is_some_and(|top| self.0.contains(top))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Claim, ClaimType, TokenTarget};
    use super::*;

    fn hardcoded(path: &str) -> Mapping {
        Mapping::Hardcoded(HardcodedClaim {
            value: "realm-admin".to_owned(),
            claim: Claim::new(ClaimPath::parse(path).unwrap(), ClaimType::String),
        })
    }

    fn roles_at(path: &str) -> ProtocolMapper {
        ProtocolMapper::new(
            Mapping::RealmRoles(RealmRolesClaim {
                claim: ClaimPath::parse(path).unwrap(),
                prefix: None,
            }),
            [TokenTarget::AccessToken],
        )
    }

    #[test]
    fn only_mappings_of_roles_write_into_role_claims() {
        let standard = RoleClaims::of([]);
        assert!(standard.forged_by(&hardcoded("realm_access.roles")));
        assert!(standard.forged_by(&hardcoded("resource_access.account.roles")));
        assert!(standard.forged_by(&hardcoded("realm_access")));
        assert!(!standard.forged_by(&hardcoded("tier")));
        assert!(!standard.forged_by(&hardcoded("profile.realm_access")));
        assert!(!standard.forged_by(&roles_at("realm_access.roles").mapping));
        assert!(!standard.forged_by(&Mapping::Subject));
        let groups = Mapping::Groups(GroupsClaim {
            claim: ClaimPath::parse("resource_access.app.roles").unwrap(),
            full_path: false,
        });
        assert!(standard.forged_by(&groups));
    }

    #[test]
    fn configured_role_claims_count_too() {
        let mapper = roles_at("roles");
        let configured = RoleClaims::of([&mapper]);
        assert!(configured.forged_by(&hardcoded("roles")));
        assert!(configured.forged_by(&hardcoded("realm_access.roles")));
        assert!(!RoleClaims::of([]).forged_by(&hardcoded("roles")));
    }
}
