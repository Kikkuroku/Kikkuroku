mod claim;
mod mapping;
mod role_claims;
mod saml;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub use self::claim::{Claim, ClaimPath, ClaimType};
pub use self::mapping::{
    Audience, AudienceClaim, ClientRolesClaim, CustomMapping, GroupsClaim, HardcodedClaim,
    HardcodedRole, Mapping, MappingReference, OrganizationDetail, OrganizationFormat,
    OrganizationsClaim, RealmRolesClaim, RoleRename, SessionNoteClaim, UserClaim, UserField,
};
pub use self::role_claims::RoleClaims;
pub use self::saml::{
    AttributeNameFormat, AttributeValues, SamlAttribute, SamlAttributeMapping, SamlValue,
};
use crate::ids::RoleId;
use crate::names::MapperName;

/// What a mapper contributes to tokens and which tokens receive it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolMapper {
    pub mapping: Mapping,
    pub targets: BTreeSet<TokenTarget>,
}

impl ProtocolMapper {
    #[must_use]
    pub fn new(mapping: Mapping, targets: impl IntoIterator<Item = TokenTarget>) -> Self {
        Self {
            mapping,
            targets: targets.into_iter().collect(),
        }
    }

    pub fn applies_to(&self, target: TokenTarget) -> bool {
        self.targets.contains(&target)
    }
}

/// Mappers keyed by their unique name.
pub type ProtocolMappers = BTreeMap<MapperName, ProtocolMapper>;

/// What carries protocol mappers: clients and client scopes.
pub trait MapperContainer: Sized {
    fn protocol_mappers(&self) -> &ProtocolMappers;

    #[must_use]
    fn with_protocol_mappers(self, mappers: ProtocolMappers) -> Self;

    /// Adds `mapper` as `name`, replacing a mapper of that name.
    #[must_use]
    fn with_mapper(self, name: MapperName, mapper: ProtocolMapper) -> Self {
        let mappers = self
            .protocol_mappers()
            .clone()
            .into_iter()
            .chain([(name, mapper)])
            .collect();
        self.with_protocol_mappers(mappers)
    }

    #[must_use]
    fn without_mapper(self, name: &MapperName) -> Self {
        let mappers = self
            .protocol_mappers()
            .iter()
            .filter(|(existing, _)| *existing != name)
            .map(|(existing, mapper)| (existing.clone(), mapper.clone()))
            .collect();
        self.with_protocol_mappers(mappers)
    }
}

/// What lets roles into the tokens of clients without full scope: clients and client scopes.
pub trait ScopeContainer: Sized {
    fn scope_mappings(&self) -> &BTreeSet<RoleId>;

    #[must_use]
    fn with_scope_mappings(self, roles: BTreeSet<RoleId>) -> Self;

    #[must_use]
    fn with_scope_mapping(self, role: RoleId) -> Self {
        let roles = self
            .scope_mappings()
            .iter()
            .copied()
            .chain([role])
            .collect();
        self.with_scope_mappings(roles)
    }

    #[must_use]
    fn without_scope_mapping(self, role: RoleId) -> Self {
        let roles = self
            .scope_mappings()
            .iter()
            .copied()
            .filter(|mapped| *mapped != role)
            .collect();
        self.with_scope_mappings(roles)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenTarget {
    IdToken,
    AccessToken,
    /// Access tokens of clients that use lightweight access tokens.
    LightweightAccessToken,
    UserInfo,
    Introspection,
    /// Assertions sent to SAML service providers.
    SamlAssertion,
}

impl TokenTarget {
    pub const ALL: [Self; 6] = [
        Self::IdToken,
        Self::AccessToken,
        Self::LightweightAccessToken,
        Self::UserInfo,
        Self::Introspection,
        Self::SamlAssertion,
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mappers_serialize_with_a_type_tag() {
        let mapper = ProtocolMapper::new(
            Mapping::User(UserClaim {
                field: UserField::Attribute("phoneNumber".parse().unwrap()),
                claim: Claim::new("phone_number".parse().unwrap(), ClaimType::String),
            }),
            [TokenTarget::IdToken, TokenTarget::UserInfo],
        );
        let json = serde_json::to_value(&mapper).unwrap();
        assert_eq!(json["mapping"]["type"], "user");
        assert_eq!(json["mapping"]["claim"]["path"], "phone_number");
        assert_eq!(
            serde_json::from_value::<ProtocolMapper>(json).unwrap(),
            mapper
        );
    }
}
