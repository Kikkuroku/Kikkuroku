mod claim;
mod mapping;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub use self::claim::{Claim, ClaimPath, ClaimType};
pub use self::mapping::{
    Audience, AudienceClaim, ClientRolesClaim, CustomMapping, GroupsClaim, HardcodedClaim,
    HardcodedRole, Mapping, OrganizationFormat, OrganizationsClaim, RealmRolesClaim, RoleRename,
    SessionNoteClaim, UserClaim, UserField,
};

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
pub type ProtocolMappers = BTreeMap<String, ProtocolMapper>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenTarget {
    IdToken,
    AccessToken,
    /// Access tokens of clients that use lightweight access tokens.
    LightweightAccessToken,
    UserInfo,
    Introspection,
}

impl TokenTarget {
    pub const ALL: [Self; 5] = [
        Self::IdToken,
        Self::AccessToken,
        Self::LightweightAccessToken,
        Self::UserInfo,
        Self::Introspection,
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
