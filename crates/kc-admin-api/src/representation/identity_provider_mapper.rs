use kc_model::validation::{NotBlank, Refused, Rule, Validated, validated};
use kc_model::{
    Alias, AttributeName, ClaimPath, CustomMapping, FederatedIdentity, IdentityProviderMapper,
    IdentityProviderMapperId, IdpClaimToAttribute, IdpClaimToRole, IdpHardcodedAttribute,
    IdpHardcodedRole, IdpMapping, Invalid, ProviderId, RoleId, StringMap, SyncMode,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::vocabulary::field;
use crate::vocabulary::limit::MAPPER_NAME;

/// What happens to users signing in through an identity provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentityProviderMapperRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<IdentityProviderMapperId>,
    pub name: String,
    pub mapping: IdpMappingRepresentation,
    /// The provider's sync mode without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_mode: Option<SyncMode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum IdpMappingRepresentation {
    /// Grants `role`.
    HardcodedRole { role: RoleId },
    /// Sets `attribute` to `value`.
    HardcodedAttribute {
        attribute: AttributeName,
        value: String,
    },
    /// Copies the values of `claim` to `attribute`.
    ClaimToAttribute {
        claim: ClaimPath,
        attribute: AttributeName,
    },
    /// Grants `role` while `claim` is `value` or an array containing it.
    ClaimToRole {
        claim: ClaimPath,
        value: String,
        role: RoleId,
    },
    /// Evaluated by the mapper registered as `provider`.
    Custom {
        provider: ProviderId,
        #[serde(default)]
        config: StringMap,
    },
}

impl From<&IdentityProviderMapper> for IdentityProviderMapperRepresentation {
    fn from(mapper: &IdentityProviderMapper) -> Self {
        Self {
            id: Some(mapper.id),
            name: mapper.name.clone(),
            mapping: match &mapper.mapping {
                IdpMapping::HardcodedRole(IdpHardcodedRole { role }) => {
                    IdpMappingRepresentation::HardcodedRole { role: *role }
                }
                IdpMapping::HardcodedAttribute(IdpHardcodedAttribute { attribute, value }) => {
                    IdpMappingRepresentation::HardcodedAttribute {
                        attribute: attribute.clone(),
                        value: value.clone(),
                    }
                }
                IdpMapping::ClaimToAttribute(IdpClaimToAttribute { claim, attribute }) => {
                    IdpMappingRepresentation::ClaimToAttribute {
                        claim: claim.clone(),
                        attribute: attribute.clone(),
                    }
                }
                IdpMapping::ClaimToRole(IdpClaimToRole { claim, value, role }) => {
                    IdpMappingRepresentation::ClaimToRole {
                        claim: claim.clone(),
                        value: value.clone(),
                        role: *role,
                    }
                }
                IdpMapping::Custom(CustomMapping { provider, config }) => {
                    IdpMappingRepresentation::Custom {
                        provider: provider.clone(),
                        config: config.clone(),
                    }
                }
            },
            sync_mode: mapper.sync_mode,
        }
    }
}

impl IdpMappingRepresentation {
    /// The role the mapping grants, if any.
    pub fn role(&self) -> Option<RoleId> {
        match self {
            Self::HardcodedRole { role } | Self::ClaimToRole { role, .. } => Some(*role),
            Self::HardcodedAttribute { .. }
            | Self::ClaimToAttribute { .. }
            | Self::Custom { .. } => None,
        }
    }
}

impl From<IdpMappingRepresentation> for IdpMapping {
    fn from(mapping: IdpMappingRepresentation) -> Self {
        type Representation = IdpMappingRepresentation;
        match mapping {
            Representation::HardcodedRole { role } => {
                Self::HardcodedRole(IdpHardcodedRole { role })
            }
            Representation::HardcodedAttribute { attribute, value } => {
                Self::HardcodedAttribute(IdpHardcodedAttribute { attribute, value })
            }
            Representation::ClaimToAttribute { claim, attribute } => {
                Self::ClaimToAttribute(IdpClaimToAttribute { claim, attribute })
            }
            Representation::ClaimToRole { claim, value, role } => {
                Self::ClaimToRole(IdpClaimToRole { claim, value, role })
            }
            Representation::Custom { provider, config } => {
                Self::Custom(CustomMapping { provider, config })
            }
        }
    }
}

impl IdentityProviderMapperRepresentation {
    /// `base` with this representation applied: a name that is not blank and within
    /// [`MAPPER_NAME`]. Whether the role it grants exists is left to the caller.
    pub fn apply(self, base: IdentityProviderMapper) -> Validated<IdentityProviderMapper> {
        let name = self.name.trim().to_owned();
        let refused = NotBlank
            .check(name.as_str())
            .err()
            .map(|_| Refused::new(field::NAME, Invalid::Empty))
            .or_else(|| MAPPER_NAME.refused(name.as_str(), field::NAME, Invalid::length));
        validated(
            IdentityProviderMapper {
                name,
                mapping: self.mapping.into(),
                sync_mode: self.sync_mode,
                ..base
            },
            refused,
        )
    }
}

/// A user's account at an identity provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FederatedIdentityRepresentation {
    /// Read-only: the provider's alias.
    #[serde(default, skip_deserializing)]
    pub identity_provider: Option<Alias>,
    /// The user's subject at the provider.
    pub user_id: String,
    #[serde(default)]
    pub user_name: Option<String>,
}

impl From<&FederatedIdentity> for FederatedIdentityRepresentation {
    fn from(identity: &FederatedIdentity) -> Self {
        Self {
            identity_provider: Some(identity.identity_provider.clone()),
            user_id: identity.subject.clone(),
            user_name: identity.username.clone(),
        }
    }
}
