use kc_model::validation::{Refused, Validated};
use kc_model::{
    Alias, AttributeName, ClaimPath, CustomMapping, FederatedIdentity, IdentityProviderMapper,
    IdentityProviderMapperId, IdpClaimToAttribute, IdpClaimToRole, IdpHardcodedAttribute,
    IdpHardcodedRole, IdpMapping, Invalid, MapperName, ProviderId, RealmContext, RoleId, StringMap,
    SyncMode, UserId,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::vocabulary::field;

/// What happens to users signing in through an identity provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentityProviderMapperRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<IdentityProviderMapperId>,
    /// Unique within the provider.
    pub name: MapperName,
    pub mapping: IdpMappingRepresentation,
    /// The provider's sync mode without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_mode: Option<SyncMode>,
}

/// What a mapper does; the role it grants is `R`: an id in the admin API, a name in documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields,
    bound(deserialize = "R: Deserialize<'de>")
)]
#[schemars(rename = "IdpMapping{R}")]
pub enum IdpMappingRepresentation<R = RoleId> {
    /// Grants `role`.
    HardcodedRole { role: R },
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
        role: R,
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
            mapping: IdpMappingRepresentation::from(&mapper.mapping),
            sync_mode: mapper.sync_mode,
        }
    }
}

impl From<&IdpMapping> for IdpMappingRepresentation {
    fn from(mapping: &IdpMapping) -> Self {
        match mapping {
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
        }
    }
}

impl<R> IdpMappingRepresentation<R> {
    /// The role the mapping grants, if any.
    pub fn role(&self) -> Option<&R> {
        match self {
            Self::HardcodedRole { role } | Self::ClaimToRole { role, .. } => Some(role),
            Self::HardcodedAttribute { .. }
            | Self::ClaimToAttribute { .. }
            | Self::Custom { .. } => None,
        }
    }

    /// The mapping with its role reference replaced through `role`.
    pub fn resolve<R2, E>(
        self,
        role: impl FnOnce(R) -> Result<R2, E>,
    ) -> Result<IdpMappingRepresentation<R2>, E> {
        use IdpMappingRepresentation as M;
        Ok(match self {
            M::HardcodedRole { role: granted } => M::HardcodedRole {
                role: role(granted)?,
            },
            M::HardcodedAttribute { attribute, value } => {
                M::HardcodedAttribute { attribute, value }
            }
            M::ClaimToAttribute { claim, attribute } => M::ClaimToAttribute { claim, attribute },
            M::ClaimToRole {
                claim,
                value,
                role: granted,
            } => M::ClaimToRole {
                claim,
                value,
                role: role(granted)?,
            },
            M::Custom { provider, config } => M::Custom { provider, config },
        })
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
    /// `base` with this representation applied. Whether the role it grants exists is left to
    /// the caller.
    #[must_use]
    pub fn apply(self, base: IdentityProviderMapper) -> IdentityProviderMapper {
        IdentityProviderMapper {
            name: self.name,
            mapping: self.mapping.into(),
            sync_mode: self.sync_mode,
            ..base
        }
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

impl FederatedIdentityRepresentation {
    /// The link of `user` to its account at `provider`; the account's id must not be blank.
    pub fn link(
        self,
        realm: RealmContext,
        user: UserId,
        provider: Alias,
    ) -> Validated<FederatedIdentity> {
        if self.user_id.trim().is_empty() {
            return Err(vec![Refused::new(field::USER_ID, Invalid::Required)]);
        }
        Ok(FederatedIdentity {
            username: self.user_name,
            ..FederatedIdentity::new(realm, user, provider, self.user_id)
        })
    }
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
