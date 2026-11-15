mod checks;
mod mapping;

use kc_model::validation::{Refused, Validated};
use kc_model::{
    Alias, FederatedIdentity, IdentityProviderMapper, IdentityProviderMapperId, Invalid,
    MapperName, RealmContext, SyncMode, UserId,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::vocabulary::field;

pub use self::mapping::IdpMappingRepresentation;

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
