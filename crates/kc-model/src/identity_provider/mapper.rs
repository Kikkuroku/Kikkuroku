use serde::{Deserialize, Serialize};

use super::SyncMode;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{IdentityProviderMapperId, RealmId, RoleId, TenantId};
use crate::names::{Alias, AttributeName, MapperName};
use crate::protocol_mapper::{ClaimPath, CustomMapping};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityProviderMapper {
    pub id: IdentityProviderMapperId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub identity_provider: Alias,
    /// Unique within its provider.
    pub name: MapperName,
    pub mapping: IdpMapping,
    /// `None`: the provider's sync mode.
    pub sync_mode: Option<SyncMode>,
}

impl IdentityProviderMapper {
    #[must_use]
    pub fn new(
        id: IdentityProviderMapperId,
        realm: RealmContext,
        identity_provider: Alias,
        name: MapperName,
        mapping: IdpMapping,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            identity_provider,
            name,
            mapping,
            sync_mode: None,
        }
    }

    #[must_use]
    pub fn with_sync_mode(self, sync_mode: SyncMode) -> Self {
        Self {
            sync_mode: Some(sync_mode),
            ..self
        }
    }
}

impl_realm_scoped!(IdentityProviderMapper => IdentityProviderMapper);

/// What a mapper does to users who sign in through its provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IdpMapping {
    HardcodedRole(IdpHardcodedRole),
    HardcodedAttribute(IdpHardcodedAttribute),
    ClaimToAttribute(IdpClaimToAttribute),
    ClaimToRole(IdpClaimToRole),
    /// Evaluated by the mapper registered as `provider`; ignored when none is.
    Custom(CustomMapping),
}

/// Grants `role`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpHardcodedRole {
    pub role: RoleId,
}

/// Sets `attribute` to `value`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpHardcodedAttribute {
    pub attribute: AttributeName,
    pub value: String,
}

/// Copies the values of `claim` to `attribute`. The profile attributes `username`, `email`,
/// `firstName` and `lastName` set the user's own fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpClaimToAttribute {
    pub claim: ClaimPath,
    pub attribute: AttributeName,
}

/// Grants `role` while `claim` is `value` or an array containing it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpClaimToRole {
    pub claim: ClaimPath,
    pub value: String,
    pub role: RoleId,
}
