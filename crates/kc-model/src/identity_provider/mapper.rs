use serde::{Deserialize, Serialize};

use super::SyncMode;
use super::template::UsernameTemplate;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{GroupId, IdentityProviderMapperId, RealmId, RoleId, TenantId};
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
    HardcodedGroup(IdpHardcodedGroup),
    ClaimsToGroup(IdpClaimsToGroup),
    UsernameTemplate(IdpUsernameTemplate),
    HardcodedSessionNote(IdpHardcodedSessionNote),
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

/// Joins `group`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpHardcodedGroup {
    pub group: GroupId,
}

/// Joins `group` while every condition holds, and leaves it otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpClaimsToGroup {
    pub conditions: Vec<ClaimCondition>,
    pub group: GroupId,
}

/// Holds when `claim`, or one of the values of an array claim, matches `value`.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimCondition {
    pub claim: ClaimPath,
    pub value: String,
    #[serde(default)]
    pub matching: ValueMatching,
}

/// How a claim value is compared with a condition's value.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueMatching {
    #[default]
    Equals,
    /// The value is a regular expression the whole claim value must match.
    Pattern,
}

/// Sets the note `note` of the user session to `value` on every login through the provider,
/// whatever the sync mode; protocol mappers may put it into tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpHardcodedSessionNote {
    pub note: String,
    pub value: String,
}

/// Sets the username from `template`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpUsernameTemplate {
    pub template: UsernameTemplate,
}
