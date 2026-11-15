use kc_model::{
    AttributeName, ClaimCondition, ClaimPath, CustomMapping, GroupId, IdpClaimToAttribute,
    IdpClaimToRole, IdpClaimsToGroup, IdpHardcodedAttribute, IdpHardcodedGroup, IdpHardcodedRole,
    IdpHardcodedSessionNote, IdpMapping, IdpUsernameTemplate, ProviderId, RoleId, StringMap,
    UsernameTemplate,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// What a mapper does; the role it grants is `R` and the group it joins `G`: ids in the admin
/// API, a role name and a group path in documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields,
    bound(deserialize = "R: Deserialize<'de>, G: Deserialize<'de>")
)]
#[schemars(rename = "IdpMapping{R}{G}")]
pub enum IdpMappingRepresentation<R = RoleId, G = GroupId> {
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
    /// Joins `group`.
    HardcodedGroup { group: G },
    /// Joins `group` while every condition holds (at least one), and leaves it otherwise.
    ClaimsToGroup {
        conditions: Vec<ClaimCondition>,
        group: G,
    },
    /// Sets the username from `template`.
    UsernameTemplate { template: UsernameTemplate },
    /// Sets the user session's `note` to `value` on every login through the provider.
    HardcodedSessionNote { note: String, value: String },
    /// Evaluated by the mapper registered as `provider`.
    Custom {
        provider: ProviderId,
        #[serde(default)]
        config: StringMap,
    },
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
            IdpMapping::HardcodedGroup(IdpHardcodedGroup { group }) => {
                IdpMappingRepresentation::HardcodedGroup { group: *group }
            }
            IdpMapping::ClaimsToGroup(IdpClaimsToGroup { conditions, group }) => {
                IdpMappingRepresentation::ClaimsToGroup {
                    conditions: conditions.clone(),
                    group: *group,
                }
            }
            IdpMapping::UsernameTemplate(IdpUsernameTemplate { template }) => {
                IdpMappingRepresentation::UsernameTemplate {
                    template: template.clone(),
                }
            }
            IdpMapping::HardcodedSessionNote(IdpHardcodedSessionNote { note, value }) => {
                IdpMappingRepresentation::HardcodedSessionNote {
                    note: note.clone(),
                    value: value.clone(),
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
            Representation::HardcodedGroup { group } => {
                Self::HardcodedGroup(IdpHardcodedGroup { group })
            }
            Representation::ClaimsToGroup { conditions, group } => {
                Self::ClaimsToGroup(IdpClaimsToGroup { conditions, group })
            }
            Representation::UsernameTemplate { template } => {
                Self::UsernameTemplate(IdpUsernameTemplate { template })
            }
            Representation::HardcodedSessionNote { note, value } => {
                Self::HardcodedSessionNote(IdpHardcodedSessionNote { note, value })
            }
            Representation::Custom { provider, config } => {
                Self::Custom(CustomMapping { provider, config })
            }
        }
    }
}
