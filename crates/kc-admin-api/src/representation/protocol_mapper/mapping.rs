use kc_model::validation::Refused;
use kc_model::{
    AttributeName, ClaimPath, ClientId, Invalid, ProviderId, RoleId, RoleName, StringMap,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::representation::saml_mapper::{SamlAttributeRepresentation, SamlValueRepresentation};
use crate::vocabulary::field;

use super::claims::{ClaimRepresentation, UserPropertyRepresentation};
use super::organizations::OrganizationFormatRepresentation;

/// What a mapper contributes, tagged by `type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields,
    bound(deserialize = "R: Deserialize<'de>, C: Deserialize<'de>")
)]
#[schemars(rename = "Mapping{R}{C}")]
pub enum MappingRepresentation<R = RoleId, C = ClientId> {
    Subject,
    AuthTime,
    FullName,
    Address,
    /// Every other client whose roles the token grants, in `aud`.
    AudienceResolve,
    AllowedWebOrigins,
    Acr,
    Amr,
    UserProperty {
        property: UserPropertyRepresentation,
        claim: ClaimRepresentation,
    },
    UserAttribute {
        attribute: AttributeName,
        claim: ClaimRepresentation,
    },
    SessionNote {
        note: String,
        claim: ClaimRepresentation,
    },
    Hardcoded {
        value: String,
        claim: ClaimRepresentation,
    },
    RealmRoles {
        claim: ClaimPath,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
    /// `${client_id}` in `claim` stands for the client of the roles.
    ClientRoles {
        claim: ClaimPath,
        /// Only the roles of this client.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client: Option<C>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
    Groups {
        claim: ClaimPath,
        #[serde(default)]
        full_path: bool,
    },
    ClientAudience {
        client: C,
    },
    CustomAudience {
        audience: String,
    },
    Organizations {
        claim: ClaimPath,
        #[serde(default)]
        format: OrganizationFormatRepresentation,
    },
    HardcodedRole {
        role: R,
    },
    RoleRename {
        role: R,
        name: RoleName,
    },
    /// Evaluated by the mapper the server provides as `provider`, else by the realm's enabled
    /// component installed under that name; ignored when neither is.
    Custom {
        provider: ProviderId,
        #[serde(default)]
        config: StringMap,
    },
    /// An attribute of SAML assertions; its mapper targets `saml_assertion` alone.
    SamlAttribute {
        value: SamlValueRepresentation,
        attribute: SamlAttributeRepresentation,
    },
}

impl<R, C> MappingRepresentation<R, C> {
    /// The mapping with its role or client reference replaced through `role` or `client`.
    pub fn resolve<R2, C2, E>(
        self,
        role: impl FnOnce(R) -> Result<R2, E>,
        client: impl FnOnce(C) -> Result<C2, E>,
    ) -> Result<MappingRepresentation<R2, C2>, E> {
        use MappingRepresentation as M;
        Ok(match self {
            M::Subject => M::Subject,
            M::AuthTime => M::AuthTime,
            M::FullName => M::FullName,
            M::Address => M::Address,
            M::AudienceResolve => M::AudienceResolve,
            M::AllowedWebOrigins => M::AllowedWebOrigins,
            M::Acr => M::Acr,
            M::Amr => M::Amr,
            M::UserProperty { property, claim } => M::UserProperty { property, claim },
            M::UserAttribute { attribute, claim } => M::UserAttribute { attribute, claim },
            M::SessionNote { note, claim } => M::SessionNote { note, claim },
            M::Hardcoded { value, claim } => M::Hardcoded { value, claim },
            M::RealmRoles { claim, prefix } => M::RealmRoles { claim, prefix },
            M::ClientRoles {
                claim,
                client: only,
                prefix,
            } => M::ClientRoles {
                claim,
                client: only.map(client).transpose()?,
                prefix,
            },
            M::Groups { claim, full_path } => M::Groups { claim, full_path },
            M::ClientAudience { client: audience } => M::ClientAudience {
                client: client(audience)?,
            },
            M::CustomAudience { audience } => M::CustomAudience { audience },
            M::Organizations { claim, format } => M::Organizations { claim, format },
            M::HardcodedRole { role: granted } => M::HardcodedRole {
                role: role(granted)?,
            },
            M::RoleRename {
                role: renamed,
                name,
            } => M::RoleRename {
                role: role(renamed)?,
                name,
            },
            M::Custom { provider, config } => M::Custom { provider, config },
            M::SamlAttribute { value, attribute } => M::SamlAttribute { value, attribute },
        })
    }

    /// An error for a member that must not be empty but is.
    pub(super) fn empty_member(&self) -> Option<Refused> {
        match self {
            Self::SessionNote { note, .. } if note.is_empty() => {
                Some(Refused::new(field::MAPPING_NOTE, Invalid::Empty))
            }
            Self::CustomAudience { audience } if audience.is_empty() => {
                Some(Refused::new(field::MAPPING_AUDIENCE, Invalid::Empty))
            }
            Self::SamlAttribute { attribute, .. } if attribute.name.is_empty() => {
                Some(Refused::new(field::MAPPING_ATTRIBUTE_NAME, Invalid::Empty))
            }
            Self::SamlAttribute {
                value: SamlValueRepresentation::SessionNote { note },
                ..
            } if note.is_empty() => Some(Refused::new(field::MAPPING_VALUE_NOTE, Invalid::Empty)),
            _ => None,
        }
    }
}
