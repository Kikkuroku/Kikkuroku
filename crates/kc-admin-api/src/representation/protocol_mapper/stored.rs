use kc_model::{
    Audience, AudienceClaim, ClientRolesClaim, CustomMapping, GroupsClaim, HardcodedClaim,
    HardcodedRole, Mapping, OrganizationsClaim, RealmRolesClaim, RoleRename, SessionNoteClaim,
    UserClaim, UserField,
};

use crate::representation::saml_mapper::saml_mapping;

use super::claims::UserPropertyRepresentation;
use super::mapping::MappingRepresentation;

impl From<MappingRepresentation> for Mapping {
    fn from(mapping: MappingRepresentation) -> Self {
        use MappingRepresentation as M;
        match mapping {
            M::Subject => Self::Subject,
            M::AuthTime => Self::AuthTime,
            M::FullName => Self::FullName,
            M::Address => Self::Address,
            M::AudienceResolve => Self::AudienceResolve,
            M::AllowedWebOrigins => Self::AllowedWebOrigins,
            M::Acr => Self::Acr,
            M::Amr => Self::Amr,
            M::UserProperty { property, claim } => Self::User(UserClaim {
                field: property.into(),
                claim: claim.into(),
            }),
            M::UserAttribute { attribute, claim } => Self::User(UserClaim {
                field: UserField::Attribute(attribute),
                claim: claim.into(),
            }),
            M::SessionNote { note, claim } => Self::SessionNote(SessionNoteClaim {
                note,
                claim: claim.into(),
            }),
            M::Hardcoded { value, claim } => Self::Hardcoded(HardcodedClaim {
                value,
                claim: claim.into(),
            }),
            M::RealmRoles { claim, prefix } => Self::RealmRoles(RealmRolesClaim { claim, prefix }),
            M::ClientRoles {
                claim,
                client,
                prefix,
            } => Self::ClientRoles(ClientRolesClaim {
                claim,
                client,
                prefix,
            }),
            M::Groups { claim, full_path } => Self::Groups(GroupsClaim { claim, full_path }),
            M::ClientAudience { client } => Self::Audience(AudienceClaim {
                audience: Audience::Client(client),
            }),
            M::CustomAudience { audience } => Self::Audience(AudienceClaim {
                audience: Audience::Custom(audience),
            }),
            M::Organizations { claim, format } => Self::Organizations(OrganizationsClaim {
                claim,
                format: format.into(),
            }),
            M::HardcodedRole { role } => Self::HardcodedRole(HardcodedRole { role }),
            M::RoleRename { role, name } => Self::RoleRename(RoleRename { role, name }),
            M::Custom { provider, config } => Self::Custom(CustomMapping { provider, config }),
            M::SamlAttribute { value, attribute } => {
                Self::SamlAttribute(saml_mapping(value, attribute))
            }
        }
    }
}

impl From<UserPropertyRepresentation> for UserField {
    fn from(property: UserPropertyRepresentation) -> Self {
        match property {
            UserPropertyRepresentation::Id => Self::Id,
            UserPropertyRepresentation::Username => Self::Username,
            UserPropertyRepresentation::Email => Self::Email,
            UserPropertyRepresentation::EmailVerified => Self::EmailVerified,
            UserPropertyRepresentation::FirstName => Self::FirstName,
            UserPropertyRepresentation::LastName => Self::LastName,
            UserPropertyRepresentation::CreatedAt => Self::CreatedAt,
        }
    }
}
