use kc_model::{
    AttributeName, Audience, AudienceClaim, ClientRolesClaim, CustomMapping, GroupsClaim,
    HardcodedClaim, HardcodedRole, Mapping, OrganizationsClaim, RealmRolesClaim, RoleRename,
    SessionNoteClaim, UserClaim, UserField,
};

use crate::representation::saml_mapper::saml_representation;

use super::claims::UserPropertyRepresentation;
use super::mapping::MappingRepresentation;

impl From<&Mapping> for MappingRepresentation {
    fn from(mapping: &Mapping) -> Self {
        match mapping {
            Mapping::Subject => Self::Subject,
            Mapping::AuthTime => Self::AuthTime,
            Mapping::FullName => Self::FullName,
            Mapping::Address => Self::Address,
            Mapping::AudienceResolve => Self::AudienceResolve,
            Mapping::AllowedWebOrigins => Self::AllowedWebOrigins,
            Mapping::Acr => Self::Acr,
            Mapping::Amr => Self::Amr,
            Mapping::User(user) => user_mapping(user),
            Mapping::SessionNote(SessionNoteClaim { note, claim }) => Self::SessionNote {
                note: note.clone(),
                claim: claim.into(),
            },
            Mapping::Hardcoded(HardcodedClaim { value, claim }) => Self::Hardcoded {
                value: value.clone(),
                claim: claim.into(),
            },
            Mapping::RealmRoles(RealmRolesClaim { claim, prefix }) => Self::RealmRoles {
                claim: claim.clone(),
                prefix: prefix.clone(),
            },
            Mapping::ClientRoles(ClientRolesClaim {
                claim,
                client,
                prefix,
            }) => Self::ClientRoles {
                claim: claim.clone(),
                client: *client,
                prefix: prefix.clone(),
            },
            Mapping::Groups(GroupsClaim { claim, full_path }) => Self::Groups {
                claim: claim.clone(),
                full_path: *full_path,
            },
            Mapping::Audience(AudienceClaim { audience }) => audience_mapping(audience),
            Mapping::Organizations(OrganizationsClaim { claim, format }) => Self::Organizations {
                claim: claim.clone(),
                format: format.clone().into(),
            },
            Mapping::HardcodedRole(HardcodedRole { role }) => Self::HardcodedRole { role: *role },
            Mapping::RoleRename(RoleRename { role, name }) => Self::RoleRename {
                role: *role,
                name: name.clone(),
            },
            Mapping::Custom(CustomMapping { provider, config }) => Self::Custom {
                provider: provider.clone(),
                config: config.clone(),
            },
            Mapping::SamlAttribute(saml) => {
                let (value, attribute) = saml_representation(saml);
                Self::SamlAttribute { value, attribute }
            }
        }
    }
}

fn user_mapping(UserClaim { field, claim }: &UserClaim) -> MappingRepresentation {
    let claim = claim.into();
    match UserSource::of(field) {
        UserSource::Attribute(attribute) => {
            MappingRepresentation::UserAttribute { attribute, claim }
        }
        UserSource::Property(property) => MappingRepresentation::UserProperty { property, claim },
    }
}

/// A field of the user as representations name it.
pub(crate) enum UserSource {
    Property(UserPropertyRepresentation),
    Attribute(AttributeName),
}

impl UserSource {
    pub(crate) fn of(field: &UserField) -> Self {
        let property = |property| Self::Property(property);
        match field {
            UserField::Attribute(attribute) => Self::Attribute(attribute.clone()),
            UserField::Id => property(UserPropertyRepresentation::Id),
            UserField::Username => property(UserPropertyRepresentation::Username),
            UserField::Email => property(UserPropertyRepresentation::Email),
            UserField::EmailVerified => property(UserPropertyRepresentation::EmailVerified),
            UserField::FirstName => property(UserPropertyRepresentation::FirstName),
            UserField::LastName => property(UserPropertyRepresentation::LastName),
            UserField::CreatedAt => property(UserPropertyRepresentation::CreatedAt),
        }
    }
}

fn audience_mapping(audience: &Audience) -> MappingRepresentation {
    match audience {
        Audience::Client(client) => MappingRepresentation::ClientAudience { client: *client },
        Audience::Custom(audience) => MappingRepresentation::CustomAudience {
            audience: audience.clone(),
        },
    }
}
