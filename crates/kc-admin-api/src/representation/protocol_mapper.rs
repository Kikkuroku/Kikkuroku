use std::collections::BTreeSet;

use kc_model::validation::{Refused, Validated};
use kc_model::{
    AttributeName, Audience, AudienceClaim, Claim, ClaimPath, ClaimType, ClientId,
    ClientRolesClaim, CustomMapping, GroupsClaim, HardcodedClaim, HardcodedRole, Invalid,
    MapperName, Mapping, OrganizationDetail, OrganizationFormat, OrganizationsClaim,
    ProtocolMapper, ProviderId, RealmRolesClaim, RoleId, RoleName, RoleRename, SessionNoteClaim,
    StringMap, TokenTarget, UserClaim, UserField,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::saml_mapper::{
    SamlAttributeRepresentation, SamlValueRepresentation, saml_mapping, saml_representation,
};
use crate::vocabulary::field;

/// A protocol mapper of a client or client scope, named by the last segment of its path. Roles
/// and clients it refers to are `R` and `C`: ids in the admin API, names in documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    rename_all = "camelCase",
    deny_unknown_fields,
    bound(deserialize = "R: Deserialize<'de>, C: Deserialize<'de>")
)]
#[schemars(rename = "ProtocolMapper{R}{C}")]
pub struct ProtocolMapperRepresentation<R = RoleId, C = ClientId> {
    /// Read-only: the name in the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<MapperName>,
    pub mapping: MappingRepresentation<R, C>,
    /// The tokens receiving the claim; role mappings change the roles of every token. Unset:
    /// `saml_assertion` for SAML attributes, the ID and access tokens, userinfo and
    /// introspection for claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets: Option<BTreeSet<TokenTargetRepresentation>>,
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UserPropertyRepresentation {
    Id,
    Username,
    Email,
    EmailVerified,
    FirstName,
    LastName,
    /// Milliseconds since the epoch.
    CreatedAt,
}

/// Where and how a value is written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimRepresentation {
    pub path: ClaimPath,
    #[serde(rename = "type", default)]
    pub claim_type: ClaimTypeRepresentation,
    /// Values form an array, merged with values other mappers wrote to the same claim.
    #[serde(default)]
    pub multivalued: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClaimTypeRepresentation {
    #[default]
    String,
    Long,
    Int,
    Boolean,
    Json,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "style", rename_all = "snake_case", deny_unknown_fields)]
pub enum OrganizationFormatRepresentation {
    /// An array of aliases.
    #[default]
    Aliases,
    /// An object keyed by alias; each organization's entry holds `details`.
    Detailed {
        #[serde(default)]
        details: BTreeSet<OrganizationDetailRepresentation>,
    },
}

/// What an organization's entry in a detailed claim holds.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OrganizationDetailRepresentation {
    /// The organization's id, as `id`.
    Id,
    /// The organization's attributes, each as a member of its own.
    Attributes,
    /// The paths of the organization's groups the user is a direct member of, as `groups`.
    Groups,
    /// The roles the organization's groups grant the token, as `realm_access` and
    /// `resource_access`.
    Roles,
}

impl From<OrganizationDetail> for OrganizationDetailRepresentation {
    fn from(detail: OrganizationDetail) -> Self {
        match detail {
            OrganizationDetail::Id => Self::Id,
            OrganizationDetail::Attributes => Self::Attributes,
            OrganizationDetail::Groups => Self::Groups,
            OrganizationDetail::Roles => Self::Roles,
        }
    }
}

impl From<OrganizationDetailRepresentation> for OrganizationDetail {
    fn from(detail: OrganizationDetailRepresentation) -> Self {
        match detail {
            OrganizationDetailRepresentation::Id => Self::Id,
            OrganizationDetailRepresentation::Attributes => Self::Attributes,
            OrganizationDetailRepresentation::Groups => Self::Groups,
            OrganizationDetailRepresentation::Roles => Self::Roles,
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TokenTargetRepresentation {
    IdToken,
    AccessToken,
    /// Access tokens of clients that use lightweight access tokens.
    LightweightAccessToken,
    UserInfo,
    Introspection,
    /// Assertions sent to SAML service providers.
    SamlAssertion,
}

const DEFAULT_TARGETS: [TokenTargetRepresentation; 4] = [
    TokenTargetRepresentation::IdToken,
    TokenTargetRepresentation::AccessToken,
    TokenTargetRepresentation::UserInfo,
    TokenTargetRepresentation::Introspection,
];

/// The targets of a mapper that names none: SAML assertions for SAML attributes.
fn default_targets(mapping: &Mapping) -> BTreeSet<TokenTarget> {
    match mapping {
        Mapping::SamlAttribute(_) => BTreeSet::from([TokenTarget::SamlAssertion]),
        _ => DEFAULT_TARGETS.into_iter().map(Into::into).collect(),
    }
}

impl ProtocolMapperRepresentation {
    #[must_use]
    pub fn of(name: &MapperName, mapper: &ProtocolMapper) -> Self {
        Self {
            name: Some(name.clone()),
            mapping: MappingRepresentation::from(&mapper.mapping),
            targets: Some(mapper.targets.iter().copied().map(Into::into).collect()),
        }
    }

    /// The mapper; references to roles and clients are not checked here. SAML attributes
    /// target SAML assertions alone, claims anything else.
    pub fn apply(self) -> Validated<ProtocolMapper> {
        if let Some(error) = self.mapping.empty_member() {
            return Err(vec![error]);
        }
        let mapping: Mapping = self.mapping.into();
        let targets = self.targets.map_or_else(
            || default_targets(&mapping),
            |targets| targets.into_iter().map(Into::into).collect(),
        );
        if targets.iter().all(|target| mapping.fits(*target)) {
            Ok(ProtocolMapper::new(mapping, targets))
        } else {
            Err(vec![Refused::new(
                field::MAPPER_TARGETS,
                Invalid::Malformed {
                    reason: field::SAML_TARGETS.to_owned(),
                },
            )])
        }
    }
}

impl<R, C> ProtocolMapperRepresentation<R, C> {
    /// The mapper with its role and client references replaced through `role` and `client`.
    pub fn resolve<R2, C2, E>(
        self,
        role: impl FnOnce(R) -> Result<R2, E>,
        client: impl FnOnce(C) -> Result<C2, E>,
    ) -> Result<ProtocolMapperRepresentation<R2, C2>, E> {
        Ok(ProtocolMapperRepresentation {
            name: self.name,
            mapping: self.mapping.resolve(role, client)?,
            targets: self.targets,
        })
    }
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
    fn empty_member(&self) -> Option<Refused> {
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

impl From<&Claim> for ClaimRepresentation {
    fn from(claim: &Claim) -> Self {
        Self {
            path: claim.path.clone(),
            claim_type: claim.claim_type.into(),
            multivalued: claim.multivalued,
        }
    }
}

impl From<ClaimRepresentation> for Claim {
    fn from(claim: ClaimRepresentation) -> Self {
        Self {
            path: claim.path,
            claim_type: claim.claim_type.into(),
            multivalued: claim.multivalued,
        }
    }
}

impl From<ClaimType> for ClaimTypeRepresentation {
    fn from(claim_type: ClaimType) -> Self {
        match claim_type {
            ClaimType::String => Self::String,
            ClaimType::Long => Self::Long,
            ClaimType::Int => Self::Int,
            ClaimType::Boolean => Self::Boolean,
            ClaimType::Json => Self::Json,
        }
    }
}

impl From<ClaimTypeRepresentation> for ClaimType {
    fn from(claim_type: ClaimTypeRepresentation) -> Self {
        match claim_type {
            ClaimTypeRepresentation::String => Self::String,
            ClaimTypeRepresentation::Long => Self::Long,
            ClaimTypeRepresentation::Int => Self::Int,
            ClaimTypeRepresentation::Boolean => Self::Boolean,
            ClaimTypeRepresentation::Json => Self::Json,
        }
    }
}

impl From<OrganizationFormat> for OrganizationFormatRepresentation {
    fn from(format: OrganizationFormat) -> Self {
        match format {
            OrganizationFormat::Aliases => Self::Aliases,
            OrganizationFormat::Detailed { details } => Self::Detailed {
                details: details.into_iter().map(Into::into).collect(),
            },
        }
    }
}

impl From<OrganizationFormatRepresentation> for OrganizationFormat {
    fn from(format: OrganizationFormatRepresentation) -> Self {
        match format {
            OrganizationFormatRepresentation::Aliases => Self::Aliases,
            OrganizationFormatRepresentation::Detailed { details } => Self::Detailed {
                details: details.into_iter().map(Into::into).collect(),
            },
        }
    }
}

impl From<TokenTarget> for TokenTargetRepresentation {
    fn from(target: TokenTarget) -> Self {
        match target {
            TokenTarget::IdToken => Self::IdToken,
            TokenTarget::AccessToken => Self::AccessToken,
            TokenTarget::LightweightAccessToken => Self::LightweightAccessToken,
            TokenTarget::UserInfo => Self::UserInfo,
            TokenTarget::Introspection => Self::Introspection,
            TokenTarget::SamlAssertion => Self::SamlAssertion,
        }
    }
}

impl From<TokenTargetRepresentation> for TokenTarget {
    fn from(target: TokenTargetRepresentation) -> Self {
        match target {
            TokenTargetRepresentation::IdToken => Self::IdToken,
            TokenTargetRepresentation::AccessToken => Self::AccessToken,
            TokenTargetRepresentation::LightweightAccessToken => Self::LightweightAccessToken,
            TokenTargetRepresentation::UserInfo => Self::UserInfo,
            TokenTargetRepresentation::Introspection => Self::Introspection,
            TokenTargetRepresentation::SamlAssertion => Self::SamlAssertion,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn round_trip(body: serde_json::Value) -> serde_json::Value {
        let representation: ProtocolMapperRepresentation = serde_json::from_value(body).unwrap();
        let mapper = representation.apply().unwrap();
        serde_json::to_value(ProtocolMapperRepresentation::of(
            &"m".parse().unwrap(),
            &mapper,
        ))
        .unwrap()
    }

    #[test]
    fn every_kind_of_mapping_round_trips_through_the_model() {
        let role = RoleId::generate();
        let client = ClientId::generate();
        let mappings = [
            json!({"type": "subject"}),
            json!({"type": "user_property", "property": "email_verified",
                   "claim": {"path": "email_verified", "type": "boolean", "multivalued": false}}),
            json!({"type": "user_attribute", "attribute": "phoneNumber",
                   "claim": {"path": "phone.number", "type": "string", "multivalued": true}}),
            json!({"type": "session_note", "note": "origin",
                   "claim": {"path": "origin", "type": "string", "multivalued": false}}),
            json!({"type": "hardcoded", "value": "gold",
                   "claim": {"path": "tier", "type": "string", "multivalued": false}}),
            json!({"type": "realm_roles", "claim": "realm_access.roles", "prefix": "realm-"}),
            json!({"type": "client_roles", "claim": "resource_access.${client_id}.roles",
                   "client": client}),
            json!({"type": "groups", "claim": "groups", "fullPath": true}),
            json!({"type": "client_audience", "client": client}),
            json!({"type": "custom_audience", "audience": "https://api.example.com"}),
            json!({"type": "organizations", "claim": "organization",
                   "format": {"style": "detailed", "details": ["id", "groups"]}}),
            json!({"type": "hardcoded_role", "role": role}),
            json!({"type": "role_rename", "role": role, "name": "renamed"}),
            json!({"type": "custom", "provider": "script", "config": {"a": "b"}}),
        ];
        for mapping in mappings {
            let body = json!({"mapping": mapping, "targets": ["access_token", "id_token"]});
            let back = round_trip(body.clone());
            assert_eq!(back["mapping"], body["mapping"]);
            assert_eq!(back["targets"], json!(["id_token", "access_token"]));
            assert_eq!(back["name"], "m");
        }
    }

    #[test]
    fn targets_default_to_every_token_but_lightweight_ones() {
        let back = round_trip(json!({"mapping": {"type": "acr"}}));
        assert_eq!(
            back["targets"],
            json!(["id_token", "access_token", "user_info", "introspection"])
        );
    }

    #[test]
    fn invalid_mappings_are_refused() {
        let empty: ProtocolMapperRepresentation =
            serde_json::from_value(json!({"mapping": {"type": "custom_audience", "audience": ""}}))
                .unwrap();
        assert_eq!(
            empty.apply().unwrap_err()[0].at().to_string(),
            field::MAPPING_AUDIENCE
        );
        for body in [
            json!({"mapping": {"type": "realm_roles", "claim": "a..b"}}),
            json!({"mapping": {"type": "subject"}, "targets": ["everything"]}),
            json!({"mapping": {"type": "groups", "claim": "groups", "full_path": true}}),
            json!({"mapping": {"type": "unknown"}}),
        ] {
            assert!(serde_json::from_value::<ProtocolMapperRepresentation>(body).is_err());
        }
    }
}
