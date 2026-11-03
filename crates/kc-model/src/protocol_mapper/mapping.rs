use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::TokenTarget;
use super::claim::{Claim, ClaimPath};
use super::saml::SamlAttributeMapping;
use crate::StringMap;
use crate::ids::{ClientId, RoleId};
use crate::names::{AttributeName, ProviderId, RoleName};

/// Role mappings ([`HardcodedRole`], [`RoleRename`]) adjust the roles granted to a token before
/// any claim is built and apply to every token; all other mappings contribute claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Mapping {
    /// `sub`.
    Subject,
    /// `auth_time`: when the user of the session last authenticated.
    AuthTime,
    /// `name`, from first and last name.
    FullName,
    /// `address` (OIDC Core 5.1.1) from the `formatted`, `street`, `locality`, `region`,
    /// `postal_code` and `country` attributes.
    Address,
    /// Adds every other client whose roles are granted to the token to `aud`.
    AudienceResolve,
    /// `allowed-origins`, from the client's web origins.
    AllowedWebOrigins,
    /// `acr` of the authentication.
    Acr,
    /// `amr`: the authentication methods of the user session.
    Amr,
    User(UserClaim),
    SessionNote(SessionNoteClaim),
    Hardcoded(HardcodedClaim),
    RealmRoles(RealmRolesClaim),
    ClientRoles(ClientRolesClaim),
    Groups(GroupsClaim),
    Audience(AudienceClaim),
    Organizations(OrganizationsClaim),
    HardcodedRole(HardcodedRole),
    RoleRename(RoleRename),
    Custom(CustomMapping),
    /// An attribute of SAML assertions; only for the `SamlAssertion` target.
    SamlAttribute(SamlAttributeMapping),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserClaim {
    pub field: UserField,
    pub claim: Claim,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserField {
    Id,
    Username,
    Email,
    EmailVerified,
    FirstName,
    LastName,
    /// Milliseconds since the epoch.
    CreatedAt,
    Attribute(AttributeName),
}

/// A note of the user session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionNoteClaim {
    pub note: String,
    pub claim: Claim,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardcodedClaim {
    pub value: String,
    pub claim: Claim,
}

/// Names of granted realm roles, as an array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmRolesClaim {
    pub claim: ClaimPath,
    pub prefix: Option<String>,
}

/// Names of granted client roles, as arrays; `${client_id}` in the path is replaced by the
/// client identifier. Restricted to `client` when given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRolesClaim {
    pub claim: ClaimPath,
    pub client: Option<ClientId>,
    pub prefix: Option<String>,
}

impl ClientRolesClaim {
    pub const CLIENT_ID_PLACEHOLDER: &str = "${client_id}";
}

/// Paths (or names) of the groups the user is a direct member of, as an array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupsClaim {
    pub claim: ClaimPath,
    pub full_path: bool,
}

/// Adds an audience to `aud`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudienceClaim {
    pub audience: Audience,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Audience {
    Client(ClientId),
    Custom(String),
}

/// The enabled organizations the user is a member of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationsClaim {
    pub claim: ClaimPath,
    pub format: OrganizationFormat,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrganizationFormat {
    /// An array of aliases.
    #[default]
    Aliases,
    /// An object keyed by alias; each organization's entry holds `details`.
    Detailed {
        details: BTreeSet<OrganizationDetail>,
    },
}

impl OrganizationFormat {
    pub fn includes(&self, detail: OrganizationDetail) -> bool {
        match self {
            Self::Aliases => false,
            Self::Detailed { details } => details.contains(&detail),
        }
    }
}

/// What an organization's entry in a detailed claim holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrganizationDetail {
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

/// Grants `role` to every token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardcodedRole {
    pub role: RoleId,
}

/// Renames `role` in role claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleRename {
    pub role: RoleId,
    pub name: RoleName,
}

/// An entity of the realm a mapping refers to, which must exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingReference {
    Role(RoleId),
    Client(ClientId),
}

impl Mapping {
    /// The role or client the mapping refers to, if any.
    pub fn reference(&self) -> Option<MappingReference> {
        match self {
            Self::HardcodedRole(HardcodedRole { role })
            | Self::RoleRename(RoleRename { role, .. }) => Some(MappingReference::Role(*role)),
            Self::ClientRoles(ClientRolesClaim {
                client: Some(client),
                ..
            })
            | Self::Audience(AudienceClaim {
                audience: Audience::Client(client),
            }) => Some(MappingReference::Client(*client)),
            Self::Subject
            | Self::AuthTime
            | Self::FullName
            | Self::Address
            | Self::AudienceResolve
            | Self::AllowedWebOrigins
            | Self::Acr
            | Self::Amr
            | Self::User(_)
            | Self::SessionNote(_)
            | Self::Hardcoded(_)
            | Self::RealmRoles(_)
            | Self::ClientRoles(ClientRolesClaim { client: None, .. })
            | Self::Groups(_)
            | Self::Audience(AudienceClaim {
                audience: Audience::Custom(_),
            })
            | Self::Organizations(_)
            | Self::Custom(_)
            | Self::SamlAttribute(_) => None,
        }
    }

    /// Whether a mapper with this mapping may contribute to `target`: SAML attributes to SAML
    /// assertions alone, role mappers to every target, claims to the tokens of OpenID Connect.
    pub fn fits(&self, target: TokenTarget) -> bool {
        match (self, target) {
            (Self::SamlAttribute(_), target) => target == TokenTarget::SamlAssertion,
            (Self::HardcodedRole(_) | Self::RoleRename(_), _) => true,
            (_, target) => target != TokenTarget::SamlAssertion,
        }
    }
}

/// Evaluated by the mapper the server provides as `provider`, else by the realm's enabled
/// component installed under that name; ignored when neither is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomMapping {
    pub provider: ProviderId,
    pub config: StringMap,
}
