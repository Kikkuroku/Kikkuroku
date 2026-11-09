mod claims;
mod mapping;
mod organizations;
mod shown;
mod stored;

use std::collections::BTreeSet;

use kc_model::validation::{Refused, Validated};
use kc_model::{ClientId, Invalid, MapperName, Mapping, ProtocolMapper, RoleId, TokenTarget};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::vocabulary::field;

pub use self::claims::{ClaimRepresentation, ClaimTypeRepresentation, UserPropertyRepresentation};
pub use self::mapping::MappingRepresentation;
pub use self::organizations::{OrganizationDetailRepresentation, OrganizationFormatRepresentation};
pub(crate) use self::shown::UserSource;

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
