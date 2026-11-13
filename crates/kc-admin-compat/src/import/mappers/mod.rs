//! Keycloak's protocol mappers of OpenID Connect clients and client scopes, as native mappers.

mod claims;
mod config;
mod memberships;
mod roles;

use std::collections::BTreeMap;

use axum::http::StatusCode;
use kc_admin_api::representation::MappingRepresentation;
use kc_admin_api::transfer::{MapperDocument, RoleRef};
use kc_model::vocabulary::audience;
use kc_model::{ClientIdentifier, MapperName};
use serde::Deserialize;

use self::claims::{Fixed, HardcodedClaim, SessionNote, UserAttribute, UserProperty};
use self::config::{Config, Refused};
use self::memberships::{Audience, Groups, Organizations};
use self::roles::{ClientRoles, HardcodedRole, RealmRoles, RoleRename};
use crate::error::CompatError;
use crate::vocabulary::client::OPENID_CONNECT;
use crate::vocabulary::mapper::kind;

type Mapping = MappingRepresentation<RoleRef, ClientIdentifier>;

/// One kind of Keycloak mapper (`protocolMapper`) and what it is natively.
trait KcMapperType: Sync {
    fn id(&self) -> &'static str;
    fn mapping(&self, config: Config<'_>) -> Result<Mapping, Refused>;
}

/// Every kind of Keycloak mapper there is a native one for.
const KINDS: [&dyn KcMapperType; 19] = [
    &UserAttribute,
    &UserProperty,
    &SessionNote,
    &HardcodedClaim,
    &RealmRoles,
    &ClientRoles,
    &Groups,
    &Audience,
    &HardcodedRole,
    &RoleRename,
    &Organizations,
    &Fixed(kind::SUBJECT, || Mapping::Subject),
    &Fixed(kind::FULL_NAME, || Mapping::FullName),
    &Fixed(kind::ADDRESS, || Mapping::Address),
    &Fixed(kind::AUDIENCE_RESOLVE, || Mapping::AudienceResolve),
    &Fixed(kind::ALLOWED_ORIGINS, || Mapping::AllowedWebOrigins),
    &Fixed(kind::ACR, || Mapping::Acr),
    &Fixed(kind::AMR, || Mapping::Amr),
    &Fixed(kind::ADMIN_API_AUDIENCE, || Mapping::CustomAudience {
        audience: audience::ADMIN_API.to_owned(),
    }),
];

/// Kinds left out: tokens carry `sid` anyway, and the legacy `nonce` in access tokens is not
/// ported.
const LEFT_OUT: [&str; 2] = [kind::SESSION_STATE, kind::NONCE];

/// Keycloak's `ProtocolMapperRepresentation`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcProtocolMapper {
    name: String,
    #[serde(default)]
    protocol: Option<String>,
    protocol_mapper: String,
    #[serde(default)]
    config: BTreeMap<String, String>,
}

impl KcProtocolMapper {
    /// Mappers of other protocols, and the kinds of [`LEFT_OUT`], are left out.
    fn is_imported(&self) -> bool {
        self.protocol
            .as_deref()
            .is_none_or(|protocol| protocol == OPENID_CONNECT)
            && !LEFT_OUT.contains(&self.protocol_mapper.as_str())
    }

    fn to_document(&self) -> Result<(MapperName, MapperDocument), CompatError> {
        let refused = |why: &str| {
            CompatError::status(
                StatusCode::BAD_REQUEST,
                &format!("protocol mapper {}: {why}", self.name),
            )
        };
        let name = MapperName::parse(&self.name).map_err(|_| refused("invalid name"))?;
        let kind = KINDS
            .iter()
            .find(|kind| kind.id() == self.protocol_mapper)
            .ok_or_else(|| refused(&format!("{} has no counterpart", self.protocol_mapper)))?;
        let config = Config(&self.config);
        let mapping = kind.mapping(config).map_err(|why| {
            refused(&match why {
                Refused::Missing(key) => format!("{key} is missing"),
                Refused::Invalid(key) => format!("{key} is invalid"),
            })
        })?;
        Ok((
            name.clone(),
            MapperDocument {
                name: Some(name),
                mapping,
                targets: Some(config.targets()),
            },
        ))
    }
}

/// The native mappers of `mappers`; those of other protocols are left out, and a kind without
/// a counterpart fails the whole.
pub(crate) fn documents(
    mappers: &[KcProtocolMapper],
) -> Result<BTreeMap<MapperName, MapperDocument>, CompatError> {
    mappers
        .iter()
        .filter(|mapper| mapper.is_imported())
        .map(KcProtocolMapper::to_document)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapper(name: &str, kind: &str, pairs: &[(&str, &str)]) -> KcProtocolMapper {
        KcProtocolMapper {
            name: name.to_owned(),
            protocol: Some(OPENID_CONNECT.to_owned()),
            protocol_mapper: kind.to_owned(),
            config: pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
        }
    }

    fn documents_of(mappers: &[KcProtocolMapper]) -> BTreeMap<MapperName, MapperDocument> {
        documents(mappers).unwrap()
    }

    #[test]
    fn every_kind_is_registered_once() {
        let ids: std::collections::BTreeSet<&str> = KINDS.iter().map(|kind| kind.id()).collect();
        assert_eq!(ids.len(), KINDS.len());
    }

    #[test]
    fn mappers_become_native_ones_by_name_with_their_targets() {
        let documents = documents(&[
            mapper("sub", kind::SUBJECT, &[("access.token.claim", "true")]),
            KcProtocolMapper {
                protocol: Some("saml".to_owned()),
                ..mapper("role list", "saml-role-list-mapper", &[])
            },
        ])
        .unwrap();
        assert_eq!(documents.len(), 1, "SAML mappers are left out");
        let native = documents_of(&[mapper("sid", kind::SESSION_STATE, &[])]);
        assert!(
            native.is_empty(),
            "kinds without a counterpart to keep are left out"
        );
        let sub = &documents[&MapperName::parse("sub").unwrap()];
        assert_eq!(sub.mapping, Mapping::Subject);
        assert_eq!(
            sub.targets.as_ref().map(std::collections::BTreeSet::len),
            Some(2)
        );
    }

    #[test]
    fn the_admin_api_audience_is_the_native_one() {
        let documents = documents_of(&[mapper(
            "admin-api-audience",
            kind::ADMIN_API_AUDIENCE,
            &[("access.token.claim", "true")],
        )]);
        assert_eq!(
            documents[&MapperName::parse("admin-api-audience").unwrap()].mapping,
            Mapping::CustomAudience {
                audience: audience::ADMIN_API.to_owned()
            }
        );
    }

    #[test]
    fn unknown_kinds_and_bad_configurations_fail_with_the_mapper_s_name() {
        for refused in [
            mapper("script", "oidc-script-based-protocol-mapper", &[]),
            mapper("note", kind::SESSION_NOTE, &[]),
        ] {
            let err = documents(&[refused]).unwrap_err();
            assert!(format!("{err:?}").contains("protocol mapper"), "{err:?}");
        }
    }
}
