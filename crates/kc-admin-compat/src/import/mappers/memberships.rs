//! Keycloak mappers of the user's groups and organizations, and of the token's audiences.

use std::collections::BTreeSet;

use kc_admin_api::representation::OrganizationDetailRepresentation as Detail;
use kc_admin_api::representation::{MappingRepresentation, OrganizationFormatRepresentation};

use super::config::{Config, Refused};
use super::roles::client_id;
use super::{KcMapperType, Mapping};
use crate::vocabulary::mapper::{config, kind};

pub(super) struct Groups;

impl KcMapperType for Groups {
    fn id(&self) -> &'static str {
        kind::GROUPS
    }

    fn mapping(&self, config: Config<'_>) -> Result<Mapping, Refused> {
        Ok(MappingRepresentation::Groups {
            claim: config.claim_path()?,
            full_path: config.flag(config::FULL_PATH),
        })
    }
}

/// A client's or a custom audience; Keycloak's mapper names one of them.
pub(super) struct Audience;

impl KcMapperType for Audience {
    fn id(&self) -> &'static str {
        kind::AUDIENCE
    }

    fn mapping(&self, config: Config<'_>) -> Result<Mapping, Refused> {
        match (
            config.value(config::CLIENT_AUDIENCE),
            config.value(config::CUSTOM_AUDIENCE),
        ) {
            (Some(client), _) => Ok(MappingRepresentation::ClientAudience {
                client: client_id(client, config::CLIENT_AUDIENCE)?,
            }),
            (None, Some(audience)) => Ok(MappingRepresentation::CustomAudience {
                audience: audience.to_owned(),
            }),
            (None, None) => Err(Refused::Missing(config::CLIENT_AUDIENCE)),
        }
    }
}

/// Aliases, or with attributes or ids an object of the organizations.
pub(super) struct Organizations;

impl KcMapperType for Organizations {
    fn id(&self) -> &'static str {
        kind::ORGANIZATIONS
    }

    fn mapping(&self, config: Config<'_>) -> Result<Mapping, Refused> {
        let details: BTreeSet<Detail> = [
            (config.flag(config::ORGANIZATION_ID), Detail::Id),
            (
                config.flag(config::ORGANIZATION_ATTRIBUTES),
                Detail::Attributes,
            ),
        ]
        .into_iter()
        .filter_map(|(on, detail)| on.then_some(detail))
        .collect();
        Ok(MappingRepresentation::Organizations {
            claim: config.claim_path()?,
            format: if details.is_empty() {
                OrganizationFormatRepresentation::Aliases
            } else {
                OrganizationFormatRepresentation::Detailed { details }
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn config(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn audiences_name_a_client_or_a_custom_value() {
        let client = config(&[(config::CLIENT_AUDIENCE, "api")]);
        assert!(matches!(
            Audience.mapping(Config(&client)).unwrap(),
            MappingRepresentation::ClientAudience { .. }
        ));
        let custom = config(&[(config::CUSTOM_AUDIENCE, "https://api.example")]);
        assert_eq!(
            Audience.mapping(Config(&custom)).unwrap(),
            MappingRepresentation::CustomAudience {
                audience: "https://api.example".to_owned()
            }
        );
        assert!(Audience.mapping(Config(&config(&[]))).is_err());
    }

    #[test]
    fn organization_claims_are_detailed_when_asked_to() {
        let plain = config(&[(config::CLAIM_NAME, "organization")]);
        assert!(matches!(
            Organizations.mapping(Config(&plain)).unwrap(),
            MappingRepresentation::Organizations {
                format: OrganizationFormatRepresentation::Aliases,
                ..
            }
        ));
        let detailed = config(&[
            (config::CLAIM_NAME, "organization"),
            (config::ORGANIZATION_ID, "true"),
        ]);
        assert!(matches!(
            Organizations.mapping(Config(&detailed)).unwrap(),
            MappingRepresentation::Organizations {
                format: OrganizationFormatRepresentation::Detailed { .. },
                ..
            }
        ));
    }
}
