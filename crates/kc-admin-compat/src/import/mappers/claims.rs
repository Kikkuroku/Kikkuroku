//! Keycloak mappers writing a claim of the user, the session or a constant.

use kc_admin_api::representation::{MappingRepresentation, UserPropertyRepresentation};
use kc_model::AttributeName;

use super::config::{Config, Refused};
use super::{KcMapperType, Mapping};
use crate::vocabulary::mapper::{config, kind, property, session_note};

/// Mappers that need no configuration.
pub(super) struct Fixed(pub(super) &'static str, pub(super) fn() -> Mapping);

impl KcMapperType for Fixed {
    fn id(&self) -> &'static str {
        self.0
    }

    fn mapping(&self, _: Config<'_>) -> Result<Mapping, Refused> {
        Ok((self.1)())
    }
}

pub(super) struct UserAttribute;

impl KcMapperType for UserAttribute {
    fn id(&self) -> &'static str {
        kind::USER_ATTRIBUTE
    }

    fn mapping(&self, config: Config<'_>) -> Result<Mapping, Refused> {
        let attribute = AttributeName::parse(config.required(config::USER_ATTRIBUTE)?)
            .map_err(|_| Refused::Invalid(config::USER_ATTRIBUTE))?;
        Ok(MappingRepresentation::UserAttribute {
            attribute,
            claim: config.claim()?,
        })
    }
}

/// A user property, by the name of Keycloak's `UserModel` getter.
pub(super) struct UserProperty;

impl KcMapperType for UserProperty {
    fn id(&self) -> &'static str {
        kind::USER_PROPERTY
    }

    fn mapping(&self, config: Config<'_>) -> Result<Mapping, Refused> {
        let property = match config.required(config::USER_ATTRIBUTE)? {
            property::ID => UserPropertyRepresentation::Id,
            property::USERNAME => UserPropertyRepresentation::Username,
            property::EMAIL => UserPropertyRepresentation::Email,
            property::EMAIL_VERIFIED => UserPropertyRepresentation::EmailVerified,
            property::FIRST_NAME => UserPropertyRepresentation::FirstName,
            property::LAST_NAME => UserPropertyRepresentation::LastName,
            property::CREATED_TIMESTAMP => UserPropertyRepresentation::CreatedAt,
            _ => return Err(Refused::Invalid(config::USER_ATTRIBUTE)),
        };
        Ok(MappingRepresentation::UserProperty {
            property,
            claim: config.claim()?,
        })
    }
}

/// A session note; Keycloak's `AUTH_TIME` note is the session's authentication time.
pub(super) struct SessionNote;

impl KcMapperType for SessionNote {
    fn id(&self) -> &'static str {
        kind::SESSION_NOTE
    }

    fn mapping(&self, config: Config<'_>) -> Result<Mapping, Refused> {
        match config.required(config::SESSION_NOTE)? {
            session_note::AUTH_TIME => Ok(MappingRepresentation::AuthTime),
            note => Ok(MappingRepresentation::SessionNote {
                note: note.to_owned(),
                claim: config.claim()?,
            }),
        }
    }
}

pub(super) struct HardcodedClaim;

impl KcMapperType for HardcodedClaim {
    fn id(&self) -> &'static str {
        kind::HARDCODED_CLAIM
    }

    fn mapping(&self, config: Config<'_>) -> Result<Mapping, Refused> {
        Ok(MappingRepresentation::Hardcoded {
            value: config.required(config::CLAIM_VALUE)?.to_owned(),
            claim: config.claim()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use kc_admin_api::representation::ClaimRepresentation;
    use kc_model::ClaimPath;

    use super::*;

    fn config(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn claim(name: &str) -> ClaimRepresentation {
        ClaimRepresentation {
            path: ClaimPath::parse(name).unwrap(),
            claim_type: kc_admin_api::representation::ClaimTypeRepresentation::String,
            multivalued: false,
        }
    }

    #[test]
    fn session_notes_become_claims_and_the_authentication_time_its_own() {
        let note = config(&[
            (config::SESSION_NOTE, "IMPERSONATOR_ID"),
            (config::CLAIM_NAME, "impersonator.id"),
        ]);
        assert_eq!(
            SessionNote.mapping(Config(&note)).unwrap(),
            MappingRepresentation::SessionNote {
                note: "IMPERSONATOR_ID".to_owned(),
                claim: claim("impersonator.id"),
            }
        );
        let auth_time = config(&[
            (config::SESSION_NOTE, session_note::AUTH_TIME),
            (config::CLAIM_NAME, "auth_time"),
        ]);
        assert_eq!(
            SessionNote.mapping(Config(&auth_time)).unwrap(),
            MappingRepresentation::AuthTime
        );
    }

    #[test]
    fn user_properties_are_the_ones_users_have() {
        let email = config(&[
            (config::USER_ATTRIBUTE, property::EMAIL),
            (config::CLAIM_NAME, "email"),
        ]);
        assert!(matches!(
            UserProperty.mapping(Config(&email)).unwrap(),
            MappingRepresentation::UserProperty {
                property: UserPropertyRepresentation::Email,
                ..
            }
        ));
        let unknown = config(&[
            (config::USER_ATTRIBUTE, "federationLink"),
            (config::CLAIM_NAME, "x"),
        ]);
        assert_eq!(
            UserProperty.mapping(Config(&unknown)),
            Err(Refused::Invalid(config::USER_ATTRIBUTE))
        );
    }

    #[test]
    fn attributes_and_constants_need_what_they_write() {
        let attribute = config(&[
            (config::USER_ATTRIBUTE, "locale"),
            (config::CLAIM_NAME, "locale"),
        ]);
        assert!(UserAttribute.mapping(Config(&attribute)).is_ok());
        let hardcoded = config(&[(config::CLAIM_NAME, "tier")]);
        assert_eq!(
            HardcodedClaim.mapping(Config(&hardcoded)),
            Err(Refused::Missing(config::CLAIM_VALUE))
        );
    }
}
