//! A Keycloak protocol mapper's `config`: strings by key.

use std::collections::{BTreeMap, BTreeSet};

use kc_admin_api::representation::{
    ClaimRepresentation, ClaimTypeRepresentation, TokenTargetRepresentation,
};
use kc_model::ClaimPath;

use crate::vocabulary::mapper::{config, json_type};

/// Why a mapper's configuration cannot be taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refused {
    Missing(&'static str),
    Invalid(&'static str),
}

/// The configuration of one mapper.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Config<'a>(pub(crate) &'a BTreeMap<String, String>);

impl<'a> Config<'a> {
    pub(crate) fn value(self, key: &str) -> Option<&'a str> {
        self.0
            .get(key)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    }

    pub(crate) fn required(self, key: &'static str) -> Result<&'a str, Refused> {
        self.value(key).ok_or(Refused::Missing(key))
    }

    /// Keycloak's booleans: `"true"` alone is true.
    pub(crate) fn flag(self, key: &str) -> bool {
        self.value(key) == Some(config::TRUE)
    }

    /// The claim `claim.name` names, of the type `jsonType.label` gives.
    pub(crate) fn claim(self) -> Result<ClaimRepresentation, Refused> {
        Ok(ClaimRepresentation {
            path: self.claim_path()?,
            claim_type: self.claim_type()?,
            multivalued: self.flag(config::MULTIVALUED),
        })
    }

    pub(crate) fn claim_path(self) -> Result<ClaimPath, Refused> {
        ClaimPath::parse(self.required(config::CLAIM_NAME)?)
            .map_err(|_| Refused::Invalid(config::CLAIM_NAME))
    }

    fn claim_type(self) -> Result<ClaimTypeRepresentation, Refused> {
        match self.value(config::JSON_TYPE) {
            None | Some(json_type::STRING) => Ok(ClaimTypeRepresentation::String),
            Some(json_type::LONG) => Ok(ClaimTypeRepresentation::Long),
            Some(json_type::INT) => Ok(ClaimTypeRepresentation::Int),
            Some(json_type::BOOLEAN) => Ok(ClaimTypeRepresentation::Boolean),
            Some(json_type::JSON) => Ok(ClaimTypeRepresentation::Json),
            Some(_) => Err(Refused::Invalid(config::JSON_TYPE)),
        }
    }

    /// The tokens the mapper adds to, as Keycloak decides them: introspection follows the
    /// access token when the configuration does not say.
    pub(crate) fn targets(self) -> BTreeSet<TokenTargetRepresentation> {
        let access = self.flag(config::ACCESS_TOKEN);
        let introspection = self
            .value(config::INTROSPECTION)
            .map_or(access, |value| value == config::TRUE);
        [
            (access, TokenTargetRepresentation::AccessToken),
            (
                self.flag(config::ID_TOKEN),
                TokenTargetRepresentation::IdToken,
            ),
            (
                self.flag(config::USERINFO),
                TokenTargetRepresentation::UserInfo,
            ),
            (introspection, TokenTargetRepresentation::Introspection),
            (
                self.flag(config::LIGHTWEIGHT),
                TokenTargetRepresentation::LightweightAccessToken,
            ),
        ]
        .into_iter()
        .filter_map(|(on, target)| on.then_some(target))
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn claims_take_their_name_type_and_multiplicity() {
        let pairs = config(&[
            (config::CLAIM_NAME, "impersonator.id"),
            (config::JSON_TYPE, "long"),
            (config::MULTIVALUED, "true"),
        ]);
        let claim = Config(&pairs).claim().unwrap();
        assert_eq!(claim.path, ClaimPath::parse("impersonator.id").unwrap());
        assert_eq!(claim.claim_type, ClaimTypeRepresentation::Long);
        assert!(claim.multivalued);
        let missing = config(&[]);
        assert_eq!(
            Config(&missing).claim(),
            Err(Refused::Missing(config::CLAIM_NAME))
        );
        let odd = config(&[(config::CLAIM_NAME, "a"), (config::JSON_TYPE, "Date")]);
        assert_eq!(
            Config(&odd).claim(),
            Err(Refused::Invalid(config::JSON_TYPE))
        );
    }

    #[test]
    fn introspection_follows_the_access_token_unless_said() {
        use TokenTargetRepresentation::{AccessToken, IdToken, Introspection};
        let access = config(&[(config::ACCESS_TOKEN, "true"), (config::ID_TOKEN, "true")]);
        assert_eq!(
            Config(&access).targets(),
            BTreeSet::from([AccessToken, IdToken, Introspection])
        );
        let without = config(&[
            (config::ACCESS_TOKEN, "true"),
            (config::INTROSPECTION, "false"),
        ]);
        assert_eq!(Config(&without).targets(), BTreeSet::from([AccessToken]));
        let nothing = config(&[(config::ACCESS_TOKEN, "TRUE")]);
        assert!(
            Config(&nothing).targets().is_empty(),
            "only \"true\" is true"
        );
    }
}
