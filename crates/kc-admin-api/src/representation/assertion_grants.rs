use kc_model::validation::{FieldPath, Refused, Rule};
use kc_model::{
    AssertionGrantSettings, AssertionGrants, AssertionReplay, AssertionTokenExpiry,
    DEFAULT_ASSERTION_LIFETIME, Invalid,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{SigningAlgorithm, from_seconds, seconds};
use crate::vocabulary::field;
use crate::vocabulary::limit::{
    ASSERTION_LIFETIME_SECONDS, MAX_ASSERTION_LIFETIME_SECONDS, MIN_ASSERTION_LIFETIME_SECONDS,
};

/// Whether clients may exchange JWTs the provider issues about its users for tokens of the realm
/// (JWT bearer grant, RFC 7523). The provider's `issuer` is the assertions' `iss`; it has to be
/// unique among the enabled providers that accept assertions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum AssertionGrantsRepresentation {
    #[default]
    Refused,
    #[serde(rename_all = "camelCase")]
    Accepted {
        /// The longest an assertion is accepted, counted from its `iat`; without `iat`, its
        /// `exp` may be no further away.
        #[serde(default = "default_lifetime")]
        max_lifetime_seconds: u64,
        /// `allowed` takes one assertion more than once, also without `jti`.
        #[serde(default)]
        replay: AssertionReplay,
        /// The only algorithm assertions may be signed with; `None`: any asymmetric one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature_algorithm: Option<SigningAlgorithm>,
        /// `not_after_assertion`: access tokens expire with the assertion at the latest.
        #[serde(default)]
        token_expiry: AssertionTokenExpiry,
    },
}

const fn default_lifetime() -> u64 {
    seconds(DEFAULT_ASSERTION_LIFETIME)
}

impl From<&AssertionGrants> for AssertionGrantsRepresentation {
    fn from(grants: &AssertionGrants) -> Self {
        match grants {
            AssertionGrants::Refused => Self::Refused,
            AssertionGrants::Accepted(settings) => Self::Accepted {
                max_lifetime_seconds: seconds(settings.max_lifetime),
                replay: settings.replay,
                signature_algorithm: settings.signature_algorithm.map(Into::into),
                token_expiry: settings.token_expiry,
            },
        }
    }
}

impl AssertionGrantsRepresentation {
    /// The setting, or why the representation at `at` is refused.
    pub(super) fn settings(self, at: &FieldPath) -> Result<AssertionGrants, Refused> {
        match self {
            Self::Refused => Ok(AssertionGrants::Refused),
            Self::Accepted {
                max_lifetime_seconds,
                replay,
                signature_algorithm,
                token_expiry,
            } => {
                let lifetime = ASSERTION_LIFETIME_SECONDS.refused(
                    &max_lifetime_seconds,
                    at.at(field::ASSERTION_GRANTS)
                        .at(field::MAX_LIFETIME_SECONDS),
                    |_| Invalid::OutOfRange {
                        min: MIN_ASSERTION_LIFETIME_SECONDS,
                        max: MAX_ASSERTION_LIFETIME_SECONDS,
                    },
                );
                match lifetime {
                    Some(refused) => Err(refused),
                    None => Ok(AssertionGrants::Accepted(AssertionGrantSettings {
                        max_lifetime: from_seconds(max_lifetime_seconds),
                        replay,
                        signature_algorithm: signature_algorithm.map(Into::into),
                        token_expiry,
                    })),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn accepted_assertions_default_to_keycloak_settings() {
        let parsed: AssertionGrantsRepresentation =
            serde_json::from_value(json!({ "mode": "accepted" })).unwrap();
        let at = FieldPath::member(field::CONFIG);
        assert_eq!(
            parsed.settings(&at).unwrap(),
            AssertionGrants::Accepted(AssertionGrantSettings::default())
        );
        assert_eq!(
            AssertionGrantsRepresentation::from(&AssertionGrants::Accepted(
                AssertionGrantSettings::default()
            )),
            parsed
        );
    }

    #[test]
    fn lifetimes_stay_within_bounds() {
        let at = FieldPath::member(field::CONFIG);
        let accepted = |max_lifetime_seconds| AssertionGrantsRepresentation::Accepted {
            max_lifetime_seconds,
            replay: AssertionReplay::Refused,
            signature_algorithm: None,
            token_expiry: AssertionTokenExpiry::Lifespan,
        };
        assert!(
            accepted(MAX_ASSERTION_LIFETIME_SECONDS)
                .settings(&at)
                .is_ok()
        );
        assert!(
            accepted(MAX_ASSERTION_LIFETIME_SECONDS + 1)
                .settings(&at)
                .is_err()
        );
        assert!(
            accepted(MIN_ASSERTION_LIFETIME_SECONDS - 1)
                .settings(&at)
                .is_err()
        );
    }
}
