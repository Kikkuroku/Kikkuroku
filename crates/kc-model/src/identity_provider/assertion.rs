use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::duration::minutes;
use crate::realm::SignatureAlgorithm;
use crate::serde_util;

/// How long assertions are accepted unless a provider says otherwise.
pub const DEFAULT_ASSERTION_LIFETIME: Duration = minutes(5);

/// Whether clients may exchange JWTs the provider issues about its users for tokens of the realm
/// (JWT bearer grant, RFC 7523 section 2.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum AssertionGrants {
    #[default]
    Refused,
    Accepted(AssertionGrantSettings),
}

impl AssertionGrants {
    /// The settings assertions are checked with, when they are accepted.
    pub const fn accepted(&self) -> Option<&AssertionGrantSettings> {
        match self {
            Self::Refused => None,
            Self::Accepted(settings) => Some(settings),
        }
    }
}

/// What an accepted assertion has to meet besides a valid signature, issuer and audience.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionGrantSettings {
    /// The longest an assertion is accepted: counted from its `iat`, or from now until its `exp`
    /// when it has no `iat`.
    #[serde(with = "serde_util::secs")]
    pub max_lifetime: Duration,
    #[serde(default)]
    pub replay: AssertionReplay,
    /// The only algorithm assertions may be signed with; any asymmetric one when absent.
    #[serde(default)]
    pub signature_algorithm: Option<SignatureAlgorithm>,
    #[serde(default)]
    pub token_expiry: AssertionTokenExpiry,
}

impl Default for AssertionGrantSettings {
    fn default() -> Self {
        Self {
            max_lifetime: DEFAULT_ASSERTION_LIFETIME,
            replay: AssertionReplay::Refused,
            signature_algorithm: None,
            token_expiry: AssertionTokenExpiry::Lifespan,
        }
    }
}

/// Whether one assertion can be exchanged more than once.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionReplay {
    /// Assertions carry a `jti` and are exchanged once.
    #[default]
    Refused,
    /// Assertions need no `jti` and are exchanged as often as they are valid.
    Allowed,
}

/// When the access tokens issued for an assertion expire.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionTokenExpiry {
    /// After the client's or the realm's access token lifespan.
    #[default]
    Lifespan,
    /// After that lifespan or with the assertion, whichever comes first.
    NotAfterAssertion,
}

/// What a provider's assertions are checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssertionTrust<'a> {
    /// The `iss` they carry.
    pub issuer: &'a str,
    /// Tolerated clock difference when checking their times.
    pub clock_skew: Duration,
    pub settings: &'a AssertionGrantSettings,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn grants_are_refused_unless_accepted() {
        assert_eq!(AssertionGrants::default().accepted(), None);
        let settings = AssertionGrantSettings::default();
        assert_eq!(
            AssertionGrants::Accepted(settings).accepted(),
            Some(&settings)
        );
    }

    #[test]
    fn settings_serialize_with_a_mode_tag() {
        let accepted = AssertionGrants::Accepted(AssertionGrantSettings {
            replay: AssertionReplay::Allowed,
            ..AssertionGrantSettings::default()
        });
        let json = serde_json::to_value(accepted).unwrap();
        assert_eq!(
            json,
            json!({
                "mode": "accepted",
                "max_lifetime": DEFAULT_ASSERTION_LIFETIME.as_secs(),
                "replay": "allowed",
                "signature_algorithm": null,
                "token_expiry": "lifespan",
            })
        );
        assert_eq!(
            serde_json::from_value::<AssertionGrants>(json).unwrap(),
            accepted
        );
        assert_eq!(
            serde_json::from_value::<AssertionGrants>(json!({ "mode": "refused" })).unwrap(),
            AssertionGrants::Refused
        );
    }
}
