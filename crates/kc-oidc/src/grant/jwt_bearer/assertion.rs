use std::collections::BTreeSet;
use std::time::Duration;

use kc_crypto::UnverifiedJws;
use kc_model::{AssertionReplay, AssertionTokenExpiry, AssertionTrust, Timestamp};
use serde::Deserialize;

use crate::error::{OAuthError, OAuthResult, Reason};
use crate::token::audience;
use crate::vocabulary::grant_assertion;

/// The assertion refused for `reason`.
pub(super) fn refused(reason: &'static str) -> OAuthError {
    Reason::InvalidGrantAssertion(reason).into()
}

#[derive(Deserialize)]
struct Issued {
    iss: String,
}

/// The `iss` of `jws` before its signature is checked: only for finding the provider whose keys
/// verify it.
pub(super) fn claimed_issuer(jws: &UnverifiedJws) -> OAuthResult<String> {
    serde_json::from_slice::<Issued>(jws.untrusted_payload())
        .map(|issued| issued.iss)
        .map_err(|_| refused(grant_assertion::CLAIMS))
}

/// The claims of a verified assertion this grant reads.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct AssertionClaims {
    iss: String,
    sub: String,
    #[serde(deserialize_with = "audience::deserialize")]
    aud: BTreeSet<String>,
    exp: i64,
    #[serde(default)]
    iat: Option<i64>,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    jti: Option<String>,
}

/// An assertion the provider's settings accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Accepted {
    /// The provider's identifier for the user.
    pub(super) subject: String,
    /// The last moment the assertion is accepted.
    pub(super) usable_until: Timestamp,
    /// The `jti` it is exchanged once under, unless the provider allows replays.
    pub(super) single_use: Option<String>,
    /// When the tokens issued for it expire at the latest, if the assertion bounds them.
    pub(super) tokens_until: Option<Timestamp>,
}

fn seconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

fn instant(seconds: i64) -> OAuthResult<Timestamp> {
    Timestamp::from_unix_seconds(seconds).ok_or_else(|| refused(grant_assertion::CLAIMS))
}

impl AssertionClaims {
    /// Refused without `iss`, a non-blank `sub`, `aud` or `exp`.
    pub(super) fn parse(payload: &[u8]) -> OAuthResult<Self> {
        serde_json::from_slice::<Self>(payload)
            .ok()
            .filter(|claims| !claims.sub.trim().is_empty())
            .ok_or_else(|| refused(grant_assertion::CLAIMS))
    }

    /// The assertion, if `trust` accepts it at `now`: issued by the provider for exactly one of
    /// `audiences`, unexpired within the clock skew, and not older than the provider's
    /// maximum lifetime.
    pub(super) fn accepted(
        self,
        trust: &AssertionTrust<'_>,
        audiences: &[String],
        now: Timestamp,
    ) -> OAuthResult<Accepted> {
        use grant_assertion::{
            AUDIENCE, EXPIRED, ISSUED_IN_FUTURE, LIFETIME, NO_ID, NOT_YET_VALID, TOO_OLD,
            UNKNOWN_ISSUER,
        };
        if self.iss != trust.issuer {
            return Err(refused(UNKNOWN_ISSUER));
        }
        let for_us = match self.aud.iter().collect::<Vec<_>>().as_slice() {
            [only] => audiences.iter().any(|audience| audience == *only),
            _ => false,
        };
        if !for_us {
            return Err(refused(AUDIENCE));
        }
        let now = now.unix_seconds();
        let skew = seconds(trust.clock_skew);
        let max_lifetime = seconds(trust.settings.max_lifetime);
        let expires = self.exp.saturating_add(skew);
        if expires <= now {
            return Err(refused(EXPIRED));
        }
        if self.nbf.is_some_and(|nbf| nbf.saturating_sub(skew) > now) {
            return Err(refused(NOT_YET_VALID));
        }
        let last = match self.iat {
            Some(iat) if iat.saturating_sub(skew) > now => return Err(refused(ISSUED_IN_FUTURE)),
            Some(iat) if iat.saturating_add(max_lifetime) < now => return Err(refused(TOO_OLD)),
            Some(iat) => expires.min(iat.saturating_add(max_lifetime)),
            None if self.exp.saturating_sub(now) > max_lifetime => return Err(refused(LIFETIME)),
            None => expires,
        };
        let single_use = match trust.settings.replay {
            AssertionReplay::Refused => Some(
                self.jti
                    .filter(|jti| !jti.is_empty())
                    .ok_or_else(|| refused(NO_ID))?,
            ),
            AssertionReplay::Allowed => None,
        };
        let tokens_until = match trust.settings.token_expiry {
            AssertionTokenExpiry::Lifespan => None,
            AssertionTokenExpiry::NotAfterAssertion => Some(instant(self.exp)?),
        };
        Ok(Accepted {
            subject: self.sub,
            usable_until: instant(last)?,
            single_use,
            tokens_until,
        })
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{AssertionGrantSettings, Timestamp};
    use serde_json::json;

    use super::*;

    const ISSUER: &str = "https://idp.example";
    const AUDIENCE: &str = "https://sso.example/realms/main";
    const OTHER_AUDIENCE: &str = "https://elsewhere.example";
    const SUBJECT: &str = "u-1";
    const JTI: &str = "a-1";
    const SKEW: Duration = Duration::from_secs(10);
    const MINUTE: i64 = 60;
    /// A day: far beyond the default maximum lifetime.
    const LONG_LIFETIME_SECS: i64 = 86_400;

    fn claims(
        now: Timestamp,
        change: impl FnOnce(AssertionClaims) -> AssertionClaims,
    ) -> AssertionClaims {
        change(AssertionClaims {
            iss: ISSUER.to_owned(),
            sub: SUBJECT.to_owned(),
            aud: BTreeSet::from([AUDIENCE.to_owned()]),
            exp: now.unix_seconds() + MINUTE,
            iat: Some(now.unix_seconds()),
            nbf: None,
            jti: Some(JTI.to_owned()),
        })
    }

    fn accepted_with(
        claims: AssertionClaims,
        settings: &AssertionGrantSettings,
        now: Timestamp,
    ) -> Result<Accepted, Reason> {
        let trust = AssertionTrust {
            issuer: ISSUER,
            clock_skew: SKEW,
            settings,
        };
        claims
            .accepted(&trust, &[AUDIENCE.to_owned()], now)
            .map_err(|err| err.reason().clone())
    }

    fn accepted(claims: AssertionClaims, now: Timestamp) -> Result<Accepted, Reason> {
        accepted_with(claims, &AssertionGrantSettings::default(), now)
    }

    fn refusal(reason: &'static str) -> Result<Accepted, Reason> {
        Err(Reason::InvalidGrantAssertion(reason))
    }

    #[test]
    fn a_fresh_assertion_for_this_server_is_accepted_once() {
        let now = Timestamp::now();
        let accepted = accepted(claims(now, |claims| claims), now).unwrap();
        assert_eq!(accepted.subject, SUBJECT);
        assert_eq!(accepted.single_use.as_deref(), Some(JTI));
        assert_eq!(accepted.tokens_until, None);
        assert_eq!(
            accepted.usable_until.unix_seconds(),
            now.unix_seconds() + MINUTE + seconds(SKEW)
        );
    }

    #[test]
    fn issuer_and_audience_must_match() {
        use grant_assertion::{AUDIENCE as WRONG_AUDIENCE, UNKNOWN_ISSUER};
        let now = Timestamp::now();
        let other_issuer = claims(now, |claims| AssertionClaims {
            iss: OTHER_AUDIENCE.to_owned(),
            ..claims
        });
        assert_eq!(accepted(other_issuer, now), refusal(UNKNOWN_ISSUER));
        let elsewhere = claims(now, |claims| AssertionClaims {
            aud: BTreeSet::from([OTHER_AUDIENCE.to_owned()]),
            ..claims
        });
        assert_eq!(accepted(elsewhere, now), refusal(WRONG_AUDIENCE));
        let several = claims(now, |claims| AssertionClaims {
            aud: BTreeSet::from([AUDIENCE.to_owned(), OTHER_AUDIENCE.to_owned()]),
            ..claims
        });
        assert_eq!(accepted(several, now), refusal(WRONG_AUDIENCE));
    }

    #[test]
    fn times_are_checked_within_the_clock_skew() {
        use grant_assertion::{EXPIRED, ISSUED_IN_FUTURE, LIFETIME, NOT_YET_VALID, TOO_OLD};
        let now = Timestamp::now();
        let at = |offset: i64| now.unix_seconds() + offset;
        let skew = seconds(SKEW);
        let within_skew = claims(now, |claims| AssertionClaims {
            exp: at(-skew + 1),
            iat: Some(at(-MINUTE)),
            ..claims
        });
        assert!(accepted(within_skew, now).is_ok());
        let expired = claims(now, |claims| AssertionClaims {
            exp: at(-skew),
            ..claims
        });
        assert_eq!(accepted(expired, now), refusal(EXPIRED));
        let early = claims(now, |claims| AssertionClaims {
            nbf: Some(at(skew + 1)),
            ..claims
        });
        assert_eq!(accepted(early, now), refusal(NOT_YET_VALID));
        let future = claims(now, |claims| AssertionClaims {
            iat: Some(at(skew + 1)),
            ..claims
        });
        assert_eq!(accepted(future, now), refusal(ISSUED_IN_FUTURE));
        let max_lifetime = seconds(AssertionGrantSettings::default().max_lifetime);
        let old = claims(now, |claims| AssertionClaims {
            iat: Some(at(-max_lifetime - 1)),
            ..claims
        });
        assert_eq!(accepted(old, now), refusal(TOO_OLD));
        let long_lived = claims(now, |claims| AssertionClaims {
            iat: None,
            exp: at(max_lifetime + 1),
            ..claims
        });
        assert_eq!(accepted(long_lived, now), refusal(LIFETIME));
    }

    #[test]
    fn a_long_lived_assertion_is_usable_up_to_the_maximum_lifetime() {
        let now = Timestamp::now();
        let max_lifetime = seconds(AssertionGrantSettings::default().max_lifetime);
        let long_lived = claims(now, |claims| AssertionClaims {
            exp: now.unix_seconds() + LONG_LIFETIME_SECS,
            ..claims
        });
        assert_eq!(
            accepted(long_lived, now)
                .unwrap()
                .usable_until
                .unix_seconds(),
            now.unix_seconds() + max_lifetime
        );
    }

    #[test]
    fn replays_and_token_expiry_follow_the_settings() {
        let now = Timestamp::now();
        let anonymous = claims(now, |claims| AssertionClaims {
            jti: None,
            ..claims
        });
        assert_eq!(
            accepted(anonymous.clone(), now),
            refusal(grant_assertion::NO_ID)
        );
        let settings = AssertionGrantSettings {
            replay: AssertionReplay::Allowed,
            token_expiry: AssertionTokenExpiry::NotAfterAssertion,
            ..AssertionGrantSettings::default()
        };
        let replayable = accepted_with(anonymous.clone(), &settings, now).unwrap();
        assert_eq!(replayable.single_use, None);
        assert_eq!(
            replayable.tokens_until.map(Timestamp::unix_seconds),
            Some(anonymous.exp)
        );
    }

    #[test]
    fn claims_need_a_subject_and_an_expiry() {
        let parse = |value: serde_json::Value| AssertionClaims::parse(value.to_string().as_bytes());
        assert!(parse(json!({ "iss": ISSUER, "sub": SUBJECT, "aud": AUDIENCE, "exp": 1 })).is_ok());
        assert!(parse(json!({ "iss": ISSUER, "sub": " ", "aud": AUDIENCE, "exp": 1 })).is_err());
        assert!(parse(json!({ "iss": ISSUER, "sub": SUBJECT, "aud": AUDIENCE })).is_err());
        assert!(parse(json!({ "iss": ISSUER, "sub": SUBJECT, "exp": 1 })).is_err());
    }
}
