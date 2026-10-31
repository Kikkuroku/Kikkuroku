use std::collections::BTreeSet;
use std::time::Duration;

use chrono::{DateTime, TimeDelta};
use kc_model::SaturatingTime;
use kc_model::Timestamp;
use kc_oidc::LogoutEvents;
use kc_oidc::client_auth::JwksResolver;
use kc_oidc::vocabulary::token_type;
use kc_storage::BrokerMatch;
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use super::signed;
use crate::error::{BrokerError, BrokerResult};
use crate::vocabulary::LOGOUT_TOKEN_MAX_AGE_SECS;

/// What a logout token from the provider must say.
#[derive(Debug, Clone, Copy)]
pub(super) struct Expected<'a> {
    pub(super) issuer: &'a str,
    pub(super) client_id: &'a str,
    pub(super) now: Timestamp,
    pub(super) clock_skew: Duration,
}

#[derive(Deserialize)]
struct LogoutTokenClaims {
    iss: String,
    #[serde(deserialize_with = "signed::audiences")]
    aud: BTreeSet<String>,
    iat: i64,
    #[serde(default)]
    exp: Option<i64>,
    jti: String,
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    sid: Option<String>,
    #[expect(dead_code, reason = "parsing checks the back-channel logout event")]
    events: LogoutEvents,
    #[serde(default)]
    nonce: Option<Value>,
}

/// The sessions `token` ends once it verifies with one of the provider's keys and says what
/// `expected` says (OpenID Connect Back-Channel Logout 1.0 section 2.6): its `sid` when it
/// names one, else every session of its `sub`.
pub(super) async fn verify(
    keys: &dyn JwksResolver,
    jwks_url: &Url,
    token: &str,
    expected: Expected<'_>,
) -> BrokerResult<BrokerMatch> {
    if signed::token_type(token).is_some_and(|typ| typ != token_type::LOGOUT) {
        return Err(BrokerError::invalid_response(
            "the logout token has another type",
        ));
    }
    let (claims, _) = signed::verified(keys, jwks_url, token, LOGOUT_TOKEN).await?;
    let checked: LogoutTokenClaims = serde_json::from_value(Value::Object(claims))
        .map_err(|err| BrokerError::invalid_response(format!("logout token claims: {err}")))?;
    check(checked, &expected)
}

/// What error messages call the token.
const LOGOUT_TOKEN: &str = "logout token";

fn check(claims: LogoutTokenClaims, expected: &Expected<'_>) -> BrokerResult<BrokerMatch> {
    let invalid = |reason: &str| Err(BrokerError::invalid_response(reason.to_owned()));
    let skew = TimeDelta::from_std(expected.clock_skew).unwrap_or_default();
    let max_age = TimeDelta::seconds(LOGOUT_TOKEN_MAX_AGE_SECS);
    let at = |seconds: i64| DateTime::from_timestamp(seconds, 0);
    if claims.iss != expected.issuer {
        return invalid("the logout token comes from another issuer");
    }
    if !claims.aud.contains(expected.client_id) {
        return invalid("the logout token is not for this client");
    }
    if at(claims.iat).is_none_or(|iat| {
        iat.saturating_sub(skew) > expected.now
            || iat.saturating_add(max_age).saturating_add(skew) < expected.now
    }) {
        return invalid("the logout token was not issued recently");
    }
    if claims
        .exp
        .is_some_and(|exp| at(exp).is_none_or(|exp| exp.saturating_add(skew) <= expected.now))
    {
        return invalid("the logout token expired");
    }
    if claims.jti.trim().is_empty() {
        return invalid("the logout token has no id");
    }
    if claims.nonce.is_some() {
        return invalid("logout tokens carry no nonce");
    }
    let present = |value: Option<String>| value.filter(|value| !value.trim().is_empty());
    match (present(claims.sid), present(claims.sub)) {
        (Some(sid), _) => Ok(BrokerMatch::Session(sid)),
        (None, Some(sub)) => Ok(BrokerMatch::Subject(sub)),
        (None, None) => invalid("the logout token names neither a session nor a subject"),
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_model::vocabulary::claim;
    use serde_json::json;

    use super::*;

    const ISSUER: &str = "https://idp.example";
    const CLIENT: &str = "realm";
    const SID: &str = "sid-1";
    const SUBJECT: &str = "u-1";
    const JTI: &str = "jti-1";
    const OTHER: &str = "other";

    fn claims(change: impl FnOnce(&mut Value)) -> LogoutTokenClaims {
        let mut claims = json!({
            "iss": ISSUER,
            "aud": CLIENT,
            "iat": Utc::now().timestamp(),
            "jti": JTI,
            "sub": SUBJECT,
            "sid": SID,
            "events": {kc_oidc::vocabulary::logout_event::BACKCHANNEL_LOGOUT: {}},
        });
        change(&mut claims);
        serde_json::from_value(claims).unwrap()
    }

    fn checked(claims: LogoutTokenClaims) -> BrokerResult<BrokerMatch> {
        check(
            claims,
            &Expected {
                issuer: ISSUER,
                client_id: CLIENT,
                now: Utc::now(),
                clock_skew: Duration::ZERO,
            },
        )
    }

    #[test]
    fn sessions_win_over_subjects() {
        assert_eq!(
            checked(claims(|_| {})).unwrap(),
            BrokerMatch::Session(SID.to_owned())
        );
        let without_sid = claims(|claims| {
            claims.as_object_mut().unwrap().remove(claim::SESSION_ID);
        });
        assert_eq!(
            checked(without_sid).unwrap(),
            BrokerMatch::Subject(SUBJECT.to_owned())
        );
    }

    #[test]
    fn foreign_old_or_nonced_tokens_are_refused() {
        let refused = |change: fn(&mut Value)| checked(claims(change)).is_err();
        assert!(refused(|claims| claims[claim::ISSUER] = json!(OTHER)));
        assert!(refused(|claims| claims[claim::AUDIENCE] = json!([OTHER])));
        assert!(refused(|claims| claims[claim::ISSUED_AT] = json!(0)));
        assert!(refused(|claims| claims[claim::NONCE] = json!(OTHER)));
        assert!(refused(|claims| {
            let object = claims.as_object_mut().unwrap();
            object.remove(claim::SESSION_ID);
            object.remove(claim::SUBJECT);
        }));
    }

    #[test]
    fn tokens_without_the_logout_event_do_not_parse() {
        let mut claims = json!({
            "iss": ISSUER, "aud": CLIENT, "iat": 0, "jti": JTI, "sub": SUBJECT, "events": {},
        });
        assert!(serde_json::from_value::<LogoutTokenClaims>(claims.take()).is_err());
    }
}
