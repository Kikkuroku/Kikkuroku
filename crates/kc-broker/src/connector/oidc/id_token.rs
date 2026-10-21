use std::collections::BTreeSet;
use std::time::Duration;

use chrono::{DateTime, TimeDelta};
use kc_crypto::{Jwk, JwkSet, UnverifiedJws, token_hash};
use kc_model::{KeyAlgorithm, Secret, Timestamp};
use kc_oidc::Claims;
use kc_oidc::client_auth::JwksResolver;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use url::Url;

use crate::error::{BrokerError, BrokerResult};
use crate::vocabulary::KEY_USE_ENCRYPTION;

/// What the ID token of a login must say.
#[derive(Debug, Clone, Copy)]
pub(super) struct Expected<'a> {
    pub(super) issuer: &'a str,
    pub(super) client_id: &'a str,
    pub(super) nonce: &'a str,
    pub(super) access_token: &'a Secret,
    pub(super) now: Timestamp,
    pub(super) clock_skew: Duration,
}

#[derive(Deserialize)]
struct IdTokenClaims {
    iss: String,
    sub: String,
    #[serde(deserialize_with = "audiences")]
    aud: BTreeSet<String>,
    exp: i64,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    at_hash: Option<String>,
}

fn audiences<'de, D: Deserializer<'de>>(deserializer: D) -> Result<BTreeSet<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Audience {
        One(String),
        Many(BTreeSet<String>),
    }
    Audience::deserialize(deserializer).map(|audience| match audience {
        Audience::One(single) => BTreeSet::from([single]),
        Audience::Many(all) => all,
    })
}

/// The claims of `token` once it verifies with one of the provider's keys and says what
/// `expected` says (OpenID Connect Core 3.1.3.7). Symmetric signatures are refused.
pub(super) async fn verify(
    keys: &dyn JwksResolver,
    jwks_url: &Url,
    token: &str,
    expected: Expected<'_>,
) -> BrokerResult<Claims> {
    let jws = UnverifiedJws::parse(token)
        .map_err(|err| BrokerError::invalid_response(format!("malformed ID token: {err}")))?;
    let algorithm = jws.header().alg;
    if algorithm.is_symmetric() {
        return Err(BrokerError::invalid_response(
            "ID tokens must be signed with an asymmetric key",
        ));
    }
    let kid = jws.header().kid.clone();
    let key = match select(&keys.resolve(jwks_url).await?, kid.as_deref()) {
        Some(key) => key,
        None => select(&keys.refresh(jwks_url).await?, kid.as_deref())
            .ok_or_else(|| BrokerError::invalid_response("no provider key matches the ID token"))?,
    };
    let payload = jws
        .verify(&key)
        .map_err(|err| BrokerError::invalid_response(format!("ID token signature: {err}")))?;
    let claims: Claims = serde_json::from_slice(&payload)
        .map_err(|err| BrokerError::invalid_response(format!("ID token claims: {err}")))?;
    let checked: IdTokenClaims = serde_json::from_value(Value::Object(claims.clone()))
        .map_err(|err| BrokerError::invalid_response(format!("ID token claims: {err}")))?;
    check(&checked, &expected, algorithm).map(|()| claims)
}

/// The signing key named by `kid`, or the only one when the token names none.
fn select(keys: &JwkSet, kid: Option<&str>) -> Option<Jwk> {
    let signing: Vec<&Jwk> = keys
        .keys
        .iter()
        .filter(|key| key.usage.as_deref() != Some(KEY_USE_ENCRYPTION))
        .collect();
    match (kid, signing.as_slice()) {
        (Some(kid), _) => signing
            .into_iter()
            .find(|key| key.kid.as_deref() == Some(kid))
            .cloned(),
        (None, [only]) => Some((*only).clone()),
        (None, _) => None,
    }
}

fn check(
    claims: &IdTokenClaims,
    expected: &Expected<'_>,
    algorithm: KeyAlgorithm,
) -> BrokerResult<()> {
    let invalid = |reason: &str| Err(BrokerError::invalid_response(reason.to_owned()));
    let skew = TimeDelta::from_std(expected.clock_skew).unwrap_or_default();
    let at = |seconds: i64| DateTime::from_timestamp(seconds, 0);
    if claims.iss != expected.issuer {
        return invalid("the ID token comes from another issuer");
    }
    if claims.sub.trim().is_empty() {
        return invalid("the ID token has no subject");
    }
    if !claims.aud.contains(expected.client_id) {
        return invalid("the ID token is not for this client");
    }
    let authorized = match &claims.azp {
        Some(azp) => azp == expected.client_id,
        None => claims.aud.len() == 1,
    };
    if !authorized {
        return invalid("the ID token names another authorized party");
    }
    if at(claims.exp).is_none_or(|exp| exp + skew <= expected.now) {
        return invalid("the ID token expired");
    }
    if claims
        .nbf
        .is_some_and(|nbf| at(nbf).is_none_or(|nbf| nbf - skew > expected.now))
    {
        return invalid("the ID token is not valid yet");
    }
    if claims.nonce.as_deref() != Some(expected.nonce) {
        return invalid("the ID token carries another nonce");
    }
    if claims
        .at_hash
        .as_ref()
        .is_some_and(|hash| *hash != token_hash(algorithm, expected.access_token.expose()))
    {
        return invalid("the ID token's at_hash does not match the access token");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

    const ISSUER: &str = "https://idp.example";
    const CLIENT: &str = "realm";
    const NONCE: &str = "n-1";

    fn claims(change: impl FnOnce(IdTokenClaims) -> IdTokenClaims) -> IdTokenClaims {
        change(IdTokenClaims {
            iss: ISSUER.to_owned(),
            sub: "u-1".to_owned(),
            aud: BTreeSet::from([CLIENT.to_owned()]),
            exp: (Utc::now() + TimeDelta::minutes(5)).timestamp(),
            nbf: None,
            azp: None,
            nonce: Some(NONCE.to_owned()),
            at_hash: None,
        })
    }

    fn checked(claims: &IdTokenClaims) -> BrokerResult<()> {
        let access_token = Secret::new("at");
        check(
            claims,
            &Expected {
                issuer: ISSUER,
                client_id: CLIENT,
                nonce: NONCE,
                access_token: &access_token,
                now: Utc::now(),
                clock_skew: Duration::ZERO,
            },
            KeyAlgorithm::Rs256,
        )
    }

    #[test]
    fn matching_tokens_pass() {
        assert!(checked(&claims(|claims| claims)).is_ok());
        let hashed = claims(|claims| IdTokenClaims {
            at_hash: Some(token_hash(KeyAlgorithm::Rs256, "at")),
            ..claims
        });
        assert!(checked(&hashed).is_ok());
    }

    #[test]
    fn every_expectation_is_checked() {
        let rejected = [
            claims(|c| IdTokenClaims {
                iss: "https://evil.example".to_owned(),
                ..c
            }),
            claims(|c| IdTokenClaims {
                aud: BTreeSet::from(["other".to_owned()]),
                ..c
            }),
            claims(|c| IdTokenClaims {
                aud: BTreeSet::from([CLIENT.to_owned(), "other".to_owned()]),
                ..c
            }),
            claims(|c| IdTokenClaims {
                azp: Some("other".to_owned()),
                ..c
            }),
            claims(|c| IdTokenClaims {
                exp: (Utc::now() - TimeDelta::seconds(1)).timestamp(),
                ..c
            }),
            claims(|c| IdTokenClaims {
                nbf: Some((Utc::now() + TimeDelta::minutes(1)).timestamp()),
                ..c
            }),
            claims(|c| IdTokenClaims { nonce: None, ..c }),
            claims(|c| IdTokenClaims {
                at_hash: Some("wrong".to_owned()),
                ..c
            }),
            claims(|c| IdTokenClaims {
                sub: String::new(),
                ..c
            }),
        ];
        for claims in &rejected {
            assert!(checked(claims).is_err());
        }
        let multiple = claims(|c| IdTokenClaims {
            aud: BTreeSet::from([CLIENT.to_owned(), "other".to_owned()]),
            azp: Some(CLIENT.to_owned()),
            ..c
        });
        assert!(checked(&multiple).is_ok());
    }
}
