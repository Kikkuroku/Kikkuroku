use std::collections::BTreeSet;

use kc_crypto::{Jwk, JwkSet, UnverifiedJws};
use kc_model::KeyAlgorithm;
use kc_oidc::Claims;
use kc_oidc::client_auth::JwksResolver;
use serde::{Deserialize, Deserializer};
use url::Url;

use crate::error::{BrokerError, BrokerResult};
use crate::vocabulary::KEY_USE_ENCRYPTION;

/// The claims of `token`, a JWS the provider signed with one of the keys at `jwks_url`, and its
/// algorithm; `name` names the token in errors. Symmetric signatures are refused; the keys are
/// fetched again once when none matches.
pub(super) async fn verified(
    keys: &dyn JwksResolver,
    jwks_url: &Url,
    token: &str,
    name: &str,
) -> BrokerResult<(Claims, KeyAlgorithm)> {
    let jws = UnverifiedJws::parse(token)
        .map_err(|err| BrokerError::invalid_response(format!("malformed {name}: {err}")))?;
    let algorithm = jws.header().alg;
    if algorithm.is_symmetric() {
        return Err(BrokerError::invalid_response(format!(
            "{name}s must be signed with an asymmetric key"
        )));
    }
    let kid = jws.header().kid.clone();
    let key = match select(&keys.resolve(jwks_url).await?, kid.as_deref()) {
        Some(key) => key,
        None => select(&keys.refresh(jwks_url).await?, kid.as_deref()).ok_or_else(|| {
            BrokerError::invalid_response(format!("no provider key matches the {name}"))
        })?,
    };
    let payload = jws
        .verify(&key)
        .map_err(|err| BrokerError::invalid_response(format!("{name} signature: {err}")))?;
    let claims: Claims = serde_json::from_slice(&payload)
        .map_err(|err| BrokerError::invalid_response(format!("{name} claims: {err}")))?;
    Ok((claims, algorithm))
}

/// The `typ` header of `token`, when it has one; `None` also for malformed tokens.
pub(super) fn token_type(token: &str) -> Option<String> {
    UnverifiedJws::parse(token)
        .ok()
        .and_then(|jws| jws.header().typ.clone())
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

/// `aud` as one audience or several.
pub(super) fn audiences<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeSet<String>, D::Error> {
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
