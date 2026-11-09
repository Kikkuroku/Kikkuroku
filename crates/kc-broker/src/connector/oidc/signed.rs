use std::collections::BTreeSet;

use kc_crypto::UnverifiedJws;
use kc_model::KeyAlgorithm;
use kc_oidc::Claims;
use kc_oidc::client_auth::JwksResolver;
use serde::{Deserialize, Deserializer};
use url::Url;

use crate::error::{BrokerError, BrokerResult};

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
    let key = match keys.resolve(jwks_url).await?.signing_key(kid.as_deref()) {
        Some(key) => key.clone(),
        None => keys
            .refresh(jwks_url)
            .await?
            .signing_key(kid.as_deref())
            .cloned()
            .ok_or_else(|| {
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

#[cfg(test)]
mod tests {
    use kc_crypto::base64url;
    use kc_oidc::client_auth::NoRemoteJwks;
    use serde_json::json;

    use super::*;
    use crate::error::BrokerErrorKind;

    fn token(alg: &str) -> String {
        let header = json!({"alg": alg, "kid": "provider-key"}).to_string();
        let claims = json!({"iss": "https://idp.example", "sub": "jane"}).to_string();
        [
            base64url(header.as_bytes()),
            base64url(claims.as_bytes()),
            base64url(b"signed with the provider's public key as a secret"),
        ]
        .join(".")
    }

    #[tokio::test]
    async fn symmetric_and_unsigned_tokens_are_refused() {
        let jwks = Url::parse("https://idp.example/keys").unwrap();
        for alg in ["HS256", "HS512", "none"] {
            let refused = verified(&NoRemoteJwks, &jwks, &token(alg), "ID token")
                .await
                .unwrap_err();
            assert_eq!(refused.kind(), BrokerErrorKind::InvalidResponse, "{alg}");
        }
    }
}
