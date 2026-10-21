use kc_model::Secret;
use kc_model::vocabulary::claim;
use kc_oidc::{Claims, RESERVED_CLAIMS};
use serde_json::Value;
use url::Url;

use crate::error::{BrokerError, BrokerResult};
use crate::http::{HttpClient, HttpRequest, bearer};

/// `claims` overlaid with the provider's userinfo, which must be about the same subject
/// (OpenID Connect Core 5.3.2). Token claims such as `iss` and `aud` stay those of the ID
/// token.
pub(super) async fn with_userinfo(
    http: &dyn HttpClient,
    url: &Url,
    access_token: &Secret,
    claims: Claims,
) -> BrokerResult<Claims> {
    let response = http
        .send(HttpRequest::Get {
            url: url.clone(),
            authorization: Some(bearer(access_token)),
        })
        .await?;
    if !response.is_success() {
        return Err(BrokerError::unavailable(format!(
            "the userinfo endpoint answered {}",
            response.status
        )));
    }
    let userinfo: Claims = serde_json::from_slice(&response.body)
        .map_err(|err| BrokerError::invalid_response(format!("invalid userinfo: {err}")))?;
    if userinfo.get(claim::SUBJECT) != claims.get(claim::SUBJECT) {
        return Err(BrokerError::invalid_response(
            "the userinfo is about another subject",
        ));
    }
    Ok(merged(claims, userinfo))
}

fn merged(claims: Claims, userinfo: Claims) -> Claims {
    claims
        .into_iter()
        .chain(
            userinfo
                .into_iter()
                .filter(|(name, _)| !RESERVED_CLAIMS.contains(&name.as_str())),
        )
        .collect::<serde_json::Map<String, Value>>()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn object(value: Value) -> Claims {
        match value {
            Value::Object(claims) => claims,
            _ => panic!("an object"),
        }
    }

    #[test]
    fn userinfo_wins_except_for_token_claims() {
        let merged = merged(
            object(json!({ "sub": "u", "iss": "a", "email": "old@corp.example" })),
            object(json!({ "sub": "u", "iss": "b", "email": "new@corp.example", "team": "x" })),
        );
        assert_eq!(
            Value::Object(merged),
            json!({ "sub": "u", "iss": "a", "email": "new@corp.example", "team": "x" })
        );
    }
}
