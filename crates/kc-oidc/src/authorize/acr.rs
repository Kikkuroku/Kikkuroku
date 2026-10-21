use kc_model::{AcrValue, RequestedAcr};
use serde::Deserialize;
use serde_json::Value;

use crate::error::Reason;

/// The `claims` parameter (OpenID Connect Core 5.5); only the ID token's `acr` member is read.
#[derive(Debug, Default, Deserialize)]
struct ClaimsParameter {
    #[serde(default)]
    id_token: Option<IdTokenClaims>,
}

#[derive(Debug, Default, Deserialize)]
struct IdTokenClaims {
    #[serde(default)]
    acr: Option<AcrClaim>,
}

/// An individual claim request (OpenID Connect Core 5.5.1).
#[derive(Debug, Default, Deserialize)]
struct AcrClaim {
    #[serde(default)]
    essential: bool,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    values: Vec<String>,
}

/// The `acr` values asked for by `acr_values` and the `claims` parameter. An essential `acr`
/// claim with values decides alone; otherwise the values of both are voluntary. Malformed
/// voluntary values are dropped; malformed essential ones and a `claims` parameter that is not
/// a JSON object are refused.
pub(super) fn requested_acr(
    acr_values: impl Iterator<Item = String>,
    claims: Option<&str>,
) -> Result<RequestedAcr, Reason> {
    let claim = claims
        .map(parse_claims)
        .transpose()?
        .and_then(|claims| claims.id_token)
        .and_then(|id_token| id_token.acr)
        .unwrap_or_default();
    let claimed: Vec<String> = claim.value.into_iter().chain(claim.values).collect();
    if claim.essential && !claimed.is_empty() {
        return claimed
            .iter()
            .map(|raw| AcrValue::parse(raw).map_err(|_| Reason::InvalidClaims))
            .collect::<Result<Vec<_>, _>>()
            .map(RequestedAcr::essential);
    }
    let voluntary = acr_values
        .chain(claimed)
        .filter_map(|raw| AcrValue::parse(&raw).ok())
        .collect();
    Ok(RequestedAcr::voluntary(voluntary))
}

fn parse_claims(raw: &str) -> Result<ClaimsParameter, Reason> {
    serde_json::from_str::<Value>(raw)
        .ok()
        .filter(Value::is_object)
        .and_then(|claims| serde_json::from_value(claims).ok())
        .ok_or(Reason::InvalidClaims)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acr(raw: &str) -> AcrValue {
        AcrValue::parse(raw).unwrap()
    }

    fn requested(acr_values: &[&str], claims: Option<&str>) -> Result<RequestedAcr, Reason> {
        requested_acr(acr_values.iter().map(|raw| (*raw).to_owned()), claims)
    }

    #[test]
    fn essential_acr_claims_take_precedence() {
        let claims = r#"{"id_token": {"acr": {"essential": true, "values": ["gold"]}}}"#;
        assert_eq!(
            requested(&["silver"], Some(claims)),
            Ok(RequestedAcr::Essential(vec![acr("gold")]))
        );
    }

    #[test]
    fn voluntary_claims_join_acr_values() {
        let claims = r#"{"id_token": {"acr": {"value": "gold"}}, "userinfo": {"email": null}}"#;
        assert_eq!(
            requested(&["silver"], Some(claims)),
            Ok(RequestedAcr::Voluntary(vec![acr("silver"), acr("gold")]))
        );
        assert_eq!(
            requested(&["silver", "bad\"value"], None),
            Ok(RequestedAcr::Voluntary(vec![acr("silver")]))
        );
        assert_eq!(requested(&[], None), Ok(RequestedAcr::Unspecified));
    }

    #[test]
    fn essential_claims_without_values_ask_for_nothing_in_particular() {
        let claims = r#"{"id_token": {"acr": {"essential": true}}}"#;
        assert_eq!(
            requested(&["silver"], Some(claims)),
            Ok(RequestedAcr::Voluntary(vec![acr("silver")]))
        );
    }

    #[test]
    fn malformed_claims_are_refused() {
        assert_eq!(requested(&[], Some("[1]")), Err(Reason::InvalidClaims));
        assert_eq!(requested(&[], Some("[]")), Err(Reason::InvalidClaims));
        assert_eq!(requested(&[], Some("{")), Err(Reason::InvalidClaims));
        let bad_essential = r#"{"id_token": {"acr": {"essential": true, "value": "a b"}}}"#;
        assert_eq!(
            requested(&[], Some(bad_essential)),
            Err(Reason::InvalidClaims)
        );
        assert_eq!(
            requested(&[], Some(r#"{"id_token": {"acr": null}}"#)),
            Ok(RequestedAcr::Unspecified)
        );
    }
}
