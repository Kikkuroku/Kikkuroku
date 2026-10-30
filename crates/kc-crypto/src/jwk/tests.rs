use super::*;
use crate::vocabulary::jwk::{ENCRYPTION_USE, SIGNATURE_USE};

#[test]
fn rfc_7638_thumbprint() {
    let jwk: Jwk = serde_json::from_str(
        r#"{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}"#,
    )
    .unwrap();
    assert_eq!(
        jwk.thumbprint(),
        "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    );
    assert_eq!(jwk.alg, Some(KeyAlgorithm::Rs256));
}

#[test]
fn jwks_round_trip_with_unknown_members() {
    let json = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"ed","x5t":"ignored"}]}"#;
    let set: JwkSet = serde_json::from_str(json).unwrap();
    assert!(
        set.find("ed")
            .is_some_and(|key| matches!(key.params, JwkParams::Okp { .. }))
    );
    let reparsed: JwkSet = serde_json::from_str(&serde_json::to_string(&set).unwrap()).unwrap();
    assert_eq!(reparsed, set);
}

#[test]
fn signing_keys_skip_encryption_keys() {
    const SIGNING: &str = "sig-key";
    const ENCRYPTING: &str = "enc-key";
    let key = |kid: &str, usage: &str| Jwk {
        params: JwkParams::Okp {
            crv: OkpCurve::Ed25519,
            x: kid.to_owned(),
        },
        kid: Some(kid.to_owned()),
        alg: None,
        usage: Some(usage.to_owned()),
        x5c: None,
    };
    let set = JwkSet {
        keys: vec![key(SIGNING, SIGNATURE_USE), key(ENCRYPTING, ENCRYPTION_USE)],
    };
    let kid = |found: Option<&Jwk>| found.and_then(|key| key.kid.clone());
    assert_eq!(
        kid(set.signing_key(Some(SIGNING))).as_deref(),
        Some(SIGNING)
    );
    assert_eq!(kid(set.signing_key(None)).as_deref(), Some(SIGNING));
    assert_eq!(set.signing_key(Some(ENCRYPTING)), None);
    let two = JwkSet {
        keys: vec![key(SIGNING, SIGNATURE_USE), key(ENCRYPTING, SIGNATURE_USE)],
    };
    assert_eq!(two.signing_key(None), None);
}
