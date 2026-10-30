use std::collections::BTreeSet;

use kc_crypto::{hash_secret, verify_secret};
use kc_model::{
    ClientAuthentication, MIN_PROVIDED_SECRET_CHARS, RealmId, ResourceIndicator, ScopeBinding,
    TenantContext, TenantId,
};
use serde_json::{Value, json};

use super::*;

fn base() -> Client {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    Client::new(ClientId::generate(), realm, "web".parse().unwrap())
}

fn representation(json: Value) -> ClientRepresentation {
    serde_json::from_value(json).unwrap()
}

#[test]
fn switching_to_secrets_issues_the_fresh_secret_once() {
    let fresh = hash_secret("fresh");
    let confidential = representation(json!({
        "clientId": "backend",
        "authentication": {"method": "client_secret"},
        "oidc": {"grantTypes": ["client_credentials"]},
    }));
    let current = |client: &Client| client.authentication.current_secret().cloned();
    let applied = confidential.clone().apply(base(), Some(&fresh)).unwrap();
    assert_eq!(current(&applied).map(|secret| secret.hash), Some(fresh));
    assert_eq!(applied.client_id, "backend");
    let again = confidential
        .apply(applied.clone(), Some(&hash_secret("other")))
        .unwrap();
    assert_eq!(again.authentication, applied.authentication);
    assert_eq!(
        ClientRepresentation::from(&again).authentication,
        ClientAuthenticationRepresentation::ClientSecret {
            secret_expires_at: None,
            previous_secret_expires_at: None,
            secret: None,
        }
    );
}

#[test]
fn given_secrets_replace_the_stored_one_and_stay_hidden() {
    let given = "g".repeat(MIN_PROVIDED_SECRET_CHARS);
    let with_secret = |secret: &str| {
        json!({
            "clientId": "backend",
            "authentication": {"method": "client_secret", "secret": secret},
            "oidc": {"grantTypes": ["client_credentials"]},
        })
    };
    let applied = representation(with_secret(&given))
        .apply(base(), Some(&hash_secret("fresh")))
        .unwrap();
    let ClientAuthentication::ClientSecret(stored) = &applied.authentication else {
        panic!("expected secret authentication");
    };
    assert!(verify_secret(&stored.current.hash, &given));
    assert!(stored.previous.is_none());
    let shown = serde_json::to_value(ClientRepresentation::from(&applied)).unwrap();
    assert_eq!(shown["authentication"], json!({"method": "client_secret"}));
    assert!(serde_json::from_value::<ClientRepresentation>(with_secret("short")).is_err());
}

#[test]
fn invalid_fields_are_reported_together() {
    let invalid = representation(json!({
        "clientId": "web",
        "authentication": {"method": "private_key_jwt"},
        "oidc": {"grantTypes": ["password"], "accessTokenLifespanSeconds": 0},
    }));
    let fields: Vec<String> = invalid
        .apply(base(), Some(&hash_secret("x")))
        .unwrap_err()
        .into_iter()
        .map(|e| e.at().to_string())
        .collect();
    assert_eq!(
        fields,
        [
            "authentication",
            "oidc.grantTypes",
            "oidc.accessTokenLifespanSeconds"
        ]
    );
}

#[test]
fn model_invariants_are_reported_on_the_oidc_settings() {
    let public_service = representation(json!({
        "clientId": "web",
        "oidc": {"grantTypes": ["client_credentials"]},
    }));
    let errors = public_service
        .apply(base(), Some(&hash_secret("x")))
        .unwrap_err();
    assert_eq!(errors[0].at().to_string(), "oidc");
}

#[test]
fn inline_key_sets_must_be_jwk_sets() {
    let invalid = representation(json!({
        "clientId": "web",
        "authentication": {"method": "private_key_jwt", "jwks": {"no": "keys"}},
        "oidc": {"grantTypes": ["client_credentials"]},
    }));
    assert_eq!(
        invalid.apply(base(), Some(&hash_secret("x"))).unwrap_err()[0]
            .at()
            .to_string(),
        "authentication.jwks"
    );
}

#[test]
fn allowed_resources_are_absolute_uris_without_fragments() {
    const CLIENT: &str = "web";
    const REDIRECT_URI: &str = "https://app.example.com/cb";
    const ORDERS: &str = "https://orders.example.com/api";
    const RELATIVE: &str = "/api";
    const WITH_FRAGMENT: &str = "https://orders.example.com/api#v1";
    const SECRET: &str = "fresh";
    let with_resources = |resources: Value| {
        json!({
            "clientId": CLIENT,
            "oidc": {"redirectUris": [REDIRECT_URI], "allowedResources": resources},
        })
    };
    let applied = representation(with_resources(json!([ORDERS])))
        .apply(base(), Some(&hash_secret(SECRET)))
        .unwrap();
    assert_eq!(
        applied.oidc().unwrap().allowed_resources,
        BTreeSet::from([ResourceIndicator::parse(ORDERS).unwrap()])
    );
    let shown = serde_json::to_value(ClientRepresentation::from(&applied)).unwrap();
    assert_eq!(shown["oidc"]["allowedResources"], json!([ORDERS]));
    for invalid in [RELATIVE, WITH_FRAGMENT] {
        assert!(
            serde_json::from_value::<ClientRepresentation>(with_resources(json!([invalid])))
                .is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn unset_scopes_are_kept() {
    let scope = ClientScopeId::generate();
    let client = base().with_scope(scope, ScopeBinding::Optional);
    let applied = representation(
        json!({"clientId": "web", "oidc": {"redirectUris": ["https://app.example.com/cb"]}}),
    )
    .apply(client, Some(&hash_secret("x")))
    .unwrap();
    assert_eq!(
        applied.client_scopes,
        BTreeMap::from([(scope, ScopeBinding::Optional)])
    );
}
