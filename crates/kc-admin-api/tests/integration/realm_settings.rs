//! The setting groups for locales, security headers, WebAuthn and OAuth policies.

use crate::common::{Harness, REALM, TENANT, admin_path};
use axum::http::StatusCode;
use serde_json::json;

const LOCALES: &str = "/settings/locales";
const SECURITY_HEADERS: &str = "/settings/security-headers";
const WEBAUTHN: &str = "/settings/webauthn";
const OAUTH: &str = "/settings/oauth";
const ENGLISH: &str = "en";
const GERMAN: &str = "de";
const FRAME_OPTIONS: &str = "DENY";
const RELYING_PARTY: &str = "Shop";
const ORIGIN: &str = "https://app.example";

#[tokio::test]
async fn locales_need_a_default_one() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let defaults = harness.get(&admin_path(LOCALES), &admin).await;
    assert_eq!(defaults.status, StatusCode::OK);
    assert_eq!(
        defaults.body,
        json!({"defaultLocale": null, "supportedLocales": []})
    );

    let orphaned = harness
        .put(
            &admin_path(LOCALES),
            &admin,
            json!({"supportedLocales": [GERMAN]}),
        )
        .await;
    assert_eq!(orphaned.status, StatusCode::BAD_REQUEST);
    assert_eq!(orphaned.fields(), ["defaultLocale"]);

    let set = harness
        .put(
            &admin_path(LOCALES),
            &admin,
            json!({"defaultLocale": ENGLISH, "supportedLocales": [GERMAN]}),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    assert_eq!(set.body["supportedLocales"], json!([GERMAN, ENGLISH]));
    let localization = harness.realm(TENANT, REALM).await.localization.unwrap();
    assert_eq!(localization.default_locale.as_str(), ENGLISH);
}

#[tokio::test]
async fn security_headers_are_replaced_and_left_out_with_null() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let defaults = harness.get(&admin_path(SECURITY_HEADERS), &admin).await;
    assert_eq!(defaults.body["xFrameOptions"], "SAMEORIGIN");

    let broken = harness
        .put(
            &admin_path(SECURITY_HEADERS),
            &admin,
            json!({"xFrameOptions": "DENY\r\nX-Injected: 1"}),
        )
        .await;
    assert_eq!(broken.status, StatusCode::BAD_REQUEST);
    assert_eq!(broken.fields(), ["xFrameOptions"]);

    let set = harness
        .put(
            &admin_path(SECURITY_HEADERS),
            &admin,
            json!({"xFrameOptions": FRAME_OPTIONS, "xRobotsTag": null}),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    let headers = harness.realm(TENANT, REALM).await.headers;
    assert_eq!(headers.x_frame_options.as_deref(), Some(FRAME_OPTIONS));
    assert_eq!(headers.x_robots_tag, None);
    assert!(
        headers.content_security_policy.is_some(),
        "omitted: the default"
    );
}

#[tokio::test]
async fn webauthn_policies_are_checked_per_kind() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let defaults = harness.get(&admin_path(WEBAUTHN), &admin).await;
    assert_eq!(defaults.status, StatusCode::OK);
    assert_eq!(defaults.body["passwordless"]["residentKey"], "required");
    assert_eq!(
        defaults.body["secondFactor"]["algorithms"],
        json!(["ES256", "RS256"])
    );

    let broken = harness
        .put(
            &admin_path(WEBAUTHN),
            &admin,
            json!({
                "secondFactor": {"relyingPartyName": " ", "algorithms": []},
                "passwordless": {"relyingPartyName": RELYING_PARTY, "timeoutSeconds": 0,
                                 "extraOrigins": [format!("{ORIGIN}/path")]},
            }),
        )
        .await;
    assert_eq!(broken.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        broken.fields(),
        [
            "secondFactor.relyingPartyName",
            "secondFactor.algorithms",
            "passwordless.timeoutSeconds",
            "passwordless.extraOrigins",
        ]
    );

    let set = harness
        .put(
            &admin_path(WEBAUTHN),
            &admin,
            json!({
                "secondFactor": {"relyingPartyName": RELYING_PARTY, "algorithms": ["EdDSA"],
                                 "userVerification": "preferred"},
                "passwordless": {"relyingPartyName": RELYING_PARTY, "algorithms": ["ES256"],
                                 "residentKey": "required", "extraOrigins": [ORIGIN]},
                "passkeysEnabled": true,
            }),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    let credentials = harness.realm(TENANT, REALM).await.credentials;
    assert!(credentials.passkeys_enabled);
    assert_eq!(credentials.webauthn.relying_party_name, RELYING_PARTY);
    assert_eq!(credentials.passwordless.extra_origins.len(), 1);
}

#[tokio::test]
async fn oauth_policies_need_positive_lifespans() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let defaults = harness.get(&admin_path(OAUTH), &admin).await;
    assert_eq!(defaults.status, StatusCode::OK);
    assert_eq!(
        defaults.body["par"],
        json!({"requestUriLifespanSeconds": 60})
    );

    let broken = harness
        .put(
            &admin_path(OAUTH),
            &admin,
            json!({"ciba": {"expiresInSeconds": 0}, "device": {"codeLifespanSeconds": 0}}),
        )
        .await;
    assert_eq!(broken.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        broken.fields(),
        ["ciba.expiresInSeconds", "device.codeLifespanSeconds"]
    );

    let set = harness
        .put(
            &admin_path(OAUTH),
            &admin,
            json!({"ciba": {"deliveryMode": "ping", "expiresInSeconds": 300, "intervalSeconds": 10},
                   "device": {"codeLifespanSeconds": 900, "pollingIntervalSeconds": 5}}),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    let oauth = harness.realm(TENANT, REALM).await.oauth;
    assert_eq!(oauth.ciba.expires_in.as_secs(), 300);
    assert_eq!(oauth.device.code_lifespan.as_secs(), 900);
}
