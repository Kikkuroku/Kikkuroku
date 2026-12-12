//! The setting groups for locales, security headers, WebAuthn and OAuth policies.

use crate::common::{Harness, REALM, TENANT, admin_path};
use axum::http::StatusCode;
use kc_model::realm::{
    HostCheck, RegistrationPolicies, RegistrationPolicy, TrustedHost, TrustedHosts,
};
use kc_model::vocabulary::client_profile;
use serde_json::{Value, json};

const LOCALES: &str = "/settings/locales";
const SECURITY_HEADERS: &str = "/settings/security-headers";
const WEBAUTHN: &str = "/settings/webauthn";
const OAUTH: &str = "/settings/oauth";
const CLIENT_REGISTRATION: &str = "/settings/client-registration";
const MALFORMED_HOST: &str = "exa_mple.com";
const SUBDOMAINS: &str = "*.example.com";
const TRUSTED_ADDRESS: &str = "192.0.2.1";
const UNKNOWN_SCOPE: &str = "unknown";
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

const MODEL: &str = "00000000-0000-0000-0000-000000005eed";
const ROOT_NAME: &str = "attestation.example";
const NOT_A_CERTIFICATE: &str = "bm90IGEgY2VydGlmaWNhdGU=";

#[tokio::test]
async fn acceptable_authenticator_models_need_attestation_roots() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let listing = async |roots: Value| {
        harness
            .put(
                &admin_path(WEBAUTHN),
                &admin,
                json!({
                    "secondFactor": {"relyingPartyName": RELYING_PARTY,
                                     "acceptableAaguids": [MODEL],
                                     "attestationRoots": roots},
                }),
            )
            .await
    };
    for roots in [json!([]), json!([NOT_A_CERTIFICATE])] {
        let refused = listing(roots.clone()).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{roots}");
        assert_eq!(
            refused.fields(),
            ["secondFactor.attestationRoots"],
            "{roots}"
        );
    }

    let root = rcgen::generate_simple_self_signed(vec![ROOT_NAME.to_owned()]).unwrap();
    let encoded = data_encoding::BASE64.encode(root.cert.der());
    let set = listing(json!([encoded])).await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    let stored = harness.realm(TENANT, REALM).await.credentials.webauthn;
    assert_eq!(stored.acceptable_aaguids.len(), 1);
    assert_eq!(stored.attestation_roots.len(), 1);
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

#[tokio::test]
async fn client_registration_policies_are_checked() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let defaults = harness.get(&admin_path(CLIENT_REGISTRATION), &admin).await;
    assert_eq!(defaults.status, StatusCode::OK);
    assert_eq!(
        defaults.body["anonymous"][0],
        json!({"type": "trusted_hosts", "hosts": [], "checks": ["sender", "client_uris"]})
    );
    assert_eq!(
        defaults.body["authenticated"],
        json!([{"type": "allowed_scopes", "scopes": [], "realmDefaults": true}])
    );

    let broken = harness
        .put(
            &admin_path(CLIENT_REGISTRATION),
            &admin,
            json!({"anonymous": [
                {"type": "trusted_hosts", "hosts": [MALFORMED_HOST], "checks": ["sender"]},
                {"type": "max_clients", "limit": 0},
            ]}),
        )
        .await;
    assert_eq!(broken.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        broken.fields(),
        [
            format!("anonymous[0].hosts.{MALFORMED_HOST}"),
            "anonymous[1].limit".to_owned()
        ]
    );

    let unknown = harness
        .put(
            &admin_path(CLIENT_REGISTRATION),
            &admin,
            json!({"authenticated": [
                {"type": "allowed_scopes", "scopes": [UNKNOWN_SCOPE], "realmDefaults": false},
            ]}),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        unknown.fields(),
        [format!("authenticated[0].scopes.{UNKNOWN_SCOPE}")]
    );

    let set = harness
        .put(
            &admin_path(CLIENT_REGISTRATION),
            &admin,
            json!({"anonymous": [
                {"type": "trusted_hosts", "hosts": [SUBDOMAINS, TRUSTED_ADDRESS], "checks": ["client_uris"]},
                {"type": "client_disabled"},
            ]}),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    let policies = harness.realm(TENANT, REALM).await.client_registration;
    assert_eq!(
        policies.anonymous,
        [
            RegistrationPolicy::TrustedHosts(TrustedHosts {
                hosts: [SUBDOMAINS, TRUSTED_ADDRESS]
                    .into_iter()
                    .map(|host| TrustedHost::parse(host).unwrap())
                    .collect(),
                checks: [HostCheck::ClientUris].into(),
            }),
            RegistrationPolicy::ClientDisabled,
        ]
    );
    assert_eq!(
        policies.authenticated,
        RegistrationPolicies::default().authenticated
    );
}

const CLIENT_POLICIES: &str = "/settings/client-policies";
const STRICT: &str = "strict";
const MISSING: &str = "missing";
const PUBLIC_POLICY: &str = "public-clients";
const SPA: &str = "spa";
const REDIRECT: &str = "https://app.example/callback";
const PLAIN_REDIRECT: &str = "http://app.example/callback";

#[tokio::test]
async fn client_policies_set_up_and_refuse_clients() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let empty = harness.get(&admin_path(CLIENT_POLICIES), &admin).await;
    assert_eq!(empty.body, json!({"profiles": [], "policies": []}));

    let broken = harness
        .put(
            &admin_path(CLIENT_POLICIES),
            &admin,
            json!({
                "profiles": [{"name": STRICT}, {"name": STRICT}],
                "policies": [
                    {"name": PUBLIC_POLICY, "conditions": [], "profiles": [MISSING]},
                ],
            }),
        )
        .await;
    assert_eq!(broken.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        broken.fields(),
        [
            "profiles[1].name",
            "policies[0].profiles[0]",
            "policies[0].conditions"
        ]
    );

    let set = harness
        .put(
            &admin_path(CLIENT_POLICIES),
            &admin,
            json!({
                "profiles": [{"name": STRICT, "executors": [
                    {"type": "consent_required", "autoConfigure": true},
                    {"type": "secure_client_uris"},
                ]}],
                "policies": [{
                    "name": PUBLIC_POLICY,
                    "conditions": [{"type": "client_access_type", "types": ["public"]}],
                    "profiles": [STRICT],
                }],
            }),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);

    let created = harness
        .post(
            &admin_path("/clients"),
            &admin,
            json!({"clientId": SPA, "oidc": {"redirectUris": [REDIRECT]}}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["consentRequired"], true);

    let refused = harness
        .post(
            &admin_path("/clients"),
            &admin,
            json!({"clientId": MISSING, "oidc": {"redirectUris": [PLAIN_REDIRECT]}}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.fields(), ["oidc"]);

    let reserved = harness
        .put(
            &admin_path(CLIENT_POLICIES),
            &admin,
            json!({"profiles": [{"name": client_profile::OAUTH_2_1_PUBLIC}]}),
        )
        .await;
    assert_eq!(reserved.fields(), ["profiles[0].name"]);
    let built_in = harness
        .put(
            &admin_path(CLIENT_POLICIES),
            &admin,
            json!({"policies": [{
                "name": PUBLIC_POLICY,
                "conditions": [{"type": "any_client"}],
                "profiles": [client_profile::OAUTH_2_1_PUBLIC],
            }]}),
        )
        .await;
    assert_eq!(built_in.status, StatusCode::OK, "{}", built_in.body);
}

const ROTATION: &str = "rotation";
const BACKEND: &str = "backend";

#[tokio::test]
async fn secret_rotation_policies_expire_client_secrets() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let policies = |executor: Value| {
        json!({
            "profiles": [{"name": ROTATION, "executors": [executor]}],
            "policies": [{
                "name": ROTATION,
                "conditions": [{"type": "any_client"}],
                "profiles": [ROTATION],
            }],
        })
    };
    let broken = harness
        .put(
            &admin_path(CLIENT_POLICIES),
            &admin,
            policies(json!({
                "type": "secret_rotation",
                "lifespanSeconds": 0,
                "gracePeriodSeconds": 60,
            })),
        )
        .await;
    assert_eq!(
        broken.fields(),
        [
            "profiles[0].executors[0].lifespanSeconds",
            "profiles[0].executors[0].gracePeriodSeconds",
            "profiles[0].executors[0].renewalWindowSeconds"
        ]
    );

    let set = harness
        .put(
            &admin_path(CLIENT_POLICIES),
            &admin,
            policies(json!({"type": "secret_rotation"})),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    assert_eq!(
        set.body["profiles"][0]["executors"][0],
        json!({
            "type": "secret_rotation",
            "lifespanSeconds": 2_505_600,
            "gracePeriodSeconds": 172_800,
            "renewalWindowSeconds": 864_000,
        })
    );

    let created = harness
        .post(
            &admin_path("/clients"),
            &admin,
            json!({
                "clientId": BACKEND,
                "authentication": {"method": "client_secret"},
                "oidc": {"grantTypes": ["client_credentials"]},
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert!(created.body["secret"].is_string());
    assert!(created.body["authentication"]["secretExpiresAt"].is_string());

    let id = created.body["id"].as_str().unwrap();
    let rotated = harness
        .post(
            &admin_path(&format!("/clients/{id}/secret")),
            &admin,
            json!({}),
        )
        .await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    assert!(rotated.body["secretExpiresAt"].is_string());
}
