mod common;

use axum::http::StatusCode;
use common::{Harness, REALM, TENANT, admin_path};
use kc_model::vocabulary::management::role;
use kc_model::{IdentityProviderId, ProviderClientAuthentication};
use serde_json::{Value, json};

const CORP: &str = "corp";
const ISSUER: &str = "https://idp.example.com";
const NOT_A_URL: &str = "idp.example.com";
const CLIENT_ID: &str = "keycloak-rs";
const SECRET: &str = "the-secret-the-provider-issued";
const OTHER_SECRET: &str = "a-rotated-secret";
const CLIENT_SECRET_BASIC: &str = "client_secret_basic";
const CLIENT_SECRET_POST: &str = "client_secret_post";
const PRIVATE_KEY_JWT: &str = "private_key_jwt";
const RS256: &str = "RS256";
const TOO_MUCH_SKEW: u64 = 3_600;

fn providers(suffix: &str) -> String {
    admin_path(&format!("/identity-providers{suffix}"))
}

fn oidc(authentication: Value) -> Value {
    let mut provider = json!({
        "alias": CORP,
        "config": {"type": "oidc", "issuer": ISSUER, "clientId": CLIENT_ID},
    });
    provider["config"]["clientAuthentication"] = authentication;
    provider
}

/// The secret the stored provider `id` authenticates with, if any.
async fn stored_secret(harness: &Harness, id: &str) -> Option<String> {
    let realm = harness.realm(TENANT, REALM).await.context();
    let tenant = harness.find_tenant(TENANT).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let provider = tx
        .identity_providers()
        .get(realm, id.parse::<IdentityProviderId>().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();
    match provider.config.oidc()?.client_authentication.clone() {
        ProviderClientAuthentication::ClientSecretBasic { secret }
        | ProviderClientAuthentication::ClientSecretPost { secret } => {
            Some(secret.expose().to_owned())
        }
        ProviderClientAuthentication::PrivateKeyJwt { .. } => None,
    }
}

#[tokio::test]
async fn providers_keep_their_secret_unless_given_another() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness
        .post(
            &providers(""),
            &admin,
            oidc(json!({"method": CLIENT_SECRET_BASIC, "secret": SECRET})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = created.body["id"].as_str().unwrap().to_owned();
    assert_eq!(
        created.body["config"]["clientAuthentication"],
        json!({"method": CLIENT_SECRET_BASIC}),
        "secrets are write-only"
    );
    let listed = harness.get(&providers(""), &admin).await;
    assert_eq!(listed.body["items"][0]["alias"], json!(CORP));

    let one = providers(&format!("/{id}"));
    let renamed = harness
        .put(
            &one,
            &admin,
            json!({"alias": CORP, "displayName": CORP,
                   "config": {"type": "oidc", "issuer": ISSUER, "clientId": CLIENT_ID,
                              "clientAuthentication": {"method": CLIENT_SECRET_POST}}}),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(stored_secret(&harness, &id).await.as_deref(), Some(SECRET));
    let rotated = harness
        .put(
            &one,
            &admin,
            oidc(json!({"method": CLIENT_SECRET_POST, "secret": OTHER_SECRET})),
        )
        .await;
    assert_eq!(rotated.status, StatusCode::OK);
    assert_eq!(
        stored_secret(&harness, &id).await.as_deref(),
        Some(OTHER_SECRET)
    );

    let keyed = harness
        .put(
            &one,
            &admin,
            oidc(json!({"method": PRIVATE_KEY_JWT, "algorithm": RS256})),
        )
        .await;
    assert_eq!(keyed.status, StatusCode::OK);
    let without = harness
        .put(&one, &admin, oidc(json!({"method": CLIENT_SECRET_BASIC})))
        .await;
    assert_eq!(without.status, StatusCode::BAD_REQUEST);
    assert_eq!(without.fields(), ["config.clientAuthentication.secret"]);

    assert_eq!(
        harness.delete(&one, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.get(&one, &admin).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn invalid_providers_are_field_errors_and_aliases_are_unique() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let invalid = harness
        .post(
            &providers(""),
            &admin,
            json!({
                "alias": CORP,
                "firstBrokerLoginFlow": IdentityProviderId::generate(),
                "config": {"type": "oidc", "issuer": NOT_A_URL, "clientId": CLIENT_ID,
                           "clockSkewSeconds": TOO_MUCH_SKEW,
                           "clientAuthentication": {"method": CLIENT_SECRET_BASIC}},
            }),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    let mut fields = invalid.fields();
    fields.sort();
    assert_eq!(
        fields,
        [
            "config.clientAuthentication.secret",
            "config.clockSkewSeconds",
            "config.issuer",
        ]
    );
    let unknown_flow = harness
        .post(
            &providers(""),
            &admin,
            json!({
                "alias": CORP,
                "firstBrokerLoginFlow": IdentityProviderId::generate(),
                "config": {"type": "oidc", "issuer": ISSUER, "clientId": CLIENT_ID,
                           "clientAuthentication": {"method": PRIVATE_KEY_JWT, "algorithm": RS256}},
            }),
        )
        .await;
    assert_eq!(unknown_flow.fields(), ["firstBrokerLoginFlow"]);

    let provider = oidc(json!({"method": PRIVATE_KEY_JWT, "algorithm": RS256}));
    assert_eq!(
        harness
            .post(&providers(""), &admin, provider.clone())
            .await
            .status,
        StatusCode::CREATED
    );
    assert_eq!(
        harness.post(&providers(""), &admin, provider).await.status,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn identity_provider_roles_guard_the_providers() {
    let harness = Harness::new().await;
    let viewer = harness
        .token(TENANT, REALM, &[role::VIEW_IDENTITY_PROVIDERS])
        .await;
    let user_manager = harness.token(TENANT, REALM, &[role::MANAGE_USERS]).await;
    assert_eq!(
        harness.get(&providers(""), &viewer).await.status,
        StatusCode::OK
    );
    assert_eq!(
        harness.get(&providers(""), &user_manager).await.status,
        StatusCode::FORBIDDEN
    );
    let provider = oidc(json!({"method": PRIVATE_KEY_JWT, "algorithm": RS256}));
    assert_eq!(
        harness.post(&providers(""), &viewer, provider).await.status,
        StatusCode::FORBIDDEN
    );
}
