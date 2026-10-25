mod common;

use axum::http::StatusCode;
use common::{Harness, REALM, TENANT, admin_path};
use kc_model::realm::{SmtpAuth, SmtpSettings};
use kc_storage::AdminEventQuery;
use serde_json::{Value, json};

const EMAIL: &str = "/settings/email";
const PASSWORD: &str = "smtp-password";
const CLIENT_SECRET: &str = "oauth-client-secret";

fn password_settings(host: &str, password: Option<&str>) -> Value {
    json!({"smtp": {
        "host": host,
        "port": 587,
        "encryption": "start_tls",
        "auth": {"mechanism": "password", "username": "mailer", "password": password},
        "from": "noreply@example.com",
        "fromDisplayName": "ACME",
    }})
}

fn oauth2_settings(client_id: &str, client_secret: Option<&str>) -> Value {
    json!({"smtp": {
        "host": "smtp.office365.com",
        "port": 587,
        "encryption": "start_tls",
        "auth": {
            "mechanism": "oauth2",
            "username": "mailer@example.com",
            "tokenUrl": "https://login.example.com/token",
            "clientId": client_id,
            "clientSecret": client_secret,
            "scope": "https://outlook.office365.com/.default",
        },
        "from": "mailer@example.com",
    }})
}

async fn stored(harness: &Harness) -> Option<SmtpSettings> {
    harness.realm(TENANT, REALM).await.email
}

#[tokio::test]
async fn mail_settings_are_stored_without_answering_secrets() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let empty = harness.get(&admin_path(EMAIL), &admin).await;
    assert_eq!(empty.status, StatusCode::OK);
    assert_eq!(empty.body, json!({}));

    let written = harness
        .put(
            &admin_path(EMAIL),
            &admin,
            password_settings("smtp.example.com", Some(PASSWORD)),
        )
        .await;

    assert_eq!(written.status, StatusCode::OK, "{}", written.body);
    assert_eq!(
        written.body["smtp"]["auth"],
        json!({"mechanism": "password", "username": "mailer"})
    );
    assert_eq!(
        harness.get(&admin_path(EMAIL), &admin).await.body,
        written.body
    );
    let settings = stored(&harness).await.unwrap();
    assert_eq!(settings.host, "smtp.example.com");
    assert!(matches!(
        settings.auth,
        Some(SmtpAuth::Password { password, .. }) if password.expose() == PASSWORD
    ));

    let removed = harness.put(&admin_path(EMAIL), &admin, json!({})).await;
    assert_eq!(removed.status, StatusCode::OK);
    assert_eq!(stored(&harness).await, None);
}

#[tokio::test]
async fn secrets_are_kept_only_for_the_same_destination() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let put = |body: Value| {
        let harness = &harness;
        let admin = &admin;
        async move { harness.put(&admin_path(EMAIL), admin, body).await }
    };
    put(password_settings("smtp.example.com", Some(PASSWORD))).await;

    let same = put(password_settings("smtp.example.com", None)).await;
    assert_eq!(same.status, StatusCode::OK);
    assert!(matches!(
        stored(&harness).await.unwrap().auth,
        Some(SmtpAuth::Password { password, .. }) if password.expose() == PASSWORD
    ));
    let elsewhere = put(password_settings("smtp.attacker.example", None)).await;
    assert_eq!(elsewhere.status, StatusCode::BAD_REQUEST);
    assert_eq!(elsewhere.fields(), ["smtp.auth.password"]);

    put(oauth2_settings("mailer", Some(CLIENT_SECRET))).await;
    let same_client = put(oauth2_settings("mailer", None)).await;
    assert_eq!(same_client.status, StatusCode::OK);
    assert!(matches!(
        stored(&harness).await.unwrap().auth,
        Some(SmtpAuth::OAuth2 { grant, .. }) if grant.client_secret.expose() == CLIENT_SECRET
    ));
    let other_client = put(oauth2_settings("other", None)).await;
    assert_eq!(other_client.status, StatusCode::BAD_REQUEST);
    assert_eq!(other_client.fields(), ["smtp.auth.clientSecret"]);
}

#[tokio::test]
async fn credentials_need_encryption_and_a_server() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let mut plaintext = password_settings(" ", Some(PASSWORD));
    plaintext["smtp"]["encryption"] = json!("none");
    plaintext["smtp"]["port"] = json!(0);

    let refused = harness.put(&admin_path(EMAIL), &admin, plaintext).await;

    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.fields(), ["smtp.host", "smtp.port", "smtp.auth"]);
    assert_eq!(
        refused.body["errors"][2]["code"],
        "error-plaintext-credentials"
    );
    assert_eq!(stored(&harness).await, None);
}

#[tokio::test]
async fn admin_events_never_carry_secrets() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    harness
        .put(
            &admin_path("/settings/events"),
            &admin,
            json!({"adminEvents": {"includeRepresentation": true}}),
        )
        .await;

    harness
        .put(
            &admin_path(EMAIL),
            &admin,
            oauth2_settings("mailer", Some(CLIENT_SECRET)),
        )
        .await;

    let realm = harness.realm(TENANT, REALM).await;
    let tenant = harness.find_tenant(TENANT).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let events = tx
        .events()
        .admin_events(
            realm.context(),
            &AdminEventQuery::default(),
            kc_storage::Page::ALL,
        )
        .await
        .unwrap();
    let change = events
        .iter()
        .find(|event| event.resource_path == "settings/email")
        .unwrap();
    let representation = change.representation.as_deref().unwrap();
    assert!(representation.contains("login.example.com"));
    assert!(!representation.contains(CLIENT_SECRET));
}
