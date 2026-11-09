//! What lesser admins could take over accounts with: credentials of clients whose service
//! accounts outrank them, providers whose e-mails the realm trusts, that grant admin roles or
//! that answer from elsewhere, exported secrets and the built-in clients admins sign in with.

use crate::common::{Harness, admin_path, created_id};
use axum::http::StatusCode;
use kc_model::vocabulary::management::{self, role};
use serde_json::{Value, json};

use crate::common::{REALM, TENANT};

const SUPERIOR: &str = "error-superior";
const REALM_ADMIN_ONLY: &str = "error-realm-admin-only";

fn confidential_client(client_id: &str) -> Value {
    json!({
        "clientId": client_id,
        "authentication": {"method": "client_secret"},
        "oidc": {"grantTypes": ["client_credentials"]},
    })
}

async fn realm_admin_role(harness: &Harness, admin: &str) -> String {
    let clients = harness
        .get(
            &admin_path(&format!("/clients?clientId={}", management::CLIENT_ID)),
            admin,
        )
        .await;
    let management = clients.body["items"][0]["id"].as_str().unwrap().to_owned();
    let roles = harness
        .get(&admin_path(&format!("/clients/{management}/roles")), admin)
        .await;
    roles.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|found| found["name"] == role::REALM_ADMIN)
        .and_then(|found| found["id"].as_str())
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn admins_manage_no_clients_whose_service_accounts_outrank_them() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let robot = created_id(&harness, &admin, "/clients", confidential_client("robot")).await;
    let account = harness
        .get(
            &admin_path(&format!("/clients/{robot}/service-account-user")),
            &admin,
        )
        .await;
    let account = account.body["id"].as_str().unwrap().to_owned();
    let realm_admin = realm_admin_role(&harness, &admin).await;
    let granted = harness
        .put(
            &admin_path(&format!("/users/{account}/role-mappings/{realm_admin}")),
            &admin,
            json!({}),
        )
        .await;
    assert_eq!(granted.status, StatusCode::NO_CONTENT, "{}", granted.body);
    let worker = created_id(&harness, &admin, "/clients", confidential_client("worker")).await;
    let manager = harness.token(TENANT, REALM, &[role::MANAGE_CLIENTS]).await;

    let rotate = |client: &str| admin_path(&format!("/clients/{client}/secret"));
    let refused = harness.post(&rotate(&robot), &manager, Value::Null).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], SUPERIOR);
    let changed = harness
        .put(
            &admin_path(&format!("/clients/{robot}")),
            &manager,
            confidential_client("robot"),
        )
        .await;
    assert_eq!(changed.status, StatusCode::FORBIDDEN, "{}", changed.body);
    let rotated = harness.post(&rotate(&worker), &manager, Value::Null).await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    let by_realm_admin = harness.post(&rotate(&robot), &admin, Value::Null).await;
    assert_eq!(
        by_realm_admin.status,
        StatusCode::OK,
        "{}",
        by_realm_admin.body
    );
}

#[tokio::test]
async fn only_realm_admins_trust_providers_e_mails() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness
        .token(TENANT, REALM, &[role::MANAGE_IDENTITY_PROVIDERS])
        .await;
    let provider = |alias: &str, trusted: bool| {
        json!({
            "alias": alias,
            "trustEmail": trusted,
            "config": {"type": "oidc", "issuer": "https://idp.example.com", "clientId": "kikkuroku",
                       "clientAuthentication": {"method": "client_secret_post", "secret": "s3cret"}},
        })
    };
    let path = admin_path("/identity-providers");
    let trusted = harness.post(&path, &manager, provider("corp", true)).await;
    assert_eq!(trusted.status, StatusCode::FORBIDDEN, "{}", trusted.body);
    assert_eq!(trusted.body["code"], REALM_ADMIN_ONLY);
    let plain = harness.post(&path, &manager, provider("corp", false)).await;
    assert_eq!(plain.status, StatusCode::CREATED, "{}", plain.body);
    let id = plain.body["id"].as_str().unwrap();
    let path = admin_path(&format!("/identity-providers/{id}"));
    let turned = harness.put(&path, &manager, provider("corp", true)).await;
    assert_eq!(turned.status, StatusCode::FORBIDDEN, "{}", turned.body);
    let by_realm_admin = harness.put(&path, &admin, provider("corp", true)).await;
    assert_eq!(
        by_realm_admin.status,
        StatusCode::OK,
        "{}",
        by_realm_admin.body
    );
    let kept = harness.put(&path, &manager, provider("corp", true)).await;
    assert_eq!(
        kept.status,
        StatusCode::OK,
        "a trust realm admins gave stays: {}",
        kept.body
    );
}

fn corp_provider(issuer: &str, secret: &str) -> Value {
    json!({
        "alias": "corp",
        "config": {"type": "oidc", "issuer": issuer, "clientId": "kikkuroku",
                   "clientAuthentication": {"method": "client_secret_post", "secret": secret}},
    })
}

#[tokio::test]
async fn only_realm_admins_point_providers_elsewhere() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness
        .token(TENANT, REALM, &[role::MANAGE_IDENTITY_PROVIDERS])
        .await;
    let providers = admin_path("/identity-providers");
    let created = harness
        .post(
            &providers,
            &manager,
            corp_provider("https://idp.example.com", "s3cret"),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let path = admin_path(&format!(
        "/identity-providers/{}",
        created.body["id"].as_str().unwrap()
    ));
    let mut renamed = corp_provider("https://idp.example.com", "rotated");
    renamed["displayName"] = json!("Corporate sign-in");
    let changed = harness.put(&path, &manager, renamed).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let elsewhere = corp_provider("https://attacker.example", "theirs");
    let refused = harness.put(&path, &manager, elsewhere.clone()).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], REALM_ADMIN_ONLY);
    let by_realm_admin = harness.put(&path, &admin, elsewhere).await;
    assert_eq!(
        by_realm_admin.status,
        StatusCode::OK,
        "{}",
        by_realm_admin.body
    );
}

#[tokio::test]
async fn only_realm_admins_run_providers_that_grant_admin_roles() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness
        .token(TENANT, REALM, &[role::MANAGE_IDENTITY_PROVIDERS])
        .await;
    let providers = admin_path("/identity-providers");
    let mut granting = corp_provider("https://idp.example.com", "s3cret");
    granting["adminRoles"] = json!("allowed");
    let refused = harness.post(&providers, &manager, granting.clone()).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], REALM_ADMIN_ONLY);
    let created = harness.post(&providers, &admin, granting.clone()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let path = admin_path(&format!(
        "/identity-providers/{}",
        created.body["id"].as_str().unwrap()
    ));
    granting["displayName"] = json!("Corporate sign-in");
    let changed = harness.put(&path, &manager, granting).await;
    assert_eq!(changed.status, StatusCode::FORBIDDEN, "{}", changed.body);
    let deleted = harness.delete(&path, &manager).await;
    assert_eq!(deleted.status, StatusCode::FORBIDDEN, "{}", deleted.body);
    let by_realm_admin = harness.delete(&path, &admin).await;
    assert_eq!(by_realm_admin.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn only_realm_admins_export_secrets() {
    let harness = Harness::new().await;
    let transferring = harness
        .token(
            TENANT,
            REALM,
            &[role::MANAGE_REALM, role::MANAGE_CLIENTS, role::MANAGE_USERS],
        )
        .await;
    let admin = harness.admin().await;
    for exported in ["/document", "/document/users"] {
        let document = |query: &str| admin_path(&format!("{exported}{query}"));
        let plain = harness.get(&document(""), &transferring).await;
        assert_eq!(plain.status, StatusCode::OK, "{exported}: {}", plain.body);
        let secrets = harness.get(&document("?secrets=true"), &transferring).await;
        assert_eq!(secrets.status, StatusCode::FORBIDDEN, "{exported}");
        assert_eq!(secrets.body["code"], REALM_ADMIN_ONLY);
        let by_realm_admin = harness.get(&document("?secrets=true"), &admin).await;
        assert_eq!(by_realm_admin.status, StatusCode::OK, "{exported}");
    }
}

#[tokio::test]
async fn only_realm_admins_change_the_built_in_clients() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness.token(TENANT, REALM, &[role::MANAGE_CLIENTS]).await;
    let found = harness
        .get(&admin_path("/clients?clientId=admin-cli"), &admin)
        .await;
    let admin_cli = found.body["items"][0].clone();
    let path = admin_path(&format!("/clients/{}", admin_cli["id"].as_str().unwrap()));
    let redirected = json!({
        "clientId": "admin-cli",
        "oidc": {"redirectUris": ["https://attacker.example/callback"]},
    });
    let refused = harness.put(&path, &manager, redirected).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], REALM_ADMIN_ONLY);
}
