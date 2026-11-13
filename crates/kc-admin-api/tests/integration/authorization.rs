use std::collections::BTreeSet;

use crate::common::{ADMIN_REALM, Harness, REALM, SYSTEM, TENANT, admin_path};
use axum::http::header::WWW_AUTHENTICATE;
use axum::http::{Method, StatusCode};
use kc_media::MediaType;
use kc_model::vocabulary::management::role;
use kc_oidc::AccessToken;
use serde_json::json;

/// An audience other than the admin API's.
const ACCOUNT: &str = "account";
/// How long ago an expired token expired.
const EXPIRED_FOR: i64 = 3_600;
const JWS_SEPARATOR: char = '.';

#[tokio::test]
async fn requests_without_a_valid_token_are_unauthenticated() {
    let harness = Harness::new().await;
    let missing = harness.send(Method::GET, &admin_path(""), None, None).await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    assert_eq!(missing.kind(), "unauthenticated");
    assert_eq!(missing.headers[WWW_AUTHENTICATE], "Bearer");
    assert_eq!(
        missing.headers["content-type"],
        MediaType::ProblemJson.as_str()
    );

    let garbage = harness.get(&admin_path(""), "not-a-jwt").await;
    assert_eq!(garbage.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        garbage.headers[WWW_AUTHENTICATE],
        r#"Bearer error="invalid_token""#
    );
}

#[tokio::test]
async fn expired_misdirected_or_tampered_tokens_are_unauthenticated() {
    let harness = Harness::new().await;
    let admin = [role::REALM_ADMIN];
    let expired = harness
        .shaped_token(TENANT, REALM, &admin, |claims| AccessToken {
            exp: claims.iat - EXPIRED_FOR,
            ..claims
        })
        .await;
    let misdirected = harness
        .shaped_token(TENANT, REALM, &admin, |claims| AccessToken {
            aud: BTreeSet::from([ACCOUNT.to_owned()]),
            ..claims
        })
        .await;
    let valid = harness.token(TENANT, REALM, &admin).await;
    let (signed, _) = valid.rsplit_once(JWS_SEPARATOR).unwrap();
    let (_, other_signature) = misdirected.rsplit_once(JWS_SEPARATOR).unwrap();
    let tampered = format!("{signed}{JWS_SEPARATOR}{other_signature}");

    assert_eq!(
        harness.get(&admin_path(""), &valid).await.status,
        StatusCode::OK
    );
    for (token, why) in [
        (expired, "expired"),
        (misdirected, "for another audience"),
        (tampered, "with another token's signature"),
    ] {
        let refused = harness.get(&admin_path(""), &token).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{why}");
        assert_eq!(
            refused.headers[WWW_AUTHENTICATE], r#"Bearer error="invalid_token""#,
            "{why}"
        );
    }
}

/// The ids of the realm's clients.
async fn client_ids(harness: &Harness, admin: &str) -> BTreeSet<String> {
    harness.get(&admin_path("/clients"), admin).await.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|client| client["id"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test]
async fn tokens_reach_the_admin_api_only_while_their_client_has_its_scope() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let before = client_ids(&harness, &admin).await;
    let robot = harness.token(TENANT, REALM, &[role::VIEW_REALM]).await;
    let after = client_ids(&harness, &admin).await;
    let client = after.difference(&before).next().unwrap();
    assert_eq!(
        harness.get(&admin_path(""), &robot).await.status,
        StatusCode::OK
    );

    let path = admin_path(&format!("/clients/{client}"));
    let mut unbound = harness.get(&path, &admin).await.body;
    unbound["clientScopes"] = json!({});
    let updated = harness.put(&path, &admin, unbound).await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    let refused = harness.get(&admin_path(""), &robot).await;
    assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "the audience alone does not reach the admin API"
    );
}

#[tokio::test]
async fn unknown_tenants_and_realms_are_not_revealed_to_unauthenticated_callers() {
    let harness = Harness::new().await;
    for path in [
        "/t/nobody/admin/v1/realms/main",
        "/t/acme/admin/v1/realms/nothing",
    ] {
        let response = harness.send(Method::GET, path, None, None).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{path}");
    }
}

#[tokio::test]
async fn tokens_of_other_realms_are_rejected() {
    let harness = Harness::new().await;
    harness.add_realm(TENANT, "other").await;
    let other = harness.token(TENANT, "other", &[role::REALM_ADMIN]).await;
    let response = harness.get(&admin_path(""), &other).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);

    harness.tenant("globex", "main").await;
    let foreign = harness.token("globex", "main", &[role::REALM_ADMIN]).await;
    let response = harness.get(&admin_path(""), &foreign).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn roles_decide_what_a_caller_may_do() {
    let harness = Harness::new().await;
    let none = harness.token(TENANT, REALM, &[]).await;
    assert_eq!(
        harness.get(&admin_path(""), &none).await.status,
        StatusCode::FORBIDDEN
    );

    let viewer = harness.token(TENANT, REALM, &[role::VIEW_REALM]).await;
    assert_eq!(
        harness.get(&admin_path(""), &viewer).await.status,
        StatusCode::OK
    );
    let denied = harness
        .put(&admin_path(""), &viewer, json!({"displayName": "Main"}))
        .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(denied.kind(), "forbidden");

    let user_manager = harness.token(TENANT, REALM, &[role::MANAGE_USERS]).await;
    assert_eq!(
        harness.get(&admin_path(""), &user_manager).await.status,
        StatusCode::FORBIDDEN
    );

    let manager = harness.token(TENANT, REALM, &[role::MANAGE_REALM]).await;
    let updated = harness
        .put(&admin_path(""), &manager, json!({"displayName": "Main"}))
        .await;
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.body["displayName"], "Main");
}

#[tokio::test]
async fn the_tenant_admin_realm_administers_every_realm_of_its_tenant() {
    let harness = Harness::new().await;
    harness.add_realm(TENANT, ADMIN_REALM).await;
    let tenant_admin = harness
        .token(TENANT, ADMIN_REALM, &[role::REALM_ADMIN])
        .await;
    assert_eq!(
        harness.get(&admin_path(""), &tenant_admin).await.status,
        StatusCode::OK
    );
    let missing = harness
        .get("/t/acme/admin/v1/realms/nothing", &tenant_admin)
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    harness.tenant("globex", "main").await;
    let foreign = harness
        .get("/t/globex/admin/v1/realms/main", &tenant_admin)
        .await;
    assert_eq!(foreign.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn operators_of_the_system_tenant_administer_every_tenant() {
    let harness = Harness::new().await;
    let operator = harness
        .token(SYSTEM, ADMIN_REALM, &[role::VIEW_REALM])
        .await;
    let response = harness.get(&admin_path(""), &operator).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body["name"], REALM);
    let missing = harness
        .get("/t/nobody/admin/v1/realms/main", &operator)
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn disabled_clients_lose_access() {
    let harness = Harness::new().await;
    let token = harness.admin().await;
    let realm = harness.realm(TENANT, REALM).await;
    let tenant = harness.find_tenant(TENANT).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let clients = tx
        .clients()
        .search(
            realm.context(),
            &kc_storage::ClientQuery::default(),
            kc_storage::Page::ALL,
        )
        .await
        .unwrap();
    for client in clients
        .into_iter()
        .filter(|c| c.client_id.as_str().starts_with("admin-"))
    {
        tx.clients()
            .update(kc_model::Client {
                enabled: false,
                ..client
            })
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    assert_eq!(
        harness.get(&admin_path(""), &token).await.status,
        StatusCode::UNAUTHORIZED
    );
}
