mod common;

use axum::http::StatusCode;
use chrono::Utc;
use common::{Harness, REALM, TENANT, admin_path};
use kc_core::redeem;
use kc_model::InitialAccessToken;
use kc_model::vocabulary::management::role;
use serde_json::json;

#[tokio::test]
async fn initial_access_tokens_are_shown_once_and_redeemable() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let path = admin_path("/client-initial-access");

    let created = harness
        .post(&path, &admin, json!({"count": 2, "expiresInSeconds": 3600}))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["remaining"], 2);
    assert!(created.body["expiresAt"].is_string());
    let token = InitialAccessToken::parse(created.body["token"].as_str().unwrap()).unwrap();
    assert_eq!(created.body["id"], token.id.to_string());

    let listed = harness.get(&path, &admin).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body[0]["id"], created.body["id"]);
    assert_eq!(listed.body[0].get("token"), None);

    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let redeemed = redeem(tx.as_ref(), realm.context(), &token, Utc::now())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(redeemed.map(|access| access.remaining), Some(1));
    assert_eq!(harness.get(&path, &admin).await.body[0]["remaining"], 1);

    let revoked = harness
        .delete(&format!("{path}/{}", token.id), &admin)
        .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert_eq!(harness.get(&path, &admin).await.body, json!([]));
    assert_eq!(
        harness
            .delete(&format!("{path}/{}", token.id), &admin)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn viewers_list_but_only_client_managers_create() {
    let harness = Harness::new().await;
    let viewer = harness.token(TENANT, REALM, &[role::VIEW_CLIENTS]).await;
    let path = admin_path("/client-initial-access");
    assert_eq!(harness.get(&path, &viewer).await.status, StatusCode::OK);
    assert_eq!(
        harness.post(&path, &viewer, json!({})).await.status,
        StatusCode::FORBIDDEN
    );
    let admin = harness.admin().await;
    let refused = harness.post(&path, &admin, json!({"count": 0})).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let single = harness.post(&path, &admin, json!({})).await;
    assert_eq!(single.body["count"], 1);
    assert_eq!(single.body["expiresAt"], json!(null));
}
