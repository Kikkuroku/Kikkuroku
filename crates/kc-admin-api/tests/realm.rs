mod common;

use axum::http::StatusCode;
use common::{Harness, REALM, TENANT, admin_path};
use kc_model::{AdminOperation, AdminResource};
use kc_storage::AdminEventQuery;
use serde_json::json;

#[tokio::test]
async fn the_realm_can_be_read_and_updated() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let realm = harness.get(&admin_path(""), &admin).await;
    assert_eq!(realm.status, StatusCode::OK);
    assert_eq!(realm.body["name"], REALM);
    assert_eq!(realm.body["tls_required"], "external");

    let sent = json!({
        "id": realm.body["id"],
        "name": REALM,
        "display_name": "Main realm",
        "tls_required": "all",
    });
    let updated = harness.put(&admin_path(""), &admin, sent).await;
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.body["display_name"], "Main realm");
    assert_eq!(updated.body["tls_required"], "all");
    assert_eq!(
        harness.get(&admin_path(""), &admin).await.body,
        updated.body
    );

    let renamed = harness
        .put(&admin_path(""), &admin, json!({"name": "other"}))
        .await;
    assert_eq!(renamed.status, StatusCode::BAD_REQUEST);
    assert_eq!(renamed.fields(), ["name"]);
}

#[tokio::test]
async fn bodies_are_checked_strictly() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let unknown = harness
        .put(&admin_path(""), &admin, json!({"displayName": "x"}))
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.kind(), "invalid_request");
    assert_eq!(unknown.fields(), ["displayName"]);

    let wrong_type = harness
        .put(&admin_path(""), &admin, json!({"enabled": "yes"}))
        .await;
    assert_eq!(wrong_type.fields(), ["enabled"]);

    let not_json = harness
        .send(axum::http::Method::PUT, &admin_path(""), Some(&admin), None)
        .await;
    assert_eq!(not_json.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn setting_groups_are_replaced_as_a_whole() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let path = admin_path("/settings/sessions");
    let sessions = harness.get(&path, &admin).await;
    assert_eq!(sessions.status, StatusCode::OK);
    assert_eq!(sessions.body["sso"]["idle_seconds"], 1800);
    assert_eq!(sessions.body["remember_me"], json!(null));

    let updated = harness
        .put(
            &path,
            &admin,
            json!({"remember_me": {"idle_seconds": 3600, "max_lifespan_seconds": 86400}}),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.body["remember_me"]["idle_seconds"], 3600);
    assert_eq!(updated.body["sso"]["idle_seconds"], 1800);

    let invalid = harness
        .put(
            &path,
            &admin,
            json!({"sso": {"idle_seconds": 0, "max_lifespan_seconds": 0}}),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        invalid.fields(),
        ["sso.idle_seconds", "sso.max_lifespan_seconds"]
    );

    let policy = harness
        .put(
            &admin_path("/settings/password-policy"),
            &admin,
            json!({"min_length": 12, "max_length": 8, "pattern": "("}),
        )
        .await;
    assert_eq!(policy.fields(), ["max_length", "pattern"]);

    let brute_force = harness
        .put(
            &admin_path("/settings/brute-force"),
            &admin,
            json!({"protection": "enabled", "lockout": {"mode": "permanent"}}),
        )
        .await;
    assert_eq!(brute_force.status, StatusCode::OK);
    assert_eq!(brute_force.body["lockout"]["mode"], "permanent");
    assert_eq!(brute_force.body["failure_factor"], 30);

    let acr_path = admin_path("/settings/acr-levels");
    let acr = harness
        .put(
            &acr_path,
            &admin,
            json!({"acr_levels": {"silver": 1, "gold": 2}}),
        )
        .await;
    assert_eq!(acr.status, StatusCode::OK);
    assert_eq!(
        harness.get(&acr_path, &admin).await.body["acr_levels"],
        json!({"gold": 2, "silver": 1})
    );
    let spaced = harness
        .put(&acr_path, &admin, json!({"acr_levels": {"not valid": 1}}))
        .await;
    assert!(spaced.status.is_client_error());
}

#[tokio::test]
async fn changes_are_recorded_as_admin_events_when_the_realm_stores_them() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let events = harness
        .put(
            &admin_path("/settings/events"),
            &admin,
            json!({"admin_events": {"include_representation": true}}),
        )
        .await;
    assert_eq!(events.status, StatusCode::OK);
    harness
        .put(&admin_path(""), &admin, json!({"display_name": "Main"}))
        .await;

    let realm = harness.realm(TENANT, REALM).await;
    let tenant = harness.find_tenant(TENANT).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let stored = tx
        .events()
        .admin_events(
            realm.context(),
            &AdminEventQuery::default(),
            kc_storage::Page::ALL,
        )
        .await
        .unwrap();
    let paths: Vec<&str> = stored.iter().map(|e| e.resource_path.as_str()).collect();
    assert_eq!(paths, ["", "settings/events"]);
    let newest = &stored[0];
    assert_eq!(newest.operation, AdminOperation::Update);
    assert_eq!(newest.resource, AdminResource::Realm);
    assert!(
        newest
            .representation
            .as_deref()
            .is_some_and(|r| r.contains("\"display_name\":\"Main\""))
    );
    assert!(newest.actor.client_id.is_some());
}
