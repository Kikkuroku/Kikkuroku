mod common;

use axum::http::StatusCode;
use chrono::{TimeDelta, Utc};
use common::{Harness, REALM, TENANT, admin_path};
use kc_model::vocabulary::management;
use kc_model::{AdminOperation, AdminResource, EventId, EventKind, LoginEvent};
use kc_storage::AdminEventQuery;
use serde_json::json;

#[tokio::test]
async fn the_realm_can_be_read_and_updated() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let realm = harness.get(&admin_path(""), &admin).await;
    assert_eq!(realm.status, StatusCode::OK);
    assert_eq!(realm.body["name"], REALM);
    assert_eq!(realm.body["tlsRequired"], "external");

    let sent = json!({
        "id": realm.body["id"],
        "name": REALM,
        "displayName": "Main realm",
        "tlsRequired": "all",
    });
    let updated = harness.put(&admin_path(""), &admin, sent).await;
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.body["displayName"], "Main realm");
    assert_eq!(updated.body["tlsRequired"], "all");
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
        .put(&admin_path(""), &admin, json!({"display_name": "x"}))
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.kind(), "invalid_request");
    assert_eq!(unknown.fields(), ["display_name"]);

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
    assert_eq!(sessions.body["sso"]["idleSeconds"], 1800);
    assert_eq!(sessions.body["rememberMe"], json!(null));

    let updated = harness
        .put(
            &path,
            &admin,
            json!({"rememberMe": {"idleSeconds": 3600, "maxLifespanSeconds": 86400}}),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.body["rememberMe"]["idleSeconds"], 3600);
    assert_eq!(updated.body["sso"]["idleSeconds"], 1800);

    let invalid = harness
        .put(
            &path,
            &admin,
            json!({"sso": {"idleSeconds": 0, "maxLifespanSeconds": 0}}),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        invalid.fields(),
        ["sso.idleSeconds", "sso.maxLifespanSeconds"]
    );

    let policy = harness
        .put(
            &admin_path("/settings/password-policy"),
            &admin,
            json!({"minLength": 12, "maxLength": 8, "pattern": "("}),
        )
        .await;
    assert_eq!(policy.fields(), ["maxLength", "pattern"]);

    let brute_force = harness
        .put(
            &admin_path("/settings/brute-force"),
            &admin,
            json!({"protection": "enabled", "lockout": {"mode": "permanent"}}),
        )
        .await;
    assert_eq!(brute_force.status, StatusCode::OK);
    assert_eq!(brute_force.body["lockout"]["mode"], "permanent");
    assert_eq!(brute_force.body["failureFactor"], 30);

    let acr_path = admin_path("/settings/acr-levels");
    let acr = harness
        .put(
            &acr_path,
            &admin,
            json!({"acrLevels": {"silver": 1, "gold": 2}}),
        )
        .await;
    assert_eq!(acr.status, StatusCode::OK);
    assert_eq!(
        harness.get(&acr_path, &admin).await.body["acrLevels"],
        json!({"gold": 2, "silver": 1})
    );
    let spaced = harness
        .put(&acr_path, &admin, json!({"acrLevels": {"not valid": 1}}))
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
            json!({"adminEvents": {"includeRepresentation": true}}),
        )
        .await;
    assert_eq!(events.status, StatusCode::OK);
    harness
        .put(&admin_path(""), &admin, json!({"displayName": "Main"}))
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
            .is_some_and(|r| r.contains("\"displayName\":\"Main\""))
    );
    assert!(newest.actor.client_id.is_some());

    let listed = harness
        .get(&admin_path("/admin-events?resource=realm&max=1"), &admin)
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["items"][0]["resourcePath"], "");
    assert_eq!(listed.body["items"][0]["operation"], "update");
    let cursor = listed.body["cursor"].as_str().unwrap();
    let older = admin_path(&format!(
        "/admin-events?resource=realm&max=1&cursor={cursor}"
    ));
    let older = harness.get(&older, &admin).await.body;
    assert_ne!(older["items"][0]["id"], listed.body["items"][0]["id"]);
    let deletions = harness
        .get(&admin_path("/admin-events?operation=delete"), &admin)
        .await;
    assert_eq!(deletions.body["items"], json!([]));

    let viewer = harness
        .token(TENANT, REALM, &[management::role::VIEW_EVENTS])
        .await;
    let allowed = harness.get(&admin_path("/admin-events"), &viewer).await;
    assert_eq!(allowed.status, StatusCode::OK);
    let user_admin = harness
        .token(TENANT, REALM, &[management::role::MANAGE_USERS])
        .await;
    let refused = harness.get(&admin_path("/admin-events"), &user_admin).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let future = harness
        .get(
            &admin_path("/admin-events?from=2999-01-01T00:00:00Z"),
            &admin,
        )
        .await;
    assert_eq!(future.body["items"], json!([]));
    let stranger = harness
        .get(
            &admin_path(&format!(
                "/admin-events?actor={}",
                kc_model::UserId::generate()
            )),
            &admin,
        )
        .await;
    assert_eq!(stranger.body["items"], json!([]));

    let realm_manager = harness
        .token(TENANT, REALM, &[management::role::MANAGE_REALM])
        .await;
    let disabled = json!({"adminEvents": {"includeRepresentation": false}});
    let tampering = harness
        .put(
            &admin_path("/settings/events"),
            &realm_manager,
            disabled.clone(),
        )
        .await;
    assert_eq!(tampering.status, StatusCode::FORBIDDEN);
    let events_manager = harness
        .token(TENANT, REALM, &[management::role::MANAGE_EVENTS])
        .await;
    let changed = harness
        .put(&admin_path("/settings/events"), &events_manager, disabled)
        .await;
    assert_eq!(changed.status, StatusCode::OK);
}

#[tokio::test]
async fn login_events_are_listed_newest_first_and_filtered() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let realm = harness.realm(TENANT, REALM).await;
    let tenant = harness.find_tenant(TENANT).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let now = Utc::now();
    for (minutes, kind) in [
        (3, EventKind::Login),
        (2, EventKind::Logout),
        (1, EventKind::Login),
    ] {
        tx.events()
            .store_login(LoginEvent::new(
                EventId::generate(),
                realm.context(),
                kind,
                now - TimeDelta::minutes(minutes),
            ))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    let logins = harness.get(&admin_path("/events?kind=login"), &admin).await;
    assert_eq!(logins.status, StatusCode::OK);
    let items = logins.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items[0]["time"].as_str() > items[1]["time"].as_str());
    let user_admin = harness
        .token(TENANT, REALM, &[management::role::MANAGE_USERS])
        .await;
    let refused = harness.get(&admin_path("/events"), &user_admin).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let logouts = harness
        .get(&admin_path("/events?kind=logout"), &admin)
        .await;
    assert_eq!(logouts.body["items"].as_array().unwrap().len(), 1);
}

async fn created_id(harness: &Harness, admin: &str, path: &str, body: serde_json::Value) -> String {
    let created = harness.post(&admin_path(path), admin, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn new_clients_get_the_realm_default_client_scopes() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let path = admin_path("/settings/default-client-scopes");
    let defaults = harness.get(&path, &admin).await;
    assert_eq!(defaults.status, StatusCode::OK, "{}", defaults.body);
    assert_eq!(defaults.body["clientScopes"].as_object().unwrap().len(), 10);

    let billing = created_id(
        &harness,
        &admin,
        "/client-scopes",
        json!({"name": "billing"}),
    )
    .await;
    let replaced = harness
        .put(
            &path,
            &admin,
            json!({"clientScopes": {billing.clone(): "optional"}}),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    let client = harness
        .post(
            &admin_path("/clients"),
            &admin,
            json!({"clientId": "web", "oidc": {"redirectUris": ["https://web.example.com/cb"]}}),
        )
        .await;
    assert_eq!(client.status, StatusCode::CREATED, "{}", client.body);
    assert_eq!(client.body["clientScopes"], json!({billing: "optional"}));

    let ghost = kc_model::ClientScopeId::generate().to_string();
    let unknown = harness
        .put(
            &path,
            &admin,
            json!({"clientScopes": {ghost.clone(): "default"}}),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.fields(), [format!("clientScopes.{ghost}")]);
    assert_eq!(unknown.body["errors"][0]["code"], "error-unknown");
}

#[tokio::test]
async fn only_realm_groups_are_default_groups() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let path = admin_path("/settings/default-groups");
    assert_eq!(harness.get(&path, &admin).await.body, json!({"groups": []}));
    let staff = created_id(&harness, &admin, "/groups", json!({"name": "staff"})).await;
    let replaced = harness
        .put(&path, &admin, json!({"groups": [staff.clone()]}))
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(replaced.body, json!({"groups": [staff]}));

    harness
        .put(
            &admin_path(""),
            &admin,
            json!({"name": REALM, "organizationsEnabled": true}),
        )
        .await;
    let acme = created_id(
        &harness,
        &admin,
        "/organizations",
        json!({"name": "Acme", "alias": "acme"}),
    )
    .await;
    let devs = created_id(
        &harness,
        &admin,
        &format!("/organizations/{acme}/groups"),
        json!({"name": "devs"}),
    )
    .await;
    let refused = harness
        .put(&path, &admin, json!({"groups": [devs.clone()]}))
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.body["errors"][0]["parameters"], json!([devs]));
}
