mod common;

use axum::http::StatusCode;
use common::{Harness, REALM, TENANT};
use kc_model::vocabulary::management;
use serde_json::{Value, json};

const MASTER: &str = "master";

fn realms(suffix: &str) -> String {
    format!("/t/{TENANT}/admin/v1/realms{suffix}")
}

fn names(page: &Value) -> Vec<&str> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|realm| realm["name"].as_str())
        .collect()
}

#[tokio::test]
async fn tenant_admins_create_list_and_delete_realms() {
    let harness = Harness::new().await;
    harness.add_realm(TENANT, MASTER).await;
    let realm_admin = harness.admin().await;
    let tenant_admin = harness
        .token(TENANT, MASTER, &[management::role::REALM_ADMIN])
        .await;

    let refused = harness
        .post(&realms(""), &realm_admin, json!({"name": "shop"}))
        .await;
    assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "realm tokens do not reach the tenant"
    );

    let created = harness
        .post(
            &realms(""),
            &tenant_admin,
            json!({"name": "shop", "displayName": "Shop"}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["displayName"], "Shop");
    let listed = harness.get(&realms(""), &tenant_admin).await;
    assert_eq!(names(&listed.body), [REALM, MASTER, "shop"]);
    let built_in = harness
        .get(&realms("/shop/clients?clientId=admin-cli"), &tenant_admin)
        .await;
    assert_eq!(built_in.body["items"][0]["clientId"], "admin-cli");

    let duplicate = harness
        .post(&realms(""), &tenant_admin, json!({"name": "shop"}))
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT, "{}", duplicate.body);
    let nameless = harness
        .post(&realms(""), &tenant_admin, json!({"displayName": "x"}))
        .await;
    assert_eq!(nameless.fields(), ["name"]);

    let admin_realm = harness.delete(&realms("/master"), &tenant_admin).await;
    assert_eq!(admin_realm.status, StatusCode::CONFLICT);
    let realm_level = harness.delete(&realms("/shop"), &realm_admin).await;
    assert_eq!(realm_level.status, StatusCode::UNAUTHORIZED);
    let user_admin = harness
        .token(TENANT, MASTER, &[management::role::MANAGE_USERS])
        .await;
    let without_role = harness.delete(&realms("/shop"), &user_admin).await;
    assert_eq!(without_role.status, StatusCode::FORBIDDEN);
    let deleted = harness.delete(&realms("/shop"), &tenant_admin).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = harness.get(&realms("/shop"), &tenant_admin).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn realm_changes_are_admin_events_of_the_tenants_admin_realm() {
    let harness = Harness::new().await;
    harness.add_realm(TENANT, MASTER).await;
    let tenant_admin = harness
        .token(TENANT, MASTER, &[management::role::REALM_ADMIN])
        .await;
    let events = realms("/master/admin-events?resource=realm");

    harness
        .post(&realms(""), &tenant_admin, json!({"name": "quiet"}))
        .await;
    harness.delete(&realms("/quiet"), &tenant_admin).await;
    let disabled = harness.get(&events, &tenant_admin).await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.body);
    assert_eq!(disabled.body["items"], json!([]));

    let enabled = harness
        .put(
            &realms("/master/settings/events"),
            &tenant_admin,
            json!({"adminEvents": {"includeRepresentation": true}}),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);
    let created = harness
        .post(&realms(""), &tenant_admin, json!({"name": "shop"}))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let deleted = harness.delete(&realms("/shop"), &tenant_admin).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);

    let recorded = harness.get(&events, &tenant_admin).await;
    let changes: Vec<(&str, &str)> = recorded.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["resourcePath"] != "settings/events")
        .map(|event| {
            (
                event["operation"].as_str().unwrap(),
                event["resourcePath"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        changes,
        [("delete", "realms/shop"), ("create", "realms/shop")]
    );
    let creation = &recorded.body["items"][1];
    assert!(
        creation["representation"]
            .as_str()
            .is_some_and(|representation| representation.contains("\"name\":\"shop\""))
    );
    assert!(creation["actor"]["clientId"].is_string());
}
