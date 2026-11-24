use axum::http::StatusCode;
use kc_model::vocabulary::management;
use serde_json::{Value, json};

use crate::common::{Harness, REALM, TENANT};
use crate::user_federation::{harness, path, provider};

async fn manager(harness: &Harness) -> String {
    harness
        .token(TENANT, REALM, &[management::role::MANAGE_REALM])
        .await
}

/// `settings` with the member at the JSON pointer `at` set to `value`, binding with a password
/// of its own.
fn changed(settings: &Value, at: &str, value: Value) -> Value {
    let mut changed = settings.clone();
    changed["connection"]["bind"]["password"] = json!("another-secret");
    *changed.pointer_mut(at).unwrap() = value;
    changed
}

#[tokio::test]
async fn only_realm_admins_point_providers_elsewhere() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let manager = manager(&harness).await;
    let created = harness
        .post(&path(""), &manager, provider("corp", "other"))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let at = path(&format!("/{}", created.body["id"].as_str().unwrap()));
    let settings = harness.get(&at, &admin).await.body;

    let elsewhere = [
        ("/connection/urls", json!(["ldaps://attacker.example"])),
        ("/users/uuidAttribute", json!("description")),
        ("/users/dn", json!("ou=guests,dc=example,dc=org")),
        ("/users/filter", json!("(description=jane)")),
        ("/vendor", json!("active_directory")),
    ];
    for (member, value) in &elsewhere {
        let refused = harness
            .put(&at, &manager, changed(&settings, member, value.clone()))
            .await;
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "{member}: {}",
            refused.body
        );
    }
    assert_eq!(
        harness.get(&at, &admin).await.body,
        settings,
        "refused changes leave the provider where it was"
    );

    let prioritized = harness
        .put(&at, &manager, changed(&settings, "/priority", json!(7)))
        .await;
    assert_eq!(prioritized.status, StatusCode::OK, "{}", prioritized.body);
    let (member, value) = elsewhere.first().unwrap();
    let moved = harness
        .put(&at, &admin, changed(&settings, member, value.clone()))
        .await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);
}

#[tokio::test]
async fn only_realm_admins_delete_mappers_of_and_sync_providers_granting_admin_roles() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let manager = manager(&harness).await;
    let mut allowing = provider("corp", "other");
    allowing["adminRoles"] = json!("allowed");
    let created = harness.post(&path(""), &admin, allowing).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = created.body["id"].as_str().unwrap();
    let mappers = harness.get(&path(&format!("/{id}/mappers")), &admin).await;
    let mapper = path(&format!(
        "/{id}/mappers/{}",
        mappers.body[0]["id"].as_str().unwrap()
    ));
    let syncs = path(&format!("/{id}/syncs"));

    let kept = harness.delete(&mapper, &manager).await;
    assert_eq!(kept.status, StatusCode::FORBIDDEN, "{}", kept.body);
    for mode in ["full", "changed"] {
        let refused = harness
            .post(&syncs, &manager, json!({"mode": mode}))
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{mode}");
    }
    assert_eq!(
        harness.get(&mapper, &admin).await.status,
        StatusCode::OK,
        "a refused delete leaves the mapper"
    );

    let synced = harness.post(&syncs, &admin, json!({"mode": "full"})).await;
    assert_eq!(synced.status, StatusCode::OK, "{}", synced.body);
    let deleted = harness.delete(&mapper, &admin).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);
}
