use std::sync::Arc;

use axum::http::StatusCode;
use kc_federation::testkit::FakeFederation;
use kc_federation::{FederatedUser, Federations};
use kc_model::vocabulary::{component, management};
use serde_json::{Value, json};

use crate::common::{Harness, REALM, TENANT, admin_path};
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
    let (parent, member) = at.rsplit_once('/').unwrap();
    let parent = if parent.is_empty() {
        &mut changed
    } else {
        changed.pointer_mut(parent).unwrap()
    };
    parent[member] = value;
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

/// A harness whose directory has the users `jane` and `john`, with a provider the realm admin
/// created and synced; and the provider's id.
async fn populated() -> (Harness, String) {
    let harness = Harness::configured(|state| {
        state.with_federations(
            Federations::default().with(
                component::LDAP,
                Arc::new(
                    FakeFederation::default()
                        .with_user(FederatedUser::new("1", "jane".parse().unwrap()), "secret")
                        .with_user(FederatedUser::new("2", "john".parse().unwrap()), "secret"),
                ),
            ),
        )
    })
    .await;
    let admin = harness.admin().await;
    let recording = harness
        .put(
            &admin_path("/settings/events"),
            &admin,
            json!({"adminEvents": {}}),
        )
        .await;
    assert_eq!(recording.status, StatusCode::OK, "{}", recording.body);
    let created = harness
        .post(&path(""), &admin, provider("corp", "other"))
        .await;
    let id = created.body["id"].as_str().unwrap().to_owned();
    let synced = harness
        .post(
            &path(&format!("/{id}/syncs")),
            &admin,
            json!({"mode": "full"}),
        )
        .await;
    assert_eq!(synced.body["added"], 2, "{}", synced.body);
    (harness, id)
}

async fn federated_users(harness: &Harness, admin: &str) -> usize {
    harness
        .get(&admin_path("/users?origin=federated"), admin)
        .await
        .body["items"]
        .as_array()
        .map_or(0, Vec::len)
}

#[tokio::test]
async fn only_realm_admins_remove_or_unlink_imported_users() {
    let (harness, id) = populated().await;
    let admin = harness.admin().await;
    let manager = manager(&harness).await;
    let users = path(&format!("/{id}/users"));
    let unlinks = path(&format!("/{id}/unlinks"));
    let provider = path(&format!("/{id}"));

    let refused = [
        harness.delete(&users, &manager).await,
        harness.post(&unlinks, &manager, json!({})).await,
        harness.delete(&provider, &manager).await,
    ];
    for response in &refused {
        assert_eq!(response.status, StatusCode::FORBIDDEN, "{}", response.body);
    }
    assert_eq!(federated_users(&harness, &admin).await, 2);

    let removed = harness.delete(&users, &admin).await;
    assert_eq!(removed.body, json!({"count": 2}), "{}", removed.body);
    let deleted = harness.delete(&provider, &manager).await;
    assert_eq!(
        deleted.status,
        StatusCode::NO_CONTENT,
        "a provider without imported users takes none with it"
    );
}

#[tokio::test]
async fn syncs_removals_and_unlinks_are_admin_events() {
    let (harness, id) = populated().await;
    let admin = harness.admin().await;
    let unlinked = harness
        .post(&path(&format!("/{id}/unlinks")), &admin, json!({}))
        .await;
    assert_eq!(unlinked.status, StatusCode::OK, "{}", unlinked.body);
    let removed = harness.delete(&path(&format!("/{id}/users")), &admin).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);

    let events = harness
        .get(
            &admin_path(&format!(
                "/admin-events?resourcePath=user-federation/{id}"
            )),
            &admin,
        )
        .await;
    assert_eq!(events.status, StatusCode::OK, "{}", events.body);
    let recorded: Vec<(&str, &str)> = events.body["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|event| {
            event["operation"]
                .as_str()
                .zip(event["resourcePath"].as_str())
        })
        .collect();
    for operation in ["syncs", "unlinks", "users"] {
        let path = format!("user-federation/{id}/{operation}");
        assert!(
            recorded
                .iter()
                .any(|(operation, at)| operation.eq_ignore_ascii_case("action") && *at == path),
            "{operation}: {recorded:?}"
        );
    }
}
