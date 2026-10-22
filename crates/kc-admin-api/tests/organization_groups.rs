mod common;

use axum::http::StatusCode;
use common::{Harness, REALM, TENANT, admin_path};
use kc_model::{AdminOperation, AdminResource};
use kc_storage::{AdminEventQuery, Page};
use serde_json::{Value, json};

async fn created_id(harness: &Harness, admin: &str, path: &str, body: Value) -> String {
    let created = harness.post(&admin_path(path), admin, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["id"].as_str().unwrap().to_owned()
}

/// A harness with organizations enabled, the organizations `acme` and `globex`, and its admin.
async fn organizations() -> (Harness, String, String, String) {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let enabled = harness
        .put(
            &admin_path(""),
            &admin,
            json!({"name": REALM, "organizationsEnabled": true}),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK);
    let organization = |name: &str, alias: &str| json!({"name": name, "alias": alias});
    let acme = created_id(
        &harness,
        &admin,
        "/organizations",
        organization("Acme", "acme"),
    )
    .await;
    let globex = created_id(
        &harness,
        &admin,
        "/organizations",
        organization("Globex", "globex"),
    )
    .await;
    (harness, admin, acme, globex)
}

fn names(items: &Value) -> Vec<&str> {
    items
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap())
        .collect()
}

fn in_organization(organization: &str, suffix: &str) -> String {
    format!("/organizations/{organization}{suffix}")
}

#[tokio::test]
async fn organization_groups_form_their_own_trees() {
    let (harness, admin, acme, globex) = organizations().await;
    let groups = in_organization(&acme, "/groups");
    let admins = created_id(&harness, &admin, &groups, json!({"name": "admins"})).await;
    let billing = harness
        .post(
            &admin_path(&groups),
            &admin,
            json!({"name": "billing", "parentId": admins}),
        )
        .await;
    assert_eq!(billing.status, StatusCode::CREATED);
    assert_eq!(billing.body["path"], "/admins/billing");
    created_id(&harness, &admin, "/groups", json!({"name": "admins"})).await;
    created_id(
        &harness,
        &admin,
        &in_organization(&globex, "/groups"),
        json!({"name": "admins"}),
    )
    .await;

    let top = harness.get(&admin_path(&groups), &admin).await;
    assert_eq!(names(&top.body["items"]), ["admins"]);
    assert_eq!(top.body["items"][0]["id"], admins.as_str());
    let by_path = harness
        .get(
            &admin_path(&in_organization(&acme, "/group-by-path/admins/billing")),
            &admin,
        )
        .await;
    assert_eq!(by_path.body["id"], billing.body["id"]);
    let children = harness
        .get(
            &admin_path(&in_organization(
                &acme,
                &format!("/groups/{admins}/children"),
            )),
            &admin,
        )
        .await;
    assert_eq!(names(&children.body["items"]), ["billing"]);

    let realm_top = harness.get(&admin_path("/groups"), &admin).await;
    assert_eq!(realm_top.body["items"].as_array().unwrap().len(), 1);
    assert_ne!(realm_top.body["items"][0]["id"], admins.as_str());
    for elsewhere in [
        format!("/groups/{admins}"),
        in_organization(&globex, &format!("/groups/{admins}")),
    ] {
        let hidden = harness.get(&admin_path(&elsewhere), &admin).await;
        assert_eq!(hidden.status, StatusCode::NOT_FOUND, "{elsewhere}");
    }
    let realm_group = harness.get(&admin_path("/groups"), &admin).await.body["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let foreign_parent = harness
        .post(
            &admin_path(&groups),
            &admin,
            json!({"name": "ops", "parentId": realm_group}),
        )
        .await;
    assert_eq!(foreign_parent.status, StatusCode::BAD_REQUEST);
    assert_eq!(foreign_parent.fields(), ["parentId"]);

    let deleted = harness
        .delete(
            &admin_path(&in_organization(&acme, &format!("/groups/{admins}"))),
            &admin,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let top = harness.get(&admin_path(&groups), &admin).await;
    assert_eq!(top.body["items"], json!([]));
}

#[tokio::test]
async fn members_get_shared_roles_through_organization_groups() {
    let (harness, admin, acme, globex) = organizations().await;
    let support = created_id(
        &harness,
        &admin,
        &in_organization(&acme, "/groups"),
        json!({"name": "support"}),
    )
    .await;
    let role = created_id(&harness, &admin, "/roles", json!({"name": "ticket-agent"})).await;
    let group = |suffix: &str| {
        admin_path(&in_organization(
            &acme,
            &format!("/groups/{support}{suffix}"),
        ))
    };
    let granted = harness
        .put(
            &group(&format!("/role-mappings/{role}")),
            &admin,
            Value::Null,
        )
        .await;
    assert_eq!(granted.status, StatusCode::NO_CONTENT);
    let mapped = harness.get(&group("/role-mappings"), &admin).await;
    assert_eq!(names(&mapped.body), ["ticket-agent"]);

    let alice = created_id(&harness, &admin, "/users", json!({"username": "alice"})).await;
    let bob = created_id(&harness, &admin, "/users", json!({"username": "bob"})).await;
    harness
        .put(
            &admin_path(&in_organization(&acme, &format!("/members/{alice}"))),
            &admin,
            Value::Null,
        )
        .await;
    let membership = |organization: &str, user: &str| {
        admin_path(&in_organization(
            organization,
            &format!("/members/{user}/groups/{support}"),
        ))
    };
    let joined = harness
        .put(&membership(&acme, &alice), &admin, Value::Null)
        .await;
    assert_eq!(joined.status, StatusCode::NO_CONTENT);
    let outsider = harness
        .put(&membership(&acme, &bob), &admin, Value::Null)
        .await;
    assert_eq!(outsider.status, StatusCode::NOT_FOUND);
    let wrong_organization = harness
        .put(&membership(&globex, &alice), &admin, Value::Null)
        .await;
    assert_eq!(wrong_organization.status, StatusCode::NOT_FOUND);

    let members = harness.get(&group("/members"), &admin).await;
    assert_eq!(members.body["items"][0]["username"], "alice");
    let of_alice = harness
        .get(
            &admin_path(&in_organization(&acme, &format!("/members/{alice}/groups"))),
            &admin,
        )
        .await;
    assert_eq!(of_alice.body[0]["path"], "/support");
    let realm_groups = harness
        .get(&admin_path(&format!("/users/{alice}/groups")), &admin)
        .await;
    assert_eq!(realm_groups.body, json!([]));
    let effective = harness
        .get(
            &admin_path(&format!("/users/{alice}/role-mappings/effective")),
            &admin,
        )
        .await;
    assert!(names(&effective.body).contains(&"ticket-agent"));

    let left = harness
        .delete(
            &admin_path(&in_organization(&acme, &format!("/members/{alice}"))),
            &admin,
        )
        .await;
    assert_eq!(left.status, StatusCode::NO_CONTENT);
    let members = harness.get(&group("/members"), &admin).await;
    assert_eq!(members.body["items"], json!([]));
}

#[tokio::test]
async fn organization_group_changes_are_recorded_below_the_organization() {
    let (harness, admin, acme, _) = organizations().await;
    let events = harness
        .put(
            &admin_path("/settings/events"),
            &admin,
            json!({"adminEvents": {}}),
        )
        .await;
    assert_eq!(events.status, StatusCode::OK);
    let alice = created_id(&harness, &admin, "/users", json!({"username": "alice"})).await;
    harness
        .put(
            &admin_path(&in_organization(&acme, &format!("/members/{alice}"))),
            &admin,
            Value::Null,
        )
        .await;
    let support = created_id(
        &harness,
        &admin,
        &in_organization(&acme, "/groups"),
        json!({"name": "support"}),
    )
    .await;
    harness
        .put(
            &admin_path(&in_organization(
                &acme,
                &format!("/members/{alice}/groups/{support}"),
            )),
            &admin,
            Value::Null,
        )
        .await;

    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let stored = tx
        .events()
        .admin_events(realm.context(), &AdminEventQuery::default(), Page::ALL)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let recorded: Vec<(AdminOperation, AdminResource, &str)> = stored
        .iter()
        .take(2)
        .map(|event| {
            (
                event.operation,
                event.resource,
                event.resource_path.as_str(),
            )
        })
        .collect();
    assert_eq!(
        recorded,
        [
            (
                AdminOperation::Create,
                AdminResource::GroupMembership,
                format!("organizations/{acme}/members/{alice}/groups/{support}").as_str()
            ),
            (
                AdminOperation::Create,
                AdminResource::Group,
                format!("organizations/{acme}/groups/{support}").as_str()
            ),
        ]
    );
}
