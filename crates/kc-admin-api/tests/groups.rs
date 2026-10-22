mod common;

use axum::http::StatusCode;
use common::{Harness, admin_path};
use serde_json::{Value, json};

fn names(items: &Value) -> Vec<String> {
    items
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            item.get("name")
                .or_else(|| item.get("username"))
                .and_then(Value::as_str)
                .unwrap()
                .to_owned()
        })
        .collect()
}

async fn created_id(harness: &Harness, admin: &str, path: &str, body: Value) -> String {
    let created = harness.post(&admin_path(path), admin, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn groups_form_a_tree() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let engineering = created_id(&harness, &admin, "/groups", json!({"name": "engineering"})).await;
    created_id(&harness, &admin, "/groups", json!({"name": "sales"})).await;
    let backend = harness
        .post(
            &admin_path("/groups"),
            &admin,
            json!({"name": "backend", "parentId": engineering}),
        )
        .await;
    assert_eq!(backend.body["path"], "/engineering/backend");
    let backend = backend.body["id"].as_str().unwrap().to_owned();

    let top = harness.get(&admin_path("/groups"), &admin).await;
    assert_eq!(names(&top.body["items"]), ["engineering", "sales"]);
    let searched = harness.get(&admin_path("/groups?search=SAL"), &admin).await;
    assert_eq!(names(&searched.body["items"]), ["sales"]);
    let by_path = harness
        .get(&admin_path("/group-by-path/engineering/backend"), &admin)
        .await;
    assert_eq!(by_path.status, StatusCode::OK);
    assert_eq!(by_path.body["id"], backend.as_str());
    assert_eq!(by_path.body["path"], "/engineering/backend");
    let missing = harness
        .get(&admin_path("/group-by-path/engineering/frontend"), &admin)
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    let sloppy = harness
        .get(&admin_path("/group-by-path//engineering//backend/"), &admin)
        .await;
    assert_eq!(sloppy.body["id"], backend.as_str());
    let children = harness
        .get(
            &admin_path(&format!("/groups/{engineering}/children")),
            &admin,
        )
        .await;
    assert_eq!(names(&children.body["items"]), ["backend"]);

    let cycle = harness
        .put(
            &admin_path(&format!("/groups/{engineering}")),
            &admin,
            json!({"name": "engineering", "parentId": backend}),
        )
        .await;
    assert_eq!(cycle.status, StatusCode::CONFLICT);
    let moved = harness
        .put(
            &admin_path(&format!("/groups/{backend}")),
            &admin,
            json!({"name": "platform"}),
        )
        .await;
    assert_eq!(moved.status, StatusCode::OK);
    assert_eq!(moved.body["path"], "/platform");

    assert_eq!(
        harness
            .delete(&admin_path(&format!("/groups/{engineering}")), &admin)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    let top = harness.get(&admin_path("/groups"), &admin).await;
    assert_eq!(names(&top.body["items"]), ["platform", "sales"]);
}

#[tokio::test]
async fn invalid_groups_are_rejected() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let slash = harness
        .post(&admin_path("/groups"), &admin, json!({"name": "a/b"}))
        .await;
    assert_eq!(slash.fields(), ["name"]);
    let orphan = harness
        .post(
            &admin_path("/groups"),
            &admin,
            json!({"name": "orphan", "parentId": kc_model::GroupId::generate()}),
        )
        .await;
    assert_eq!(orphan.fields(), ["parentId"]);
    created_id(&harness, &admin, "/groups", json!({"name": "staff"})).await;
    let duplicate = harness
        .post(&admin_path("/groups"), &admin, json!({"name": "staff"}))
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn members_join_and_leave_and_inherit_group_roles() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let group = created_id(&harness, &admin, "/groups", json!({"name": "staff"})).await;
    let user = created_id(&harness, &admin, "/users", json!({"username": "jane"})).await;
    let role = created_id(&harness, &admin, "/roles", json!({"name": "employee"})).await;
    let membership = admin_path(&format!("/users/{user}/groups/{group}"));
    assert_eq!(
        harness.put(&membership, &admin, json!(null)).await.status,
        StatusCode::NO_CONTENT
    );
    let members = harness
        .get(&admin_path(&format!("/groups/{group}/members")), &admin)
        .await;
    assert_eq!(names(&members.body["items"]), ["jane"]);
    let groups = harness
        .get(&admin_path(&format!("/users/{user}/groups")), &admin)
        .await;
    assert_eq!(names(&groups.body), ["staff"]);
    assert_eq!(groups.body[0]["path"], "/staff");

    let mapping = admin_path(&format!("/groups/{group}/role-mappings/{role}"));
    assert_eq!(
        harness.put(&mapping, &admin, json!(null)).await.status,
        StatusCode::NO_CONTENT
    );
    let group_roles = harness
        .get(
            &admin_path(&format!("/groups/{group}/role-mappings")),
            &admin,
        )
        .await;
    assert_eq!(names(&group_roles.body), ["employee"]);
    let effective = harness
        .get(
            &admin_path(&format!("/users/{user}/role-mappings/effective")),
            &admin,
        )
        .await;
    assert!(names(&effective.body).contains(&"employee".to_owned()));
    assert_eq!(
        harness.delete(&mapping, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.delete(&mapping, &admin).await.status,
        StatusCode::NOT_FOUND
    );

    assert_eq!(
        harness.delete(&membership, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.delete(&membership, &admin).await.status,
        StatusCode::NOT_FOUND
    );
    let unknown = admin_path(&format!(
        "/users/{user}/groups/{}",
        kc_model::GroupId::generate()
    ));
    assert_eq!(
        harness.put(&unknown, &admin, json!(null)).await.status,
        StatusCode::NOT_FOUND
    );
}
