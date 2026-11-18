use crate::common::{Harness, REALM, admin_path, created_id};
use axum::http::StatusCode;
use serde_json::{Value, json};

/// The origins answered for the role named `name`, as `(source, group name, path length)`.
fn origins_of<'a>(held: &'a Value, name: &str) -> Vec<(&'a str, Option<&'a str>, usize)> {
    held.as_array()
        .into_iter()
        .flatten()
        .filter(|entry| entry["role"]["name"] == name)
        .flat_map(|entry| entry["origins"].as_array().into_iter().flatten())
        .map(|origin| {
            (
                origin["source"].as_str().unwrap_or_default(),
                origin["group"]["name"].as_str(),
                origin["path"].as_array().map_or(0, Vec::len),
            )
        })
        .collect()
}

#[tokio::test]
async fn effective_roles_say_where_they_come_from() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let role =
        async |name: &str| created_id(&harness, &admin, "/roles", json!({"name": name})).await;
    let viewer = role("viewer").await;
    let manager = role("manager").await;
    let put = async |path: String| {
        let answer = harness.put(&admin_path(&path), &admin, Value::Null).await;
        assert_eq!(
            answer.status,
            StatusCode::NO_CONTENT,
            "{path}: {}",
            answer.body
        );
    };
    put(format!("/roles/{manager}/composites/{viewer}")).await;
    let staff = created_id(&harness, &admin, "/groups", json!({"name": "staff"})).await;
    let night = created_id(
        &harness,
        &admin,
        &format!("/groups/{staff}/children"),
        json!({"name": "night"}),
    )
    .await;
    put(format!("/groups/{staff}/role-mappings/{manager}")).await;
    let jane = created_id(&harness, &admin, "/users", json!({"username": "jane"})).await;
    put(format!("/users/{jane}/groups/{night}")).await;
    put(format!("/users/{jane}/role-mappings/{viewer}")).await;

    let held = harness
        .get(
            &admin_path(&format!("/users/{jane}/role-mappings/effective/origins")),
            &admin,
        )
        .await;
    assert_eq!(held.status, StatusCode::OK, "{}", held.body);
    assert_eq!(
        origins_of(&held.body, "viewer"),
        [("direct", None, 1), ("group", Some("staff"), 2)]
    );
    assert_eq!(
        origins_of(&held.body, "manager"),
        [("group", Some("staff"), 1)]
    );
    assert_eq!(
        origins_of(&held.body, &format!("default-roles-{REALM}")),
        [("default", None, 1)]
    );
    assert_eq!(
        origins_of(&held.body, "offline_access"),
        [("default", None, 2)]
    );

    let effective = harness
        .get(
            &admin_path(&format!("/users/{jane}/role-mappings/effective")),
            &admin,
        )
        .await;
    assert_eq!(
        effective.body.as_array().map(Vec::len),
        held.body.as_array().map(Vec::len),
        "the same roles as the effective role mappings"
    );
}
