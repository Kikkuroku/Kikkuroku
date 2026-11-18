use crate::common::{Harness, admin_path, created_id};
use axum::http::StatusCode;
use serde_json::{Value, json};

#[tokio::test]
async fn an_entitys_history_lists_its_admin_events_and_those_below_it() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let stored = harness
        .put(
            &admin_path("/settings/events"),
            &admin,
            json!({"adminEvents": {"includeRepresentation": false}}),
        )
        .await;
    assert_eq!(stored.status, StatusCode::OK, "{}", stored.body);
    let client = |client_id: &str| json!({"clientId": client_id, "oidc": {"redirectUris": ["https://app.example/cb"]}});
    let shop = created_id(&harness, &admin, "/clients", client("shop")).await;
    let other = created_id(&harness, &admin, "/clients", client("shop-admin")).await;
    let role = harness
        .post(
            &admin_path(&format!("/clients/{shop}/roles")),
            &admin,
            json!({"name": "buyer"}),
        )
        .await;
    assert_eq!(role.status, StatusCode::CREATED, "{}", role.body);

    let history = harness
        .get(
            &admin_path(&format!("/admin-events?resourcePath=clients/{shop}")),
            &admin,
        )
        .await;
    assert_eq!(history.status, StatusCode::OK, "{}", history.body);
    let paths: Vec<&str> = history.body["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|event| event["resourcePath"].as_str())
        .collect();
    assert_eq!(paths.len(), 2, "{paths:?}");
    assert!(
        paths
            .iter()
            .all(|path| path.starts_with(&format!("clients/{shop}")))
    );
    assert!(!paths.iter().any(|path| path.contains(&other)));

    let everything = harness.get(&admin_path("/admin-events"), &admin).await;
    let all = everything.body["items"].as_array().map_or(0, Vec::len);
    assert!(all > paths.len());
    let nothing = harness
        .get(
            &admin_path("/admin-events?resourcePath=clients/unknown"),
            &admin,
        )
        .await;
    assert_eq!(nothing.body["items"], Value::Array(Vec::new()));
}
