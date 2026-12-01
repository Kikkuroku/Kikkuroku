use crate::common::{Harness, admin_path, created_id};
use axum::http::StatusCode;
use kc_model::vocabulary::management::role;
use serde_json::{Value, json};

fn authorization(client: &str, suffix: &str) -> String {
    admin_path(&format!("/clients/{client}/authorization{suffix}"))
}

async fn resource_server(harness: &Harness, admin: &str) -> String {
    let client = created_id(
        harness,
        admin,
        "/clients",
        json!({"clientId": "orders-api", "oidc": {"redirectUris": ["https://api.example.com/cb"]}}),
    )
    .await;
    let enabled = harness
        .put(&authorization(&client, ""), admin, json!({}))
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);
    client
}

#[tokio::test]
async fn clients_become_resource_servers_and_stop_again() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let client = created_id(
        &harness,
        &admin,
        "/clients",
        json!({"clientId": "orders-api", "oidc": {"redirectUris": ["https://api.example.com/cb"]}}),
    )
    .await;
    let settings = authorization(&client, "");
    assert_eq!(
        harness.get(&settings, &admin).await.status,
        StatusCode::NOT_FOUND
    );
    let enabled = harness
        .put(
            &settings,
            &admin,
            json!({"enforcement": "permissive", "registration": "refused"}),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);
    let read = harness.get(&settings, &admin).await;
    assert_eq!(
        read.body,
        json!({"enforcement": "permissive", "strategy": "unanimous", "registration": "refused"})
    );
    assert_eq!(
        harness.delete(&settings, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.get(&settings, &admin).await.status,
        StatusCode::NOT_FOUND
    );

    let saml = created_id(
        &harness,
        &admin,
        "/clients",
        json!({"clientId": "https://sp.example.com",
               "saml": {"assertionConsumers": {"post": "https://sp.example.com/acs"}}}),
    )
    .await;
    let refused = harness
        .put(&authorization(&saml, ""), &admin, json!({}))
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.body["code"], "error-not-openid-connect");
}

/// The names of a listing.
fn names(listed: &Value) -> Vec<String> {
    listed
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn resource_servers_keep_their_scopes_and_resources() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let server = resource_server(&harness, &admin).await;
    let at = |suffix: &str| authorization(&server, suffix);

    let view = created_id(
        &harness,
        &admin,
        &at_suffix(&server, "/scopes"),
        json!({"name": "view"}),
    )
    .await;
    let duplicate = harness
        .post(&at("/scopes"), &admin, json!({"name": "view"}))
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    created_id(
        &harness,
        &admin,
        &at_suffix(&server, "/resources"),
        json!({"name": "orders", "type": "urn:shop:order", "scopes": [view]}),
    )
    .await;
    let foreign = harness
        .post(
            &at("/resources"),
            &admin,
            json!({"name": "ghosts", "scopes": [kc_model::ResourceScopeId::generate()]}),
        )
        .await;
    assert_eq!(foreign.status, StatusCode::BAD_REQUEST, "{}", foreign.body);
    assert_eq!(
        names(&harness.get(&at("/scopes"), &admin).await.body),
        ["view"]
    );
    assert_eq!(
        names(&harness.get(&at("/resources"), &admin).await.body),
        ["orders"]
    );
}

#[tokio::test]
async fn resource_servers_keep_their_policies_and_permissions() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let server = resource_server(&harness, &admin).await;
    let jane = created_id(&harness, &admin, "/users", json!({"username": "jane"})).await;
    let at = |suffix: &str| authorization(&server, suffix);
    let janes = created_id(
        &harness,
        &admin,
        &at_suffix(&server, "/policies"),
        json!({"name": "jane", "rule": {"users": [jane]}}),
    )
    .await;
    let claimed = harness
        .post(
            &at("/policies"),
            &admin,
            json!({"name": "sales", "rule": {"claim": {"claim": "department", "pattern": "sales"}}}),
        )
        .await;
    assert_eq!(
        claimed.status,
        StatusCode::CREATED,
        "token rules suit resource servers"
    );
    let realm_policy = created_id(
        &harness,
        &admin,
        "/policies",
        json!({"name": "realm", "rule": {"users": [jane]}}),
    )
    .await;
    let mixed = harness
        .post(
            &at("/policies"),
            &admin,
            json!({"name": "mixed", "rule": {"aggregate": {"policies": [realm_policy]}}}),
        )
        .await;
    assert_eq!(mixed.status, StatusCode::BAD_REQUEST, "{}", mixed.body);

    let protecting = |policies: Value| json!({"name": "everything", "protects": {"resources": "all"}, "policies": policies});
    let unguarded = harness
        .post(&at("/permissions"), &admin, protecting(json!([])))
        .await;
    assert_eq!(unguarded.status, StatusCode::BAD_REQUEST);
    assert_eq!(unguarded.fields(), ["policies"]);
    let permission = harness
        .post(&at("/permissions"), &admin, protecting(json!([janes])))
        .await;
    assert_eq!(
        permission.status,
        StatusCode::CREATED,
        "{}",
        permission.body
    );
    let in_use = harness
        .delete(&at(&format!("/policies/{janes}")), &admin)
        .await;
    assert_eq!(in_use.status, StatusCode::CONFLICT);
    assert_eq!(in_use.body["code"], "error-policy-in-use");
    assert_eq!(
        names(&harness.get(&at("/policies"), &admin).await.body),
        ["jane", "sales"]
    );
    assert_eq!(
        names(&harness.get(&admin_path("/policies"), &admin).await.body),
        ["realm"],
        "the realm's policies are its own"
    );
}

fn at_suffix(server: &str, suffix: &str) -> String {
    format!("/clients/{server}/authorization{suffix}")
}

#[tokio::test]
async fn evaluations_show_what_permissions_decide_for_a_user() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let server = resource_server(&harness, &admin).await;
    let jane = created_id(&harness, &admin, "/users", json!({"username": "jane"})).await;
    let joe = created_id(&harness, &admin, "/users", json!({"username": "joe"})).await;
    let view = created_id(
        &harness,
        &admin,
        &at_suffix(&server, "/scopes"),
        json!({"name": "view"}),
    )
    .await;
    let orders = created_id(
        &harness,
        &admin,
        &at_suffix(&server, "/resources"),
        json!({"name": "orders", "scopes": [view]}),
    )
    .await;
    let janes = created_id(
        &harness,
        &admin,
        &at_suffix(&server, "/policies"),
        json!({"name": "jane", "rule": {"users": [jane]}}),
    )
    .await;
    let permission = created_id(
        &harness,
        &admin,
        &at_suffix(&server, "/permissions"),
        json!({"name": "orders", "protects": {"resources": "all"}, "policies": [janes]}),
    )
    .await;

    let viewer = harness
        .token(
            crate::common::TENANT,
            crate::common::REALM,
            &[role::VIEW_CLIENTS, role::VIEW_USERS],
        )
        .await;
    let evaluations = authorization(&server, "/evaluations");
    let for_jane = harness
        .post(
            &evaluations,
            &viewer,
            json!({"user": jane, "permissions": [{"resource": orders}]}),
        )
        .await;
    assert_eq!(for_jane.status, StatusCode::OK, "{}", for_jane.body);
    assert_eq!(
        for_jane.body,
        json!({"resources": [{
            "resource": orders,
            "granted": true,
            "scopes": {view.clone(): {
                "decision": "permit",
                "reason": {"permissions": [{
                    "permission": permission,
                    "decision": "permit",
                    "policies": {janes.clone(): "permit"},
                }]},
            }},
        }]})
    );
    let for_joe = harness
        .post(&evaluations, &viewer, json!({"user": joe}))
        .await;
    assert_eq!(for_joe.body["resources"][0]["granted"], false);
    let unknown = harness
        .post(
            &evaluations,
            &viewer,
            json!({"user": kc_model::UserId::generate()}),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST, "{}", unknown.body);
    assert_eq!(
        harness
            .post(
                &authorization(&server, "/scopes"),
                &viewer,
                json!({"name": "edit"})
            )
            .await
            .status,
        StatusCode::FORBIDDEN,
        "viewing the client is not managing it"
    );
}

#[tokio::test]
async fn evaluations_need_sight_of_the_user() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let server = resource_server(&harness, &admin).await;
    let jane = created_id(&harness, &admin, "/users", json!({"username": "jane"})).await;
    let evaluations = authorization(&server, "/evaluations");
    let manager = harness
        .token(
            crate::common::TENANT,
            crate::common::REALM,
            &[role::MANAGE_CLIENTS],
        )
        .await;
    for user in [jane.clone(), kc_model::UserId::generate().to_string()] {
        let refused = harness
            .post(&evaluations, &manager, json!({"user": user}))
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    }
    let viewer = harness
        .token(
            crate::common::TENANT,
            crate::common::REALM,
            &[role::VIEW_CLIENTS, role::VIEW_USERS],
        )
        .await;
    let answered = harness
        .post(&evaluations, &viewer, json!({"user": jane}))
        .await;
    assert_eq!(answered.status, StatusCode::OK, "{}", answered.body);
}
