use crate::common::{Harness, TENANT};
use axum::http::StatusCode;
use kc_model::vocabulary::management;
use serde_json::{Value, json};

const MASTER: &str = "master";

fn imports(query: &str) -> String {
    format!("/t/{TENANT}/admin/v1/realm-imports{query}")
}

fn shop(suffix: &str) -> String {
    format!("/t/{TENANT}/admin/v1/realms/shop{suffix}")
}

async fn tenant_admin(harness: &Harness) -> String {
    harness.add_realm(TENANT, MASTER).await;
    harness
        .token(TENANT, MASTER, &[management::role::REALM_ADMIN])
        .await
}

fn authorization() -> Value {
    json!({
        "enforcement": "permissive",
        "scopes": [{"name": "delete"}, {"name": "view", "displayName": "View"}],
        "resources": [{"name": "orders", "type": "urn:shop:order", "uris": ["/orders/*"],
                       "scopes": ["delete", "view"]}],
        "policies": [
            {"name": "anyone", "rule": {"aggregate": {"policies": ["jane"],
                                                      "strategy": "affirmative"}}},
            {"name": "jane", "rule": {"users": ["jane"]}},
        ],
        "permissions": [
            {"name": "deleting", "protects": {"scopes": {"scopes": ["delete"],
                                                         "resources": {"of_type": "urn:shop:order"}}},
             "policies": ["jane"]},
            {"name": "orders", "protects": {"resources": {"only": ["orders"]}},
             "policies": ["anyone"]},
        ],
    })
}

fn document(authorization: &Value) -> Value {
    json!({
        "version": 1,
        "realm": {"name": "shop"},
        "clients": [{"clientId": "orders-api",
                     "oidc": {"redirectUris": ["https://api.example.com/cb"]},
                     "authorization": authorization}],
        "users": [{"username": "jane"}],
    })
}

/// The exported authorization of `orders-api`.
async fn exported(harness: &Harness, admin: &str) -> Value {
    let document = harness.get(&shop("/document"), admin).await;
    assert_eq!(document.status, StatusCode::OK, "{}", document.body);
    document.body["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|client| client["clientId"] == "orders-api")
        .unwrap()["authorization"]
        .clone()
}

#[tokio::test]
async fn resource_servers_travel_with_their_clients() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let created = harness
        .post(&imports(""), &admin, document(&authorization()))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let written = exported(&harness, &admin).await;
    assert_eq!(
        written,
        json!({
            "enforcement": "permissive",
            "strategy": "unanimous",
            "registration": "allowed",
            "scopes": [{"name": "delete"}, {"name": "view", "displayName": "View"}],
            "resources": [{"name": "orders", "type": "urn:shop:order", "uris": ["/orders/*"],
                           "scopes": ["delete", "view"]}],
            "policies": [
                {"name": "anyone", "description": null, "logic": "positive",
                 "rule": {"aggregate": {"policies": ["jane"], "strategy": "affirmative"}}},
                {"name": "jane", "description": null, "logic": "positive",
                 "rule": {"users": ["jane"]}},
            ],
            "permissions": [
                {"name": "deleting", "strategy": "unanimous", "policies": ["jane"],
                 "protects": {"scopes": {"scopes": ["delete"],
                                         "resources": {"of_type": "urn:shop:order"}}}},
                {"name": "orders", "strategy": "unanimous", "policies": ["anyone"],
                 "protects": {"resources": {"only": ["orders"]}}},
            ],
        })
    );

    let converge = "?strategy=overwrite&prune=true";
    let again = harness
        .post(
            &shop(&format!("/imports{converge}")),
            &admin,
            document(&authorization()),
        )
        .await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    assert_eq!(
        again.body["unchanged"],
        json!([{"kind": "realm", "name": "shop"}, {"kind": "client", "clientId": "orders-api"}]),
        "importing the same document again changes nothing"
    );

    let smaller = json!({
        "scopes": [{"name": "view"}],
        "policies": [{"name": "jane", "rule": {"users": ["jane"]}}],
    });
    let replaced = harness
        .post(
            &shop(&format!("/imports{converge}")),
            &admin,
            document(&smaller),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(
        replaced.body["updated"],
        json!([{"kind": "client", "clientId": "orders-api"}])
    );
    let written = exported(&harness, &admin).await;
    assert_eq!(written["scopes"], smaller["scopes"]);
    assert_eq!(
        written["policies"],
        json!([{"name": "jane", "description": null, "logic": "positive",
                "rule": {"users": ["jane"]}}])
    );
    assert_eq!(written.get("resources"), None);
    assert_eq!(written.get("permissions"), None);
    assert_eq!(written["enforcement"], "enforcing");
}

#[tokio::test]
async fn imported_resource_servers_name_what_they_hold() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let refused = |authorization: Value| {
        let harness = &harness;
        let admin = &admin;
        async move {
            let answer = harness
                .post(&imports(""), admin, document(&authorization))
                .await;
            assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
            answer.fields()
        }
    };
    assert_eq!(
        refused(json!({"resources": [{"name": "orders", "scopes": ["fly"]}]})).await,
        ["clients[0].authorization.resources[0].scopes.fly"]
    );
    assert_eq!(
        refused(
            json!({"permissions": [{"name": "orders", "protects": {"resources": "all"},
                                        "policies": ["nobody"]}]})
        )
        .await,
        ["clients[0].authorization.permissions[0].policies.nobody"]
    );
    assert_eq!(
        refused(
            json!({"policies": [{"name": "loop", "rule": {"aggregate": {"policies": ["loop"]}}}]})
        )
        .await,
        ["clients[0].authorization.policies"]
    );
    let saml = json!({
        "version": 1,
        "realm": {"name": "shop"},
        "clients": [{"clientId": "https://sp.example.com",
                     "saml": {"assertionConsumers": {"post": "https://sp.example.com/acs"}},
                     "authorization": {}}],
    });
    let answer = harness.post(&imports(""), &admin, saml).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
    assert_eq!(answer.fields(), ["clients[0].authorization"]);
}
