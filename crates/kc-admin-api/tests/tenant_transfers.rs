mod common;

use axum::http::StatusCode;
use common::{ADMIN_REALM, Harness, SYSTEM, TENANT};
use kc_model::vocabulary::management::role;
use serde_json::{Value, json};

const SECRET: &str = "a-secret-of-at-least-thirty-two-characters";
const GLOBEX: &str = "globex";
const INITECH: &str = "initech";

fn system(path: &str) -> String {
    format!("/t/{SYSTEM}/admin/v1{path}")
}

async fn operator(harness: &Harness) -> String {
    harness
        .token(SYSTEM, ADMIN_REALM, &[role::MANAGE_TENANTS])
        .await
}

/// A tenant whose admin realm has an administrator and whose shop realm has a client, a role
/// and a user.
fn document() -> Value {
    json!({
        "version": 1,
        "tenant": {"name": GLOBEX, "displayName": "Globex"},
        "realms": [
            {"version": 1, "realm": {"name": ADMIN_REALM, "displayName": "Globex admins"},
             "users": [{"username": "root", "password": {"value": "a first password"},
                        "roles": {"clients": {"realm-management": ["realm-admin"]}}}]},
            {"version": 1, "realm": {"name": "shop"},
             "roles": [{"name": "reader"}],
             "clients": [{"clientId": "backend",
                          "authentication": {"method": "client_secret", "secret": SECRET},
                          "oidc": {"grantTypes": ["client_credentials"]},
                          "serviceAccountRoles": {"realm": ["reader"]}}],
             "users": [{"username": "jane", "roles": {"realm": ["reader"]}}]},
        ],
    })
}

fn renamed(document: &Value, tenant: &str) -> Value {
    let mut renamed = document.clone();
    renamed["tenant"]["name"] = json!(tenant);
    renamed
}

fn realm_names(document: &Value) -> Vec<&str> {
    document["realms"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|realm| realm["realm"]["name"].as_str())
        .collect()
}

#[tokio::test]
async fn tenant_documents_move_tenants_with_their_realms() {
    let harness = Harness::new().await;
    let operator = operator(&harness).await;
    let created = harness
        .post(&system("/tenant-imports"), &operator, document())
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["tenant"]["name"], GLOBEX);
    assert_eq!(created.body["realms"].as_array().unwrap().len(), 2);

    let exported = harness
        .get(
            &system(&format!(
                "/tenants/{GLOBEX}/document?users=true&secrets=true"
            )),
            &operator,
        )
        .await;
    assert_eq!(exported.status, StatusCode::OK, "{}", exported.body);
    let document = exported.body;
    assert_eq!(realm_names(&document), [ADMIN_REALM, "shop"]);
    assert_eq!(document["tenant"]["displayName"], "Globex");
    assert_eq!(
        document["realms"][0]["realm"]["displayName"],
        "Globex admins"
    );
    assert_eq!(document["realms"][0]["users"][0]["username"], "root");
    assert!(document["realms"][1]["clients"][0]["authentication"]["secret"]["hash"].is_string());

    let moved = harness
        .post(
            &system("/tenant-imports"),
            &operator,
            renamed(&document, INITECH),
        )
        .await;
    assert_eq!(moved.status, StatusCode::CREATED, "{}", moved.body);
    let again = harness
        .get(
            &system(&format!(
                "/tenants/{INITECH}/document?users=true&secrets=true"
            )),
            &operator,
        )
        .await;
    assert_eq!(renamed(&again.body, GLOBEX), document);

    let repeated = harness
        .post(&system("/tenant-imports"), &operator, document.clone())
        .await;
    assert_eq!(repeated.status, StatusCode::CONFLICT, "{}", repeated.body);
}

#[tokio::test]
async fn failed_tenant_imports_leave_no_tenant_behind() {
    let harness = Harness::new().await;
    let operator = operator(&harness).await;
    let mut broken = document();
    broken["realms"][1]["roles"][0]["composites"] = json!({"realm": ["missing"]});
    let refused = harness
        .post(&system("/tenant-imports"), &operator, broken)
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.fields(), ["realms[1].roles[0].composites"]);
    assert_eq!(
        harness
            .get(&system(&format!("/tenants/{GLOBEX}")), &operator)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    let mut unnamed = document();
    unnamed["realms"][1]["realm"] = json!({});
    unnamed["realms"]
        .as_array_mut()
        .unwrap()
        .push(json!({"version": 1, "realm": {"name": ADMIN_REALM}}));
    let refused = harness
        .post(&system("/tenant-imports"), &operator, unnamed)
        .await;
    assert_eq!(
        refused.fields(),
        ["realms[1].realm.name", "realms[2].realm.name"]
    );

    let existing = harness
        .post(
            &system("/tenant-imports"),
            &operator,
            renamed(&document(), TENANT),
        )
        .await;
    assert_eq!(existing.status, StatusCode::CONFLICT, "{}", existing.body);

    let viewer = harness
        .token(SYSTEM, ADMIN_REALM, &[role::VIEW_TENANTS])
        .await;
    assert_eq!(
        harness
            .get(&system(&format!("/tenants/{TENANT}/document")), &viewer)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}
