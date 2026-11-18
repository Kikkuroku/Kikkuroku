use crate::common::{ADMIN_REALM, Harness, REALM, Response, SYSTEM, TENANT, admin_path};
use axum::http::StatusCode;
use kc_model::vocabulary::management;
use kc_model::{Limit, TenantLimits};
use serde_json::{Value, json};

const MASTER: &str = "master";
const QUOTA_REACHED: &str = "error-quota-reached";

/// Sets `acme`'s limits through the operators' API.
pub(crate) async fn limit_acme(harness: &Harness, limits: Value) {
    let operator = harness
        .token(SYSTEM, ADMIN_REALM, &[management::role::MANAGE_TENANTS])
        .await;
    let limited = harness
        .put(
            &format!("/t/{SYSTEM}/admin/v1/tenants/{TENANT}"),
            &operator,
            json!({"name": TENANT, "limits": limits}),
        )
        .await;
    assert_eq!(limited.status, StatusCode::OK, "{}", limited.body);
}

/// How many clients `acme` holds across its realms.
async fn clients(harness: &Harness) -> u64 {
    let tenant = harness.find_tenant(TENANT).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let mut total = 0;
    for realm in tx.realms().list().await.unwrap() {
        total += tx.clients().count(realm.context()).await.unwrap();
    }
    tx.rollback().await.unwrap();
    total
}

fn user(username: &str) -> Value {
    json!({"username": username})
}

fn client(client_id: &str) -> Value {
    json!({"clientId": client_id, "oidc": {"redirectUris": ["https://app.example.com/callback"]}})
}

pub(crate) fn assert_quota_reached(answer: &Response) {
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    assert_eq!(answer.body["code"], QUOTA_REACHED);
}

#[tokio::test]
async fn creations_stop_at_the_tenant_s_quotas() {
    let harness = Harness::new().await;
    harness.add_realm(TENANT, MASTER).await;
    let admin = harness.admin().await;
    let tenant_admin = harness
        .token(TENANT, MASTER, &[management::role::REALM_ADMIN])
        .await;
    limit_acme(
        &harness,
        json!({"realms": 3, "clients": clients(&harness).await + 1, "users": 1}),
    )
    .await;

    let realms = format!("/t/{TENANT}/admin/v1/realms");
    let shop = harness
        .post(&realms, &tenant_admin, json!({"name": "shop"}))
        .await;
    assert_eq!(shop.status, StatusCode::CREATED, "{}", shop.body);
    assert_quota_reached(
        &harness
            .post(&realms, &tenant_admin, json!({"name": "outlet"}))
            .await,
    );

    limit_acme(
        &harness,
        json!({"clients": clients(&harness).await + 1, "users": 1}),
    )
    .await;
    let clients_path = admin_path("/clients");
    let web = harness.post(&clients_path, &admin, client("web")).await;
    assert_eq!(web.status, StatusCode::CREATED, "{}", web.body);
    assert_quota_reached(&harness.post(&clients_path, &admin, client("app")).await);

    let users = admin_path("/users");
    let jane = harness.post(&users, &admin, user("jane")).await;
    assert_eq!(jane.status, StatusCode::CREATED, "{}", jane.body);
    assert_quota_reached(&harness.post(&users, &admin, user("joe")).await);

    limit_acme(&harness, json!({"users": "unlimited"})).await;
    let joe = harness.post(&users, &admin, user("joe")).await;
    assert_eq!(
        joe.status,
        StatusCode::CREATED,
        "raised at once: {}",
        joe.body
    );
}

#[tokio::test]
async fn the_server_s_default_quotas_apply_unless_a_tenant_has_its_own() {
    let harness = Harness::configured(|state| {
        state.with_default_limits(TenantLimits {
            users: Some(Limit::At(0)),
            ..TenantLimits::default()
        })
    })
    .await;
    let admin = harness.admin().await;
    let users = admin_path("/users");
    assert_quota_reached(&harness.post(&users, &admin, user("jane")).await);

    limit_acme(&harness, json!({"users": 1})).await;
    let jane = harness.post(&users, &admin, user("jane")).await;
    assert_eq!(jane.status, StatusCode::CREATED, "{}", jane.body);
}

#[tokio::test]
async fn imports_count_what_they_would_create() {
    let harness = Harness::new().await;
    harness.add_realm(TENANT, MASTER).await;
    let admin = harness.admin().await;
    let tenant_admin = harness
        .token(TENANT, MASTER, &[management::role::REALM_ADMIN])
        .await;
    limit_acme(&harness, json!({"realms": 2, "users": 1})).await;

    assert_quota_reached(
        &harness
            .post(
                &format!("/t/{TENANT}/admin/v1/realm-imports"),
                &tenant_admin,
                json!({"version": 1, "realm": {"name": "shop"}}),
            )
            .await,
    );
    let users = |usernames: &[&str]| {
        json!({
            "version": 1,
            "realm": {"name": REALM},
            "users": usernames.iter().map(|username| user(username)).collect::<Vec<_>>(),
        })
    };
    for query in ["", "?dryRun=true"] {
        let imports = admin_path(&format!("/imports{query}"));
        assert_quota_reached(
            &harness
                .post(&imports, &admin, users(&["jane", "joe"]))
                .await,
        );
    }
    let jane = harness
        .post(&admin_path("/imports"), &admin, users(&["jane"]))
        .await;
    assert_eq!(jane.status, StatusCode::OK, "{}", jane.body);
}

#[tokio::test]
async fn tenant_admins_and_operators_read_the_tenant_s_usage() {
    let harness = Harness::new().await;
    harness.add_realm(TENANT, MASTER).await;
    let usage = format!("/t/{TENANT}/admin/v1/usage");
    let tenant_admin = harness
        .token(TENANT, MASTER, &[management::role::VIEW_REALMS])
        .await;
    let unlimited = harness.get(&usage, &tenant_admin).await;
    assert_eq!(unlimited.status, StatusCode::OK, "{}", unlimited.body);
    assert_eq!(unlimited.body["realms"], json!({"used": 2}));
    assert_eq!(unlimited.body["users"], json!({"used": 0}));
    assert_eq!(
        unlimited.body["clients"]["used"].as_u64(),
        Some(clients(&harness).await)
    );

    limit_acme(&harness, json!({"realms": 3, "users": 10})).await;
    let operator = harness
        .token(SYSTEM, ADMIN_REALM, &[management::role::VIEW_REALMS])
        .await;
    let limited = harness.get(&usage, &operator).await;
    assert_eq!(limited.status, StatusCode::OK, "{}", limited.body);
    assert_eq!(limited.body["realms"], json!({"used": 2, "limit": 3}));
    assert_eq!(limited.body["users"], json!({"used": 0, "limit": 10}));

    let realm_admin = harness.admin().await;
    assert_eq!(
        harness.get(&usage, &realm_admin).await.status,
        StatusCode::UNAUTHORIZED,
        "a realm's own tokens do not reach the tenant"
    );
}
