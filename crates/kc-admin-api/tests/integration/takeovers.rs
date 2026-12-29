//! What lesser admins could take over accounts with: credentials of clients whose service
//! accounts outrank them, providers whose e-mails the realm trusts, that grant admin roles or
//! that answer from elsewhere, exported secrets, the built-in clients admins sign in with and
//! the admin API scope.

use crate::common::{Harness, admin_path, created_id};
use axum::http::StatusCode;
use kc_model::vocabulary::account;
use kc_model::vocabulary::management::{self, role};
use kc_model::vocabulary::scope;
use serde_json::{Value, json};

use crate::common::{REALM, TENANT};

const SUPERIOR: &str = "error-superior";
const REALM_ADMIN_ONLY: &str = "error-realm-admin-only";
const ADMIN_ROLE_NOT_HELD: &str = "error-admin-role-not-held";

fn confidential_client(client_id: &str) -> Value {
    json!({
        "clientId": client_id,
        "authentication": {"method": "client_secret"},
        "oidc": {"grantTypes": ["client_credentials"]},
    })
}

async fn realm_admin_role(harness: &Harness, admin: &str) -> String {
    client_role(harness, admin, management::CLIENT_ID, role::REALM_ADMIN).await
}

/// The id of the role `name` of the client `client_id`.
async fn client_role(harness: &Harness, admin: &str, client_id: &str, name: &str) -> String {
    let clients = harness
        .get(
            &admin_path(&format!("/clients?clientId={client_id}")),
            admin,
        )
        .await;
    let client = clients.body["items"][0]["id"].as_str().unwrap().to_owned();
    let roles = harness
        .get(&admin_path(&format!("/clients/{client}/roles")), admin)
        .await;
    roles.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|found| found["name"] == name)
        .and_then(|found| found["id"].as_str())
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn admins_manage_no_clients_whose_service_accounts_outrank_them() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let robot = created_id(&harness, &admin, "/clients", confidential_client("robot")).await;
    let account = harness
        .get(
            &admin_path(&format!("/clients/{robot}/service-account-user")),
            &admin,
        )
        .await;
    let account = account.body["id"].as_str().unwrap().to_owned();
    let realm_admin = realm_admin_role(&harness, &admin).await;
    let granted = harness
        .put(
            &admin_path(&format!("/users/{account}/role-mappings/{realm_admin}")),
            &admin,
            json!({}),
        )
        .await;
    assert_eq!(granted.status, StatusCode::NO_CONTENT, "{}", granted.body);
    let worker = created_id(&harness, &admin, "/clients", confidential_client("worker")).await;
    let manager = harness.token(TENANT, REALM, &[role::MANAGE_CLIENTS]).await;

    let rotate = |client: &str| admin_path(&format!("/clients/{client}/secret"));
    let refused = harness.post(&rotate(&robot), &manager, Value::Null).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], SUPERIOR);
    let changed = harness
        .put(
            &admin_path(&format!("/clients/{robot}")),
            &manager,
            confidential_client("robot"),
        )
        .await;
    assert_eq!(changed.status, StatusCode::FORBIDDEN, "{}", changed.body);
    let rotated = harness.post(&rotate(&worker), &manager, Value::Null).await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    let by_realm_admin = harness.post(&rotate(&robot), &admin, Value::Null).await;
    assert_eq!(
        by_realm_admin.status,
        StatusCode::OK,
        "{}",
        by_realm_admin.body
    );
}

#[tokio::test]
async fn only_realm_admins_trust_providers_e_mails() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness
        .token(TENANT, REALM, &[role::MANAGE_IDENTITY_PROVIDERS])
        .await;
    let provider = |alias: &str, trusted: bool| {
        json!({
            "alias": alias,
            "trustEmail": trusted,
            "config": {"type": "oidc", "issuer": "https://idp.example.com", "clientId": "kikkuroku",
                       "clientAuthentication": {"method": "client_secret_post", "secret": "s3cret"}},
        })
    };
    let path = admin_path("/identity-providers");
    let trusted = harness.post(&path, &manager, provider("corp", true)).await;
    assert_eq!(trusted.status, StatusCode::FORBIDDEN, "{}", trusted.body);
    assert_eq!(trusted.body["code"], REALM_ADMIN_ONLY);
    let plain = harness.post(&path, &manager, provider("corp", false)).await;
    assert_eq!(plain.status, StatusCode::CREATED, "{}", plain.body);
    let id = plain.body["id"].as_str().unwrap();
    let path = admin_path(&format!("/identity-providers/{id}"));
    let turned = harness.put(&path, &manager, provider("corp", true)).await;
    assert_eq!(turned.status, StatusCode::FORBIDDEN, "{}", turned.body);
    let by_realm_admin = harness.put(&path, &admin, provider("corp", true)).await;
    assert_eq!(
        by_realm_admin.status,
        StatusCode::OK,
        "{}",
        by_realm_admin.body
    );
    let kept = harness.put(&path, &manager, provider("corp", true)).await;
    assert_eq!(
        kept.status,
        StatusCode::OK,
        "a trust realm admins gave stays: {}",
        kept.body
    );
}

fn corp_provider(issuer: &str, secret: &str) -> Value {
    json!({
        "alias": "corp",
        "config": {"type": "oidc", "issuer": issuer, "clientId": "kikkuroku",
                   "clientAuthentication": {"method": "client_secret_post", "secret": secret}},
    })
}

#[tokio::test]
async fn only_realm_admins_point_providers_elsewhere() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness
        .token(TENANT, REALM, &[role::MANAGE_IDENTITY_PROVIDERS])
        .await;
    let providers = admin_path("/identity-providers");
    let created = harness
        .post(
            &providers,
            &manager,
            corp_provider("https://idp.example.com", "s3cret"),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let path = admin_path(&format!(
        "/identity-providers/{}",
        created.body["id"].as_str().unwrap()
    ));
    let mut renamed = corp_provider("https://idp.example.com", "rotated");
    renamed["displayName"] = json!("Corporate sign-in");
    let changed = harness.put(&path, &manager, renamed).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let elsewhere = corp_provider("https://attacker.example", "theirs");
    let refused = harness.put(&path, &manager, elsewhere.clone()).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], REALM_ADMIN_ONLY);
    let by_realm_admin = harness.put(&path, &admin, elsewhere).await;
    assert_eq!(
        by_realm_admin.status,
        StatusCode::OK,
        "{}",
        by_realm_admin.body
    );
}

#[tokio::test]
async fn only_realm_admins_run_providers_that_grant_admin_roles() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness
        .token(TENANT, REALM, &[role::MANAGE_IDENTITY_PROVIDERS])
        .await;
    let providers = admin_path("/identity-providers");
    let mut granting = corp_provider("https://idp.example.com", "s3cret");
    granting["adminRoles"] = json!("allowed");
    let refused = harness.post(&providers, &manager, granting.clone()).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], REALM_ADMIN_ONLY);
    let created = harness.post(&providers, &admin, granting.clone()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let path = admin_path(&format!(
        "/identity-providers/{}",
        created.body["id"].as_str().unwrap()
    ));
    granting["displayName"] = json!("Corporate sign-in");
    let changed = harness.put(&path, &manager, granting).await;
    assert_eq!(changed.status, StatusCode::FORBIDDEN, "{}", changed.body);
    let deleted = harness.delete(&path, &manager).await;
    assert_eq!(deleted.status, StatusCode::FORBIDDEN, "{}", deleted.body);
    let by_realm_admin = harness.delete(&path, &admin).await;
    assert_eq!(by_realm_admin.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn only_realm_admins_export_secrets() {
    let harness = Harness::new().await;
    let transferring = harness
        .token(
            TENANT,
            REALM,
            &[role::MANAGE_REALM, role::MANAGE_CLIENTS, role::MANAGE_USERS],
        )
        .await;
    let admin = harness.admin().await;
    for exported in ["/document", "/document/users"] {
        let document = |query: &str| admin_path(&format!("{exported}{query}"));
        let plain = harness.get(&document(""), &transferring).await;
        assert_eq!(plain.status, StatusCode::FORBIDDEN, "{exported}");
        let secrets = harness.get(&document("?secrets=true"), &transferring).await;
        assert_eq!(secrets.status, StatusCode::FORBIDDEN, "{exported}");
        let by_realm_admin = harness.get(&document("?secrets=true"), &admin).await;
        assert_eq!(by_realm_admin.status, StatusCode::OK, "{exported}");
    }
}

#[tokio::test]
async fn only_realm_admins_change_the_built_in_clients() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness.token(TENANT, REALM, &[role::MANAGE_CLIENTS]).await;
    let found = harness
        .get(&admin_path("/clients?clientId=admin-cli"), &admin)
        .await;
    let admin_cli = found.body["items"][0].clone();
    let path = admin_path(&format!("/clients/{}", admin_cli["id"].as_str().unwrap()));
    let redirected = json!({
        "clientId": "admin-cli",
        "oidc": {"redirectUris": ["https://attacker.example/callback"]},
    });
    let refused = harness.put(&path, &manager, redirected).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], REALM_ADMIN_ONLY);
}

/// The id of the realm's `admin-api` scope, by its name.
async fn admin_api_scope(harness: &Harness, admin: &str) -> String {
    let scopes = harness.get(&admin_path("/client-scopes"), admin).await;
    scopes.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|scope| scope["name"] == scope::ADMIN_API)
        .and_then(|scope| scope["id"].as_str())
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn only_realm_admins_let_clients_reach_the_admin_api() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness.token(TENANT, REALM, &[role::MANAGE_CLIENTS]).await;
    let admin_api = admin_api_scope(&harness, &admin).await;
    let mut bound = confidential_client("app");
    bound["clientScopes"] = json!({admin_api.clone(): "default"});
    let refused = harness.post(&admin_path("/clients"), &manager, bound).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], REALM_ADMIN_ONLY);

    let app = created_id(&harness, &manager, "/clients", confidential_client("app")).await;
    let path = admin_path(&format!("/clients/{app}"));
    let mut bound = harness.get(&path, &manager).await.body;
    bound["clientScopes"][admin_api.as_str()] = json!("optional");
    let refused = harness.put(&path, &manager, bound.clone()).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], REALM_ADMIN_ONLY);
    let granted = harness.put(&path, &admin, bound.clone()).await;
    assert_eq!(granted.status, StatusCode::OK, "{}", granted.body);
}

#[tokio::test]
async fn only_realm_admins_change_clients_that_reach_the_admin_api() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness.token(TENANT, REALM, &[role::MANAGE_CLIENTS]).await;
    let admin_api = admin_api_scope(&harness, &admin).await;
    let mut portal = confidential_client("portal");
    portal["clientScopes"] = json!({admin_api: "default"});
    let portal = created_id(&harness, &admin, "/clients", portal).await;
    let path = admin_path(&format!("/clients/{portal}"));
    let mut repointed = harness.get(&path, &manager).await.body;
    repointed["oidc"]["redirectUris"] = json!(["https://attacker.example/callback"]);
    let realm_admin = realm_admin_role(&harness, &admin).await;
    let audience = json!({"mapping": {"type": "custom_audience", "audience": "elsewhere"}});
    let mapper = format!("{path}/protocol-mappers/elsewhere");
    let mapping = format!("{path}/scope-mappings/{realm_admin}");
    let secret = format!("{path}/secret");

    for (what, refused) in [
        (
            "update",
            harness.put(&path, &manager, repointed.clone()).await,
        ),
        ("secret", harness.post(&secret, &manager, json!({})).await),
        (
            "mapper",
            harness.put(&mapper, &manager, audience.clone()).await,
        ),
        ("mapping", harness.put(&mapping, &manager, json!({})).await),
        ("delete", harness.delete(&path, &manager).await),
    ] {
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "{what}: {}",
            refused.body
        );
        assert_eq!(refused.body["code"], REALM_ADMIN_ONLY, "{what}");
    }
    for (what, done) in [
        ("update", harness.put(&path, &admin, repointed).await),
        ("secret", harness.post(&secret, &admin, json!({})).await),
        ("mapper", harness.put(&mapper, &admin, audience).await),
        ("mapping", harness.put(&mapping, &admin, json!({})).await),
        ("delete", harness.delete(&path, &admin).await),
    ] {
        assert!(done.status.is_success(), "{what}: {}", done.body);
    }

    let plain = created_id(&harness, &manager, "/clients", confidential_client("app")).await;
    let path = admin_path(&format!("/clients/{plain}"));
    let mut described = harness.get(&path, &manager).await.body;
    described["description"] = json!("no way to the admin API");
    let changed = harness.put(&path, &manager, described).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
}

#[tokio::test]
async fn only_realm_admins_change_the_admin_api_scope_and_hand_it_out() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness
        .token(TENANT, REALM, &[role::MANAGE_REALM, role::MANAGE_CLIENTS])
        .await;
    let admin_api = admin_api_scope(&harness, &admin).await;
    let scope = admin_path(&format!("/client-scopes/{admin_api}"));
    let admin_cli = harness
        .get(&admin_path("/clients?clientId=admin-cli"), &admin)
        .await;
    let admin_cli = admin_cli.body["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let audience = json!({"mapping": {"type": "custom_audience", "audience": "elsewhere"}});
    let mut renamed = harness.get(&scope, &admin).await.body;
    renamed["name"] = json!("not-admin-api");
    for (path, body) in [
        (scope.clone(), Some(renamed)),
        (
            format!("{scope}/protocol-mappers/elsewhere"),
            Some(audience.clone()),
        ),
        (
            admin_path(&format!("/clients/{admin_cli}/protocol-mappers/elsewhere")),
            Some(audience),
        ),
        (
            admin_path("/settings/default-client-scopes"),
            Some(json!({"clientScopes": {admin_api.clone(): "optional"}})),
        ),
        (
            admin_path("/settings/client-registration"),
            Some(json!({"anonymous": [], "authenticated": [
                {"type": "allowed_scopes", "scopes": [scope::ADMIN_API], "realmDefaults": true},
            ]})),
        ),
        (scope.clone(), None),
    ] {
        let refused = match body {
            Some(body) => harness.put(&path, &manager, body).await,
            None => harness.delete(&path, &manager).await,
        };
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "{path}: {}",
            refused.body
        );
        assert_eq!(refused.body["code"], REALM_ADMIN_ONLY, "{path}");
    }
}

fn hardcoded_role(role: &str) -> Value {
    json!({"mapping": {"type": "hardcoded_role", "role": role}})
}

#[tokio::test]
async fn mappers_put_into_tokens_only_roles_their_author_may_hand_out() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness.token(TENANT, REALM, &[role::MANAGE_CLIENTS]).await;
    let app = created_id(&harness, &manager, "/clients", confidential_client("app")).await;
    let realm_admin = realm_admin_role(&harness, &admin).await;
    let manage_account = client_role(
        &harness,
        &admin,
        account::CLIENT_ID,
        account::role::MANAGE_ACCOUNT,
    )
    .await;
    let own = harness
        .post(
            &admin_path(&format!("/clients/{app}/roles")),
            &manager,
            json!({"name": "reader"}),
        )
        .await;
    assert_eq!(own.status, StatusCode::CREATED, "{}", own.body);
    let own = own.body["id"].as_str().unwrap().to_owned();
    let mapper = |name: &str| admin_path(&format!("/clients/{app}/protocol-mappers/{name}"));

    for (name, role, code) in [
        ("admin", &realm_admin, ADMIN_ROLE_NOT_HELD),
        ("account", &manage_account, REALM_ADMIN_ONLY),
    ] {
        let refused = harness
            .put(&mapper(name), &manager, hardcoded_role(role))
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
        assert_eq!(refused.body["code"], code);
        let granted = harness
            .put(&mapper(name), &admin, hardcoded_role(role))
            .await;
        assert_eq!(granted.status, StatusCode::CREATED, "{}", granted.body);
        let rewritten = harness
            .put(&mapper(name), &manager, hardcoded_role(role))
            .await;
        assert_eq!(
            rewritten.status,
            StatusCode::FORBIDDEN,
            "{}",
            rewritten.body
        );
    }
    let harmless = harness
        .put(&mapper("reader"), &manager, hardcoded_role(&own))
        .await;
    assert_eq!(harmless.status, StatusCode::CREATED, "{}", harmless.body);
}

#[tokio::test]
async fn client_scopes_map_only_roles_and_audiences_their_author_may_grant() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness.token(TENANT, REALM, &[role::MANAGE_REALM]).await;
    let shared = created_id(
        &harness,
        &manager,
        "/client-scopes",
        json!({"name": "shared"}),
    )
    .await;
    let other = created_id(&harness, &admin, "/clients", confidential_client("other")).await;
    let realm_admin = realm_admin_role(&harness, &admin).await;
    let path = admin_path(&format!("/client-scopes/{shared}/protocol-mappers/added"));
    let audience = json!({"mapping": {"type": "client_audience", "client": other}});
    for mapper in [hardcoded_role(&realm_admin), audience] {
        let refused = harness.put(&path, &manager, mapper.clone()).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
        assert_eq!(refused.body["code"], ADMIN_ROLE_NOT_HELD);
        let granted = harness.put(&path, &admin, mapper).await;
        assert!(granted.status.is_success(), "{}", granted.body);
    }
}

#[tokio::test]
async fn mappers_name_as_audience_only_clients_their_author_may_manage() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness.token(TENANT, REALM, &[role::MANAGE_CLIENTS]).await;
    let app = created_id(&harness, &manager, "/clients", confidential_client("app")).await;
    let other = created_id(&harness, &manager, "/clients", confidential_client("other")).await;
    let admin_api = admin_api_scope(&harness, &admin).await;
    let mut portal = confidential_client("portal");
    portal["clientScopes"] = json!({admin_api: "default"});
    let portal = created_id(&harness, &admin, "/clients", portal).await;
    let mapper = |name: &str| admin_path(&format!("/clients/{app}/protocol-mappers/{name}"));
    let by_id = |client: &str| json!({"mapping": {"type": "client_audience", "client": client}});
    let by_name =
        |audience: &str| json!({"mapping": {"type": "custom_audience", "audience": audience}});

    for (name, audience) in [("by-id", by_id(&portal)), ("by-name", by_name("portal"))] {
        let refused = harness.put(&mapper(name), &manager, audience.clone()).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
        assert_eq!(refused.body["code"], REALM_ADMIN_ONLY);
        let granted = harness.put(&mapper(name), &admin, audience).await;
        assert_eq!(granted.status, StatusCode::CREATED, "{}", granted.body);
    }
    for (name, audience) in [
        ("other", by_id(&other)),
        ("other-by-name", by_name("other")),
        ("resource", by_name("https://api.example.com")),
    ] {
        let granted = harness.put(&mapper(name), &manager, audience).await;
        assert_eq!(granted.status, StatusCode::CREATED, "{}", granted.body);
    }
}

#[tokio::test]
async fn only_realm_admins_let_clients_carry_account_roles() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness.token(TENANT, REALM, &[role::MANAGE_CLIENTS]).await;
    let app = created_id(&harness, &manager, "/clients", confidential_client("app")).await;
    let manage_account = client_role(
        &harness,
        &admin,
        account::CLIENT_ID,
        account::role::MANAGE_ACCOUNT,
    )
    .await;
    let realm_admin = realm_admin_role(&harness, &admin).await;
    let mapping = |role: &str| admin_path(&format!("/clients/{app}/scope-mappings/{role}"));

    let refused = harness
        .put(&mapping(&manage_account), &manager, Value::Null)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], REALM_ADMIN_ONLY);
    let refused = harness
        .put(&mapping(&realm_admin), &manager, Value::Null)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], ADMIN_ROLE_NOT_HELD);
    let granted = harness
        .put(&mapping(&manage_account), &admin, Value::Null)
        .await;
    assert_eq!(granted.status, StatusCode::NO_CONTENT, "{}", granted.body);
}

#[tokio::test]
async fn account_roles_reach_clients_through_no_side_door() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let manager = harness
        .token(TENANT, REALM, &[role::MANAGE_CLIENTS, role::MANAGE_USERS])
        .await;
    let manage_account = client_role(
        &harness,
        &admin,
        account::CLIENT_ID,
        account::role::MANAGE_ACCOUNT,
    )
    .await;
    let refused = |response: crate::common::Response, what: &str| {
        assert_eq!(
            response.status,
            StatusCode::FORBIDDEN,
            "{what}: {}",
            response.body
        );
        assert_eq!(response.body["code"], REALM_ADMIN_ONLY, "{what}");
    };

    let app = created_id(&harness, &manager, "/clients", confidential_client("app")).await;
    let own = harness
        .post(
            &admin_path(&format!("/clients/{app}/roles")),
            &manager,
            json!({"name": "reader"}),
        )
        .await;
    let own = own.body["id"].as_str().unwrap().to_owned();
    let composite = admin_path(&format!(
        "/clients/{app}/roles/{own}/composites/{manage_account}"
    ));
    refused(
        harness.put(&composite, &manager, json!({})).await,
        "composite",
    );

    let service_account = harness
        .get(
            &admin_path(&format!("/clients/{app}/service-account-user")),
            &manager,
        )
        .await;
    let service_account = service_account.body["id"].as_str().unwrap().to_owned();
    let mapping = admin_path(&format!(
        "/users/{service_account}/role-mappings/{manage_account}"
    ));
    refused(
        harness.put(&mapping, &manager, json!({})).await,
        "service account",
    );

    let scope = created_id(
        &harness,
        &admin,
        "/client-scopes",
        json!({"name": "self-service"}),
    )
    .await;
    let mapped = harness
        .put(
            &admin_path(&format!(
                "/client-scopes/{scope}/scope-mappings/{manage_account}"
            )),
            &admin,
            json!({}),
        )
        .await;
    assert_eq!(mapped.status, StatusCode::NO_CONTENT, "{}", mapped.body);
    let mut bound = confidential_client("bound");
    bound["clientScopes"] = json!({scope.clone(): "default"});
    refused(
        harness.post(&admin_path("/clients"), &manager, bound).await,
        "created bound",
    );
    let path = admin_path(&format!("/clients/{app}"));
    let mut rebound = harness.get(&path, &manager).await.body;
    rebound["clientScopes"][scope.as_str()] = json!("optional");
    refused(
        harness.put(&path, &manager, rebound.clone()).await,
        "bound later",
    );
    let granted = harness.put(&path, &admin, rebound).await;
    assert_eq!(granted.status, StatusCode::OK, "{}", granted.body);
}

/// The id of the role `name` created at the path `roles`.
async fn created_role(harness: &Harness, admin: &str, roles: &str, name: &str) -> String {
    let created = harness.post(roles, admin, json!({"name": name})).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn mappers_write_no_roles_under_another_name() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let app = created_id(&harness, &admin, "/clients", confidential_client("app")).await;
    let mapper = |name: &str| admin_path(&format!("/clients/{app}/protocol-mappers/{name}"));
    let hardcoded = |path: &str| {
        json!({"mapping": {"type": "hardcoded", "value": role::REALM_ADMIN,
                           "claim": {"path": path}}})
    };
    for path in [
        "realm_access.roles",
        "resource_access.realm-management.roles",
    ] {
        let refused = harness
            .put(&mapper("forged"), &admin, hardcoded(path))
            .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert_eq!(refused.fields(), ["mapping.claim"]);
    }
    let groups = json!({"mapping": {"type": "groups", "claim": "realm_access.roles",
                                    "fullPath": false}});
    let refused = harness.put(&mapper("groups"), &admin, groups).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    let stored = harness
        .put(&mapper("tier"), &admin, hardcoded("tier"))
        .await;
    assert_eq!(stored.status, StatusCode::CREATED, "{}", stored.body);

    let roles = admin_path(&format!("/clients/{app}/roles"));
    let reader = created_role(&harness, &admin, &roles, "reader").await;
    created_role(&harness, &admin, &roles, "writer").await;
    let renamed =
        |name: &str| json!({"mapping": {"type": "role_rename", "role": reader, "name": name}});
    let refused = harness
        .put(&mapper("rename"), &admin, renamed("writer"))
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.fields(), ["mapping.name"]);
    let stored = harness
        .put(&mapper("rename"), &admin, renamed("viewer"))
        .await;
    assert_eq!(stored.status, StatusCode::CREATED, "{}", stored.body);
}
