use crate::common::{Harness, TENANT, TEST_HASHING};
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use axum::http::{Method, StatusCode};
use kc_admin_api::transfer::DocumentFormat;
use kc_crypto::HashVerifiers;
use kc_model::vocabulary::management;
use kc_model::{CredentialData, CredentialKind};
use serde_json::{Value, json};

const MASTER: &str = "master";
const SECRET: &str = "a-secret-of-at-least-thirty-two-characters";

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

fn document() -> Value {
    let hash = TEST_HASHING.hash("jane's password").unwrap();
    json!({
        "version": 1,
        "realm": {"name": "shop", "displayName": "Shop"},
        "clientScopes": [{
            "name": "billing",
            "scopeMappings": {"realm": ["reader"]},
            "protocolMappers": {"plan": {"mapping": {"type": "user_attribute", "attribute": "plan",
                                                     "claim": {"path": "plan"}}}},
        }],
        "roles": [{"name": "admin", "composites": {"realm": ["reader"]},
                   "supervises": {"realm": ["reader"], "clients": {"web": ["editor"]}}},
                  {"name": "reader"}],
        "clients": [
            {"clientId": "web", "oidc": {"redirectUris": ["https://shop.example.com/cb"]},
             "clientScopes": {"billing": "default"},
             "roles": [{"name": "editor"}]},
            {"clientId": "backend",
             "authentication": {"method": "client_secret", "secret": SECRET},
             "oidc": {"grantTypes": ["client_credentials"]},
             "serviceAccountRoles": {"realm": ["admin"]}},
        ],
        "groups": [{"name": "staff", "roles": {"clients": {"web": ["editor"]}},
                    "subGroups": [{"name": "leads"}]}],
        "users": [{"username": "jane", "email": "jane@example.com",
                   "password": {"hash": hash.as_phc()},
                   "roles": {"realm": ["reader"]}, "groups": ["/staff/leads"]},
                  {"username": "joe", "password": {"value": "joe's plain password"}}],
    })
}

/// `document` with policies over its user and roles and permissions they select admins for,
/// an identity provider with a mapper granting a role, an organization signing in through it
/// with jane as a member, and texts.
fn governed() -> Value {
    let mut governed = document();
    governed["realm"]["organizationsEnabled"] = json!(true);
    governed["organizations"] = json!([{
        "alias": "acme", "name": "Acme",
        "domains": {"acme.example": {"verified": true, "identityProvider": "corp",
                                     "autoRedirect": true}},
        "identityProviders": {"corp": {"autoMembership": true, "membershipType": "managed"}},
        "groups": [{"name": "buyers", "roles": {"realm": ["reader"]},
                    "subGroups": [{"name": "leads"}]}],
    }]);
    governed["users"][0]["organizations"] = json!({"acme": {
        "membershipType": "managed", "admin": "manage", "groups": ["/buyers/leads"],
    }});
    governed["localization"] = json!({"de": {"login-title": "Anmelden"}});
    governed["identityProviders"] = json!([{
        "alias": "corp", "displayName": "Corp", "firstBrokerLoginFlow": "browser",
        "config": {"type": "oidc", "issuer": "https://idp.example", "clientId": "shop",
                   "clientAuthentication": {"method": "client_secret_post", "secret": "upstream"}},
        "mappers": {"readers": {"mapping": {"type": "claim_to_role", "claim": "groups",
                                            "value": "readers", "role": {"name": "reader"}}}},
    }]);
    governed["users"][0]["federatedIdentities"] =
        json!({"corp": {"userId": "jane-at-corp", "userName": "jane"}});
    governed["users"][0]["consents"] = json!({"web": ["billing"]});
    governed["policies"] = json!([
        {"name": "acme-members", "rule": {"organizations": ["acme"]}},
        {"name": "auditors", "rule": {"users": ["jane"]}},
        {"name": "readers", "rule": {"roles": {"required": {"realm": ["reader"]}}}},
        {"name": "trusted", "logic": "negative",
         "rule": {"aggregate": {"policies": ["auditors", "readers"], "strategy": "affirmative"}}},
    ]);
    governed["permissions"] = json!([
        {"name": "audit-staff",
         "grant": {"groups": {"targets": {"subtrees": ["/staff"]},
                              "access": ["view", "view_members"]}},
         "policies": ["trusted"]},
        {"name": "web-roles",
         "grant": {"roles": {"targets": {"only": [{"client": "web", "name": "editor"}]},
                             "access": ["map_role"]}},
         "effect": "deny", "policies": ["auditors"]},
    ]);
    governed
}

fn names(listed: &Value) -> Vec<&str> {
    listed
        .as_array()
        .or_else(|| listed["items"].as_array())
        .unwrap()
        .iter()
        .filter_map(|item| item["name"].as_str().or_else(|| item["clientId"].as_str()))
        .collect()
}

async fn id_of(harness: &Harness, admin: &str, path: &str, name: &str) -> String {
    let listed = harness.get(&shop(path), admin).await;
    listed.body["items"]
        .as_array()
        .or_else(|| listed.body.as_array())
        .unwrap()
        .iter()
        .find(|item| item["name"] == name || item["clientId"] == name || item["username"] == name)
        .and_then(|item| item["id"].as_str())
        .unwrap_or_else(|| panic!("{name} not in {}", listed.body))
        .to_owned()
}

#[tokio::test]
async fn realm_documents_are_imported_in_one_go() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;

    let imported = harness.post(&imports(""), &admin, document()).await;
    assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.body);
    assert_eq!(imported.body["realm"]["displayName"], "Shop");
    assert_eq!(imported.body["dryRun"], false);
    assert_eq!(imported.body["created"].as_array().unwrap().len(), 10);

    let admin_role = id_of(&harness, &admin, "/roles", "admin").await;
    let composites = harness
        .get(&shop(&format!("/roles/{admin_role}/composites")), &admin)
        .await;
    assert_eq!(names(&composites.body), ["reader"]);

    let billing = id_of(&harness, &admin, "/client-scopes", "billing").await;
    let mappings = harness
        .get(
            &shop(&format!("/client-scopes/{billing}/scope-mappings")),
            &admin,
        )
        .await;
    assert_eq!(names(&mappings.body), ["reader"]);
    let mappers = harness
        .get(
            &shop(&format!("/client-scopes/{billing}/protocol-mappers")),
            &admin,
        )
        .await;
    assert_eq!(mappers.body[0]["name"], "plan");

    let backend = id_of(&harness, &admin, "/clients", "backend").await;
    let account = harness
        .get(
            &shop(&format!("/clients/{backend}/service-account-user")),
            &admin,
        )
        .await;
    assert_eq!(account.status, StatusCode::OK, "{}", account.body);
    let account_roles = harness
        .get(
            &shop(&format!(
                "/users/{}/role-mappings",
                account.body["id"].as_str().unwrap()
            )),
            &admin,
        )
        .await;
    assert_eq!(names(&account_roles.body), ["admin"]);

    let leads = harness
        .get(&shop("/group-by-path/staff/leads"), &admin)
        .await;
    assert_eq!(leads.status, StatusCode::OK, "{}", leads.body);
    let jane = id_of(&harness, &admin, "/users", "jane").await;
    let groups = harness
        .get(&shop(&format!("/users/{jane}/groups")), &admin)
        .await;
    assert_eq!(groups.body[0]["path"], "/staff/leads");
    let roles = harness
        .get(&shop(&format!("/users/{jane}/role-mappings")), &admin)
        .await;
    assert_eq!(names(&roles.body), ["reader"]);

    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, "shop").await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let credentials = tx
        .credentials()
        .list_for_user(realm.context(), jane.parse().unwrap())
        .await
        .unwrap();
    assert_eq!(credentials[0].kind(), CredentialKind::Password);
    let CredentialData::Password(hash) = &credentials[0].data else {
        panic!("expected a password");
    };
    assert!(HashVerifiers::built_in().verify(hash, "jane's password"));
    let joe = id_of(&harness, &admin, "/users", "joe").await;
    let credentials = tx
        .credentials()
        .list_for_user(realm.context(), joe.parse().unwrap())
        .await
        .unwrap();
    let CredentialData::Password(hash) = &credentials[0].data else {
        panic!("expected a password");
    };
    assert!(HashVerifiers::built_in().verify(hash, "joe's plain password"));
}

#[tokio::test]
async fn dry_runs_report_the_plan_and_keep_nothing() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;

    let planned = harness
        .post(&imports("?dryRun=true"), &admin, document())
        .await;
    assert_eq!(planned.status, StatusCode::OK, "{}", planned.body);
    assert_eq!(planned.body["dryRun"], true);
    assert_eq!(
        planned.body["created"][0],
        json!({"kind": "client_scope", "name": "billing"})
    );
    assert_eq!(
        harness.get(&shop(""), &admin).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn failed_imports_leave_no_realm_behind() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let broken = json!({
        "version": 1,
        "realm": {"name": "shop"},
        "users": [{"username": "jane", "roles": {"realm": ["ghost"]}}],
    });

    let refused = harness.post(&imports(""), &admin, broken).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.fields(), ["users[0].roles"]);
    assert_eq!(refused.body["errors"][0]["parameters"], json!(["ghost"]));
    assert_eq!(
        harness.get(&shop(""), &admin).await.status,
        StatusCode::NOT_FOUND
    );
    let unsupported = harness
        .post(
            &imports(""),
            &admin,
            json!({"version": 2, "realm": {"name": "shop"}}),
        )
        .await;
    assert_eq!(unsupported.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn built_in_entities_are_refused_or_skipped() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let with_built_in = || {
        json!({
            "version": 1,
            "realm": {"name": "shop"},
            "clientScopes": [{"name": "profile"}, {"name": "billing"}],
        })
    };

    let refused = harness.post(&imports(""), &admin, with_built_in()).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.fields(), ["clientScopes[0].name"]);
    let skipped = harness
        .post(&imports("?strategy=skip"), &admin, with_built_in())
        .await;
    assert_eq!(skipped.status, StatusCode::CREATED, "{}", skipped.body);
    assert_eq!(
        skipped.body["skipped"],
        json!([{"kind": "client_scope", "name": "profile"}])
    );
    assert_eq!(
        skipped.body["created"],
        json!([{"kind": "client_scope", "name": "billing"}])
    );
}

#[tokio::test]
async fn only_tenant_admins_import_realms() {
    let harness = Harness::new().await;
    harness.add_realm(TENANT, MASTER).await;
    let realm_admin = harness.admin().await;
    let viewer = harness
        .token(TENANT, MASTER, &[management::role::VIEW_REALM])
        .await;
    assert_eq!(
        harness
            .post(&imports(""), &realm_admin, document())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        harness.post(&imports(""), &viewer, document()).await.status,
        StatusCode::FORBIDDEN
    );
}

fn shop_imports(query: &str) -> String {
    shop(&format!("/imports{query}"))
}

/// `document()` a release later: `admin` and `/staff/leads` are gone, `web` has a new role and
/// the service account of `backend` holds `reader` instead of `admin`.
fn next_release() -> Value {
    json!({
        "version": 1,
        "realm": {"name": "shop", "displayName": "Shop v2"},
        "clientScopes": [{"name": "billing", "scopeMappings": {"realm": ["reader"]},
            "protocolMappers": {"plan": {"mapping": {"type": "user_attribute", "attribute": "plan",
                                                     "claim": {"path": "plan"}}}}}],
        "roles": [{"name": "reader"}],
        "clients": [
            {"clientId": "web", "oidc": {"redirectUris": ["https://shop.example.com/cb"]},
             "clientScopes": {"billing": "default"},
             "roles": [{"name": "editor"}, {"name": "viewer"}]},
            {"clientId": "backend",
             "authentication": {"method": "client_secret", "secret": SECRET},
             "oidc": {"grantTypes": ["client_credentials"]},
             "serviceAccountRoles": {"realm": ["reader"]}},
        ],
        "groups": [{"name": "staff", "roles": {"clients": {"web": ["editor"]}}}],
        "users": [{"username": "jane"}],
    })
}

#[tokio::test]
async fn documents_converge_existing_realms() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let created = harness.post(&imports(""), &admin, document()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let converge = "?strategy=overwrite&prune=true";

    let planned = harness
        .post(
            &shop_imports(&format!("{converge}&dryRun=true")),
            &admin,
            next_release(),
        )
        .await;
    assert_eq!(planned.status, StatusCode::OK, "{}", planned.body);
    assert_eq!(
        planned.body["deleted"],
        json!([{"kind": "role", "name": "admin"}, {"kind": "group", "path": "/staff/leads"}])
    );
    assert!(names(&harness.get(&shop("/roles"), &admin).await.body).contains(&"admin"));

    let applied = harness
        .post(&shop_imports(converge), &admin, next_release())
        .await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.body);
    assert_eq!(applied.body["realm"]["displayName"], "Shop v2");
    assert_eq!(
        applied.body["created"],
        json!([{"kind": "role", "client": "web", "name": "viewer"}])
    );
    assert_eq!(
        applied.body["updated"],
        json!([{"kind": "realm", "name": "shop"}, {"kind": "client", "clientId": "backend"}])
    );
    assert_eq!(
        applied.body["skipped"],
        json!([{"kind": "user", "username": "jane"}])
    );
    let roles = harness.get(&shop("/roles"), &admin).await;
    assert!(!names(&roles.body).contains(&"admin"), "{}", roles.body);
    assert_eq!(
        harness
            .get(&shop("/group-by-path/staff/leads"), &admin)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let backend = id_of(&harness, &admin, "/clients", "backend").await;
    let account = harness
        .get(
            &shop(&format!("/clients/{backend}/service-account-user")),
            &admin,
        )
        .await;
    let account_roles = harness
        .get(
            &shop(&format!(
                "/users/{}/role-mappings",
                account.body["id"].as_str().unwrap()
            )),
            &admin,
        )
        .await;
    assert_eq!(names(&account_roles.body), ["reader"]);
    assert_eq!(
        harness.get(&shop(""), &admin).await.body["displayName"],
        "Shop v2"
    );

    let again = harness
        .post(&shop_imports(converge), &admin, next_release())
        .await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    for changed in ["created", "updated", "deleted"] {
        assert_eq!(again.body[changed], json!([]), "{changed}: {}", again.body);
    }
}

#[tokio::test]
async fn realm_imports_into_existing_realms_need_realm_admins() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let created = harness.post(&imports(""), &admin, document()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let managers = harness
        .token(
            TENANT,
            "shop",
            &[
                management::role::MANAGE_REALM,
                management::role::MANAGE_CLIENTS,
                management::role::MANAGE_USERS,
            ],
        )
        .await;
    let realm_admin = harness
        .token(TENANT, "shop", &[management::role::REALM_ADMIN])
        .await;

    let refused = harness
        .post(&shop_imports("?strategy=skip"), &managers, document())
        .await;
    assert_eq!(
        refused.status,
        StatusCode::FORBIDDEN,
        "an import can hand out any role, so managing the parts is not enough"
    );
    let skipped = harness
        .post(&shop_imports("?strategy=skip"), &realm_admin, document())
        .await;
    assert_eq!(skipped.status, StatusCode::OK, "{}", skipped.body);
    assert_eq!(skipped.body["created"], json!([]));
    let conflicting = harness
        .post(&shop_imports(""), &realm_admin, document())
        .await;
    assert_eq!(conflicting.status, StatusCode::BAD_REQUEST);
    assert_eq!(conflicting.fields()[0], "clientScopes[0].name");
}

/// `document` for the realm `name`.
fn renamed(document: &Value, name: &str) -> Value {
    let mut renamed = document.clone();
    renamed["realm"]["name"] = json!(name);
    renamed
}

#[tokio::test]
async fn exported_documents_import_into_equal_realms() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let created = harness.post(&imports(""), &admin, governed()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let exported = harness
        .get(&shop("/document?users=true&secrets=true"), &admin)
        .await;
    assert_eq!(exported.status, StatusCode::OK, "{}", exported.body);
    let document = exported.body;
    assert_eq!(names(&document["clients"]), ["backend", "web"]);
    assert_eq!(names(&document["clientScopes"]), ["billing"]);
    assert_eq!(names(&document["roles"]), ["admin", "reader"]);
    assert_eq!(
        names(&document["policies"]),
        ["acme-members", "auditors", "readers", "trusted"]
    );
    assert_eq!(
        document["policies"][0]["rule"],
        json!({"organizations": ["acme"]})
    );
    assert_eq!(
        names(&document["permissions"]),
        ["audit-staff", "web-roles"]
    );
    assert_eq!(
        document["roles"][0]["supervises"],
        json!({"realm": ["reader"], "clients": {"web": ["editor"]}})
    );
    assert!(
        document["clients"][0]["authentication"]["secret"]["hash"]
            .as_str()
            .is_some_and(|hash| hash.starts_with("$sha256$"))
    );
    assert_eq!(document["users"][0]["groups"], json!(["/staff/leads"]));
    assert_eq!(
        (
            &document["users"][0]["federatedIdentities"],
            &document["users"][0]["consents"]
        ),
        (
            &governed()["users"][0]["federatedIdentities"],
            &governed()["users"][0]["consents"]
        )
    );
    assert_eq!(document["localization"], governed()["localization"]);
    let acme = &document["organizations"][0];
    assert_eq!(
        (
            &acme["domains"],
            &acme["identityProviders"],
            &acme["groups"][0]["roles"]
        ),
        (
            &governed()["organizations"][0]["domains"],
            &governed()["organizations"][0]["identityProviders"],
            &governed()["organizations"][0]["groups"][0]["roles"]
        )
    );
    assert_eq!(
        document["users"][0]["organizations"],
        governed()["users"][0]["organizations"]
    );
    let corp = &document["identityProviders"][0];
    assert_eq!(
        (&corp["firstBrokerLoginFlow"], &corp["mappers"]),
        (
            &governed()["identityProviders"][0]["firstBrokerLoginFlow"],
            &governed()["identityProviders"][0]["mappers"]
        )
    );
    assert_eq!(
        corp["config"]["clientAuthentication"],
        json!({"method": "client_secret_post", "secret": "upstream"})
    );

    let imported = harness
        .post(&imports(""), &admin, renamed(&document, "outlet"))
        .await;
    assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.body);
    let again = harness
        .get(
            &format!("/t/{TENANT}/admin/v1/realms/outlet/document?users=true&secrets=true"),
            &admin,
        )
        .await;
    assert_eq!(renamed(&again.body, "shop"), document);

    let without_secrets = harness.get(&shop("/document"), &admin).await;
    assert_eq!(
        without_secrets.body["clients"][0]["authentication"],
        json!({"method": "client_secret"})
    );
    assert_eq!(
        without_secrets.body["identityProviders"][0]["config"]["clientAuthentication"],
        json!({"method": "client_secret_post"})
    );
    assert_eq!(without_secrets.body.get("users"), None);
}

#[tokio::test]
async fn documents_travel_in_yaml_too() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let yaml = |document: &Value| {
        Some((
            DocumentFormat::Yaml,
            DocumentFormat::Yaml.render(document).unwrap(),
        ))
    };
    let created = harness
        .exchange(
            Method::POST,
            &imports(""),
            Some(&admin),
            yaml(&governed()),
            &[],
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let path = shop("/document?users=true&secrets=true");
    let as_yaml = harness
        .exchange(
            Method::GET,
            &path,
            Some(&admin),
            None,
            &[(ACCEPT, DocumentFormat::Yaml.media_type())],
        )
        .await;
    assert_eq!(as_yaml.status, StatusCode::OK);
    assert_eq!(
        as_yaml.headers[CONTENT_TYPE],
        DocumentFormat::Yaml.media_type()
    );
    assert!(as_yaml.bytes.starts_with(b"version: 1"));
    assert_eq!(as_yaml.body, harness.get(&path, &admin).await.body);

    let unknown = json!({"version": 1, "realm": {"name": "outlet"},
                         "roles": [{"name": "admin", "composites": {"realm": ["missing"]}}]});
    let refused = harness
        .exchange(
            Method::POST,
            &imports(""),
            Some(&admin),
            yaml(&unknown),
            &[],
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.fields(), ["roles[0].composites"]);
    let malformed =
        b"version: 1\nrealm:\n  name: outlet\nclients:\n  - clientId: web\n    enabled: maybe\n";
    let refused = harness
        .exchange(
            Method::POST,
            &imports(""),
            Some(&admin),
            Some((DocumentFormat::Yaml, malformed.to_vec())),
            &[],
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.fields(), ["clients[0].enabled"]);
}

#[tokio::test]
async fn users_export_in_pages_and_import_in_bounded_documents() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let created = harness.post(&imports(""), &admin, document()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let whole = harness.get(&shop("/document?users=true"), &admin).await;
    let first = harness.get(&shop("/document/users?max=1"), &admin).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(first.body["items"], json!([whole.body["users"][0]]));
    let cursor = first.body["cursor"].as_str().unwrap();
    let rest = harness
        .get(
            &shop(&format!("/document/users?max=5&cursor={cursor}")),
            &admin,
        )
        .await;
    assert_eq!(rest.body["items"], json!([whole.body["users"][1]]));
    assert_eq!(rest.body.get("cursor"), None);

    let many: Vec<Value> = (0..=kc_admin_api::transfer::USERS_PER_IMPORT)
        .map(|index| json!({"username": format!("user{index}")}))
        .collect();
    let too_many = json!({"version": 1, "realm": {"name": "shop"}, "users": many});
    let refused = harness.post(&shop("/imports"), &admin, too_many).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.fields(), ["users"]);
}

#[tokio::test]
async fn realms_with_many_users_export_them_in_pages_only() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let created = harness.post(&imports(""), &admin, document()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let many: Vec<Value> = (0..kc_admin_api::transfer::USERS_PER_EXPORT)
        .map(|index| json!({"username": format!("user{index}")}))
        .collect();
    let users = json!({"version": 1, "realm": {"name": "shop"}, "users": many});
    let imported = harness.post(&shop("/imports"), &admin, users).await;
    assert_eq!(imported.status, StatusCode::OK, "{}", imported.body);

    let whole = harness.get(&shop("/document?users=true"), &admin).await;
    assert_eq!(whole.status, StatusCode::BAD_REQUEST, "{}", whole.status);
    assert_eq!(whole.fields(), ["users"]);
    let without = harness.get(&shop("/document"), &admin).await;
    assert_eq!(without.status, StatusCode::OK);
    let paged = harness.get(&shop("/document/users?max=2"), &admin).await;
    assert_eq!(paged.status, StatusCode::OK, "{}", paged.body);
    assert_eq!(paged.body["items"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn user_pages_read_only_what_user_documents_name() {
    use kc_admin_api::transfer::{Contents, ExportOptions};
    use kc_core::Administration;
    use kc_model::TenantContext;

    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let created = harness.post(&imports(""), &admin, document()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let realm = harness.realm(TENANT, "shop").await;
    let tx = harness
        .store
        .begin(TenantContext::new(realm.tenant_id))
        .await
        .unwrap();
    let whole = Contents::load(
        tx.as_ref(),
        realm.clone(),
        Administration::Realm,
        ExportOptions::default(),
    )
    .await
    .unwrap();
    let named = Contents::naming_users(tx.as_ref(), realm, Administration::Realm)
        .await
        .unwrap();

    assert!(!whole.flows.is_empty());
    assert!(named.flows.is_empty());
    assert!(named.policies.is_empty() && named.permissions.is_empty());
    assert!(named.identity_providers.is_empty() && named.localization.is_empty());
    assert!(named.extensions.is_empty() && named.modules.is_empty());
    assert_eq!(named.scopes, whole.scopes);
    assert_eq!(named.clients, whole.clients);
    assert_eq!(named.roles, whole.roles);
    assert_eq!(named.groups, whole.groups);
    assert_eq!(named.organizations, whole.organizations);
    assert_eq!(named.organization_groups, whole.organization_groups);
}

#[tokio::test]
async fn saml_clients_travel_in_documents() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let saml = json!({
        "assertionConsumers": {"post": "https://sp.example/acs"},
        "logout": {"redirect": "https://sp.example/slo"},
        "nameId": {"policy": "forced", "format": "transient"},
        "signed": "assertions",
        "binding": "requested",
        "authnStatement": true,
        "oneTimeUse": true,
        "assertionLifespanSeconds": 60,
        "idpInitiated": {"state": "enabled", "name": "portal"},
        "requests": {"requirement": "optional"},
        "encryption": {"state": "disabled"},
    });
    let document = json!({
        "version": 1,
        "realm": {"name": "shop"},
        "clients": [{"clientId": "https://sp.example/metadata", "saml": saml}],
    });
    let created = harness.post(&imports(""), &admin, document).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let exported = harness.get(&shop("/document"), &admin).await;
    assert_eq!(exported.status, StatusCode::OK, "{}", exported.body);
    let client = &exported.body["clients"][0];
    assert_eq!(client["saml"], saml);
    assert!(client.get("oidc").is_none());
}

#[tokio::test]
async fn only_realm_admins_export_the_realm() {
    use crate::common::{REALM, admin_path};

    let harness = Harness::new().await;
    let manager = harness
        .token(
            TENANT,
            REALM,
            &[
                management::role::MANAGE_REALM,
                management::role::MANAGE_CLIENTS,
                management::role::MANAGE_USERS,
            ],
        )
        .await;
    for exported in ["/document", "/document/users"] {
        let refused = harness.get(&admin_path(exported), &manager).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{exported}");
        let allowed = harness
            .get(&admin_path(exported), &harness.admin().await)
            .await;
        assert_eq!(allowed.status, StatusCode::OK, "{exported}");
    }
}
