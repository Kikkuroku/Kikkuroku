//! Every operation of the OpenAPI document against callers without a token, without roles,
//! with a role of another area and with exactly the roles the document requires. Operations
//! requiring no role answer every caller whose token reaches them.

use crate::common::{ADMIN_REALM, Harness, REALM, SYSTEM, TENANT};
use axum::http::{Method, StatusCode};
use futures::{StreamExt, stream};
use kc_model::ClientId;
use kc_model::vocabulary::management::role;
use serde_json::{Value, json};

/// A realm that does not exist, for tenant-wide operations naming a realm.
const NO_REALM: &str = "matrix";
/// A tenant that does not exist, for operations on managed tenants.
const NO_TENANT: &str = "nobody";
const NO_NAME: &str = "nothing";
/// Policies and permissions of the realms whose ids other realms must not reach.
const FOREIGN: &str = "foreign";
const CONCURRENCY: usize = 8;

struct Case {
    method: Method,
    template: String,
    path: String,
    addressing: String,
    roles: Vec<String>,
}

fn cases() -> Vec<Case> {
    let document = kc_admin_api::openapi().unwrap();
    document["paths"]
        .as_object()
        .unwrap()
        .iter()
        .flat_map(|(template, operations)| {
            operations
                .as_object()
                .unwrap()
                .iter()
                .map(move |(method, operation)| case(template, method, operation))
        })
        .collect()
}

fn case(template: &str, method: &str, operation: &Value) -> Case {
    let addressing = operation["x-addressing"].as_str().unwrap().to_owned();
    let tenant = if addressing == "installation" {
        SYSTEM
    } else {
        TENANT
    };
    let parameters = operation["parameters"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let filled = parameters
        .iter()
        .filter(|parameter| parameter["in"] == "path")
        .fold(template.to_owned(), |path, parameter| {
            let name = parameter["name"].as_str().unwrap();
            let value = match name {
                "realm" if addressing == "tenant" => NO_REALM.to_owned(),
                "realm" => REALM.to_owned(),
                "managedTenant" => NO_TENANT.to_owned(),
                _ if parameter["schema"]["format"] == "uuid" => ClientId::generate().to_string(),
                _ => NO_NAME.to_owned(),
            };
            path.replace(&format!("{{{name}}}"), &value)
                .replace(&format!("{{*{name}}}"), &value)
        });
    let query: Vec<String> = parameters
        .iter()
        .filter(|parameter| parameter["in"] == "query" && parameter["required"] == true)
        .map(|parameter| {
            format!(
                "{}={}",
                parameter["name"].as_str().unwrap(),
                allowed(&parameter["schema"])
            )
        })
        .collect();
    let query = if query.is_empty() {
        String::new()
    } else {
        format!("?{}", query.join("&"))
    };
    Case {
        method: method.to_uppercase().parse().unwrap(),
        template: template.to_owned(),
        path: format!("/t/{tenant}{filled}{query}"),
        roles: operation["x-required-roles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|role| role.as_str().unwrap().to_owned())
            .collect(),
        addressing,
    }
}

/// A value `schema` allows: its first enumerated value, an unknown id, or any name.
fn allowed(schema: &Value) -> String {
    if schema["format"] == "uuid" {
        return ClientId::generate().to_string();
    }
    let first = |schema: &Value| {
        schema["enum"][0]
            .as_str()
            .or_else(|| schema["const"].as_str())
            .map(str::to_owned)
    };
    first(schema)
        .or_else(|| schema["oneOf"].as_array()?.iter().find_map(first))
        .unwrap_or_else(|| NO_NAME.to_owned())
}

impl Case {
    /// The realm whose tokens reach the operation.
    fn issuer(&self) -> (&'static str, &'static str) {
        match self.addressing.as_str() {
            "realm" | "organization" => (TENANT, REALM),
            "tenant" => (TENANT, ADMIN_REALM),
            "installation" => (SYSTEM, ADMIN_REALM),
            other => panic!("unknown addressing {other}"),
        }
    }

    fn body(&self) -> Option<Value> {
        [Method::POST, Method::PUT]
            .contains(&self.method)
            .then(|| json!({}))
    }

    /// A role of an area the operation does not need.
    fn unrelated_role(&self) -> &'static str {
        if self.roles.iter().any(|role| role.ends_with("events")) {
            role::VIEW_CLIENTS
        } else {
            role::VIEW_EVENTS
        }
    }

    /// What is wrong with the operation's authorization, if anything.
    async fn failures(&self) -> Vec<String> {
        let harness = Harness::new().await;
        harness.add_realm(TENANT, ADMIN_REALM).await;
        let (tenant, realm) = self.issuer();
        let required: Vec<&str> = self.roles.iter().map(String::as_str).collect();
        let none = harness.token(tenant, realm, &[]).await;
        let unrelated = harness.token(tenant, realm, &[self.unrelated_role()]).await;
        let allowed = harness.token(tenant, realm, &required).await;
        let send = |token: Option<String>| {
            let harness = &harness;
            async move {
                harness
                    .send(
                        self.method.clone(),
                        &self.path,
                        token.as_deref(),
                        self.body(),
                    )
                    .await
                    .status
            }
        };
        let observed = [
            ("without a token", send(None).await),
            ("without roles", send(Some(none)).await),
            ("with an unrelated role", send(Some(unrelated)).await),
            ("with the required roles", send(Some(allowed)).await),
        ];
        let reached = |status: StatusCode| {
            status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN
        };
        let expected = |caller: &str, status: StatusCode| match caller {
            "without a token" => status == StatusCode::UNAUTHORIZED,
            "with the required roles" => reached(status),
            _ if self.roles.is_empty() => reached(status),
            _ => status == StatusCode::FORBIDDEN,
        };
        observed
            .into_iter()
            .filter(|(caller, status)| !expected(caller, *status))
            .map(|(caller, status)| {
                format!(
                    "{} {} {caller} ({:?}): {status}",
                    self.method, self.template, self.roles
                )
            })
            .collect()
    }
}

#[tokio::test]
async fn every_operation_answers_by_the_roles_it_documents() {
    let cases = cases();
    assert!(
        cases.len() > 100,
        "the document lists {} operations",
        cases.len()
    );
    let failures: Vec<String> = stream::iter(&cases)
        .map(Case::failures)
        .buffer_unordered(CONCURRENCY)
        .flat_map(stream::iter)
        .collect()
        .await;
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Entities of a realm, imported there to be addressed from elsewhere.
fn document(name: &str) -> Value {
    json!({
        "version": 1,
        "realm": {"name": name},
        "clientScopes": [{"name": "billing"}],
        "roles": [{"name": "reader"}],
        "clients": [{"clientId": "web", "oidc": {"redirectUris": ["https://web.example.com/cb"]},
                     "roles": [{"name": "editor"}]}],
        "groups": [{"name": "staff"}],
        "users": [{"username": "jane"}],
    })
}

/// The id of the item named `name` (by `name`, `clientId`, `username` or `alias`) at `path`.
/// The id of what `token` creates by posting `body` to `path`.
async fn created(harness: &Harness, token: &str, path: &str, body: Value) -> String {
    let created = harness.post(path, token, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["id"].as_str().unwrap().to_owned()
}

async fn id_named(harness: &Harness, token: &str, path: &str, name: &str) -> String {
    let listed = harness.get(path, token).await;
    let items = listed.body["items"]
        .as_array()
        .or_else(|| listed.body.as_array())
        .unwrap_or_else(|| panic!("{path}: {}", listed.body));
    items
        .iter()
        .find(|item| {
            ["name", "clientId", "username", "alias"]
                .iter()
                .any(|key| item[*key] == name)
                || name.is_empty()
        })
        .and_then(|item| item["id"].as_str())
        .unwrap_or_else(|| panic!("{name} not at {path}"))
        .to_owned()
}

/// Ids of the entities `document` imports into `tenant`'s realm `realm`, by path capture.
async fn foreign_ids(harness: &Harness, tenant: &str, realm: &str) -> Vec<(&'static str, String)> {
    let tenant_admin = harness
        .token(tenant, ADMIN_REALM, &[role::MANAGE_REALMS])
        .await;
    let imported = harness
        .post(
            &format!("/t/{tenant}/admin/v1/realm-imports"),
            &tenant_admin,
            document(realm),
        )
        .await;
    assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.body);
    let admin = harness.token(tenant, realm, &[role::REALM_ADMIN]).await;
    let base = format!("/t/{tenant}/admin/v1/realms/{realm}");
    let role = id_named(harness, &admin, &format!("{base}/roles"), "reader").await;
    let jane = id_named(harness, &admin, &format!("{base}/users"), "jane").await;
    let policy = created(
        harness,
        &admin,
        &format!("{base}/policies"),
        json!({"name": FOREIGN, "rule": {"users": [jane]}}),
    )
    .await;
    let permission = created(
        harness,
        &admin,
        &format!("{base}/permissions"),
        json!({
            "name": FOREIGN,
            "grant": {"users": {"targets": "all", "access": ["view"]}},
            "policies": [policy],
        }),
    )
    .await;
    vec![
        (
            "client",
            id_named(harness, &admin, &format!("{base}/clients"), "web").await,
        ),
        (
            "scope",
            id_named(harness, &admin, &format!("{base}/client-scopes"), "billing").await,
        ),
        ("role", role.clone()),
        ("composite", role.clone()),
        ("supervised", role),
        (
            "group",
            id_named(harness, &admin, &format!("{base}/groups"), "staff").await,
        ),
        (
            "user",
            id_named(harness, &admin, &format!("{base}/users"), "jane").await,
        ),
        (
            "key",
            id_named(harness, &admin, &format!("{base}/keys"), "").await,
        ),
        (
            "flow",
            id_named(
                harness,
                &admin,
                &format!("{base}/authentication/flows"),
                "browser",
            )
            .await,
        ),
        ("policy", policy),
        ("permission", permission),
    ]
}

#[tokio::test]
async fn ids_of_other_realms_and_tenants_are_not_found() {
    let harness = Harness::new().await;
    harness.add_realm(TENANT, ADMIN_REALM).await;
    harness.tenant("globex", ADMIN_REALM).await;
    let elsewhere = [
        foreign_ids(&harness, TENANT, "other").await,
        foreign_ids(&harness, "globex", "shop").await,
    ];
    let admin = harness.admin().await;
    let cases: Vec<Case> = cases()
        .into_iter()
        .filter(|case| case.addressing == "realm")
        .filter(|case| [Method::GET, Method::DELETE].contains(&case.method))
        .collect();
    let mut checked = 0;
    let mut failures = Vec::new();
    for ids in &elsewhere {
        for case in &cases {
            let captures: Vec<&str> = case
                .template
                .split('/')
                .filter_map(|segment| segment.strip_prefix('{')?.strip_suffix('}'))
                .filter(|capture| *capture != "realm")
                .collect();
            let filled = captures
                .iter()
                .try_fold(case.template.clone(), |path, capture| {
                    ids.iter()
                        .find(|(name, _)| name == capture)
                        .map(|(_, id)| path.replace(&format!("{{{capture}}}"), id))
                });
            let Some(path) = filled.filter(|_| !captures.is_empty()) else {
                continue;
            };
            let query = case
                .path
                .split_once('?')
                .map_or(String::new(), |(_, query)| format!("?{query}"));
            let path = format!("/t/{TENANT}{}{query}", path.replace("{realm}", REALM));
            let status = harness
                .send(case.method.clone(), &path, Some(&admin), None)
                .await
                .status;
            checked += 1;
            if status != StatusCode::NOT_FOUND {
                failures.push(format!("{} {}: {status}", case.method, case.template));
            }
        }
    }
    assert!(checked > 30, "only {checked} operations were checked");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    let other = harness.token(TENANT, "other", &[role::REALM_ADMIN]).await;
    let (_, user) = elsewhere[0]
        .iter()
        .find(|(capture, _)| *capture == "user")
        .unwrap();
    assert_eq!(
        harness
            .get(
                &format!("/t/{TENANT}/admin/v1/realms/other/users/{user}"),
                &other
            )
            .await
            .status,
        StatusCode::OK,
        "deleting through another realm changed nothing"
    );
}
