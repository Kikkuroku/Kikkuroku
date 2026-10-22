use std::collections::{BTreeMap, BTreeSet};

use chrono::Utc;
use kc_crypto::PasswordHashing;
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{
    ClientId, ClientScopeId, GroupId, MapperContainer, Realm, RealmId, RoleId, ScopeContainer,
    TenantContext, TenantId,
};
use serde_json::{Value, json};

use super::*;

const SECRET: &str = "a-secret-of-at-least-thirty-two-characters";

fn snapshot() -> Snapshot {
    let realm = Realm::new(
        RealmId::generate(),
        TenantContext::new(TenantId::generate()),
        "shop".parse().unwrap(),
    );
    Snapshot {
        realm,
        scopes: BTreeMap::new(),
        clients: BTreeMap::new(),
        roles: BTreeMap::new(),
        groups: BTreeMap::new(),
        users: BTreeMap::new(),
        enabled_actions: BTreeSet::from([UPDATE_PASSWORD.parse().unwrap()]),
    }
}

fn document(content: &Value) -> RealmDocument {
    let realm = json!({"version": 1, "realm": {"name": "shop"}});
    let merged = realm
        .as_object()
        .unwrap()
        .clone()
        .into_iter()
        .chain(content.as_object().unwrap().clone())
        .collect();
    serde_json::from_value(Value::Object(merged)).unwrap()
}

fn planned(
    content: &Value,
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Result<Plan, FieldErrors> {
    plan(&document(content), snapshot, strategy, Utc::now())
}

fn fields(errors: &FieldErrors) -> Vec<&str> {
    errors.iter().map(|error| error.field.as_str()).collect()
}

/// A short name for each step, to check their order.
fn outline(steps: &[Step]) -> Vec<String> {
    steps
        .iter()
        .map(|step| match step {
            Step::CreateClientScope(scope) => format!("create scope {}", scope.name),
            Step::CreateRole(role) => format!("create role {}", role.name),
            Step::CreateClient(client) => format!("create client {}", client.client_id),
            Step::CreateUser(user) => format!("create user {}", user.username),
            Step::UpdateRole(role) => format!("composites of {}", role.name),
            Step::UpdateClientScope(scope) => format!("scope mappings of {}", scope.name),
            Step::UpdateClient(client) => format!("scope mappings of {}", client.client_id),
            Step::CreateGroup(group) => format!("create group {}", group.name),
            Step::CreateCredential(_) => "create password".to_owned(),
            Step::SetPassword { .. } => "set password".to_owned(),
            Step::GrantRole { .. } => "grant role".to_owned(),
            Step::JoinGroup { .. } => "join group".to_owned(),
        })
        .collect()
}

fn shop() -> Value {
    let hash = PasswordHashing {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    }
    .hash("jane's password")
    .unwrap();
    json!({
        "clientScopes": [{
            "name": "billing",
            "scopeMappings": {"realm": ["reader"]},
            "protocolMappers": {"reader": {"mapping": {"type": "hardcoded_role", "role": {"name": "reader"}}}},
        }],
        "roles": [{"name": "admin", "composites": {"realm": ["reader"]}}, {"name": "reader"}],
        "clients": [
            {"clientId": "web", "oidc": {"redirectUris": ["https://shop.example.com/cb"]},
             "clientScopes": {"billing": "default"},
             "roles": [{"name": "editor", "composites": {"realm": ["reader"]}}],
             "scopeMappings": {"clients": {"web": ["editor"]}},
             "protocolMappers": {"audience": {"mapping": {"type": "client_audience", "client": "backend"}}}},
            {"clientId": "backend",
             "authentication": {"method": "client_secret", "secret": SECRET},
             "oidc": {"grantTypes": ["client_credentials"]},
             "serviceAccountRoles": {"realm": ["admin"]}},
        ],
        "groups": [{"name": "staff", "roles": {"clients": {"web": ["editor"]}},
                    "subGroups": [{"name": "leads"}]}],
        "users": [{"username": "jane", "email": "jane@example.com",
                   "password": {"hash": hash.as_phc(), "temporary": true},
                   "roles": {"realm": ["reader"]}, "groups": ["/staff/leads"]}],
    })
}

#[test]
fn documents_become_creations_in_dependency_order() {
    let snapshot = snapshot();
    let plan = planned(&shop(), &snapshot, ImportStrategy::Fail).unwrap();
    assert_eq!(
        outline(&plan.steps),
        [
            "create scope billing",
            "create role admin",
            "create role reader",
            "create client web",
            "create client backend",
            "create role editor",
            "create user service-account-backend",
            "composites of admin",
            "composites of editor",
            "scope mappings of billing",
            "scope mappings of web",
            "grant role",
            "create group staff",
            "create group leads",
            "create user jane",
            "create password",
            "grant role",
            "join group",
        ]
    );
    assert_eq!(plan.skipped, []);
    assert_eq!(plan.created.len(), 9);
}

#[test]
fn references_resolve_to_the_ids_of_the_new_entities() {
    let snapshot = snapshot();
    let plan = planned(&shop(), &snapshot, ImportStrategy::Fail).unwrap();
    let role = |name: &str| {
        plan.steps
            .iter()
            .find_map(|step| match step {
                Step::CreateRole(role) if role.name == name => Some(role.id),
                _ => None,
            })
            .unwrap()
    };
    let client = |client_id: &str| {
        plan.steps
            .iter()
            .find_map(|step| match step {
                Step::CreateClient(client) if client.client_id == client_id => Some(client.clone()),
                _ => None,
            })
            .unwrap()
    };
    let scope = plan
        .steps
        .iter()
        .find_map(|step| match step {
            Step::UpdateClientScope(scope) => Some(scope.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(scope.scope_mappings(), &BTreeSet::from([role("reader")]));
    let web = client("web");
    assert_eq!(
        web.client_scopes
            .keys()
            .copied()
            .collect::<Vec<ClientScopeId>>(),
        [scope.id]
    );
    assert_eq!(
        web.protocol_mappers()["audience"].mapping.reference(),
        Some(kc_model::MappingReference::Client(client("backend").id))
    );
    let grants: Vec<(UserId, RoleId)> = plan
        .steps
        .iter()
        .filter_map(|step| match step {
            Step::GrantRole { user, role } => Some((*user, *role)),
            _ => None,
        })
        .collect();
    assert_eq!(grants[0].1, role("admin"));
    assert_eq!(grants[1].1, role("reader"));
    let user = plan
        .steps
        .iter()
        .find_map(|step| match step {
            Step::CreateUser(user) if user.username == "jane" => Some(user.clone()),
            _ => None,
        })
        .unwrap();
    assert!(user.required_actions.contains(UPDATE_PASSWORD));
}

#[test]
fn the_same_document_yields_the_same_plan() {
    let snapshot = snapshot();
    let now = Utc::now();
    let document = document(&shop());
    assert_eq!(
        plan(&document, &snapshot, ImportStrategy::Fail, now),
        plan(&document, &snapshot, ImportStrategy::Fail, now)
    );
}

#[test]
fn unknown_references_and_invalid_entities_are_field_errors() {
    let snapshot = snapshot();
    let errors = planned(
        &json!({
            "clientScopes": [{"name": "billing",
                "protocolMappers": {"x": {"mapping": {"type": "hardcoded_role", "role": {"name": "ghost"}}}}}],
            "roles": [{"name": "admin", "composites": {"clients": {"nowhere": ["x"]}}}],
            "clients": [
                {"clientId": "backend", "authentication": {"method": "client_secret", "secret": SECRET},
                 "oidc": {"grantTypes": ["client_credentials"]}, "clientScopes": {"ghost": "default"}},
                {"clientId": "web", "oidc": {"redirectUris": ["https://shop.example.com/cb"]},
                 "clientScopes": {"missing": "default"},
                 "serviceAccountRoles": {"realm": ["admin"]}},
            ],
            "users": [{"username": "jane", "password": {"hash": "$md5$abc"}, "groups": ["/none", "x"]}],
        }),
        &snapshot,
        ImportStrategy::Fail,
    )
    .unwrap_err();
    assert_eq!(
        fields(&errors),
        [
            "clientScopes[0].protocolMappers.x.mapping.role",
            "roles[0].composites",
            "clients[0].clientScopes",
            "clients[1].clientScopes",
            "clients[1].serviceAccountRoles",
            "users[0].password.hash",
            "users[0].groups",
            "users[0].groups",
        ]
    );
    assert_eq!(errors[1].parameters, ["x", "nowhere"]);
}

#[test]
fn repeated_keys_are_refused_before_anything_is_planned() {
    let errors = planned(
        &json!({
            "roles": [{"name": "reader"}, {"name": "reader"}],
            "clients": [{"clientId": "web", "roles": [{"name": "a"}, {"name": "a"}]}],
            "groups": [{"name": "staff", "subGroups": [{"name": "x"}, {"name": "x"}]}],
        }),
        &snapshot(),
        ImportStrategy::Fail,
    )
    .unwrap_err();
    assert_eq!(
        fields(&errors),
        [
            "roles[1].name",
            "clients[0].roles[1].name",
            "groups[0].subGroups[1].name",
        ]
    );
}

#[test]
fn entities_the_realm_holds_are_refused_or_skipped_with_what_they_nest() {
    let existing = ClientId::generate();
    let snapshot = Snapshot {
        clients: BTreeMap::from([("web".parse().unwrap(), existing)]),
        groups: BTreeMap::from([(vec!["staff".parse().unwrap()], GroupId::generate())]),
        roles: BTreeMap::from([(
            (Some("web".parse().unwrap()), "viewer".parse().unwrap()),
            RoleId::generate(),
        )]),
        ..snapshot()
    };
    let content = json!({
        "clients": [{"clientId": "web", "roles": [{"name": "editor"}]}],
        "groups": [{"name": "staff", "subGroups": [{"name": "leads"}]}, {"name": "sales"}],
        "users": [{"username": "jane", "roles": {"clients": {"web": ["viewer"]}}}],
    });
    let refused = planned(&content, &snapshot, ImportStrategy::Fail).unwrap_err();
    assert_eq!(fields(&refused), ["clients[0].clientId", "groups[0].name"]);

    let plan = planned(&content, &snapshot, ImportStrategy::Skip).unwrap();
    assert_eq!(
        outline(&plan.steps),
        ["create group sales", "create user jane", "grant role"]
    );
    assert_eq!(
        serde_json::to_value(&plan.skipped).unwrap(),
        json!([{"kind": "client", "clientId": "web"}, {"kind": "group", "path": "/staff"}])
    );
}

#[test]
fn plain_passwords_follow_the_realm_policy_and_are_hashed_later() {
    let base = snapshot();
    let policy = kc_model::realm::PasswordPolicy {
        min_length: std::num::NonZeroU32::new(10),
        not_username: true,
        ..base.realm.credentials.password.clone()
    };
    let snapshot = Snapshot {
        realm: Realm {
            credentials: kc_model::realm::CredentialPolicies {
                password: policy,
                ..base.realm.credentials.clone()
            },
            ..base.realm.clone()
        },
        ..base
    };
    let weak = planned(
        &json!({"users": [{"username": "jane", "password": {"value": "jane"}}]}),
        &snapshot,
        ImportStrategy::Fail,
    )
    .unwrap_err();
    assert_eq!(
        fields(&weak),
        ["users[0].password.value", "users[0].password.value"]
    );
    assert_eq!(weak[0].message, "invalidPasswordMinLengthMessage");

    let plan = planned(
        &json!({"users": [{"username": "jane", "password": {"value": "correct horse battery"}}]}),
        &snapshot,
        ImportStrategy::Fail,
    )
    .unwrap();
    assert_eq!(outline(&plan.steps), ["create user jane", "set password"]);
}

#[test]
fn documents_carry_the_secrets_of_their_clients() {
    let client = |authentication: Value| {
        serde_json::from_value::<RealmDocument>(json!({
            "version": 1,
            "realm": {"name": "shop"},
            "clients": [{"clientId": "backend", "authentication": authentication}],
        }))
    };
    assert!(client(json!({"method": "client_secret"})).is_err());
    let document = client(json!({"method": "client_secret", "secret": SECRET})).unwrap();
    let written = serde_json::to_value(&document).unwrap();
    assert_eq!(written["clients"][0]["authentication"]["secret"], SECRET);
}
