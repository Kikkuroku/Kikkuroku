use std::sync::Arc;

use axum::http::StatusCode;
use kc_admin_api::components::RealmComponents;
use kc_crypto::{base64, fingerprint};
use kc_model::vocabulary::management;
use kc_model::{Limit, TenantLimits};
use serde_json::{Value, json};

use super::{
    API_KEY, CLAIM, Components, ENDPOINT, EXTENSIONS, NAME, SECRET, VERSATILE, harness,
    installation, limited, module, uploaded,
};
use crate::common::{ADMIN_REALM, Harness, REALM, SYSTEM, TENANT, admin_path};
use crate::quotas::assert_quota_reached;

const MASTER: &str = "master";
const COPY: &str = "copy";
const IMPORTED: &str = "imported";
const ENDPOINT_URL: &str = "https://api.example.com";
const MOVED: &str = "initech";
const LABEL: &str = "tier";

fn realm_path(realm: &str, suffix: &str) -> String {
    format!("/t/{TENANT}/admin/v1/realms/{realm}{suffix}")
}

fn realm_imports(query: &str) -> String {
    format!("/t/{TENANT}/admin/v1/realm-imports{query}")
}

async fn tenant_admin(harness: &Harness) -> String {
    harness.add_realm(TENANT, MASTER).await;
    harness
        .token(TENANT, MASTER, &[management::role::REALM_ADMIN])
        .await
}

/// Installs the greeter in the realm `main` as an upload does; the hash of its module.
async fn installed(harness: &Harness, admin: &str) -> String {
    let hash = uploaded(harness, admin, module("greeter")).await;
    let created = harness
        .post(
            &admin_path(EXTENSIONS),
            admin,
            installation(&hash, &json!({ENDPOINT: ENDPOINT_URL, API_KEY: SECRET})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    hash
}

async fn exported(harness: &Harness, admin: &str, query: &str) -> Value {
    let response = harness
        .get(&admin_path(&format!("/document{query}")), admin)
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    response.body
}

fn named(document: &Value, realm: &str) -> Value {
    let mut named = document.clone();
    named["realm"]["name"] = json!(realm);
    named
}

fn entries(report: &Value, outcome: &str) -> Vec<String> {
    report[outcome]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| entry["kind"] == "extension")
        .filter_map(|entry| entry["name"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test]
async fn components_travel_with_their_realm_s_document() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let hash = installed(&harness, &admin).await;

    let with_secrets = exported(&harness, &admin, "?secrets=true").await;
    assert_eq!(
        with_secrets["extensions"],
        json!([{"name": NAME, "module": hash, "enabled": true,
                "settings": {ENDPOINT: ENDPOINT_URL, API_KEY: SECRET},
                "secretSettings": [API_KEY]}])
    );
    assert_eq!(
        with_secrets["extensionModules"],
        json!([{"hash": hash, "module": base64(&module("greeter"))}])
    );
    let without_secrets = exported(&harness, &admin, "").await;
    assert_eq!(
        without_secrets["extensions"][0]["settings"],
        json!({ENDPOINT: ENDPOINT_URL})
    );
    assert_eq!(
        without_secrets["extensions"][0]["secretSettings"],
        json!([API_KEY])
    );

    let tenant_admin = tenant_admin(&harness).await;
    let copied = harness
        .post(
            &realm_imports(""),
            &tenant_admin,
            named(&with_secrets, COPY),
        )
        .await;
    assert_eq!(copied.status, StatusCode::CREATED, "{}", copied.body);
    assert_eq!(entries(&copied.body, "created"), [NAME]);
    let copy = harness
        .get(
            &realm_path(COPY, &format!("{EXTENSIONS}/{NAME}")),
            &tenant_admin,
        )
        .await;
    assert_eq!(copy.status, StatusCode::OK, "{}", copy.body);
    assert_eq!(copy.body["module"], hash);
    assert_eq!(copy.body["secretSettings"], json!([API_KEY]));

    let refused = harness
        .post(
            &realm_imports(""),
            &tenant_admin,
            named(&without_secrets, "bare"),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.fields(), ["extensions[0].settings"]);
}

#[tokio::test]
async fn imported_modules_must_hash_to_their_names() {
    let harness = harness().await;
    let admin = tenant_admin(&harness).await;
    let bytes = module("greeter");
    let hash = fingerprint(&bytes);
    let document = |modules: Value| {
        json!({"version": 1, "realm": {"name": COPY},
               "extensions": [{"name": NAME, "module": hash,
                               "settings": {ENDPOINT: ENDPOINT_URL, API_KEY: SECRET}}],
               "extensionModules": modules})
    };

    let forged = harness
        .post(
            &realm_imports(""),
            &admin,
            document(json!([{"hash": hash, "module": base64(b"\0asm forged")}])),
        )
        .await;
    assert_eq!(forged.status, StatusCode::BAD_REQUEST, "{}", forged.body);
    assert_eq!(forged.fields(), ["extensionModules[0].hash"]);
    let missing = harness
        .post(&realm_imports(""), &admin, document(json!([])))
        .await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST, "{}", missing.body);
    assert_eq!(missing.fields(), ["extensions[0].module"]);
    let not_a_component = harness
        .post(
            &realm_imports(""),
            &admin,
            json!({"version": 1, "realm": {"name": COPY},
                   "extensions": [{"name": NAME, "module": fingerprint(b"text"),
                                   "settings": {}}],
                   "extensionModules": [{"hash": fingerprint(b"text"),
                                         "module": base64(b"text")}]}),
        )
        .await;
    assert_eq!(not_a_component.fields(), ["extensions[0].module"]);
    let realm = harness.get(&realm_path(COPY, ""), &admin).await;
    assert_eq!(realm.status, StatusCode::NOT_FOUND, "nothing stays behind");

    let taken = harness
        .post(
            &realm_imports(""),
            &admin,
            document(json!([{"hash": hash, "module": base64(&bytes)}])),
        )
        .await;
    assert_eq!(taken.status, StatusCode::CREATED, "{}", taken.body);
}

#[tokio::test]
async fn imports_into_a_realm_follow_their_strategy_and_pruning() {
    let harness = harness().await;
    let admin = harness.admin().await;
    installed(&harness, &admin).await;
    let document = exported(&harness, &admin, "?secrets=true").await;
    let imports = |query: &str| admin_path(&format!("/imports{query}"));

    let refused = harness.post(&imports(""), &admin, document.clone()).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.fields(), ["extensions[0].name"]);
    let skipped = harness
        .post(&imports("?strategy=skip"), &admin, document.clone())
        .await;
    assert_eq!(skipped.status, StatusCode::OK, "{}", skipped.body);
    assert_eq!(entries(&skipped.body, "skipped"), [NAME]);

    let mut changed = document.clone();
    changed["extensions"][0]["settings"] = json!({ENDPOINT: "https://other.example.com"});
    changed["extensions"].as_array_mut().unwrap().push(
        json!({"name": IMPORTED, "module": document["extensions"][0]["module"],
                     "settings": {ENDPOINT: ENDPOINT_URL, API_KEY: SECRET}}),
    );
    let overwritten = harness
        .post(&imports("?strategy=overwrite"), &admin, changed)
        .await;
    assert_eq!(overwritten.status, StatusCode::OK, "{}", overwritten.body);
    assert_eq!(entries(&overwritten.body, "updated"), [NAME]);
    assert_eq!(entries(&overwritten.body, "created"), [IMPORTED]);
    let greeter = harness
        .get(&admin_path(&format!("{EXTENSIONS}/{NAME}")), &admin)
        .await;
    assert_eq!(
        greeter.body["settings"],
        json!({ENDPOINT: "https://other.example.com"})
    );
    assert_eq!(
        greeter.body["secretSettings"],
        json!([API_KEY]),
        "a secret the document leaves out stays"
    );

    let mut without = document;
    without["extensions"] = json!([]);
    let pruned = harness
        .post(&imports("?strategy=overwrite&prune=true"), &admin, without)
        .await;
    assert_eq!(pruned.status, StatusCode::OK, "{}", pruned.body);
    assert_eq!(entries(&pruned.body, "deleted"), [IMPORTED]);
    let names: Vec<Value> = harness
        .get(&admin_path(EXTENSIONS), &admin)
        .await
        .body
        .as_array()
        .into_iter()
        .flatten()
        .map(|extension| extension["name"].clone())
        .collect();
    assert_eq!(names, [json!(NAME)], "what an upload installed stays");
}

#[tokio::test]
async fn dry_runs_install_nothing() {
    let harness = harness().await;
    let admin = harness.admin().await;
    installed(&harness, &admin).await;
    let document = exported(&harness, &admin, "?secrets=true").await;
    let tenant_admin = tenant_admin(&harness).await;

    let planned = harness
        .post(
            &realm_imports("?dryRun=true"),
            &tenant_admin,
            named(&document, COPY),
        )
        .await;

    assert_eq!(planned.status, StatusCode::OK, "{}", planned.body);
    assert_eq!(entries(&planned.body, "created"), [NAME]);
    let copy = harness
        .get(&realm_path(COPY, EXTENSIONS), &tenant_admin)
        .await;
    assert_eq!(copy.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn imported_components_count_against_the_tenant_s_quotas() {
    let harness = limited(TenantLimits {
        extensions: Some(Limit::At(1)),
        ..TenantLimits::default()
    })
    .await;
    let admin = harness.admin().await;
    installed(&harness, &admin).await;
    let document = exported(&harness, &admin, "?secrets=true").await;
    let tenant_admin = tenant_admin(&harness).await;

    let copied = harness
        .post(&realm_imports(""), &tenant_admin, named(&document, COPY))
        .await;

    assert_quota_reached(&copied);
}

#[tokio::test]
async fn installations_a_pruning_import_removes_make_room_for_its_new_ones() {
    // Pruning removes what imports installed, so the component comes in by a document first.
    let harness = limited(TenantLimits {
        extensions: Some(Limit::At(1)),
        ..TenantLimits::default()
    })
    .await;
    let admin = harness.admin().await;
    installed(&harness, &admin).await;
    let document = exported(&harness, &admin, "?secrets=true").await;
    let removed = harness
        .delete(&admin_path(&format!("{EXTENSIONS}/{NAME}")), &admin)
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
    let first = harness
        .post(
            &admin_path("/imports?strategy=overwrite"),
            &admin,
            document.clone(),
        )
        .await;
    assert_eq!(entries(&first.body, "created"), [NAME], "{}", first.body);
    let mut renamed = document;
    renamed["extensions"][0]["name"] = json!(IMPORTED);

    let imported = harness
        .post(
            &admin_path("/imports?strategy=overwrite&prune=true"),
            &admin,
            renamed,
        )
        .await;

    assert_eq!(imported.status, StatusCode::OK, "{}", imported.body);
    assert_eq!(entries(&imported.body, "created"), [IMPORTED]);
    assert_eq!(entries(&imported.body, "deleted"), [NAME]);
}

#[tokio::test]
async fn tenant_documents_move_their_realms_components() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let hash = installed(&harness, &admin).await;
    let operator = harness
        .token(SYSTEM, ADMIN_REALM, &[management::role::MANAGE_TENANTS])
        .await;
    let system = |path: &str| format!("/t/{SYSTEM}/admin/v1{path}");

    let document = harness
        .get(
            &system(&format!("/tenants/{TENANT}/document?secrets=true")),
            &operator,
        )
        .await;
    assert_eq!(document.status, StatusCode::OK, "{}", document.body);
    let mut moved = document.body;
    moved["tenant"]["name"] = json!(MOVED);
    let imported = harness
        .post(&system("/tenant-imports"), &operator, moved)
        .await;
    assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.body);

    let again = harness
        .get(
            &system(&format!("/tenants/{MOVED}/document?secrets=true")),
            &operator,
        )
        .await;
    let realm = again.body["realms"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|realm| realm["realm"]["name"] == REALM)
        .cloned()
        .unwrap_or(Value::Null);
    assert_eq!(realm["extensions"][0]["module"], hash);
    assert_eq!(realm["extensions"][0]["settings"][API_KEY], SECRET);
    assert_eq!(realm["extensionModules"][0]["hash"], hash);
}

#[tokio::test]
async fn documents_beyond_the_server_s_limit_are_refused() {
    let harness = Harness::configured(|state| {
        state
            .with_components(Arc::new(Components) as Arc<dyn RealmComponents>)
            .with_document_limit(64)
    })
    .await;
    let admin = tenant_admin(&harness).await;

    let refused = harness
        .post(
            &realm_imports(""),
            &admin,
            json!({"version": 1, "realm": {"name": COPY, "displayName": "a realm whose document is long"}}),
        )
        .await;

    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert!(
        refused.body.to_string().contains("at most 64 bytes"),
        "{}",
        refused.body
    );
}

/// A realm document whose client scope, client and identity provider each have a mapper naming
/// `provider` with `config`.
fn using(realm: &str, provider: &str, config: &Value) -> Value {
    let mapper = json!({"mapping": {"type": "custom", "provider": provider, "config": config}});
    json!({"version": 1, "realm": {"name": realm},
           "clientScopes": [{"name": "billing", "protocolMappers": {LABEL: mapper}}],
           "clients": [{"clientId": "web",
                        "oidc": {"redirectUris": ["https://app.example.com/cb"]},
                        "protocolMappers": {LABEL: mapper}}],
           "identityProviders": [{"alias": "corp",
                                  "config": {"type": "oidc", "issuer": "https://idp.example.com",
                                             "clientId": "keycloak-rs",
                                             "clientAuthentication": {"method": "private_key_jwt",
                                                                      "algorithm": "RS256"}},
                                  "mappers": {LABEL: mapper}}]})
}

#[tokio::test]
async fn imported_uses_are_checked_against_the_components_they_name() {
    let harness = harness().await;
    let admin = harness.admin().await;
    super::installed(&harness, &admin, VERSATILE, VERSATILE).await;
    super::installed(&harness, &admin, NAME, NAME).await;
    let imports = |query: &str| admin_path(&format!("/imports{query}"));
    let good = json!({CLAIM: "gold"});
    let bad = json!({CLAIM: "gold", "other": "x"});

    let bad_config = harness
        .post(
            &imports("?dryRun=true"),
            &admin,
            using(REALM, VERSATILE, &bad),
        )
        .await;
    assert_eq!(
        bad_config.status,
        StatusCode::BAD_REQUEST,
        "{}",
        bad_config.body
    );
    assert_eq!(
        bad_config.fields(),
        [
            "clientScopes[0].protocolMappers.tier.mapping.config",
            "clients[0].protocolMappers.tier.mapping.config",
            "identityProviders[0].mappers.tier.mapping.config",
        ]
    );
    let missing_point = harness
        .post(&imports("?dryRun=true"), &admin, using(REALM, NAME, &good))
        .await;
    assert_eq!(
        missing_point.fields(),
        ["identityProviders[0].mappers.tier.mapping.provider"]
    );
    for provider in ["unknown", super::SERVER_PROVIDER] {
        let passed = harness
            .post(
                &imports("?dryRun=true"),
                &admin,
                using(REALM, provider, &bad),
            )
            .await;
        assert_eq!(passed.status, StatusCode::OK, "{provider}: {}", passed.body);
    }

    let imported = harness
        .post(&imports(""), &admin, using(REALM, VERSATILE, &good))
        .await;
    assert_eq!(imported.status, StatusCode::OK, "{}", imported.body);
    let skipped = harness
        .post(
            &imports("?strategy=skip"),
            &admin,
            using(REALM, VERSATILE, &bad),
        )
        .await;
    assert_eq!(
        skipped.status,
        StatusCode::OK,
        "what the import skips is not checked: {}",
        skipped.body
    );
    let overwritten = harness
        .post(
            &imports("?strategy=overwrite"),
            &admin,
            using(REALM, VERSATILE, &bad),
        )
        .await;
    assert_eq!(overwritten.fields().len(), 3, "{}", overwritten.body);
}

#[tokio::test]
async fn uses_of_the_components_a_document_installs_are_checked() {
    let harness = harness().await;
    let admin = tenant_admin(&harness).await;
    let bytes = module("greeter");
    let hash = fingerprint(&bytes);
    let document = |config: &Value| {
        let mut document = using(COPY, NAME, config);
        document["identityProviders"][0]["mappers"] = json!({});
        document["extensions"] = json!([{"name": NAME, "module": hash,
                                         "settings": {ENDPOINT: ENDPOINT_URL, API_KEY: SECRET}}]);
        document["extensionModules"] = json!([{"hash": hash, "module": base64(&bytes)}]);
        document
    };

    let refused = harness
        .post(&realm_imports(""), &admin, document(&json!({"other": "x"})))
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(
        refused.fields(),
        [
            "clientScopes[0].protocolMappers.tier.mapping.config",
            "clients[0].protocolMappers.tier.mapping.config",
        ]
    );
    let realm = harness.get(&realm_path(COPY, ""), &admin).await;
    assert_eq!(realm.status, StatusCode::NOT_FOUND, "nothing stays behind");

    let created = harness
        .post(
            &realm_imports(""),
            &admin,
            document(&json!({CLAIM: "gold"})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
}

/// A realm document whose user profile has a `department` attribute `provider` validates.
fn validated_by(realm: &str, provider: &str) -> Value {
    let validation = json!({"type": "custom", "validator": provider, "config": {}});
    json!({"version": 1, "realm": {"name": realm},
    "settings": {"userProfile": {"attributes": [
        {"name": "username"}, {"name": "email"},
        {"name": "department", "validations": [validation]},
    ]}}})
}

const DEPARTMENT_VALIDATOR: &str = "settings.userProfile.attributes[2].validations[0].validator";

#[tokio::test]
async fn validators_of_imported_user_profiles_are_checked() {
    let harness = harness().await;
    let admin = tenant_admin(&harness).await;
    let bytes = module("greeter");
    let hash = fingerprint(&bytes);
    let mut document = validated_by(COPY, NAME);
    document["extensions"] = json!([{"name": NAME, "module": hash,
                                     "settings": {ENDPOINT: ENDPOINT_URL, API_KEY: SECRET}}]);
    document["extensionModules"] = json!([{"hash": hash, "module": base64(&bytes)}]);
    let refused = harness.post(&realm_imports(""), &admin, document).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.fields(), [DEPARTMENT_VALIDATOR]);
    let realm = harness.get(&realm_path(COPY, ""), &admin).await;
    assert_eq!(realm.status, StatusCode::NOT_FOUND, "nothing stays behind");

    let realm_admin = harness.admin().await;
    super::installed(&harness, &realm_admin, NAME, NAME).await;
    let imports = |query: &str| admin_path(&format!("/imports{query}"));
    let overwritten = harness
        .post(
            &imports("?strategy=overwrite"),
            &realm_admin,
            validated_by(REALM, NAME),
        )
        .await;
    assert_eq!(overwritten.fields(), [DEPARTMENT_VALIDATOR]);
    let skipped = harness
        .post(
            &imports("?strategy=skip"),
            &realm_admin,
            validated_by(REALM, NAME),
        )
        .await;
    assert_eq!(
        skipped.status,
        StatusCode::OK,
        "settings the import leaves alone are not checked: {}",
        skipped.body
    );
    let written = harness
        .post(
            &imports("?strategy=overwrite"),
            &realm_admin,
            validated_by(REALM, "unknown"),
        )
        .await;
    assert_eq!(written.status, StatusCode::OK, "{}", written.body);
    let profile = harness
        .get(&admin_path("/settings/user-profile"), &realm_admin)
        .await;
    assert_eq!(profile.body["attributes"][2]["name"], "department");
}
