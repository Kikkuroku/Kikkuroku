use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::common::{Harness, REALM, Response, TENANT, admin_path};
use crate::quotas::{assert_quota_reached, limit_acme};
use async_trait::async_trait;
use axum::http::{Method, StatusCode};
use kc_admin_api::components::{ComponentDescription, InspectedComponent, RealmComponents};
use kc_crypto::fingerprint;
use kc_media::MediaType;
use kc_model::vocabulary::management;
use kc_model::{Limit, ModuleHash, ProviderId, StringMap, TenantId, TenantLimits};
use kc_storage::{AdminEventQuery, Page};
use serde_json::{Value, json};

const MODULES: &str = "/extension-modules";
const EXTENSIONS: &str = "/extensions";
const MAGIC: &[u8] = b"\0asm";
const LIMIT: usize = 64;
const NOT_A_COMPONENT: &str = "not a component";
const SERVER_PROVIDER: &str = "log";
const NAME: &str = "greeter";
const ENDPOINT: &str = "endpoint";
const API_KEY: &str = "apiKey";
const SECRET: &str = "s3cret-api-key";
const CLAIM: &str = "claim";
const VERSATILE: &str = "versatile";
const FORWARDING: &str = "forwarding";
const PROTOCOL_MAPPER: &str = "protocol-mapper";
const EVERY_POINT: [&str; 3] = [PROTOCOL_MAPPER, "idp-mapper", "profile-validator"];
const OTHER_TENANT: &str = "globex";

struct Components;

#[async_trait]
impl RealmComponents for Components {
    fn module_limit(&self) -> Option<usize> {
        Some(LIMIT)
    }

    fn provides(&self, name: &ProviderId) -> bool {
        name.as_str() == SERVER_PROVIDER
    }

    async fn inspect(
        &self,
        _: TenantId,
        _: &ModuleHash,
        bytes: Vec<u8>,
    ) -> Result<Arc<dyn InspectedComponent>, String> {
        let versatile = bytes.ends_with(VERSATILE.as_bytes());
        let forwarding = bytes.ends_with(FORWARDING.as_bytes());
        bytes
            .starts_with(MAGIC)
            .then(|| {
                Arc::new(Greeter {
                    versatile,
                    forwarding,
                }) as Arc<dyn InspectedComponent>
            })
            .ok_or_else(|| NOT_A_COMPONENT.to_owned())
    }
}

/// [`Components`], counting the modules they compile.
struct Counted(Arc<AtomicUsize>);

#[async_trait]
impl RealmComponents for Counted {
    fn module_limit(&self) -> Option<usize> {
        Components.module_limit()
    }

    fn provides(&self, name: &ProviderId) -> bool {
        Components.provides(name)
    }

    async fn inspect(
        &self,
        tenant: TenantId,
        hash: &ModuleHash,
        bytes: Vec<u8>,
    ) -> Result<Arc<dyn InspectedComponent>, String> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Components.inspect(tenant, hash, bytes).await
    }
}

/// Takes an endpoint and a secret API key, and a claim for each use; maps claims, and when
/// versatile also identities and validates values. A forwarding one sends to the endpoint it
/// is given (`{endpoint}`) instead of a host of its own.
struct Greeter {
    versatile: bool,
    forwarding: bool,
}

impl InspectedComponent for Greeter {
    fn description(&self) -> ComponentDescription {
        ComponentDescription {
            name: NAME.to_owned(),
            version: "1.0.0".to_owned(),
            points: if self.versatile {
                EVERY_POINT.map(str::to_owned).to_vec()
            } else {
                vec![PROTOCOL_MAPPER.to_owned()]
            },
            hosts: vec![if self.forwarding {
                format!("{{{ENDPOINT}}}")
            } else {
                "api.example.com".to_owned()
            }],
            installation_schema: Some(json!({"required": [ENDPOINT, API_KEY]})),
            usage_schema: Some(json!({"properties": {CLAIM: {"type": "string"}},
                                      "additionalProperties": false})),
            secret_settings: BTreeSet::from([API_KEY.to_owned()]),
        }
    }

    fn installation_settings(&self, settings: Value) -> Value {
        settings
    }

    fn check_installation(&self, settings: &Value) -> Result<(), String> {
        [ENDPOINT, API_KEY]
            .iter()
            .all(|name| settings[name].is_string())
            .then_some(())
            .ok_or_else(|| "endpoint and apiKey are required".to_owned())
    }

    fn check_usage(&self, settings: &StringMap) -> Result<(), String> {
        settings
            .keys()
            .all(|name| name == CLAIM)
            .then_some(())
            .ok_or_else(|| "only claim is a setting".to_owned())
    }
}

async fn harness() -> Harness {
    Harness::configured(|state| state.with_components(Arc::new(Components))).await
}

/// Components with the server's default `limits`.
async fn limited(limits: TenantLimits) -> Harness {
    Harness::configured(|state| {
        state
            .with_components(Arc::new(Components))
            .with_default_limits(limits)
    })
    .await
}

fn module(seed: &str) -> Vec<u8> {
    [MAGIC, seed.as_bytes()].concat()
}

async fn upload_as(harness: &Harness, admin: &str, media: MediaType, bytes: Vec<u8>) -> Response {
    upload_to(harness, &admin_path(MODULES), admin, media, bytes).await
}

async fn upload_to(
    harness: &Harness,
    path: &str,
    admin: &str,
    media: MediaType,
    bytes: Vec<u8>,
) -> Response {
    harness
        .exchange_as(
            Method::POST,
            path,
            Some(admin),
            Some((media.as_str(), bytes)),
            &[],
        )
        .await
}

async fn upload(harness: &Harness, admin: &str, bytes: Vec<u8>) -> Response {
    upload_as(harness, admin, MediaType::Wasm, bytes).await
}

/// The hash of `bytes`, uploaded.
async fn uploaded(harness: &Harness, admin: &str, bytes: Vec<u8>) -> String {
    let response = upload(harness, admin, bytes).await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.body);
    response.body["hash"].as_str().unwrap().to_owned()
}

fn installation(module: &str, settings: &Value) -> Value {
    json!({"name": NAME, "module": module, "settings": settings})
}

fn extension(name: &str) -> String {
    format!("{EXTENSIONS}/{name}")
}

async fn stored_secret(harness: &Harness) -> Option<String> {
    let realm = harness.realm(TENANT, REALM).await;
    let tenant = harness.find_tenant(TENANT).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let name: ProviderId = NAME.parse().unwrap();
    tx.extensions()
        .get_by_name(realm.context(), &name)
        .await
        .unwrap()
        .and_then(|extension| extension.settings.secrets.get(API_KEY).cloned())
        .map(|secret| secret.expose().to_owned())
}

#[tokio::test]
async fn an_uploaded_module_is_described_by_its_hash() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let bytes = module("greeter");

    let response = upload(&harness, &admin, bytes.clone()).await;

    assert_eq!(response.status, StatusCode::CREATED, "{}", response.body);
    assert_eq!(response.body["hash"], fingerprint(&bytes));
    assert_eq!(response.body["size"], bytes.len());
    assert_eq!(response.body["name"], NAME);
    assert_eq!(response.body["secretSettings"], json!([API_KEY]));
    let described = harness
        .get(
            &admin_path(&format!("{MODULES}/{}", fingerprint(&bytes))),
            &admin,
        )
        .await;
    assert_eq!(described.status, StatusCode::OK);
    assert_eq!(described.body, response.body);
    let again = upload(&harness, &admin, bytes).await;
    assert_eq!(again.status, StatusCode::CREATED);
    assert_eq!(again.body, response.body);
}

#[tokio::test]
async fn uploads_must_be_components_within_the_limit() {
    let harness = harness().await;
    let admin = harness.admin().await;

    let not_wasm = upload_as(&harness, &admin, MediaType::Json, module("greeter")).await;
    assert_eq!(not_wasm.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let too_large = upload(&harness, &admin, vec![0; LIMIT + 1]).await;
    assert_eq!(too_large.status, StatusCode::BAD_REQUEST);
    let not_a_component = upload(&harness, &admin, b"text".to_vec()).await;
    assert_eq!(not_a_component.status, StatusCode::BAD_REQUEST);
    assert_eq!(not_a_component.fields(), ["module"]);
    let unknown = harness
        .get(
            &admin_path(&format!("{MODULES}/{}", fingerprint(b"other"))),
            &admin,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn servers_without_components_of_realms_refuse_uploads() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;

    let response = upload(&harness, &admin, module("greeter")).await;

    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert!(
        response
            .body
            .to_string()
            .contains("no components of realms"),
        "{}",
        response.body
    );
}

#[tokio::test]
async fn installations_keep_their_secret_settings_write_only() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let hash = uploaded(&harness, &admin, module("greeter")).await;

    let created = harness
        .post(
            &admin_path(EXTENSIONS),
            &admin,
            installation(
                &hash,
                &json!({ENDPOINT: "https://api.example.com", API_KEY: SECRET}),
            ),
        )
        .await;

    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body,
        json!({
            "name": NAME,
            "module": hash,
            "enabled": true,
            "settings": {ENDPOINT: "https://api.example.com"},
            "secretSettings": [API_KEY],
        })
    );
    assert!(
        !created
            .bytes
            .windows(SECRET.len())
            .any(|window| window == SECRET.as_bytes())
    );
    assert_eq!(stored_secret(&harness).await.as_deref(), Some(SECRET));
    let listed = harness.get(&admin_path(EXTENSIONS), &admin).await;
    assert_eq!(listed.body, json!([created.body]));
    let read = harness.get(&admin_path(&extension(NAME)), &admin).await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body, created.body);

    let updated = harness
        .put_if(
            &admin_path(&extension(NAME)),
            &admin,
            json!({
                "name": NAME,
                "module": hash,
                "enabled": false,
                "settings": {ENDPOINT: "https://eu.api.example.com"},
            }),
            read.etag().unwrap(),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    assert_eq!(updated.body["enabled"], false);
    assert_eq!(
        updated.body["settings"][ENDPOINT],
        "https://eu.api.example.com"
    );
    assert_eq!(stored_secret(&harness).await.as_deref(), Some(SECRET));
    let written_back = harness
        .put(&admin_path(&extension(NAME)), &admin, updated.body.clone())
        .await;
    assert_eq!(written_back.status, StatusCode::OK, "{}", written_back.body);
    assert_eq!(written_back.body, updated.body);
    assert_eq!(stored_secret(&harness).await.as_deref(), Some(SECRET));

    let cleared = harness
        .put(
            &admin_path(&extension(NAME)),
            &admin,
            installation(
                &hash,
                &json!({ENDPOINT: "https://api.example.com", API_KEY: null}),
            ),
        )
        .await;
    assert_eq!(cleared.status, StatusCode::BAD_REQUEST);
    assert_eq!(cleared.fields(), ["settings"]);
    assert_eq!(stored_secret(&harness).await.as_deref(), Some(SECRET));
}

#[tokio::test]
async fn secret_settings_are_kept_only_for_the_same_destination() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let hash = uploaded(&harness, &admin, module("greeter-forwarding")).await;
    let endpoint = |url: &str| json!({ENDPOINT: url});
    let created = harness
        .post(
            &admin_path(EXTENSIONS),
            &admin,
            installation(
                &hash,
                &json!({ENDPOINT: "https://api.example.com", API_KEY: SECRET}),
            ),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let path = admin_path(&extension(NAME));
    let same = harness
        .put(
            &path,
            &admin,
            installation(&hash, &endpoint("https://api.example.com")),
        )
        .await;
    assert_eq!(same.status, StatusCode::OK, "{}", same.body);
    assert_eq!(stored_secret(&harness).await.as_deref(), Some(SECRET));

    let elsewhere = harness
        .put(
            &path,
            &admin,
            installation(&hash, &endpoint("https://attacker.example")),
        )
        .await;
    assert_eq!(
        elsewhere.status,
        StatusCode::BAD_REQUEST,
        "{}",
        elsewhere.body
    );
    assert_eq!(elsewhere.fields(), ["settings"]);
    let other_module = uploaded(&harness, &admin, module("another-forwarding")).await;
    let swapped = harness
        .put(
            &path,
            &admin,
            installation(&other_module, &endpoint("https://api.example.com")),
        )
        .await;
    assert_eq!(swapped.status, StatusCode::BAD_REQUEST, "{}", swapped.body);
    assert_eq!(stored_secret(&harness).await.as_deref(), Some(SECRET));
}

#[tokio::test]
async fn installations_are_refused_what_they_cannot_take() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let hash = uploaded(&harness, &admin, module("greeter")).await;
    let settings = json!({ENDPOINT: "https://api.example.com", API_KEY: SECRET});
    let refused = |body: Value| {
        let harness = &harness;
        let admin = &admin;
        async move { harness.post(&admin_path(EXTENSIONS), admin, body).await }
    };

    let server_provider =
        refused(json!({"name": SERVER_PROVIDER, "module": hash, "settings": settings})).await;
    assert_eq!(server_provider.status, StatusCode::BAD_REQUEST);
    assert_eq!(server_provider.fields(), ["name"]);
    let unknown_module = refused(installation(&fingerprint(b"other"), &settings)).await;
    assert_eq!(unknown_module.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown_module.fields(), ["module"]);
    let secret_not_text = refused(installation(
        &hash,
        &json!({ENDPOINT: "https://api.example.com", API_KEY: 7}),
    ))
    .await;
    assert_eq!(secret_not_text.status, StatusCode::BAD_REQUEST);
    assert_eq!(secret_not_text.fields(), ["settings.apiKey"]);
    let missing = refused(installation(
        &hash,
        &json!({ENDPOINT: "https://api.example.com"}),
    ))
    .await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);
    assert_eq!(missing.fields(), ["settings"]);

    let created = refused(installation(&hash, &settings)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let duplicate = refused(installation(&hash, &settings)).await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    let renamed = harness
        .put(
            &admin_path(&extension(NAME)),
            &admin,
            json!({"name": "other", "module": hash, "settings": settings}),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::BAD_REQUEST);
    assert_eq!(renamed.fields(), ["name"]);
}

#[tokio::test]
async fn removing_the_last_installation_of_a_module_removes_the_module() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let first = uploaded(&harness, &admin, module("first")).await;
    let second = uploaded(&harness, &admin, module("second")).await;
    let settings = json!({ENDPOINT: "https://api.example.com", API_KEY: SECRET});
    let created = harness
        .post(
            &admin_path(EXTENSIONS),
            &admin,
            installation(&first, &settings),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let moved = harness
        .put(
            &admin_path(&extension(NAME)),
            &admin,
            installation(&second, &settings),
        )
        .await;
    assert_eq!(
        moved.status,
        StatusCode::OK,
        "another module takes its secrets anew: {}",
        moved.body
    );
    assert_eq!(stored_secret(&harness).await.as_deref(), Some(SECRET));
    let module_path = |hash: &str| admin_path(&format!("{MODULES}/{hash}"));
    assert_eq!(
        harness.get(&module_path(&first), &admin).await.status,
        StatusCode::NOT_FOUND
    );

    let removed = harness.delete(&admin_path(&extension(NAME)), &admin).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert_eq!(
        harness
            .get(&admin_path(&extension(NAME)), &admin)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        harness.get(&module_path(&second), &admin).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        harness
            .delete(&admin_path(&extension(NAME)), &admin)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn admin_events_never_hold_secret_settings() {
    let harness = harness().await;
    let admin = harness.admin().await;
    harness
        .put(
            &admin_path("/settings/events"),
            &admin,
            json!({"adminEvents": {"includeRepresentation": true}}),
        )
        .await;
    let hash = uploaded(&harness, &admin, module("greeter")).await;
    let created = harness
        .post(
            &admin_path(EXTENSIONS),
            &admin,
            installation(
                &hash,
                &json!({ENDPOINT: "https://api.example.com", API_KEY: SECRET}),
            ),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let realm = harness.realm(TENANT, REALM).await;
    let tenant = harness.find_tenant(TENANT).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let events = tx
        .events()
        .admin_events(realm.context(), &AdminEventQuery::default(), Page::ALL)
        .await
        .unwrap();
    let paths: BTreeSet<&str> = events
        .iter()
        .map(|event| event.resource_path.as_str())
        .collect();
    assert!(
        paths.contains(format!("extension-modules/{hash}").as_str()),
        "{paths:?}"
    );
    assert!(paths.contains("extensions/greeter"), "{paths:?}");
    let representations: String = events
        .iter()
        .filter_map(|event| event.representation.clone())
        .collect();
    assert!(representations.contains("https://api.example.com"));
    assert!(!representations.contains(SECRET));
}

/// The fields `response` refuses; none when the write was accepted.
fn refusals(response: &Response) -> Vec<String> {
    if response.status.is_success() {
        Vec::new()
    } else {
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "{}",
            response.body
        );
        response.fields()
    }
}

async fn installed(harness: &Harness, admin: &str, name: &str, seed: &str) {
    let hash = uploaded(harness, admin, module(seed)).await;
    let settings = json!({ENDPOINT: "https://api.example.com", API_KEY: SECRET});
    let body = json!({"name": name, "module": hash, "settings": settings});
    let created = harness.post(&admin_path(EXTENSIONS), admin, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
}

/// The fields a client's protocol mapper, an identity provider mapper and the user profile
/// naming `provider` with `config` are refused at; `label` tells apart what each call creates.
async fn written(
    harness: &Harness,
    admin: &str,
    label: &str,
    provider: &str,
    config: &Value,
) -> [Vec<String>; 3] {
    let client = crate::common::created_id(
        harness,
        admin,
        "/clients",
        json!({"clientId": label, "oidc": {"redirectUris": ["https://app.example.com/cb"]}}),
    )
    .await;
    let identity_provider = crate::common::created_id(
        harness,
        admin,
        "/identity-providers",
        json!({"alias": label,
               "config": {"type": "oidc", "issuer": "https://idp.example.com",
                          "clientId": "kikkuroku",
                          "clientAuthentication": {"method": "private_key_jwt",
                                                   "algorithm": "RS256"}}}),
    )
    .await;
    let mapping = json!({"type": "custom", "provider": provider, "config": config});
    let mapper = harness
        .put(
            &admin_path(&format!("/clients/{client}/protocol-mappers/{label}")),
            admin,
            json!({"mapping": mapping}),
        )
        .await;
    let idp_mapper = harness
        .post(
            &admin_path(&format!("/identity-providers/{identity_provider}/mappers")),
            admin,
            json!({"name": label, "mapping": mapping}),
        )
        .await;
    let profile = harness
        .put(
            &admin_path("/settings/user-profile"),
            admin,
            json!({"attributes": [
                {"name": "username"},
                {"name": "email"},
                {"name": "nickname",
                 "validations": [{"type": "custom", "validator": provider, "config": config}]},
            ]}),
        )
        .await;
    [&mapper, &idp_mapper, &profile].map(refusals)
}

#[tokio::test]
async fn uses_of_an_installation_are_checked_against_its_component() {
    let harness = harness().await;
    let admin = harness.admin().await;
    installed(&harness, &admin, VERSATILE, VERSATILE).await;
    installed(&harness, &admin, NAME, NAME).await;
    let good = json!({CLAIM: "tier"});
    let accepted: [Vec<String>; 3] = Default::default();

    let checked = written(&harness, &admin, "good", VERSATILE, &good).await;
    assert_eq!(checked, accepted);
    let bad = json!({CLAIM: "tier", "other": "x"});
    let bad_config = written(&harness, &admin, "bad", VERSATILE, &bad).await;
    assert_eq!(
        bad_config,
        [
            vec!["mapping.config".to_owned()],
            vec!["mapping.config".to_owned()],
            vec!["attributes[2].validations[0].config".to_owned()],
        ]
    );
    let missing_point = written(&harness, &admin, "narrow", NAME, &good).await;
    assert_eq!(
        missing_point,
        [
            Vec::new(),
            vec!["mapping.provider".to_owned()],
            vec!["attributes[2].validations[0].validator".to_owned()],
        ]
    );
    let unknown = written(&harness, &admin, "unknown", "unknown", &bad).await;
    assert_eq!(unknown, accepted);
    let server = written(&harness, &admin, "server", SERVER_PROVIDER, &bad).await;
    assert_eq!(server, accepted);
}

fn minimal_settings() -> Value {
    json!({ENDPOINT: "https://api.example.com", API_KEY: SECRET})
}

fn named_installation(name: &str, module: &str) -> Value {
    json!({"name": name, "module": module, "settings": minimal_settings()})
}

#[tokio::test]
async fn installations_and_stored_modules_stop_at_the_tenant_s_quotas() {
    let first = module("first");
    let second = module("second");
    let limit = u64::try_from(first.len() + second.len()).unwrap();
    let harness = limited(TenantLimits {
        extensions: Some(Limit::At(1)),
        extension_module_bytes: Some(Limit::At(limit)),
        ..TenantLimits::default()
    })
    .await;
    let admin = harness.admin().await;

    let first_hash = uploaded(&harness, &admin, first.clone()).await;
    let second_hash = uploaded(&harness, &admin, second).await;
    assert_quota_reached(&upload(&harness, &admin, module("third")).await);
    assert_eq!(
        uploaded(&harness, &admin, first).await,
        first_hash,
        "a module the realm stores already takes no more bytes"
    );

    let extensions = admin_path(EXTENSIONS);
    let installed = harness
        .post(&extensions, &admin, named_installation(NAME, &first_hash))
        .await;
    assert_eq!(installed.status, StatusCode::CREATED, "{}", installed.body);
    assert_quota_reached(
        &harness
            .post(
                &extensions,
                &admin,
                named_installation("other", &second_hash),
            )
            .await,
    );

    limit_acme(
        &harness,
        json!({"extensions": 2, "extensionModuleBytes": "unlimited"}),
    )
    .await;
    let third = upload(&harness, &admin, module("third")).await;
    assert_eq!(third.status, StatusCode::CREATED, "raised: {}", third.body);
    let other = harness
        .post(
            &extensions,
            &admin,
            named_installation("other", &second_hash),
        )
        .await;
    assert_eq!(other.status, StatusCode::CREATED, "raised: {}", other.body);
}

#[tokio::test]
async fn uploads_past_the_quota_of_module_bytes_compile_nothing() {
    let first = module("first");
    let limit = u64::try_from(first.len()).unwrap();
    let compiled = Arc::new(AtomicUsize::new(0));
    let components = Arc::new(Counted(Arc::clone(&compiled)));
    let harness = Harness::configured(|state| {
        state
            .with_components(components)
            .with_default_limits(TenantLimits {
                extension_module_bytes: Some(Limit::At(limit)),
                ..TenantLimits::default()
            })
    })
    .await;
    let admin = harness.admin().await;
    uploaded(&harness, &admin, first).await;
    let stored = compiled.load(Ordering::Relaxed);

    assert_quota_reached(&upload(&harness, &admin, module("second")).await);

    assert_eq!(compiled.load(Ordering::Relaxed), stored);
}

#[tokio::test]
async fn one_tenant_s_components_do_not_count_against_another_s() {
    let harness = limited(TenantLimits {
        extensions: Some(Limit::At(1)),
        extension_module_bytes: Some(Limit::At(u64::try_from(LIMIT).unwrap())),
        ..TenantLimits::default()
    })
    .await;
    let admin = harness.admin().await;
    let hash = uploaded(&harness, &admin, module("acme")).await;
    let installed = harness
        .post(
            &admin_path(EXTENSIONS),
            &admin,
            named_installation(NAME, &hash),
        )
        .await;
    assert_eq!(installed.status, StatusCode::CREATED, "{}", installed.body);
    assert_quota_reached(
        &harness
            .post(
                &admin_path(EXTENSIONS),
                &admin,
                named_installation("other", &hash),
            )
            .await,
    );

    harness.tenant(OTHER_TENANT, REALM).await;
    let other_admin = harness
        .token(OTHER_TENANT, REALM, &[management::role::REALM_ADMIN])
        .await;
    let realm = format!("/t/{OTHER_TENANT}/admin/v1/realms/{REALM}");
    let uploaded = upload_to(
        &harness,
        &format!("{realm}{MODULES}"),
        &other_admin,
        MediaType::Wasm,
        module("globex"),
    )
    .await;
    assert_eq!(uploaded.status, StatusCode::CREATED, "{}", uploaded.body);
    let other_hash = uploaded.body["hash"].as_str().unwrap().to_owned();
    let other = harness
        .post(
            &format!("{realm}{EXTENSIONS}"),
            &other_admin,
            named_installation(NAME, &other_hash),
        )
        .await;
    assert_eq!(other.status, StatusCode::CREATED, "{}", other.body);
}

mod malware;
mod transfer;
