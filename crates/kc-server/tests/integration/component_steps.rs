#![cfg(feature = "wasm")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::LOCATION;
use kc_admin_api::representation::ExtensionPoint;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{PasswordHashing, s256_challenge};
use kc_model::Requirement::Required;
use kc_model::vocabulary::authenticator as auth;
use kc_model::{
    Client, ClientId, Credential, CredentialData, CredentialId, FlowStep, FlowStepId, GrantType,
    OidcSettings, ProviderId, RealmId, StepAction, StringMap, Tenant, TenantId, Timestamp, User,
    UserId,
};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_server::components::{self, ComponentCalls};
use kc_server::config::{CacheConfig, ComponentsConfig, StorageConfig};
use kc_server::extension::configure;
use kc_server::{AppState, Extension, OidcServices, ServerConfig, app, open_store};
use serde_json::json;
use tokio::fs;
use url::Url;

use crate::common::complete_profile;
use crate::pages::{Page, encoded, get, send, submit};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kc-wasm/tests/fixtures/test-authenticator.wasm"
);
const COMPONENT: &str = "test-authenticator";
const AUTHORIZE: &str = "/t/acme/realms/main/protocol/openid-connect/auth";
const REDIRECT_URI: &str = "https://app.example/cb";
const PASSWORD: &str = "correct horse battery staple";
const RIGHT: &str = "blue";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

/// A directory holding the test authenticator, removed when dropped.
struct Directory(PathBuf);

impl Directory {
    async fn new() -> Self {
        let path = std::env::temp_dir().join(TenantId::generate().to_string());
        fs::create_dir_all(&path).await.unwrap();
        fs::copy(FIXTURE, path.join(format!("{COMPONENT}.wasm")))
            .await
            .unwrap();
        Self(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

/// The browser flow: the password, then the component's question.
fn steps() -> Vec<FlowStep> {
    let provider = |id: &str| ProviderId::parse(id).unwrap();
    vec![
        FlowStep::authenticator(
            FlowStepId::generate(),
            Required,
            provider(auth::USERNAME_PASSWORD_FORM),
        ),
        FlowStep::new(
            FlowStepId::generate(),
            Required,
            StepAction::Authenticator {
                provider: provider(COMPONENT),
                config: Some(StringMap::from([("answer".to_owned(), RIGHT.to_owned())])),
            },
        ),
    ]
}

/// A server running the operator's test authenticator in the browser flow of `acme/main`,
/// whose user `jane` signs in to `spa`.
async fn server(directory: &Directory) -> (Router, AppState) {
    let config = ServerConfig {
        components: ComponentsConfig {
            directory: Some(directory.0.clone()),
            ..ComponentsConfig::default()
        },
        extensions: BTreeMap::from([(COMPONENT.to_owned(), json!({}))]),
        ..ServerConfig::default()
    };
    let loaded = components::load(&config, &ComponentCalls::default())
        .await
        .unwrap();
    let all: Vec<&dyn Extension> = loaded.iter().map(AsRef::as_ref).collect();
    let extensions = configure(&config, &all).unwrap();
    let store = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let now = Timestamp::now();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        "main".parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let flows = tx.authentication_flows();
    let browser = flows
        .get(realm.context(), realm.flows.browser.unwrap())
        .await
        .unwrap()
        .unwrap();
    flows
        .update(kc_model::AuthenticationFlow {
            steps: steps(),
            ..browser
        })
        .await
        .unwrap();
    let client = realm.defaults.client_scopes.iter().fold(
        Client::new(
            ClientId::generate(),
            realm.context(),
            "spa".parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            grant_types: [GrantType::AuthorizationCode].into(),
            redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
            ..OidcSettings::default()
        }),
        |client, (id, binding)| client.with_scope(*id, *binding),
    );
    tx.clients().create(client).await.unwrap();
    let user = tx
        .users()
        .create(complete_profile(User::new(
            UserId::generate(),
            realm.context(),
            "jane".parse().unwrap(),
            now,
        )))
        .await
        .unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            realm.context(),
            user.id,
            CredentialData::Password(PasswordHashing::default().hash(PASSWORD).unwrap()),
            now,
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let oidc = OidcServices::extended(&config, &extensions).unwrap();
    let state = AppState::new(store, config)
        .with_oidc(oidc)
        .with_extensions(extensions);
    (app(state.clone()), state)
}

/// The login page of an authorization request of `spa`, and its cookies.
async fn login_page(app: &Router) -> (Page, Vec<String>) {
    let query = encoded(&[
        (param::CLIENT_ID, "spa"),
        (param::RESPONSE_TYPE, response_type::CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::SCOPE, "openid"),
        (param::CODE_CHALLENGE, &s256_challenge(VERIFIER)),
        (param::CODE_CHALLENGE_METHOD, pkce::S256),
    ]);
    let page = send(app, get(&format!("{AUTHORIZE}?{query}"), &[])).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let cookies = page.cookies();
    (page, cookies)
}

#[tokio::test]
async fn browsers_answer_the_page_of_an_operator_s_component_step() {
    let directory = Directory::new().await;
    let (app, state) = server(&directory).await;
    let catalog = state.provider_catalog();
    assert!(
        catalog
            .ids(ExtensionPoint::Authenticator)
            .any(|id| id == COMPONENT),
        "the component's step is offered to flows"
    );
    let (login, cookies) = login_page(&app).await;

    let asked = send(
        &app,
        submit(
            &login,
            &[("username", "jane"), ("password", PASSWORD)],
            &cookies,
        ),
    )
    .await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    assert!(
        asked.body.contains("<h2>Confirm it is you</h2>"),
        "{}",
        asked.body
    );
    assert!(
        asked.body.contains(r#"name="answer" type="text""#),
        "{}",
        asked.body
    );

    let wrong = send(&app, submit(&asked, &[("answer", "red")], &cookies)).await;
    assert_eq!(wrong.status, StatusCode::OK, "{}", wrong.body);
    assert!(
        wrong
            .body
            .contains(r#"<p class="alert" role="alert">Wrong answer</p>"#),
        "{}",
        wrong.body
    );

    let right = send(&app, submit(&wrong, &[("answer", RIGHT)], &cookies)).await;
    assert_eq!(right.status, StatusCode::SEE_OTHER, "{}", right.body);
    let location = right.headers[LOCATION].to_str().unwrap();
    assert!(location.starts_with(REDIRECT_URI), "{location}");
    assert!(
        Url::parse(location)
            .unwrap()
            .query_pairs()
            .any(|(name, _)| name == param::CODE)
    );
}
