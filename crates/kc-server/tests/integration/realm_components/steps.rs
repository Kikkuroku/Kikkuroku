use std::collections::BTreeSet;

use axum::Router;
use axum::http::header::LOCATION;
use axum::http::{Method, StatusCode};
use chrono::Utc;
use kc_crypto::{PasswordHashing, s256_challenge};
use kc_model::{
    Client, ClientId, Credential, CredentialData, CredentialId, GrantType, OidcSettings, User,
    UserId,
};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_server::config::StorageConfig;
use kc_server::open_store;
use serde_json::{Value, json};
use url::Url;

use super::{
    EXTENSIONS, REALM, Server, TENANT, administered, config, enabled, extension, instance,
    provision, realm_path,
};
use crate::common::complete_profile;
use crate::pages::{Page, encoded, get, send, submit};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kc-wasm/tests/fixtures/test-authenticator.wasm"
);
pub(super) const STEP: &str = "acme-question";
const PASSWORD: &str = "correct horse battery staple";
pub(super) const RIGHT: &str = "blue";
pub(super) const REDIRECT_URI: &str = "https://app.example/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

/// The tenant `acme` on a server running realms' components, whose realm `main` has the user
/// `jane` signing in to the public client `spa`.
pub(super) async fn server() -> Server {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let realm = provision(store.as_ref(), TENANT).await;
    let now = Utc::now();
    let tx = store.begin(realm.context().tenant()).await.unwrap();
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
    administered(instance(store, config(enabled))).await
}

impl Server {
    /// Uploads the test authenticator and installs it as [`STEP`].
    pub(super) async fn install_step(&self) {
        let (status, uploaded) = self.upload(tokio::fs::read(FIXTURE).await.unwrap()).await;
        assert_eq!(status, StatusCode::CREATED, "{uploaded}");
        let installation = json!({"name": STEP, "module": uploaded["hash"], "settings": {}});
        let (status, body) = self.json(Method::POST, EXTENSIONS, &installation).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    /// The flow `steps` as `alias`: what the admin API answers.
    async fn flow(&self, alias: &str, steps: &Value) -> (StatusCode, Value) {
        let flow = json!({"alias": alias, "steps": steps});
        self.json(Method::POST, &realm_path("authentication/flows"), &flow)
            .await
    }

    /// Makes the flow `id` the realm's browser flow.
    async fn bind_browser(&self, id: &str) {
        let path = realm_path("authentication/bindings");
        let (_, bindings) = self.get(&path).await;
        let bound = Value::Object(
            bindings
                .as_object()
                .unwrap()
                .clone()
                .into_iter()
                .map(|(binding, flow)| match binding.as_str() {
                    "browser" => (binding, Value::from(id)),
                    _ => (binding, flow),
                })
                .collect(),
        );
        let (status, body) = self.json(Method::PUT, &path, &bound).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

/// The password form, then `step`.
fn steps(step: &Value) -> Value {
    json!([
        {"type": "authenticator", "requirement": "required", "provider": "auth-username-password-form"},
        step,
    ])
}

fn question(config: &Value) -> Value {
    json!({"type": "authenticator", "requirement": "required", "provider": STEP, "config": config})
}

pub(super) fn fields(body: &Value) -> Vec<&str> {
    body["errors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|error| error["field"].as_str())
        .collect()
}

/// A browser at the page that follows the password, and its cookies.
pub(super) async fn past_the_password(app: &Router) -> (Page, Vec<String>) {
    let query = encoded(&[
        (param::CLIENT_ID, "spa"),
        (param::RESPONSE_TYPE, response_type::CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::SCOPE, "openid"),
        (param::CODE_CHALLENGE, &s256_challenge(VERIFIER)),
        (param::CODE_CHALLENGE_METHOD, pkce::S256),
    ]);
    let auth = format!("/t/{TENANT}/realms/{REALM}/protocol/openid-connect/auth?{query}");
    let login = send(app, get(&auth, &[])).await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.body);
    let cookies = login.cookies();
    let credentials = [("username", "jane"), ("password", PASSWORD)];
    let next = send(app, submit(&login, &credentials, &cookies)).await;
    (next, cookies)
}

#[tokio::test]
async fn flows_name_a_realm_s_step_as_its_installation_takes_it() {
    let admin = server().await;
    admin.install_step().await;

    let (status, body) = admin.flow("unknown", &steps(&json!({"type": "authenticator", "requirement": "required", "provider": "no-such-step"}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(fields(&body), ["steps[1].provider"]);
    let (status, body) = admin.flow("unset", &steps(&question(&json!({})))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        fields(&body),
        ["steps[1].config"],
        "the usage schema requires the answer"
    );
    let form = json!({"type": "sub_flow", "requirement": "required", "name": "page", "form": STEP, "steps": []});
    let (status, body) = admin.flow("as-form", &steps(&form)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(fields(&body), ["steps[1].form"]);

    let (status, body) = admin
        .flow(
            "with-question",
            &steps(&question(&json!({"answer": RIGHT}))),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    admin.bind_browser(body["id"].as_str().unwrap()).await;

    let (asked, cookies) = past_the_password(&admin.app).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    assert!(
        asked.body.contains("<h2>Confirm it is you</h2>"),
        "{}",
        asked.body
    );
    let wrong = send(&admin.app, submit(&asked, &[("answer", "red")], &cookies)).await;
    assert!(wrong.body.contains("Wrong answer"), "{}", wrong.body);
    let right = send(&admin.app, submit(&wrong, &[("answer", RIGHT)], &cookies)).await;
    assert_eq!(right.status, StatusCode::SEE_OTHER, "{}", right.body);
    let location = right.headers[LOCATION].to_str().unwrap();
    assert!(
        location.starts_with(REDIRECT_URI) && location.contains("code="),
        "{location}"
    );

    let (_, installed) = admin.get(&extension(STEP)).await;
    let disabled =
        json!({"name": STEP, "module": installed["module"], "enabled": false, "settings": {}});
    let (status, body) = admin.json(Method::PUT, &extension(STEP), &disabled).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (failed, _) = past_the_password(&admin.app).await;
    assert!(
        failed.status.is_server_error() && !failed.body.contains("Confirm it is you"),
        "a flow naming a disabled installation lets no one through: {} {}",
        failed.status,
        failed.body
    );
}
