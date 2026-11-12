//! Instances that stop between the steps of a login, as a rolling update or a crash stops them:
//! each step may reach another instance, since a login lives in the storage, not in an instance.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, LOCATION};
use axum::http::{Request, StatusCode};
use chrono::Utc;
use kc_cache::{CacheConfig, CachedStore, InvalidationBus, LocalBus};
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{PasswordHashing, s256_challenge};
use kc_model::{
    Client, ClientId, Credential, CredentialData, CredentialId, GrantType, OidcSettings, RealmId,
    Tenant, TenantId, User, UserId,
};
use kc_oidc::OAuthErrorKind;
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_server::{AppState, ServerConfig, app};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use serde_json::Value;
use url::Url;

use crate::common::complete_profile;
use crate::pages::{Page, encoded, get, send, submit};
use kc_media::MediaType;

const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
const CLIENT: &str = "spa";
const USERNAME: &str = "jane";
const PASSWORD: &str = "correct horse battery staple";
const REDIRECT_URI: &str = "https://app.example/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const OPENID: &str = "openid";
const STATE: &str = "st";
const USERNAME_FIELD: &str = "username";
const PASSWORD_FIELD: &str = "password";
const REFRESH_TOKEN: &str = "refresh_token";
const ID_TOKEN: &str = "id_token";
const ERROR: &str = "error";
/// A cookie a response removes: its value is empty.
const REMOVED: char = '=';

/// Instances over one storage, each with its own cache, following each other's invalidations.
struct Cluster {
    storage: MemoryStore,
    bus: Arc<dyn InvalidationBus>,
}

impl Cluster {
    /// The realm `acme/main` with the public client [`CLIENT`] and the user [`USERNAME`].
    async fn new() -> Self {
        let storage = MemoryStore::new();
        let now = Utc::now();
        let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
        let realm_id = RealmId::generate();
        let keys = default_keys(tenant.context().realm(realm_id), now)
            .await
            .unwrap();
        let (tenant, realm) =
            provision_tenant(&storage, tenant, realm_id, "main".parse().unwrap(), keys)
                .await
                .unwrap();
        let tx = storage.begin(tenant.context()).await.unwrap();
        let client = realm.defaults.client_scopes.iter().fold(
            Client::new(
                ClientId::generate(),
                realm.context(),
                CLIENT.parse().unwrap(),
            )
            .with_oidc(OidcSettings {
                grant_types: [GrantType::AuthorizationCode, GrantType::RefreshToken].into(),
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
                USERNAME.parse().unwrap(),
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
        Self {
            storage,
            bus: Arc::new(LocalBus::new()),
        }
    }

    /// A newly started instance; dropping it stops it with everything it kept in memory.
    fn instance(&self) -> Router {
        let store = CachedStore::with_bus(
            self.storage.clone(),
            CacheConfig::default(),
            Arc::clone(&self.bus),
        );
        tokio::spawn(store.apply_invalidations());
        app(AppState::new(Arc::new(store), ServerConfig::default()))
    }
}

fn authorization() -> String {
    let query = encoded(&[
        (param::CLIENT_ID, CLIENT),
        (param::RESPONSE_TYPE, response_type::CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::SCOPE, OPENID),
        (param::STATE, STATE),
        (param::CODE_CHALLENGE, &s256_challenge(VERIFIER)),
        (param::CODE_CHALLENGE_METHOD, pkce::S256),
    ]);
    format!("{PROTOCOL}/auth?{query}")
}

fn token_request(pairs: &[(&str, &str)]) -> Request<Body> {
    Request::post(format!("{PROTOCOL}/token"))
        .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
        .body(Body::from(encoded(
            &[&[(param::CLIENT_ID, CLIENT)], pairs].concat(),
        )))
        .unwrap()
}

fn code_exchange(code: &str) -> Request<Body> {
    token_request(&[
        (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
        (param::CODE, code),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::CODE_VERIFIER, VERIFIER),
    ])
}

/// The authorization code a redirect to the client carries.
fn code_of(redirect: &Page) -> String {
    assert_eq!(redirect.status, StatusCode::SEE_OTHER, "{}", redirect.body);
    let location = Url::parse(redirect.headers[LOCATION].to_str().unwrap()).unwrap();
    assert!(location.as_str().starts_with(REDIRECT_URI), "{location}");
    location
        .query_pairs()
        .find(|(name, _)| name == param::CODE)
        .map(|(_, value)| value.into_owned())
        .expect("a code")
}

fn json(page: &Page) -> Value {
    serde_json::from_str(&page.body).unwrap()
}

/// The cookies a browser keeps from `pages`, later ones replacing earlier ones of their name.
fn kept(pages: &[&Page]) -> Vec<String> {
    let named: std::collections::BTreeMap<String, String> = pages
        .iter()
        .flat_map(|page| page.cookies())
        .filter_map(|cookie| {
            cookie
                .split_once(REMOVED)
                .map(|(name, _)| (name.to_owned(), cookie.clone()))
        })
        .collect();
    named
        .into_values()
        .filter(|cookie| !cookie.ends_with(REMOVED))
        .collect()
}

#[tokio::test]
async fn every_step_of_a_login_may_reach_another_instance() {
    let cluster = Cluster::new().await;
    let credentials = [(USERNAME_FIELD, USERNAME), (PASSWORD_FIELD, PASSWORD)];

    let first = cluster.instance();
    let page = send(&first, get(&authorization(), &[])).await;
    assert_eq!(page.status, StatusCode::OK);
    drop(first);

    let second = cluster.instance();
    let answered = send(&second, submit(&page, &credentials, &page.cookies())).await;
    let code = code_of(&answered);
    drop(second);

    let third = cluster.instance();
    let tokens = send(&third, code_exchange(&code)).await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    let tokens = json(&tokens);
    assert!(tokens.get(ID_TOKEN).is_some());
    drop(third);

    let fourth = cluster.instance();
    let single_sign_on = send(&fourth, get(&authorization(), &kept(&[&page, &answered]))).await;
    code_of(&single_sign_on);
    let refreshed = send(
        &fourth,
        token_request(&[
            (param::GRANT_TYPE, GrantType::RefreshToken.as_str()),
            (
                param::REFRESH_TOKEN,
                tokens[REFRESH_TOKEN].as_str().unwrap(),
            ),
        ]),
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
}

#[tokio::test]
async fn an_answer_repeated_after_its_instance_died_shows_the_sign_in_page_again() {
    let cluster = Cluster::new().await;
    let credentials = [(USERNAME_FIELD, USERNAME), (PASSWORD_FIELD, PASSWORD)];
    let first = cluster.instance();
    let page = send(&first, get(&authorization(), &[])).await;
    let lost = send(&first, submit(&page, &credentials, &page.cookies())).await;
    code_of(&lost);
    drop(first);

    let second = cluster.instance();
    let repeated = send(&second, submit(&page, &credentials, &page.cookies())).await;
    assert_eq!(
        repeated.status,
        StatusCode::OK,
        "the sign-in page again, not an error: {}",
        repeated.body
    );
    let signed_in = send(
        &second,
        submit(&repeated, &credentials, &kept(&[&page, &repeated])),
    )
    .await;
    code_of(&signed_in);
}

#[tokio::test]
async fn a_code_exchange_repeated_after_its_instance_died_is_refused_as_used() {
    let cluster = Cluster::new().await;
    let credentials = [(USERNAME_FIELD, USERNAME), (PASSWORD_FIELD, PASSWORD)];
    let first = cluster.instance();
    let page = send(&first, get(&authorization(), &[])).await;
    let code = code_of(&send(&first, submit(&page, &credentials, &page.cookies())).await);
    let lost = send(&first, code_exchange(&code)).await;
    assert_eq!(lost.status, StatusCode::OK, "{}", lost.body);
    drop(first);

    let second = cluster.instance();
    let repeated = send(&second, code_exchange(&code)).await;
    assert_eq!(
        repeated.status,
        StatusCode::BAD_REQUEST,
        "{}",
        repeated.body
    );
    assert_eq!(json(&repeated)[ERROR], OAuthErrorKind::InvalidGrant.code());
}
