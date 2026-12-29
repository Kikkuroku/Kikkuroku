use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use axum::routing::get;
use http_body_util::BodyExt;
use kc_admin_api::representation::ExtensionPoint;
use kc_authn::Provider;
use kc_authn::builtin::AllowAccess;
use kc_broker::preset::OidcIssuer;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::hash_secret;
use kc_federation::testkit::FakeFederation;
use kc_federation::{FederatedUser, Lookup};
use kc_media::MediaType;
use kc_model::vocabulary::component;
use kc_model::vocabulary::grant_type;
use kc_model::vocabulary::{authenticator, required_action};
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, Component, ComponentId, CustomComponent,
    GrantType, OidcSettings, ProviderId, RealmId, StoredSecret, Tenant, TenantId, Timestamp, User,
    UserId, UserOrigin,
};
use kc_net::Destinations;
use kc_oidc::vocabulary::param;
use kc_server::config::{CacheConfig, StorageConfig};
use kc_server::extension::configure;
use kc_server::{
    ApiError, AppState, EMAIL_LISTENER, Extension, ExtensionConfig, ExtensionError, Extensions,
    LOG_LISTENER, OidcServices, RealmBearer, RealmRequest, ServerConfig, app, open_store,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tower::ServiceExt;

const GREETER: &str = "greeter";
const GREETING: &str = "hello";
const UNKNOWN: &str = "greetr";
const ALLOW: &str = "always-allow";
const ACME_PRESET: &str = "acme-idp";
const ACME_ISSUER: &str = "https://idp.acme.example";
const GREETING_PATH: &str = "/greeting";
const ME_PATH: &str = "/me";
const EXTENSION_ROOT: &str = "/t/acme/realms/main/ext";
const TOKEN_ENDPOINT: &str = "/t/acme/realms/main/protocol/openid-connect/token";
const TENANT: &str = "acme";
const REALM: &str = "main";
const CLIENT: &str = "backend";
const SECRET: &str = "backend-secret";
const SERVICE_ACCOUNT: &str = "service-account-backend";
const BEARER: &str = "Bearer ";
const WORD_SEPARATOR: &str = " ";
const ACCESS_TOKEN: &str = "access_token";
const DIRECTORY: &str = "directory";
const JANE: &str = "jane";

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct GreeterConfig {
    greeting: String,
}

/// Greets at `…/ext/greeting`, names the bearer's user at `…/ext/me`, and adds a flow step
/// and a preset.
struct Greeter;

impl Extension for Greeter {
    fn name(&self) -> &str {
        GREETER
    }

    fn register(
        &self,
        extensions: Extensions,
        config: &ExtensionConfig,
    ) -> Result<Extensions, ExtensionError> {
        let GreeterConfig { greeting } = config.parse()?;
        Ok(extensions
            .with_authenticator(
                ProviderId::parse(ALLOW).unwrap(),
                Provider::Authenticator(Arc::new(AllowAccess)),
            )
            .with_preset(
                ProviderId::parse(ACME_PRESET).unwrap(),
                Arc::new(OidcIssuer(ACME_ISSUER)),
            )
            .with_realm_route(
                GREETING_PATH,
                get(move |request: RealmRequest| {
                    let greeting = greeting.clone();
                    async move {
                        let text =
                            [greeting.as_str(), request.realm().name.as_str()].join(WORD_SEPARATOR);
                        request.rollback().await?;
                        Ok::<_, ApiError>(text)
                    }
                }),
            )
            .with_realm_route(
                ME_PATH,
                get(|bearer: RealmBearer| async move {
                    let username = bearer.token.user.username.to_string();
                    bearer.request.rollback().await?;
                    Ok::<_, ApiError>(username)
                }),
            ))
    }
}

fn config(extensions: Value) -> ServerConfig {
    ServerConfig {
        extensions: serde_json::from_value(extensions).unwrap(),
        ..ServerConfig::default()
    }
}

/// A server with the greeter, and the tenant `acme` whose realm `main` has a confidential
/// client with a service account.
async fn server() -> (Router, AppState) {
    let config = config(json!({ GREETER: { "greeting": GREETING } }));
    let extensions = configure(&config, &[&Greeter]).unwrap();
    let store = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let now = Timestamp::now();
    let tenant = Tenant::new(TenantId::generate(), TENANT.parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        REALM.parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let client = realm.defaults.client_scopes.iter().fold(
        Client::new(
            ClientId::generate(),
            realm.context(),
            CLIENT.parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            grant_types: [GrantType::ClientCredentials].into(),
            ..OidcSettings::default()
        })
        .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
            StoredSecret {
                hash: hash_secret(SECRET),
                expires_at: None,
            },
        ))),
        |client, (id, binding)| client.with_scope(*id, *binding),
    );
    let client = tx.clients().create(client).await.unwrap();
    tx.users()
        .create(
            User::new(
                UserId::generate(),
                realm.context(),
                SERVICE_ACCOUNT.parse().unwrap(),
                now,
            )
            .with_origin(UserOrigin::ServiceAccount(client.id)),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let oidc = OidcServices::extended(&config, &extensions).unwrap();
    let state = AppState::new(store, config)
        .with_oidc(oidc)
        .with_extensions(extensions);
    (app(state.clone()), state)
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, String) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

async fn access_token(app: &Router) -> String {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            (param::GRANT_TYPE, grant_type::CLIENT_CREDENTIALS),
            (param::CLIENT_ID, CLIENT),
            (param::CLIENT_SECRET, SECRET),
        ])
        .finish();
    let (status, body) = send(
        app,
        Request::post(TOKEN_ENDPOINT)
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(form))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    serde_json::from_str::<Value>(&body).unwrap()[ACCESS_TOKEN]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn extensions_add_routes_flow_steps_and_presets() {
    let (app, state) = server().await;
    let (status, body) = send(
        &app,
        Request::get([EXTENSION_ROOT, GREETING_PATH].concat())
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, [GREETING, REALM].join(WORD_SEPARATOR));

    let me = || Request::get([EXTENSION_ROOT, ME_PATH].concat());
    let (status, _) = send(&app, me().body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let token = access_token(&app).await;
    let (status, body) = send(
        &app,
        me().header(AUTHORIZATION, [BEARER, &token].concat())
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, SERVICE_ACCOUNT);

    let allow = ProviderId::parse(ALLOW).unwrap();
    assert!(state.oidc().login.engine().registry().get(&allow).is_some());
    let acme = ProviderId::parse(ACME_PRESET).unwrap();
    assert!(
        state
            .extensions()
            .presets()
            .names()
            .any(|name| *name == acme)
    );
}

#[tokio::test]
async fn the_catalog_lists_the_providers_the_server_runs() {
    let (_, state) = server().await;
    let catalog = state.provider_catalog();
    let listed = |point| {
        catalog
            .ids(point)
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    };

    let steps: BTreeSet<String> = state
        .oidc()
        .login
        .engine()
        .registry()
        .providers()
        .map(|(id, _)| id.to_string())
        .collect();
    assert_eq!(listed(ExtensionPoint::Authenticator), steps);
    assert!(steps.contains(ALLOW), "the extension's step");
    assert!(
        steps.contains(authenticator::HUMAN_CHECK),
        "a built-in step"
    );
    assert!(listed(ExtensionPoint::IdentityProviderPreset).contains(ACME_PRESET));
    assert!(listed(ExtensionPoint::RequiredAction).contains(required_action::UPDATE_PASSWORD));
    assert!(listed(ExtensionPoint::UserFederation).contains(component::LDAP));
    assert!(listed(ExtensionPoint::LdapMapper).contains(component::mapper::MEMBERSHIP));
    assert!(listed(ExtensionPoint::ProtocolMapper).is_empty());
    assert_eq!(
        listed(ExtensionPoint::EventListener),
        BTreeSet::from([EMAIL_LISTENER.to_owned(), LOG_LISTENER.to_owned()]),
        "the built-in listeners; no webhook sink is configured"
    );
    assert!(listed(ExtensionPoint::EventSink).is_empty());
}

#[tokio::test]
async fn sections_of_unknown_extensions_and_broken_sections_are_refused() {
    let misspelt = configure(&config(json!({ UNKNOWN: {} })), &[&Greeter]).unwrap_err();
    assert!(misspelt.to_string().contains(UNKNOWN), "{misspelt}");
    let broken =
        configure(&config(json!({ GREETER: { "greeting": 1 } })), &[&Greeter]).unwrap_err();
    assert!(broken.to_string().contains(GREETER), "{broken}");
    let twice = configure(&config(json!({})), &[&Greeter, &Greeter]).unwrap_err();
    assert!(
        twice.to_string().contains("two extensions are named"),
        "{twice}"
    );
}

#[tokio::test]
async fn extensions_add_kinds_of_user_federation() {
    let directory = ProviderId::parse(DIRECTORY).unwrap();
    let jane = FederatedUser::new("jane-entry", JANE.parse().unwrap());
    let extensions = Extensions::default().with_user_federation(
        directory.clone(),
        Arc::new(FakeFederation::default().with_user(jane, SECRET)),
    );
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let now = Timestamp::now();
    let tenant = Tenant::new(TenantId::generate(), TENANT.parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        REALM.parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let provider = tx
        .components()
        .create(Component::new(
            ComponentId::generate(),
            realm.context(),
            DIRECTORY,
            CustomComponent::new(component::USER_FEDERATION.parse().unwrap(), directory),
        ))
        .await
        .unwrap();
    let username = JANE.parse().unwrap();
    let imported = extensions
        .federations(&Destinations::default())
        .import(tx.as_ref(), &realm, &[Lookup::Username(&username)], now)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        imported.origin,
        UserOrigin::Federated(link) if link.provider == provider.id
    ));
}
