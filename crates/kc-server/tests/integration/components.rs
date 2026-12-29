#![cfg(feature = "wasm")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::{Method, Request, StatusCode};
use axum::routing::post;
use http_body_util::BodyExt;
use kc_admin_api::representation::ExtensionPoint;
use kc_core::user_profile::{
    AttributeChanges, NewUser, ProfileContext, ProfileTarget, UserProfile,
};
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{UnverifiedJws, hash_secret};
use kc_media::MediaType;
use kc_model::realm::{AttributeDefinition, UserProfileConfig, Validation};
use kc_model::vocabulary::grant_type;
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, CustomMapping, Event, EventId, EventKind,
    GrantType, LoginEvent, Mapping, OidcSettings, OutgoingEvent, OutgoingEventId, ProtocolMapper,
    Realm, RealmId, StoredSecret, StringMap, Tenant, TenantId, Timestamp, TokenTarget, User,
    UserId, UserOrigin, Violation,
};
use kc_oidc::vocabulary::param;
use kc_server::components::{self, ComponentCalls};
use kc_server::config::{CacheConfig, ComponentsConfig, JobsConfig, OutboxConfig, StorageConfig};
use kc_server::extension::configure;
use kc_server::jobs::EventOutboxJob;
use kc_server::telemetry::Metrics;
use kc_server::{AppState, Extension, OidcServices, ServerConfig, app, management_app, open_store};
use serde_json::{Value, json};
use tokio::fs;
use tokio::net::TcpListener;
use tower::ServiceExt;

pub(crate) const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kc-wasm/tests/fixtures/test-mapper.wasm"
);
pub(crate) const COMPONENT: &str = "test-mapper";
const TOKEN_ENDPOINT: &str = "/t/acme/realms/main/protocol/openid-connect/token";
const TENANT: &str = "acme";
const REALM: &str = "main";
const CLIENT: &str = "backend";
const SECRET: &str = "backend-secret";
const SERVICE_ACCOUNT: &str = "service-account-backend";
const API_KEY: &str = "an api key";

/// A directory holding the test component and a secret file, removed when dropped.
pub(crate) struct Directory(PathBuf);

impl Directory {
    pub(crate) async fn new() -> Self {
        let path = std::env::temp_dir().join(TenantId::generate().to_string());
        fs::create_dir_all(&path).await.unwrap();
        fs::copy(FIXTURE, path.join(format!("{COMPONENT}.wasm")))
            .await
            .unwrap();
        fs::write(path.join("api-key"), format!("{API_KEY}\n"))
            .await
            .unwrap();
        Self(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    pub(crate) fn config(&self, section: Value) -> ServerConfig {
        ServerConfig {
            components: ComponentsConfig {
                directory: Some(self.0.clone()),
                ..ComponentsConfig::default()
            },
            extensions: BTreeMap::from([(COMPONENT.to_owned(), section)]),
            ..ServerConfig::default()
        }
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

/// A server with the component, and the tenant `acme` whose realm `main` has a confidential
/// client whose access tokens the component maps with `behaviour`.
async fn server(directory: &Directory, behaviour: &str) -> Router {
    app(served(directory, behaviour, &ComponentCalls::default()).await)
}

/// The state of [`server`], counting the component's calls in `calls`.
async fn served(directory: &Directory, behaviour: &str, calls: &ComponentCalls) -> AppState {
    let api_key = format!("file:{}", directory.path().join("api-key").display());
    let config = directory.config(json!({"prefix": "acme-", "api_key": api_key}));
    let loaded = components::load(&config, calls).await.unwrap();
    let all: Vec<&dyn Extension> = loaded.iter().map(AsRef::as_ref).collect();
    let extensions = configure(&config, &all).unwrap();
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
    let mapper = ProtocolMapper::new(
        Mapping::Custom(CustomMapping {
            provider: COMPONENT.parse().unwrap(),
            config: StringMap::from([("behaviour".to_owned(), behaviour.to_owned())]),
        }),
        [TokenTarget::AccessToken],
    );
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
    let client = Client {
        protocol_mappers: BTreeMap::from([(COMPONENT.parse().unwrap(), mapper)]),
        ..client
    };
    let tx = store.begin(tenant.context()).await.unwrap();
    let client = tx.clients().create(client).await.unwrap();
    tx.users()
        .create(
            User::new(
                UserId::generate(),
                realm.context(),
                SERVICE_ACCOUNT.parse().unwrap(),
                now,
            )
            .with_origin(UserOrigin::ServiceAccount(client.id))
            .with_attribute("team", ["red".to_owned()]),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let oidc = OidcServices::extended(&config, &extensions).unwrap();
    AppState::new(store, config)
        .with_oidc(oidc)
        .with_extensions(extensions)
}

async fn token_request(app: &Router) -> (StatusCode, Value) {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            (param::GRANT_TYPE, grant_type::CLIENT_CREDENTIALS),
            (param::CLIENT_ID, CLIENT),
            (param::CLIENT_SECRET, SECRET),
        ])
        .finish();
    let response = app
        .clone()
        .oneshot(
            Request::post(TOKEN_ENDPOINT)
                .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn the_operator_s_component_answers_below_its_name_in_every_realm() {
    let directory = Directory::new().await;
    let app = server(&directory, "claim").await;

    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/t/{TENANT}/realms/{REALM}/ext/{COMPONENT}/hello"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let answer: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(answer["prefix"], "acme-");

    for method in [Method::TRACE, Method::CONNECT] {
        let refused = Request::builder()
            .method(method.clone())
            .uri(format!("/t/{TENANT}/realms/{REALM}/ext/{COMPONENT}/hello"))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(refused).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method}"
        );
    }
}

#[tokio::test]
async fn the_operator_s_components_are_listed_at_their_extension_points() {
    let directory = Directory::new().await;
    let state = served(&directory, "claim", &ComponentCalls::default()).await;
    let catalog = state.extensions().catalog();
    for point in [ExtensionPoint::ProtocolMapper, ExtensionPoint::RealmRoute] {
        assert!(catalog.ids(point).any(|id| id == COMPONENT), "{point:?}");
    }
}

#[tokio::test]
async fn bodies_are_read_only_for_a_component_and_within_its_limit() {
    let directory = Directory::new().await;
    let app = server(&directory, "claim").await;
    let post = |extension: &str, bytes: usize| {
        Request::post(format!("/t/{TENANT}/realms/{REALM}/ext/{extension}/echo"))
            .body(Body::from(vec![b'x'; bytes]))
            .unwrap()
    };
    let oversized = 2 * 1024 * 1024;

    let nobody = app
        .clone()
        .oneshot(post("missing", oversized))
        .await
        .unwrap();
    assert_eq!(
        nobody.status(),
        StatusCode::NOT_FOUND,
        "no component, no body read"
    );

    let too_large = app
        .clone()
        .oneshot(post(COMPONENT, oversized))
        .await
        .unwrap();
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn a_component_maps_access_tokens_with_its_settings_from_the_configuration() {
    let directory = Directory::new().await;
    let app = server(&directory, "claim").await;
    let (status, body) = token_request(&app).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["access_token"].as_str().unwrap();
    let claims: Value =
        serde_json::from_slice(UnverifiedJws::parse(token).unwrap().untrusted_payload()).unwrap();
    assert_eq!(claims["team"], "acme-red");
    assert_eq!(claims["keyed"], true, "the secret came from its file");
    assert!(
        claims["aud"].to_string().contains("test-audience"),
        "{claims}"
    );
}

#[tokio::test]
async fn failing_calls_of_the_operator_s_components_degrade_the_components_check() {
    let directory = Directory::new().await;
    let calls = ComponentCalls::default();
    let state = served(&directory, "panic", &calls).await;
    let (status, _) = token_request(&app(state.clone())).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    state
        .health_monitor()
        .with_components(calls)
        .round(false)
        .await;

    let management = management_app(state, Metrics::install().unwrap());
    let response = management
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "report-only");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let report: Value = serde_json::from_slice(&body).unwrap();
    let check = report["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|check| check["name"] == "components")
        .cloned()
        .unwrap_or(Value::Null);
    assert_eq!(check["status"], "DEGRADED", "{report}");
    assert!(
        check["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("100%")),
        "{report}"
    );
}

#[tokio::test]
async fn a_failing_component_fails_the_token_request() {
    let directory = Directory::new().await;
    let app = server(&directory, "panic").await;
    let (status, body) = token_request(&app).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["error"], "server_error");
    assert_eq!(body["error_description"], "a protocol mapper failed");
}

#[tokio::test]
async fn components_without_the_settings_they_require_stop_the_server() {
    let directory = Directory::new().await;
    let config = directory.config(json!({}));
    let loaded = components::load(&config, &ComponentCalls::default())
        .await
        .unwrap();
    let all: Vec<&dyn Extension> = loaded.iter().map(AsRef::as_ref).collect();
    let refused = configure(&config, &all).unwrap_err().to_string();
    assert!(refused.contains(COMPONENT), "{refused}");
    assert!(refused.contains("prefix"), "{refused}");

    let unreadable = directory.config(json!({"prefix": "", "apiKey": "file:/nowhere/key"}));
    let refused = configure(&unreadable, &all).unwrap_err().to_string();
    assert!(refused.contains("apiKey"), "{refused}");
}

#[tokio::test]
async fn a_component_checks_profile_values_of_realms_naming_it() {
    let directory = Directory::new().await;
    let config = directory.config(json!({"prefix": "unused"}));
    let loaded = components::load(&config, &ComponentCalls::default())
        .await
        .unwrap();
    let all: Vec<&dyn Extension> = loaded.iter().map(AsRef::as_ref).collect();
    let validators = configure(&config, &all).unwrap().validators();
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let system = store.begin_system().await.unwrap();
    let tenant = system
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            TENANT.parse().unwrap(),
            Timestamp::now(),
        ))
        .await
        .unwrap();
    system.commit().await.unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = Realm {
        user_profile: UserProfileConfig {
            attributes: [
                AttributeDefinition::new("nickname", "Nickname").validated_by([
                    Validation::Custom {
                        validator: COMPONENT.parse().unwrap(),
                        config: StringMap::from([("forbidden".to_owned(), "admin".to_owned())]),
                    },
                ]),
            ]
            .into(),
            ..UserProfileConfig::default()
        },
        ..Realm::new(
            RealmId::generate(),
            tenant.context(),
            "main".parse().unwrap(),
        )
    };
    let profile =
        UserProfile::for_realm(&realm, ProfileContext::Admin).with_validators(&validators);
    let target = ProfileTarget::New(NewUser {
        id: UserId::generate(),
        realm: realm.context(),
        created_at: Timestamp::now(),
    });
    let changes = |nickname: &str| {
        AttributeChanges::new()
            .with("username", ["jane"])
            .with("nickname", [nickname])
    };
    assert!(
        profile
            .validate_checked(tx.as_ref(), target, &changes("jane"))
            .await
            .is_ok()
    );
    let refused = profile
        .validate_checked(tx.as_ref(), target, &changes("superadmin"))
        .await
        .unwrap_err();
    assert_eq!(refused[0].key(), "error-forbidden-word", "{refused:?}");
}

/// Answers posts to `/hook` with the status it holds and keeps their bodies.
#[derive(Clone)]
struct Hook {
    status: Arc<Mutex<StatusCode>>,
    received: Arc<Mutex<Vec<String>>>,
}

async fn hooked(State(hook): State<Hook>, body: String) -> StatusCode {
    hook.received.lock().unwrap().push(body);
    *hook.status.lock().unwrap()
}

#[tokio::test]
async fn a_component_receives_the_outbox_s_events_over_http() {
    let hook = Hook {
        status: Arc::new(Mutex::new(StatusCode::NO_CONTENT)),
        received: Arc::default(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let receiving = Router::new()
        .route("/hook", post(hooked))
        .with_state(hook.clone());
    tokio::spawn(async move { axum::serve(listener, receiving).await });

    let directory = Directory::new().await;
    let configured = directory.config(json!({
        "prefix": "",
        "url": format!("http://{address}/hook"),
    }));
    let config = ServerConfig {
        components: ComponentsConfig {
            allow_http: true,
            private_networks: true,
            ..configured.components.clone()
        },
        jobs: JobsConfig {
            events: OutboxConfig {
                backoff_secs: 0,
                ..OutboxConfig::default()
            },
            ..JobsConfig::default()
        },
        ..configured
    };
    let loaded = components::load(&config, &ComponentCalls::default())
        .await
        .unwrap();
    let all: Vec<&dyn Extension> = loaded.iter().map(AsRef::as_ref).collect();
    let extensions = configure(&config, &all).unwrap();
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let now = Timestamp::now();
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            TENANT.parse().unwrap(),
            now,
        ))
        .await
        .unwrap();
    sys.commit().await.unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .create(Realm::new(
            RealmId::generate(),
            tenant.context(),
            REALM.parse().unwrap(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let state = AppState::new(Arc::clone(&store), config).with_extensions(extensions);
    let job = EventOutboxJob::for_state(&state);
    let enqueue = async || {
        let event = Event::Login(LoginEvent::new(
            EventId::generate(),
            realm.context(),
            EventKind::Login,
            Timestamp::now(),
        ));
        let tx = store.begin(tenant.context()).await.unwrap();
        tx.outgoing_events()
            .enqueue(OutgoingEvent::new(
                OutgoingEventId::generate(),
                COMPONENT.parse().unwrap(),
                event.clone(),
                Timestamp::now(),
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        event
    };

    let event = enqueue().await;
    let round = job.round().await.unwrap();
    assert_eq!(round.delivered, 1, "{round:?}");
    let received = hook.received.lock().unwrap().clone();
    assert_eq!(received.len(), 1, "{received:?}");
    let payload: Value = received
        .first()
        .map(|payload| serde_json::from_str(payload).unwrap())
        .unwrap_or_default();
    assert_eq!(payload["type"], "login");
    assert_eq!(payload["tenantId"], tenant.id.to_string());
    assert_eq!(payload["event"]["id"], event.id().to_string());

    *hook.status.lock().unwrap() = StatusCode::SERVICE_UNAVAILABLE;
    enqueue().await;
    let round = job.round().await.unwrap();
    assert_eq!((round.delivered, round.retried), (0, 1), "{round:?}");
}
