use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::HashVerifiers;
use kc_media::MediaType;
use kc_model::realm::{EventSettings, LoginEventStorage};
use kc_model::vocabulary::admin_cli;
use kc_model::{
    CredentialData, EventId, EventKind, LoginEvent, ProvidedSecret, Realm, RealmId, RevokedToken,
    Secret, SessionKind, Tenant, TenantId, TimeDelta, Timestamp, User, UserId, UserSession,
    UserSessionId,
};
use kc_server::bootstrap::bootstrap;
use kc_server::config::{
    AdminClientConfig, BootstrapConfig, CacheConfig, StorageConfig, TenancyConfig,
};
use kc_server::tenancy::TenantResolution;
use kc_server::{AppState, ServerConfig, app, jobs, open_store};
use kc_storage::{LoginEventQuery, Page, Store, UserQuery};
use kc_xmlsec::vocabulary::DSIG_NAMESPACE;
use kc_xmlsec::{Element, Limits, parse};
use serde_json::Value;
use tower::ServiceExt;

struct Server {
    app: Router,
    store: Arc<dyn Store>,
    config: ServerConfig,
}

async fn server(resolution: TenantResolution) -> Server {
    let store = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let config = ServerConfig {
        tenancy: TenancyConfig {
            resolution,
            ..TenancyConfig::default()
        },
        bootstrap: BootstrapConfig {
            admin_username: Some("admin".parse().unwrap()),
            admin_password: Some(Secret::new("admin-password")),
            admin_client: Some(AdminClientConfig {
                client_id: ADMIN_CLIENT.parse().unwrap(),
                secret: ProvidedSecret::parse(ADMIN_SECRET).unwrap(),
            }),
        },
        ..ServerConfig::default()
    };
    bootstrap(
        store.as_ref(),
        &config.tenancy.system_tenant,
        &config.bootstrap,
        Timestamp::now(),
    )
    .await
    .unwrap();
    let tenant = Tenant::new(
        TenantId::generate(),
        "acme".parse().unwrap(),
        Timestamp::now(),
    );
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), Timestamp::now())
        .await
        .unwrap();
    provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        "main".parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    Server {
        app: app(AppState::new(store.clone(), config.clone())),
        store,
        config,
    }
}

impl Server {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn text(&self, uri: &str) -> (StatusCode, Option<String>, String) {
        let request = Request::get(uri).body(Body::empty()).unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            content_type,
            String::from_utf8(body.to_vec()).unwrap(),
        )
    }

    async fn get(&self, uri: &str, host: Option<&str>) -> (StatusCode, Value) {
        let request = host
            .into_iter()
            .fold(Request::get(uri), |request, host| {
                request.header(HOST, host)
            })
            .body(Body::empty())
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }
}

const CERTS: &str = "/realms/main/protocol/openid-connect/certs";
const MASTER: &str = "/t/system/realms/master/protocol/openid-connect";
const ADMIN_CLIENT: &str = "automation";
const ADMIN_SECRET: &str = "automation-secret-with-at-least-32-chars";

#[tokio::test]
async fn bootstrap_gives_administrators_a_way_in() {
    let server = server(TenantResolution::Path).await;
    let (status, device) = server
        .send(
            Request::post(format!("{MASTER}/auth/device"))
                .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                .body(Body::from(format!("client_id={}", admin_cli::CLIENT_ID)))
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{device}");
    assert!(device["device_code"].is_string());

    let (status, token) = server
        .send(
            Request::post(format!("{MASTER}/token"))
                .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                .body(Body::from(format!(
                    "grant_type=client_credentials&client_id={ADMIN_CLIENT}&client_secret={ADMIN_SECRET}"
                )))
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{token}");
    let (status, _) = server
        .send(
            Request::post(format!("{MASTER}/token"))
                .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                .body(Body::from(format!(
                    "grant_type=client_credentials&client_id={ADMIN_CLIENT}&client_secret=wrong"
                )))
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let bearer = token["access_token"].as_str().unwrap();
    let (status, realm) = server
        .send(
            Request::get("/t/system/admin/v1/realms/master")
                .header(AUTHORIZATION, format!("Bearer {bearer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{realm}");
}

#[tokio::test]
async fn path_mode_serves_realm_keys_per_tenant() {
    let server = server(TenantResolution::Path).await;
    let (status, jwks) = server.get(&format!("/t/acme{CERTS}"), None).await;
    assert_eq!(status, StatusCode::OK);
    let keys = jwks["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0]["kty"], "RSA");
    assert_eq!(keys[0]["alg"], "RS256");
    assert_eq!(keys[1]["use"], "enc");

    let (status, master) = server
        .get(
            "/t/system/realms/master/protocol/openid-connect/certs",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(master["keys"][0]["kid"], keys[0]["kid"]);

    for uri in [
        format!("/t/unknown{CERTS}"),
        "/t/acme/realms/nope/protocol/openid-connect/certs".into(),
        format!("/t/ACME!{CERTS}"),
    ] {
        let (status, error) = server.get(&uri, None).await;
        assert_eq!(
            (status, error["error"].as_str()),
            (StatusCode::NOT_FOUND, Some("not_found")),
            "{uri}"
        );
    }
}

#[tokio::test]
async fn saml_metadata_describes_the_realm_as_identity_provider() {
    let server = server(TenantResolution::Path).await;
    let (status, content_type, body) = server
        .text("/t/acme/realms/main/protocol/saml/descriptor")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        content_type.as_deref(),
        Some(MediaType::SamlMetadata.as_str())
    );
    let document = parse(body.as_bytes(), &Limits::default()).unwrap();
    let (_, discovery) = server
        .get("/t/acme/realms/main/.well-known/openid-configuration", None)
        .await;
    let issuer = discovery["issuer"].as_str().unwrap();
    assert_eq!(document.root().attribute(None, "entityID"), Some(issuer));
    let endpoint = format!("{issuer}/protocol/saml");
    let locations: Vec<&str> = document
        .root()
        .descendants()
        .filter_map(|element| element.attribute(None, "Location"))
        .collect();
    assert_eq!(locations, [endpoint.as_str(); 4]);
    let (_, jwks) = server.get(&format!("/t/acme{CERTS}"), None).await;
    let certificates: Vec<String> = document
        .root()
        .descendants()
        .filter(|element| element.name().is(Some(DSIG_NAMESPACE), "X509Certificate"))
        .map(Element::text)
        .collect();
    assert_eq!(certificates, [jwks["keys"][0]["x5c"][0].as_str().unwrap()]);

    let (status, _, _) = server
        .text("/t/acme/realms/nope/protocol/saml/descriptor")
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn disabled_tenants_are_invisible() {
    let server = server(TenantResolution::Path).await;
    assert_eq!(
        server.get(&format!("/t/acme{CERTS}"), None).await.0,
        StatusCode::OK
    );
    let sys = server.store.begin_system().await.unwrap();
    let acme = sys
        .tenants()
        .get_by_name(&"acme".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    sys.tenants()
        .update(Tenant {
            enabled: false,
            ..acme
        })
        .await
        .unwrap();
    sys.commit().await.unwrap();
    assert_eq!(
        server.get(&format!("/t/acme{CERTS}"), None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn host_mode_resolves_tenants_from_the_host() {
    let server = server(TenantResolution::Host {
        domain: "auth.example.com".parse().unwrap(),
    })
    .await;
    assert_eq!(
        server.get(CERTS, Some("acme.auth.example.com")).await.0,
        StatusCode::OK
    );
    assert_eq!(
        server
            .get(CERTS, Some("acme.auth.example.com:8443"))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        server.get(CERTS, Some("acme.evil.example.org")).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(server.get(CERTS, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        server
            .get(&format!("/t/acme{CERTS}"), Some("acme.auth.example.com"))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn bootstrap_is_idempotent_and_creates_a_working_admin() {
    let server = server(TenantResolution::Path).await;
    let (tenant, realm) = bootstrap(
        server.store.as_ref(),
        &server.config.tenancy.system_tenant,
        &server.config.bootstrap,
        Timestamp::now(),
    )
    .await
    .unwrap();
    let tx = server.store.begin(tenant.context()).await.unwrap();
    let users = tx
        .users()
        .search(realm.context(), &UserQuery::default(), Page::ALL)
        .await
        .unwrap();
    assert_eq!(users.len(), 1, "service accounts are not listed");
    let admin = &users[0];
    let credentials = tx
        .credentials()
        .list_for_user(realm.context(), admin.id)
        .await
        .unwrap();
    let CredentialData::Password(hash) = &credentials[0].data else {
        panic!("password credential expected")
    };
    assert!(HashVerifiers::built_in().verify(hash, "admin-password"));
}

#[tokio::test]
async fn purge_removes_expired_state_in_every_tenant() {
    let server = server(TenantResolution::Path).await;
    let sys = server.store.begin_system().await.unwrap();
    let acme = sys
        .tenants()
        .get_by_name(&"acme".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    sys.rollback().await.unwrap();
    let tx = server.store.begin(acme.context()).await.unwrap();
    let realm = tx
        .realms()
        .get_by_name(&"main".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.revoked_tokens()
        .revoke(RevokedToken::new(
            realm.context(),
            "expired",
            Timestamp::now() - TimeDelta::minutes(1),
        ))
        .await
        .unwrap();
    tx.revoked_tokens()
        .revoke(RevokedToken::new(
            realm.context(),
            "live",
            Timestamp::now() + TimeDelta::hours(1),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let purged = jobs::purge_all(server.store.as_ref()).await.unwrap();
    assert_eq!((purged.removed, purged.failed_tenants), (1, 0));
    let tx = server.store.begin(acme.context()).await.unwrap();
    assert!(
        tx.revoked_tokens()
            .is_revoked(realm.context(), "live", Timestamp::now())
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn purge_removes_expired_sessions_and_events_past_retention() {
    let server = server(TenantResolution::Path).await;
    let sys = server.store.begin_system().await.unwrap();
    let acme = sys
        .tenants()
        .get_by_name(&"acme".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    sys.rollback().await.unwrap();
    let now = Timestamp::now();
    let tx = server.store.begin(acme.context()).await.unwrap();
    let realm = tx
        .realms()
        .get_by_name(&"main".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    let realm = tx
        .realms()
        .update(Realm {
            events: EventSettings {
                login_events: Some(LoginEventStorage {
                    expiration: Some(std::time::Duration::from_secs(24 * 60 * 60)),
                }),
                ..realm.events.clone()
            },
            ..realm
        })
        .await
        .unwrap();
    let ctx = realm.context();
    let user = tx
        .users()
        .create(User::new(
            UserId::generate(),
            ctx,
            "jane".parse().unwrap(),
            now,
        ))
        .await
        .unwrap();
    let session = |expires_at| {
        UserSession::new(
            UserSessionId::generate(),
            ctx,
            user.id,
            SessionKind::Online,
            now - TimeDelta::hours(2),
            expires_at,
        )
    };
    tx.user_sessions()
        .create(session(now - TimeDelta::minutes(1)))
        .await
        .unwrap();
    let live = tx
        .user_sessions()
        .create(session(now + TimeDelta::minutes(30)))
        .await
        .unwrap();
    let event = |time| LoginEvent::new(EventId::generate(), ctx, EventKind::Login, time);
    tx.events()
        .store_login(event(now - TimeDelta::days(2)))
        .await
        .unwrap();
    let recent = event(now - TimeDelta::hours(1));
    tx.events().store_login(recent.clone()).await.unwrap();
    tx.commit().await.unwrap();

    let purged = jobs::purge_all(server.store.as_ref()).await.unwrap();
    assert_eq!((purged.removed, purged.failed_tenants), (2, 0));
    let tx = server.store.begin(acme.context()).await.unwrap();
    assert_eq!(
        tx.user_sessions()
            .list_for_user(ctx, user.id, Timestamp::now())
            .await
            .unwrap(),
        [live]
    );
    assert_eq!(
        tx.events()
            .login_events(ctx, &LoginEventQuery::default(), Page::ALL)
            .await
            .unwrap(),
        [recent]
    );
}

#[tokio::test]
async fn bootstrap_refuses_weak_or_built_in_admin_clients() {
    assert!(ProvidedSecret::parse("short").is_err());
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let refused = BootstrapConfig {
        admin_client: Some(AdminClientConfig {
            client_id: admin_cli::CLIENT_ID.parse().unwrap(),
            secret: ProvidedSecret::parse(ADMIN_SECRET).unwrap(),
        }),
        ..BootstrapConfig::default()
    };
    let system = ServerConfig::default().tenancy.system_tenant;
    assert!(
        bootstrap(store.as_ref(), &system, &refused, Timestamp::now())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn protocol_endpoints_refuse_oversized_bodies() {
    const LIMIT: usize = 64 * 1024;
    const PREFIX: &str = "state=";
    let server = server(TenantResolution::Path).await;
    let post = |path: &str, bytes: usize| {
        let app = server.app.clone();
        let path = format!("/t/acme/realms/main/protocol/openid-connect{path}");
        async move {
            let request = Request::post(&path)
                .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                .body(Body::from(
                    [PREFIX, &"s".repeat(bytes - PREFIX.len())].concat(),
                ))
                .unwrap();
            app.oneshot(request).await.unwrap().status()
        }
    };
    for path in [
        "/auth",
        "/token",
        "/token/introspect",
        "/revoke",
        "/userinfo",
        "/logout",
        "/ext/par/request",
        "/auth/device",
        "/ext/ciba/auth",
    ] {
        assert_eq!(
            post(path, LIMIT + 1).await,
            StatusCode::PAYLOAD_TOO_LARGE,
            "{path}"
        );
        assert_ne!(
            post(path, LIMIT).await,
            StatusCode::PAYLOAD_TOO_LARGE,
            "{path} at the limit"
        );
    }
}
