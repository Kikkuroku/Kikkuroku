use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD,
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST, ORIGIN,
    STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{Request, StatusCode};
use axum::routing::get;
use http_body_util::BodyExt;
use kc_core::{built_in_client_role, built_in_scope, default_keys, provision_tenant};
use kc_crypto::{UnverifiedJws, hash_secret, sha1_hex_upper};
use kc_media::MediaType;
use kc_model::vocabulary::{account, admin_cli, management, scope};
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, GrantType, OidcSettings, Realm,
    ScopeBinding, Secret, StoredSecret, Tenant, TenantId, Timestamp, User, UserId, UserOrigin,
};
use kc_server::bootstrap::{MASTER_REALM, bootstrap};
use kc_server::config::{
    AdminConfig, BootstrapConfig, BreachedPasswordsConfig, HttpConfig, PublicUrl, StorageConfig,
    StrictTransportConfig, TenancyConfig,
};
use kc_server::tenancy::TenantResolution;
use kc_server::{AppState, OidcServices, ServerConfig, app, open_store};
use kc_storage::Store;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

const SECRET: &str = "operator-secret";
const OPERATOR: &str = "operator";

struct Server {
    app: Router,
    store: Arc<dyn Store>,
    master: Realm,
}

async fn server(resolution: TenantResolution) -> Server {
    configured(resolution, |config| config).await
}

async fn configured(
    resolution: TenantResolution,
    configure: impl FnOnce(ServerConfig) -> ServerConfig,
) -> Server {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let config = configure(ServerConfig {
        tenancy: TenancyConfig {
            resolution,
            ..TenancyConfig::default()
        },
        bootstrap: BootstrapConfig {
            admin_username: Some("admin".parse().unwrap()),
            admin_password: Some(Secret::new("admin-password")),
            ..BootstrapConfig::default()
        },
        ..ServerConfig::default()
    });
    let (_, master) = bootstrap(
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
    let realm_id = kc_model::RealmId::generate();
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
    let oidc = OidcServices::for_config(&config).unwrap();
    Server {
        app: app(AppState::new(store.clone(), config).with_oidc(oidc)),
        store,
        master,
    }
}

impl Server {
    /// A confidential client of the system tenant's `master` realm whose service account is
    /// a realm admin there.
    async fn operator_client(&self) {
        let ctx = self.master.context();
        let tx = self.store.begin(ctx.tenant()).await.unwrap();
        let client = tx
            .clients()
            .create(
                Client::new(ClientId::generate(), ctx, OPERATOR.parse().unwrap())
                    .with_oidc(OidcSettings {
                        grant_types: BTreeSet::from([GrantType::ClientCredentials]),
                        ..OidcSettings::default()
                    })
                    .with_full_scope()
                    .with_scope(
                        built_in_scope(self.master.id, scope::ADMIN_API),
                        ScopeBinding::Default,
                    )
                    .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
                        StoredSecret {
                            hash: hash_secret(SECRET),
                            expires_at: None,
                        },
                    ))),
            )
            .await
            .unwrap();
        let account = tx
            .users()
            .create(
                User::new(
                    UserId::generate(),
                    ctx,
                    format!("service-account-{OPERATOR}").parse().unwrap(),
                    Timestamp::now(),
                )
                .with_origin(UserOrigin::ServiceAccount(client.id)),
            )
            .await
            .unwrap();
        tx.users()
            .grant_role(ctx, account.id, realm_admin(&self.master))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn token(&self, uri: &str, host: Option<&str>) -> String {
        let form =
            format!("grant_type=client_credentials&client_id={OPERATOR}&client_secret={SECRET}");
        let request = host
            .into_iter()
            .fold(Request::post(uri), |request, host| {
                request.header(HOST, host)
            })
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(form))
            .unwrap();
        let (status, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    async fn admin_post(&self, uri: &str, token: &str, body: &Value) -> (StatusCode, Value) {
        let request = Request::post(uri)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(CONTENT_TYPE, MediaType::Json.as_str())
            .body(Body::from(body.to_string()))
            .unwrap();
        self.send(request).await
    }

    async fn admin_put(&self, uri: &str, token: &str, body: &Value) -> (StatusCode, Value) {
        let request = Request::put(uri)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(CONTENT_TYPE, MediaType::Json.as_str())
            .body(Body::from(body.to_string()))
            .unwrap();
        self.send(request).await
    }

    async fn introspect(&self, uri: &str, token: &str) -> Value {
        let form = format!("client_id={OPERATOR}&client_secret={SECRET}&token={token}");
        let request = Request::post(uri)
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(form))
            .unwrap();
        let (status, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn admin_get(&self, uri: &str, host: Option<&str>, token: &str) -> (StatusCode, Value) {
        let request = host
            .into_iter()
            .fold(Request::get(uri), |request, host| {
                request.header(HOST, host)
            })
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        self.send(request).await
    }
}

fn realm_admin(realm: &Realm) -> kc_model::RoleId {
    built_in_client_role(
        realm.id,
        management::CLIENT_ID,
        management::role::REALM_ADMIN,
    )
}

#[tokio::test]
async fn the_bootstrap_admin_is_a_realm_admin_of_the_master_realm() {
    let server = server(TenantResolution::Path).await;
    let ctx = server.master.context();
    let tx = server.store.begin(ctx.tenant()).await.unwrap();
    let admin = tx
        .users()
        .get_by_username(ctx, &"admin".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(
        tx.users()
            .role_mappings(ctx, admin.id)
            .await
            .unwrap()
            .contains(&realm_admin(&server.master))
    );
    assert_eq!(server.master.name, MASTER_REALM);
}

#[tokio::test]
async fn operators_administer_tenants_through_the_server_in_path_mode() {
    let server = server(TenantResolution::Path).await;
    server.operator_client().await;
    let token = server
        .token(
            "/t/system/realms/master/protocol/openid-connect/token",
            None,
        )
        .await;
    let (status, realm) = server
        .admin_get("/t/acme/admin/v1/realms/main", None, &token)
        .await;
    assert_eq!(status, StatusCode::OK, "{realm}");
    assert_eq!(realm["name"], "main");
    let (status, clients) = server
        .admin_get("/t/acme/admin/v1/realms/main/clients", None, &token)
        .await;
    assert_eq!(status, StatusCode::OK);
    let client_ids: Vec<&str> = clients["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|client| client["clientId"].as_str())
        .collect();
    assert_eq!(
        client_ids,
        [
            account::CLIENT_ID,
            admin_cli::CLIENT_ID,
            management::CLIENT_ID
        ]
    );
    let (status, _) = server
        .admin_get("/t/acme/admin/v1/realms/main", None, "invalid")
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn operators_administer_tenants_through_the_server_in_host_mode() {
    let server = server(TenantResolution::Host {
        domain: "auth.example.com".parse().unwrap(),
    })
    .await;
    server.operator_client().await;
    let token = server
        .token(
            "/realms/master/protocol/openid-connect/token",
            Some("system.auth.example.com"),
        )
        .await;
    let (status, realm) = server
        .admin_get(
            "/admin/v1/realms/main",
            Some("acme.auth.example.com"),
            &token,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{realm}");
    assert_eq!(realm["name"], "main");
}

#[tokio::test]
async fn protocol_mappers_set_through_the_admin_api_shape_issued_tokens() {
    let server = server(TenantResolution::Path).await;
    server.operator_client().await;
    let protocol = "/t/system/realms/master/protocol/openid-connect";
    let clients = "/t/system/admin/v1/realms/master/clients";
    let token = server.token(&format!("{protocol}/token"), None).await;
    let (status, found) = server
        .admin_get(&format!("{clients}?clientId={OPERATOR}"), None, &token)
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    let client = found["items"][0]["id"].as_str().unwrap().to_owned();
    let before = server
        .introspect(&format!("{protocol}/token/introspect"), &token)
        .await;
    assert_eq!(before["active"], true);
    assert_eq!(before.get("tier"), None);

    let (status, mapper) = server
        .admin_put(
            &format!("{clients}/{client}/protocol-mappers/tier"),
            &token,
            &serde_json::json!({
                "mapping": {"type": "hardcoded", "value": "gold", "claim": {"path": "tier"}},
                "targets": ["access_token", "introspection"],
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{mapper}");
    let token = server.token(&format!("{protocol}/token"), None).await;
    let after = server
        .introspect(&format!("{protocol}/token/introspect"), &token)
        .await;
    assert_eq!(after["tier"], "gold");
}

#[tokio::test]
async fn the_openapi_document_and_swagger_ui_are_served_when_configured() {
    let get = |uri: &str| Request::get(uri).body(Body::empty()).unwrap();
    let silent = server(TenantResolution::Path).await;
    let (status, _) = silent.send(get("/admin/v1/openapi.json")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let documented = configured(TenantResolution::Path, |config| ServerConfig {
        admin: AdminConfig {
            openapi: true,
            swagger_ui: false,
            ..AdminConfig::default()
        },
        ..config
    })
    .await;
    let (status, document) = documented.send(get("/admin/v1/openapi.json")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(document["openapi"], "3.1.0");
    assert_eq!(
        document["servers"],
        serde_json::json!([{"url": "http://localhost:8080/t/{tenant}",
                            "variables": {"tenant": {"default": "system"}}}])
    );
    assert!(document["paths"]["/admin/v1/realms/{realm}/clients"]["get"].is_object());
    let (status, schema) = documented
        .send(get("/admin/v1/realm-document.schema.json"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(schema, kc_admin_api::transfer::document_schema());
    let (status, _) = silent
        .send(get("/admin/v1/realm-document.schema.json"))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = documented.send(get("/admin/v1/swagger-ui")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let browsable = configured(
        TenantResolution::Host {
            domain: "auth.example.com".parse().unwrap(),
        },
        |config| ServerConfig {
            admin: AdminConfig {
                openapi: false,
                swagger_ui: true,
                ..AdminConfig::default()
            },
            ..config
        },
    )
    .await;
    let page = browsable
        .app
        .clone()
        .oneshot(get("/admin/v1/swagger-ui"))
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let policy = page.headers()[CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(
        policy.contains("script-src 'self' https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/;")
    );
    assert!(!policy.contains("unsafe"), "{policy}");
    let html = page.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(html.to_vec()).unwrap();
    assert!(html.contains("swagger-ui-bundle.js"));
    assert!(html.contains(r#"<script src="/admin/v1/swagger-ui.js"></script>"#));
    let script = browsable
        .app
        .clone()
        .oneshot(get("/admin/v1/swagger-ui.js"))
        .await
        .unwrap();
    assert_eq!(script.status(), StatusCode::OK);
    assert!(
        script.headers()[CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/javascript")
    );
    let script = script.into_body().collect().await.unwrap().to_bytes();
    assert!(
        String::from_utf8(script.to_vec())
            .unwrap()
            .contains("\"/admin/v1/openapi.json\"")
    );
    let (_, document) = browsable.send(get("/admin/v1/openapi.json")).await;
    assert_eq!(
        document["servers"][0]["url"],
        "http://{tenant}.auth.example.com:8080"
    );
}

#[tokio::test]
async fn rotated_keys_sign_new_tokens_while_old_ones_still_verify() {
    let server = server(TenantResolution::Path).await;
    server.operator_client().await;
    let protocol = "/t/system/realms/master/protocol/openid-connect";
    let header = |token: &str| token.split('.').next().unwrap().to_owned();
    let before = server.token(&format!("{protocol}/token"), None).await;

    let (status, rotated) = server
        .admin_post(
            "/t/system/admin/v1/realms/master/keys/rotations",
            &before,
            &serde_json::json!({"algorithm": "RS256"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{rotated}");
    let after = server.token(&format!("{protocol}/token"), None).await;
    assert_ne!(header(&before), header(&after));
    for token in [&before, &after] {
        let introspected = server
            .introspect(&format!("{protocol}/token/introspect"), token)
            .await;
        assert_eq!(introspected["active"], true);
    }
    let (status, jwks) = server
        .send(
            Request::get(format!("{protocol}/certs"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let published: Vec<&str> = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|key| key["kid"].as_str())
        .collect();
    for token in [&before, &after] {
        let kid = UnverifiedJws::parse(token).unwrap().header().kid.clone();
        assert!(
            kid.as_deref().is_some_and(|kid| published.contains(&kid)),
            "the rotated-out key stays published while its tokens live: {kid:?}"
        );
    }
}

#[tokio::test]
async fn the_admin_api_grants_no_cross_origin_access() {
    const FOREIGN: &str = "https://evil.example";
    const REALM: &str = "/t/acme/admin/v1/realms/main";
    let server = server(TenantResolution::Path).await;
    server.operator_client().await;
    let token = server
        .token(
            "/t/system/realms/master/protocol/openid-connect/token",
            None,
        )
        .await;
    let preflight = Request::options(REALM)
        .header(ORIGIN, FOREIGN)
        .header(ACCESS_CONTROL_REQUEST_METHOD, "PUT")
        .header(ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
        .body(Body::empty())
        .unwrap();
    let read = Request::get(REALM)
        .header(ORIGIN, FOREIGN)
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    for request in [preflight, read] {
        let method = request.method().clone();
        let response = server.app.clone().oneshot(request).await.unwrap();
        assert!(
            !response.headers().contains_key(ACCESS_CONTROL_ALLOW_ORIGIN),
            "{method}: {:?}",
            response.headers()
        );
    }
}

#[tokio::test]
async fn api_answers_are_not_cached() {
    let server = server(TenantResolution::Path).await;
    server.operator_client().await;
    let token = server
        .token(
            "/t/system/realms/master/protocol/openid-connect/token",
            None,
        )
        .await;
    let read = Request::get("/t/acme/admin/v1/realms/main")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let response = server.app.clone().oneshot(read).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    let refused = Request::get("/t/acme/admin/v1/realms/main")
        .body(Body::empty())
        .unwrap();
    let response = server.app.clone().oneshot(refused).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn answers_are_not_sniffed_framed_or_fetched_over_http_again() {
    let server = configured(TenantResolution::Path, |config| ServerConfig {
        http: HttpConfig {
            public_url: PublicUrl::parse("https://auth.example").unwrap(),
            ..HttpConfig::default()
        },
        ..config
    })
    .await;
    for path in [
        "/t/acme/realms/main/protocol/openid-connect/certs",
        "/t/acme/realms/main/.well-known/openid-configuration",
        "/t/acme/admin/v1/realms/main",
        "/t/acme/nowhere",
    ] {
        let request = Request::get(path).body(Body::empty()).unwrap();
        let response = server.app.clone().oneshot(request).await.unwrap();
        let headers = response.headers();
        assert_eq!(headers[X_CONTENT_TYPE_OPTIONS], "nosniff", "{path}");
        assert_eq!(
            headers[CONTENT_SECURITY_POLICY], "frame-ancestors 'none'",
            "{path}"
        );
        assert_eq!(
            headers[STRICT_TRANSPORT_SECURITY], "max-age=31536000; includeSubDomains",
            "{path}"
        );
    }
}

#[tokio::test]
async fn pages_carry_the_server_s_hsts_not_the_realm_s() {
    const PAGE: &str = "/t/acme/realms/main/protocol/openid-connect/auth?client_id=nobody";
    let hsts = |public_url: &str| {
        let public_url = PublicUrl::parse(public_url).unwrap();
        async move {
            let server = configured(TenantResolution::Path, |config| ServerConfig {
                http: HttpConfig {
                    public_url,
                    strict_transport_security: Some(StrictTransportConfig {
                        max_age_secs: 600,
                        include_subdomains: false,
                    }),
                    ..HttpConfig::default()
                },
                ..config
            })
            .await;
            let request = Request::get(PAGE).body(Body::empty()).unwrap();
            let response = server.app.clone().oneshot(request).await.unwrap();
            assert!(
                response.headers().contains_key(CONTENT_SECURITY_POLICY),
                "a page with the realm's headers"
            );
            response
                .headers()
                .get(STRICT_TRANSPORT_SECURITY)
                .map(|value| value.to_str().unwrap().to_owned())
        }
    };
    assert_eq!(
        Box::pin(hsts("https://auth.example")).await.as_deref(),
        Some("max-age=600")
    );
    assert_eq!(
        Box::pin(hsts("http://auth.example")).await,
        None,
        "never over plain http"
    );
}

const LEAKED: &str = "Leaked-but-long-enough-1";
const RANGE: &str = "/range/";
const PREFIX_LEN: usize = 5;

/// The paths a fake range API was asked for.
type Asked = Arc<Mutex<Vec<String>>>;

/// A Pwned Passwords range API on the loopback interface that knows [`LEAKED`] as breached;
/// its range URL and what it was asked for.
async fn range_api() -> (Url, Asked) {
    let asked = Asked::default();
    let hash = sha1_hex_upper(LEAKED.as_bytes());
    let (leaked_prefix, leaked_suffix) = hash.split_at_checked(PREFIX_LEN).unwrap();
    let (leaked_prefix, leaked_suffix) = (leaked_prefix.to_owned(), leaked_suffix.to_owned());
    let answer = move |State(asked): State<Asked>, Path(prefix): Path<String>| {
        let breached = (prefix == leaked_prefix).then(|| format!("{leaked_suffix}:42\r\n"));
        asked
            .lock()
            .unwrap()
            .push([RANGE, prefix.as_str()].concat());
        async move { breached.unwrap_or_default() }
    };
    let router = axum::Router::new()
        .route("/range/{prefix}", get(answer))
        .with_state(asked.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!("http://{}{RANGE}", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });
    (url, asked)
}

#[tokio::test]
async fn realms_refusing_breached_passwords_ask_the_range_api_by_prefix_only() {
    let (range_url, asked) = range_api().await;
    let server = configured(TenantResolution::Path, |config| ServerConfig {
        breached_passwords: Some(BreachedPasswordsConfig {
            range_url: Some(range_url),
            ..BreachedPasswordsConfig::default()
        }),
        ..config
    })
    .await;
    server.operator_client().await;
    let token = server
        .token(
            "/t/system/realms/master/protocol/openid-connect/token",
            None,
        )
        .await;
    let realm = "/t/acme/admin/v1/realms/main";
    let (status, body) = server
        .admin_put(
            &format!("{realm}/settings/password-policy"),
            &token,
            &json!({"notBreached": true}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, created) = server
        .admin_post(
            &format!("{realm}/users"),
            &token,
            &json!({"username": "jane"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let password = format!("{realm}/users/{}/password", created["id"].as_str().unwrap());

    let (status, refused) = server
        .admin_put(&password, &token, &json!({"password": LEAKED}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(
        refused["errors"][0]["code"],
        "invalidPasswordBreachedMessage"
    );
    let (status, body) = server
        .admin_put(
            &password,
            &token,
            &json!({"password": "Never-seen-anywhere-7"}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert!(
        asked
            .iter()
            .all(|path| path.len() == RANGE.len() + PREFIX_LEN),
        "only five digits of the hash leave the server: {asked:?}"
    );
}
