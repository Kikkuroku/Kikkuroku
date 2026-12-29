use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{JwkSet, JwsHeader, SigningKey, generate_key, hash_secret, sign};
use kc_media::MediaType;
use kc_model::resource_server::{Enforcement, ResourceRegistration, ResourceServer};
use kc_model::vocabulary::scope;
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, GrantType, JwksSource, KeyAlgorithm,
    OidcSettings, RealmId, RealmKeyId, ResourceIndicator, StoredSecret, Tenant, TenantContext,
    TenantId, Timestamp, User, UserId, UserOrigin,
};
use kc_oidc::vocabulary::{
    JWT_BEARER_ASSERTION, dpop, param, scheme, separator, uma_response_mode,
};
use kc_server::config::ClientJwksConfig;
use kc_server::config::{CacheConfig, StorageConfig};
use kc_server::{AppState, OidcServices, ServerConfig, app, open_store};
use serde_json::Value;
use tower::ServiceExt;

const REALM: &str = "/t/acme/realms/main";
const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
const SECRET: &str = "backend-secret";

fn secret_authentication() -> ClientAuthentication {
    ClientAuthentication::ClientSecret(ClientSecret::new(StoredSecret {
        hash: hash_secret(SECRET),
        expires_at: None,
    }))
}

async fn server() -> Router {
    server_with("backend", secret_authentication(), OidcServices::default()).await
}

async fn server_with(
    client_id: &str,
    authentication: ClientAuthentication,
    oidc: OidcServices,
) -> Router {
    server_for(client_id, authentication, service_settings(), oidc).await
}

/// A client using the client credentials grant.
fn service_settings() -> OidcSettings {
    OidcSettings {
        grant_types: [GrantType::ClientCredentials].into(),
        ..OidcSettings::default()
    }
}

/// A server with the client `client_id` and its service account.
async fn server_for(
    client_id: &str,
    authentication: ClientAuthentication,
    settings: OidcSettings,
    oidc: OidcServices,
) -> Router {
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
    let client = realm.defaults.client_scopes.iter().fold(
        Client::new(
            ClientId::generate(),
            realm.context(),
            client_id.parse().unwrap(),
        )
        .with_oidc(settings)
        .with_authentication(authentication),
        |client, (id, binding)| client.with_scope(*id, *binding),
    );
    let client = tx.clients().create(client).await.unwrap();
    tx.users()
        .create(
            User::new(
                UserId::generate(),
                realm.context(),
                format!("service-account-{client_id}").parse().unwrap(),
                now,
            )
            .with_origin(UserOrigin::ServiceAccount(client.id)),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    app(AppState::new(store, ServerConfig::default()).with_oidc(oidc))
}

struct Response {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

async fn send(app: &Router, request: Request<Body>) -> Response {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Response {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

fn form(path: &str, params: &[(&str, &str)]) -> Request<Body> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    Request::post(format!("{PROTOCOL}{path}"))
        .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
        .body(Body::from(body))
        .unwrap()
}

fn authenticated<'a>(params: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    [
        (param::CLIENT_ID, "backend"),
        (param::CLIENT_SECRET, SECRET),
    ]
    .into_iter()
    .chain(params.iter().copied())
    .collect()
}

#[tokio::test]
async fn discovery_describes_the_realm() {
    let app = server().await;
    let response = send(
        &app,
        Request::get(format!("{REALM}/.well-known/openid-configuration"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    let issuer = "http://localhost:8080/t/acme/realms/main";
    assert_eq!(response.body["issuer"], issuer);
    assert_eq!(
        response.body["token_endpoint"],
        format!("{issuer}/protocol/openid-connect/token")
    );
    assert_eq!(response.body["code_challenge_methods_supported"][0], "S256");
    assert_eq!(
        response.body["end_session_endpoint"],
        format!("{issuer}/protocol/openid-connect/logout")
    );
    for supported in [
        "frontchannel_logout_supported",
        "frontchannel_logout_session_supported",
        "backchannel_logout_supported",
        "backchannel_logout_session_supported",
        "authorization_response_iss_parameter_supported",
    ] {
        assert_eq!(response.body[supported], true, "{supported}");
    }
    let scopes = response.body["scopes_supported"].as_array().unwrap();
    assert!(scopes.iter().any(|s| s == scope::OPENID));
    assert!(scopes.iter().any(|s| s == scope::OFFLINE_ACCESS));
    assert_eq!(
        response.body["acr_values_supported"],
        serde_json::json!(["0", "1"])
    );
    assert_eq!(response.body["claims_parameter_supported"], true);
}

#[tokio::test]
async fn client_credentials_tokens_can_be_introspected_and_revoked() {
    let app = server().await;
    let issued = send(
        &app,
        form(
            "/token",
            &authenticated(&[(param::GRANT_TYPE, GrantType::ClientCredentials.as_str())]),
        ),
    )
    .await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    assert_eq!(issued.headers[CACHE_CONTROL], "no-store");
    assert_eq!(issued.body["token_type"], "Bearer");
    let token = issued.body["access_token"].as_str().unwrap().to_owned();

    let introspect = || {
        form(
            "/token/introspect",
            &authenticated(&[(param::TOKEN, &token)]),
        )
    };
    let active = send(&app, introspect()).await;
    assert_eq!(active.body["active"], true);
    assert_eq!(active.body["client_id"], "backend");

    let userinfo = send(
        &app,
        Request::get(format!("{PROTOCOL}/userinfo"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(userinfo.status, StatusCode::FORBIDDEN);
    assert!(
        userinfo.headers[WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("insufficient_scope")
    );

    let revoked = send(
        &app,
        form("/revoke", &authenticated(&[(param::TOKEN, &token)])),
    )
    .await;
    assert_eq!(revoked.status, StatusCode::OK);
    assert_eq!(send(&app, introspect()).await.body["active"], false);
}

#[tokio::test]
async fn bad_client_credentials_are_unauthorized() {
    let app = server().await;
    let response = send(
        &app,
        form(
            "/token",
            &[
                (param::GRANT_TYPE, GrantType::ClientCredentials.as_str()),
                (param::CLIENT_ID, "backend"),
                (param::CLIENT_SECRET, "wrong"),
            ],
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(response.body["error"], "invalid_client");
    assert!(response.headers.contains_key(WWW_AUTHENTICATE));

    let missing = send(
        &app,
        Request::get(format!("{PROTOCOL}/userinfo"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    assert_eq!(missing.body["error"], "invalid_token");
}

/// Serves `keys` as a JWK Set on a local port; returns its URL.
async fn jwks_server(keys: JwkSet) -> url::Url {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new().route(
        "/jwks",
        axum::routing::get(move || {
            let keys = keys.clone();
            async move { axum::Json(keys) }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    url::Url::parse(&format!("http://{address}/jwks")).unwrap()
}

fn assertion(key: &SigningKey, client_id: &str, audience: &str, jti: &str) -> String {
    let now = Timestamp::now().unix_seconds();
    let claims = serde_json::json!({
        "iss": client_id,
        "sub": client_id,
        "aud": audience,
        "exp": now + 60,
        "iat": now,
        "jti": jti,
    });
    sign(
        &JwsHeader::for_key(key),
        &serde_json::to_vec(&claims).unwrap(),
        key,
    )
    .unwrap()
}

#[tokio::test]
async fn private_key_jwt_clients_authenticate_with_remote_keys() {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let stored = generate_key(
        RealmKeyId::generate(),
        realm,
        KeyAlgorithm::Es256,
        Timestamp::now(),
    )
    .unwrap();
    let key = SigningKey::load(&stored).unwrap();
    let url = jwks_server(JwkSet {
        keys: vec![key.public_jwk().unwrap()],
    })
    .await;
    let config = ServerConfig {
        outbound: crate::common::loopback(),
        client_jwks: Some(ClientJwksConfig {
            allow_http: true,
            ..ClientJwksConfig::default()
        }),
        ..ServerConfig::default()
    };
    let app = server_with(
        "signer",
        ClientAuthentication::PrivateKeyJwt(JwksSource::Url(url)),
        OidcServices::for_config(&config).unwrap(),
    )
    .await;
    let token_endpoint = "http://localhost:8080/t/acme/realms/main/protocol/openid-connect/token";
    let signed = assertion(&key, "signer", token_endpoint, "assertion-1");
    let request = || {
        form(
            "/token",
            &[
                (param::GRANT_TYPE, GrantType::ClientCredentials.as_str()),
                (param::CLIENT_ASSERTION_TYPE, JWT_BEARER_ASSERTION),
                (param::CLIENT_ASSERTION, &signed),
            ],
        )
    };
    let issued = send(&app, request()).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let replayed = send(&app, request()).await;
    assert_eq!(replayed.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        replayed.body["error_description"],
        "client assertion replayed"
    );

    let wrong_audience = assertion(&key, "signer", "https://elsewhere", "assertion-2");
    let rejected = send(
        &app,
        form(
            "/token",
            &[
                (param::GRANT_TYPE, GrantType::ClientCredentials.as_str()),
                (param::CLIENT_ASSERTION_TYPE, JWT_BEARER_ASSERTION),
                (param::CLIENT_ASSERTION, &wrong_audience),
            ],
        ),
    )
    .await;
    assert_eq!(rejected.status, StatusCode::UNAUTHORIZED);

    let used_in_vain = assertion(&key, "signer", token_endpoint, "assertion-3");
    let asking = |scope: Option<&'static str>| {
        let grant = [
            (param::GRANT_TYPE, GrantType::ClientCredentials.as_str()),
            (param::CLIENT_ASSERTION_TYPE, JWT_BEARER_ASSERTION),
            (param::CLIENT_ASSERTION, used_in_vain.as_str()),
        ];
        let scoped: Vec<(&str, &str)> = grant
            .into_iter()
            .chain(scope.map(|scope| (param::SCOPE, scope)))
            .collect();
        form("/token", &scoped)
    };
    let failed = send(&app, asking(Some(NO_SUCH_SCOPE))).await;
    assert_eq!(failed.status, StatusCode::BAD_REQUEST, "{}", failed.body);
    let replayed = send(&app, asking(None)).await;
    assert_eq!(
        replayed.status,
        StatusCode::UNAUTHORIZED,
        "the assertion of a failed request is used up too"
    );
    assert_eq!(
        replayed.body["error_description"],
        "client assertion replayed"
    );
}

const NO_SUCH_SCOPE: &str = "no-such-scope";
const ORIGIN: &str = "http://localhost:8080";
const POST: &str = "POST";
const GET: &str = "GET";
const TOKEN_PATH: &str = "/token";
const USERINFO_PATH: &str = "/userinfo";
const INTROSPECT_PATH: &str = "/token/introspect";
const INVALID_DPOP_PROOF: &str = "invalid_dpop_proof";
const INSUFFICIENT_SCOPE: &str = "insufficient_scope";
const JTI_BYTES: usize = 16;

/// A DPoP proof for `method` at `path` below the protocol, hashing `access_token` when given.
fn dpop_proof(key: &SigningKey, method: &str, path: &str, access_token: Option<&str>) -> String {
    let htu = [ORIGIN, PROTOCOL, path].concat();
    let claims = serde_json::json!({
        "jti": kc_crypto::random_token(JTI_BYTES).unwrap().expose(),
        "htm": method,
        "htu": htu,
        "iat": Timestamp::now().unix_seconds(),
        "ath": access_token.map(|token| kc_crypto::fingerprint(token.as_bytes())),
    });
    let header = JwsHeader::for_key(key)
        .with_typ(dpop::PROOF_TYPE)
        .with_jwk(key.public_jwk().unwrap());
    sign(&header, claims.to_string().as_bytes(), key).unwrap()
}

fn proven(request: Request<Body>, proof: &str) -> Request<Body> {
    let (parts, body) = request.into_parts();
    let mut request = Request::from_parts(parts, body);
    request
        .headers_mut()
        .insert(dpop::HEADER, proof.parse().unwrap());
    request
}

#[tokio::test]
async fn the_dpop_proof_of_a_failed_request_is_used_up_too() {
    let app = server().await;
    let stored = generate_key(
        RealmKeyId::generate(),
        TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
        KeyAlgorithm::Es256,
        Timestamp::now(),
    )
    .unwrap();
    let key = SigningKey::load(&stored).unwrap();
    let proof = dpop_proof(&key, POST, TOKEN_PATH, None);
    let failing = authenticated(&[
        (param::GRANT_TYPE, GrantType::ClientCredentials.as_str()),
        (param::SCOPE, NO_SUCH_SCOPE),
    ]);
    let failed = send(&app, proven(form(TOKEN_PATH, &failing), &proof)).await;
    assert_eq!(failed.status, StatusCode::BAD_REQUEST, "{}", failed.body);
    assert_ne!(failed.body["error"], INVALID_DPOP_PROOF);

    let grant = authenticated(&[(param::GRANT_TYPE, GrantType::ClientCredentials.as_str())]);
    let replayed = send(&app, proven(form(TOKEN_PATH, &grant), &proof)).await;
    assert_eq!(replayed.status, StatusCode::BAD_REQUEST);
    assert_eq!(replayed.body["error"], INVALID_DPOP_PROOF);
}

#[tokio::test]
async fn dpop_bound_tokens_need_a_proof_of_their_key() {
    let app = server().await;
    let stored = generate_key(
        RealmKeyId::generate(),
        TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
        KeyAlgorithm::Es256,
        Timestamp::now(),
    )
    .unwrap();
    let key = SigningKey::load(&stored).unwrap();
    let grant = authenticated(&[(param::GRANT_TYPE, GrantType::ClientCredentials.as_str())]);
    let proof = dpop_proof(&key, POST, TOKEN_PATH, None);
    let issued = send(&app, proven(form(TOKEN_PATH, &grant), &proof)).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    assert_eq!(issued.body["token_type"], dpop::TOKEN_TYPE);
    let token = issued.body["access_token"].as_str().unwrap().to_owned();

    let replayed = send(&app, proven(form(TOKEN_PATH, &grant), &proof)).await;
    assert_eq!(replayed.status, StatusCode::BAD_REQUEST);
    assert_eq!(replayed.body["error"], INVALID_DPOP_PROOF);

    let introspected = send(
        &app,
        form(INTROSPECT_PATH, &authenticated(&[(param::TOKEN, &token)])),
    )
    .await;
    assert_eq!(introspected.body["active"], true);
    assert_eq!(introspected.body["token_type"], dpop::TOKEN_TYPE);
    assert_eq!(
        introspected.body["cnf"]["jkt"],
        key.public_jwk().unwrap().thumbprint()
    );

    let userinfo = |scheme: &str| {
        Request::get([PROTOCOL, USERINFO_PATH].concat())
            .header(
                AUTHORIZATION,
                format!("{scheme}{}{token}", separator::SCHEME),
            )
            .body(Body::empty())
            .unwrap()
    };
    let as_bearer = send(&app, userinfo(scheme::BEARER)).await;
    assert_eq!(as_bearer.status, StatusCode::UNAUTHORIZED);
    let without_proof = send(&app, userinfo(scheme::DPOP)).await;
    assert_eq!(without_proof.status, StatusCode::UNAUTHORIZED);
    let resource_proof = dpop_proof(&key, GET, USERINFO_PATH, Some(&token));
    let with_proof = send(&app, proven(userinfo(scheme::DPOP), &resource_proof)).await;
    assert_eq!(
        with_proof.status,
        StatusCode::FORBIDDEN,
        "{}",
        with_proof.body
    );
    assert_eq!(with_proof.body["error"], INSUFFICIENT_SCOPE);
    let replayed = send(&app, proven(userinfo(scheme::DPOP), &resource_proof)).await;
    assert_eq!(
        replayed.status,
        StatusCode::UNAUTHORIZED,
        "the proof of a refused request is used up too: {}",
        replayed.body
    );

    let discovery = send(
        &app,
        Request::get(format!("{REALM}/.well-known/openid-configuration"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(
        discovery.body["dpop_signing_alg_values_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|alg| *alg == serde_json::json!(KeyAlgorithm::Es256))
    );
}

const ORDERS: &str = "https://orders.example/api";
const BILLING: &str = "https://billing.example/api";
const STOCK: &str = "https://stock.example/api";
const INVALID_TARGET: &str = "invalid_target";

#[tokio::test]
async fn token_requests_repeat_resource_and_get_tokens_for_those_resources() {
    let settings = OidcSettings {
        allowed_resources: [ORDERS, BILLING]
            .iter()
            .map(|resource| ResourceIndicator::parse(resource).unwrap())
            .collect(),
        ..service_settings()
    };
    let app = server_for(
        "backend",
        secret_authentication(),
        settings,
        OidcServices::default(),
    )
    .await;
    let grant = (param::GRANT_TYPE, GrantType::ClientCredentials.as_str());
    let both = authenticated(&[grant, (param::RESOURCE, ORDERS), (param::RESOURCE, BILLING)]);
    let issued = send(&app, form(TOKEN_PATH, &both)).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let token = issued.body["access_token"].as_str().unwrap().to_owned();
    let introspected = send(
        &app,
        form(INTROSPECT_PATH, &authenticated(&[(param::TOKEN, &token)])),
    )
    .await;
    assert_eq!(
        introspected.body["aud"],
        serde_json::json!([BILLING, ORDERS])
    );

    let foreign = authenticated(&[grant, (param::RESOURCE, STOCK)]);
    let refused = send(&app, form(TOKEN_PATH, &foreign)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.body["error"], INVALID_TARGET);
}

const CLIENT_CERT: &str = "client-cert";
const CERTIFIED_CLIENT: &str = "certified";
const CERTIFIED_HOST: &str = "certified.example.com";
const PROXY: [u8; 4] = [127, 0, 0, 1];
const PROXY_PORT: u16 = 4443;
const STRANGER: [u8; 4] = [192, 0, 2, 7];
const BYTE_SEQUENCE: &str = ":";
const TLS_CLIENT_AUTH: &str = "tls_client_auth";

/// A certificate naming `CERTIFIED_HOST`, as the `Client-Cert` header carries it (RFC 9440).
fn client_cert_header() -> String {
    let mut params = rcgen::CertificateParams::default();
    params.subject_alt_names = vec![rcgen::SanType::DnsName(CERTIFIED_HOST.try_into().unwrap())];
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let issued = params.self_signed(&key).unwrap();
    let certificate = kc_crypto::x509::Certificate::from_der(issued.der()).unwrap();
    [BYTE_SEQUENCE, &certificate.to_base64(), BYTE_SEQUENCE].concat()
}

fn from_peer(request: Request<Body>, peer: [u8; 4]) -> Request<Body> {
    let (parts, body) = request.into_parts();
    let mut request = Request::from_parts(parts, body);
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            peer, PROXY_PORT,
        ))));
    request
}

#[tokio::test]
async fn clients_authenticate_with_certificates_from_trusted_proxies() {
    let certificates = kc_server::client_certificates::ClientCertificates::new(
        kc_server::config::CertificateHeader::Rfc9440,
        kc_server::config::ProxyConfig {
            trusted: [ipnet::IpNet::from(std::net::IpAddr::from(PROXY))].into(),
            ..kc_server::config::ProxyConfig::default()
        },
        None,
    );
    let app = server_with(
        CERTIFIED_CLIENT,
        ClientAuthentication::TlsClientAuth(kc_model::CertificateIdentity::SanDns(
            CERTIFIED_HOST.to_owned(),
        )),
        OidcServices {
            client_certificates: Some(std::sync::Arc::new(certificates)),
            ..OidcServices::default()
        },
    )
    .await;
    let grant = [
        (param::GRANT_TYPE, GrantType::ClientCredentials.as_str()),
        (param::CLIENT_ID, CERTIFIED_CLIENT),
    ];
    let header = client_cert_header();
    let certified = |peer| {
        let request = form(TOKEN_PATH, &grant);
        let (parts, body) = request.into_parts();
        let mut request = Request::from_parts(parts, body);
        request
            .headers_mut()
            .insert(CLIENT_CERT, header.parse().unwrap());
        from_peer(request, peer)
    };
    let issued = send(&app, certified(PROXY)).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let untrusted = send(&app, certified(STRANGER)).await;
    assert_eq!(untrusted.status, StatusCode::UNAUTHORIZED);

    let discovery = send(
        &app,
        Request::get(format!("{REALM}/.well-known/openid-configuration"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        discovery.body["tls_client_certificate_bound_access_tokens"],
        true
    );
    assert!(
        discovery.body["token_endpoint_auth_methods_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|method| method == TLS_CLIENT_AUTH)
    );
}

#[tokio::test]
async fn resource_servers_refuse_what_they_do_not_grant() {
    let settings = OidcSettings {
        grant_types: [GrantType::ClientCredentials, GrantType::UmaTicket].into(),
        authorization: Some(ResourceServer::default()),
        ..OidcSettings::default()
    };
    let app = server_for(
        "backend",
        secret_authentication(),
        settings,
        OidcServices::default(),
    )
    .await;
    let discovery = send(
        &app,
        Request::get(format!("{REALM}/.well-known/openid-configuration"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(
        discovery.body["grant_types_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|grant| grant == GrantType::UmaTicket.as_str())
    );
    let refused = send(
        &app,
        form(
            "/token",
            &authenticated(&[
                (param::GRANT_TYPE, GrantType::UmaTicket.as_str()),
                (param::RESPONSE_MODE, uma_response_mode::DECISION),
            ]),
        ),
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["error"], "request_denied");
}

const RESOURCE_SET: &str = "/t/acme/realms/main/authz/protection/resource_set";

/// A request to `path` with `token` as bearer token and `body` as JSON.
fn bearing(method: Method, path: &str, token: &str, body: Option<Value>) -> Request<Body> {
    let builder = Request::builder()
        .method(method)
        .uri(path)
        .header(AUTHORIZATION, format!("Bearer {token}"));
    match body {
        Some(body) => builder
            .header(CONTENT_TYPE, MediaType::Json.as_str())
            .body(Body::from(body.to_string())),
        None => builder.body(Body::empty()),
    }
    .unwrap()
}

/// A server whose client `backend` acts as resource server with `registration`, and the access
/// token of its service account.
async fn resource_server(registration: ResourceRegistration) -> (Router, String) {
    let settings = OidcSettings {
        grant_types: [GrantType::ClientCredentials].into(),
        authorization: Some(ResourceServer {
            registration,
            ..ResourceServer::default()
        }),
        ..OidcSettings::default()
    };
    let app = server_for(
        "backend",
        secret_authentication(),
        settings,
        OidcServices::default(),
    )
    .await;
    let issued = send(
        &app,
        form(
            "/token",
            &authenticated(&[(param::GRANT_TYPE, GrantType::ClientCredentials.as_str())]),
        ),
    )
    .await;
    let token = issued.body["access_token"].as_str().unwrap().to_owned();
    (app, token)
}

#[tokio::test]
async fn resource_servers_register_their_resources() {
    let (app, token) = resource_server(ResourceRegistration::Allowed).await;
    let orders = serde_json::json!({
        "name": "orders", "type": "urn:shop:order", "uris": ["/orders/*"],
        "resource_scopes": ["view", "delete"],
    });
    let created = send(
        &app,
        bearing(Method::POST, RESOURCE_SET, &token, Some(orders.clone())),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["resource_scopes"],
        serde_json::json!(["delete", "view"])
    );
    let id = created.body["_id"].as_str().unwrap().to_owned();
    let path = format!("{RESOURCE_SET}/{id}");
    let duplicate = send(
        &app,
        bearing(Method::POST, RESOURCE_SET, &token, Some(orders)),
    )
    .await;
    assert_eq!(
        duplicate.status,
        StatusCode::BAD_REQUEST,
        "{}",
        duplicate.body
    );

    let listed =
        |query: &str| bearing(Method::GET, &format!("{RESOURCE_SET}{query}"), &token, None);
    assert_eq!(send(&app, listed("")).await.body, serde_json::json!([id]));
    assert_eq!(
        send(&app, listed("?scope=view&deep=true")).await.body[0]["name"],
        "orders"
    );
    assert_eq!(
        send(&app, listed("?type=urn:other")).await.body,
        serde_json::json!([])
    );

    let replaced = send(
        &app,
        bearing(
            Method::PUT,
            &path,
            &token,
            Some(serde_json::json!({"name": "orders", "resource_scopes": ["view"]})),
        ),
    )
    .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(
        replaced.body["resource_scopes"],
        serde_json::json!(["view"])
    );
    assert_eq!(replaced.body.get("type"), None);
    let read = send(&app, bearing(Method::GET, &path, &token, None)).await;
    assert_eq!(read.body, replaced.body);

    let deleted = send(&app, bearing(Method::DELETE, &path, &token, None)).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = send(&app, bearing(Method::GET, &path, &token, None)).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.body["error"], "not_found");
}

#[tokio::test]
async fn resource_registration_needs_a_resource_server_allowing_it() {
    let (app, token) = resource_server(ResourceRegistration::Refused).await;
    let refused = send(&app, bearing(Method::GET, RESOURCE_SET, &token, None)).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    let anonymous = send(
        &app,
        Request::get(RESOURCE_SET).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn registered_resources_are_granted_through_requesting_party_tokens() {
    let settings = OidcSettings {
        grant_types: [GrantType::ClientCredentials, GrantType::UmaTicket].into(),
        authorization: Some(ResourceServer {
            enforcement: Enforcement::Permissive,
            ..ResourceServer::default()
        }),
        ..OidcSettings::default()
    };
    let app = server_for(
        "backend",
        secret_authentication(),
        settings,
        OidcServices::default(),
    )
    .await;
    let issued = send(
        &app,
        form(
            "/token",
            &authenticated(&[(param::GRANT_TYPE, GrantType::ClientCredentials.as_str())]),
        ),
    )
    .await;
    let token = issued.body["access_token"].as_str().unwrap().to_owned();
    let registered = send(
        &app,
        bearing(
            Method::POST,
            RESOURCE_SET,
            &token,
            Some(serde_json::json!({"name": "reports"})),
        ),
    )
    .await;
    assert_eq!(
        registered.status,
        StatusCode::CREATED,
        "{}",
        registered.body
    );

    let rpt = send(
        &app,
        form(
            "/token",
            &authenticated(&[
                (param::GRANT_TYPE, GrantType::UmaTicket.as_str()),
                (param::PERMISSION, "reports"),
            ]),
        ),
    )
    .await;
    assert_eq!(rpt.status, StatusCode::OK, "{}", rpt.body);
    let introspected = send(
        &app,
        form(
            "/token/introspect",
            &authenticated(&[(param::TOKEN, rpt.body["access_token"].as_str().unwrap())]),
        ),
    )
    .await;
    assert_eq!(introspected.body["active"], true, "{}", introspected.body);
    assert_eq!(
        introspected.body["authorization"]["permissions"],
        serde_json::json!([{"rsid": registered.body["_id"], "rsname": "reports"}])
    );
}
