//! The browser admin UI: its built-in client in admin realms and CORS on the admin API.

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS,
    ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD, ALLOW, AUTHORIZATION,
    CONTENT_TYPE, ORIGIN,
};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use kc_crypto::s256_challenge;
use kc_media::MediaType;
use kc_model::vocabulary::admin_ui;
use kc_model::{Limit, RealmName, RequestRate, Secret, TenantLimits, Timestamp, User};
use kc_oidc::vocabulary::param;
use kc_server::admin_ui::configure_admin_uis;
use kc_server::bootstrap::{MASTER_REALM, bootstrap};
use kc_server::config::{AdminConfig, AdminUiConfig, BootstrapConfig, StorageConfig};
use kc_server::{AppState, OidcServices, ServerConfig, app, open_store};
use kc_storage::Store;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::common::complete_profile;
use crate::pages::encoded;

const UI_ORIGIN: &str = "https://admin.example.com";
const CALLBACK: &str = "https://admin.example.com/ds/prod/callback";
const FOREIGN: &str = "https://evil.example";
const PROTOCOL: &str = "/t/system/realms/master/protocol/openid-connect";
const ADMIN: &str = "/t/system/admin/v1/realms/master";
const VERIFIER: &str = "admin-ui-verifier-with-at-least-43-characters-in-it";
pub(crate) const PASSWORD: &str = "admin-password";

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

async fn send(app: &Router, request: Request<Body>) -> Answer {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        headers,
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
    }
}

async fn server() -> Router {
    server_with(|admin| complete_profile(settled(admin))).await
}

/// The first administrator after choosing their own password.
fn settled(admin: User) -> User {
    User {
        required_actions: BTreeSet::new(),
        ..admin
    }
}

/// The server, its first administrator's profile changed by `profile`.
async fn server_with(profile: impl FnOnce(User) -> User) -> Router {
    limited_server(TenantLimits::default(), profile).await
}

async fn limited_server(limits: TenantLimits, profile: impl FnOnce(User) -> User) -> Router {
    Box::pin(stored_server(limits, profile)).await.0
}

/// The server, whose first administrator is settled, and its store.
pub(crate) async fn settled_server() -> (Router, Arc<dyn Store>) {
    Box::pin(stored_server(TenantLimits::default(), |admin| {
        complete_profile(settled(admin))
    }))
    .await
}

async fn stored_server(
    limits: TenantLimits,
    profile: impl FnOnce(User) -> User,
) -> (Router, Arc<dyn Store>) {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let config = ServerConfig {
        bootstrap: BootstrapConfig {
            admin_username: Some("admin".parse().unwrap()),
            admin_password: Some(Secret::new(PASSWORD)),
            ..BootstrapConfig::default()
        },
        admin: AdminConfig {
            ui: serde_json::from_value::<AdminUiConfig>(json!({ "redirect_uris": [CALLBACK] }))
                .unwrap(),
            ..AdminConfig::default()
        },
        limits,
        ..ServerConfig::default()
    };
    let (_, master) = bootstrap(
        store.as_ref(),
        &config.tenancy.system_tenant,
        &config.bootstrap,
        Timestamp::now(),
    )
    .await
    .unwrap();
    let tx = store.begin(master.context().tenant()).await.unwrap();
    let admin = tx
        .users()
        .get_by_username(master.context(), &"admin".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.users().update(profile(admin)).await.unwrap();
    tx.commit().await.unwrap();
    configure_admin_uis(
        store.as_ref(),
        &RealmName::from_builtin(MASTER_REALM),
        &config.admin.ui.admin_ui(),
    )
    .await
    .unwrap();
    let oidc = OidcServices::for_config(&config).unwrap();
    let app = app(AppState::new(store.clone(), config).with_oidc(oidc));
    (app, store)
}

fn from(origin: &str, request: axum::http::request::Builder) -> axum::http::request::Builder {
    request.header(ORIGIN, origin)
}

fn json_post(path: &str, body: &Value) -> Request<Body> {
    from(UI_ORIGIN, Request::post(path))
        .header(CONTENT_TYPE, MediaType::Json.as_str())
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn preflight(origin: &str, path: &str, method: &Method) -> Request<Body> {
    from(origin, Request::options(path))
        .header(ACCESS_CONTROL_REQUEST_METHOD, method.as_str())
        .header(
            ACCESS_CONTROL_REQUEST_HEADERS,
            "authorization, content-type",
        )
        .body(Body::empty())
        .unwrap()
}

fn granted(answer: &Answer) -> Option<&str> {
    answer
        .headers
        .get(ACCESS_CONTROL_ALLOW_ORIGIN)
        .and_then(|origin| origin.to_str().ok())
}

/// Signs `admin` in through the admin UI's own form, from its origin.
pub(crate) async fn sign_in(app: &Router) -> String {
    let start = format!("{PROTOCOL}/headless/start");
    let asked = send(app, preflight(UI_ORIGIN, &start, &Method::POST)).await;
    assert_eq!(granted(&asked), Some(UI_ORIGIN));
    let started = send(
        app,
        json_post(
            &start,
            &json!({
                "client_id": admin_ui::CLIENT_ID,
                "response_type": "code",
                "redirect_uri": CALLBACK,
                "scope": "openid",
                "code_challenge": s256_challenge(VERIFIER),
                "code_challenge_method": "S256",
            }),
        ),
    )
    .await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.body);
    assert_eq!(granted(&started), Some(UI_ORIGIN));
    let done = send(
        app,
        json_post(
            &format!("{PROTOCOL}/headless/continue"),
            &json!({
                "session": started.body["session"],
                "session_token": started.body["session_token"],
                "step": started.body["step"],
                "step_token": started.body["step_token"],
                "fields": { "username": "admin", "password": PASSWORD },
            }),
        ),
    )
    .await;
    assert_eq!(done.body["status"], "authorized", "{}", done.body);
    assert_eq!(granted(&done), Some(UI_ORIGIN));
    let tokens = send(
        app,
        from(UI_ORIGIN, Request::post(format!("{PROTOCOL}/token")))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(encoded(&[
                (param::GRANT_TYPE, "authorization_code"),
                (param::CLIENT_ID, admin_ui::CLIENT_ID),
                (param::CODE, done.body["code"].as_str().unwrap()),
                (param::REDIRECT_URI, CALLBACK),
                (param::CODE_VERIFIER, VERIFIER),
            ])))
            .unwrap(),
    )
    .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    assert_eq!(granted(&tokens), Some(UI_ORIGIN));
    tokens.body["access_token"].as_str().unwrap().to_owned()
}

fn admin_get(origin: &str, path: &str, token: &str) -> Request<Body> {
    from(origin, Request::get(path))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn the_admin_ui_signs_in_and_calls_the_admin_api_from_its_origin() {
    let app = server().await;
    let token = sign_in(&app).await;

    let asked = send(&app, preflight(UI_ORIGIN, ADMIN, &Method::PUT)).await;
    assert_eq!(asked.status, StatusCode::NO_CONTENT);
    assert_eq!(granted(&asked), Some(UI_ORIGIN));
    let allowed_headers = asked.headers[ACCESS_CONTROL_ALLOW_HEADERS]
        .to_str()
        .unwrap();
    assert!(allowed_headers.contains("If-Match"), "{allowed_headers}");

    let read = send(&app, admin_get(UI_ORIGIN, ADMIN, &token)).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    assert_eq!(granted(&read), Some(UI_ORIGIN));
    let exposed = read.headers[ACCESS_CONTROL_EXPOSE_HEADERS]
        .to_str()
        .unwrap();
    assert!(exposed.contains("ETag"), "{exposed}");

    let foreign = send(&app, admin_get(FOREIGN, ADMIN, &token)).await;
    assert_eq!(foreign.status, StatusCode::OK);
    assert_eq!(granted(&foreign), None);
    let foreign = send(&app, preflight(FOREIGN, ADMIN, &Method::PUT)).await;
    assert_eq!(granted(&foreign), None);
}

#[tokio::test]
async fn the_admin_ui_client_is_the_servers_and_new_tenants_get_it() {
    let app = server().await;
    let token = sign_in(&app).await;
    let clients = send(
        &app,
        admin_get(
            UI_ORIGIN,
            &format!("{ADMIN}/clients?clientId={}", admin_ui::CLIENT_ID),
            &token,
        ),
    )
    .await;
    let client = clients.body["items"]
        .as_array()
        .and_then(|items| items.first())
        .cloned()
        .unwrap_or_else(|| panic!("{}", clients.body));
    let id = client["id"].as_str().unwrap();
    let changed = send(
        &app,
        from(UI_ORIGIN, Request::put(format!("{ADMIN}/clients/{id}")))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(CONTENT_TYPE, MediaType::Json.as_str())
            .body(Body::from(client.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(changed.status, StatusCode::CONFLICT, "{}", changed.body);

    let created = send(
        &app,
        from(UI_ORIGIN, Request::post("/t/system/admin/v1/tenants"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(CONTENT_TYPE, MediaType::Json.as_str())
            .body(Body::from(json!({ "name": "beta" }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let started = send(
        &app,
        json_post(
            "/t/beta/realms/master/protocol/openid-connect/headless/start",
            &json!({
                "client_id": admin_ui::CLIENT_ID,
                "response_type": "code",
                "redirect_uri": CALLBACK,
                "scope": "openid",
                "code_challenge": s256_challenge(VERIFIER),
                "code_challenge_method": "S256",
            }),
        ),
    )
    .await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.body);
    assert_eq!(started.body["status"], "challenge");
}

#[tokio::test]
async fn the_first_administrator_completes_their_profile_without_a_browser() {
    let app = server_with(settled).await;
    let started = send(
        &app,
        json_post(
            &format!("{PROTOCOL}/headless/start"),
            &json!({
                "client_id": admin_ui::CLIENT_ID,
                "response_type": "code",
                "redirect_uri": CALLBACK,
                "scope": "openid",
                "code_challenge": s256_challenge(VERIFIER),
                "code_challenge_method": "S256",
            }),
        ),
    )
    .await;
    let answer = |shown: &Value, fields: Value| {
        json_post(
            &format!("{PROTOCOL}/headless/continue"),
            &json!({
                "session": started.body["session"],
                "session_token": started.body["session_token"],
                "step": shown["step"],
                "step_token": shown["step_token"],
                "fields": fields,
            }),
        )
    };
    let profile = send(
        &app,
        answer(
            &started.body,
            json!({ "username": "admin", "password": PASSWORD }),
        ),
    )
    .await;
    assert_eq!(
        profile.body["challenge"]["type"], "update_profile",
        "{}",
        profile.body
    );
    let asked: Vec<&str> = profile.body["challenge"]["attributes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|attribute| attribute["required"] == true)
        .filter_map(|attribute| attribute["name"].as_str())
        .collect();
    for name in ["email", "firstName", "lastName"] {
        assert!(asked.contains(&name), "{name} in {asked:?}");
    }
    let incomplete = send(
        &app,
        answer(&profile.body, json!({ "email": "admin@example.com" })),
    )
    .await;
    assert_eq!(incomplete.body["challenge"]["type"], "update_profile");
    assert!(
        incomplete.body["challenge"]["errors"]
            .as_array()
            .is_some_and(|errors| !errors.is_empty()),
        "{}",
        incomplete.body
    );
    let filled: serde_json::Map<String, Value> = profile.body["challenge"]["attributes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|attribute| {
            let name = attribute["name"].as_str()?;
            let value = match name {
                "email" => json!("admin@example.com"),
                "firstName" => json!("Ada"),
                "lastName" => json!("Admin"),
                _ => attribute["value"].clone(),
            };
            Some((name.to_owned(), value))
        })
        .filter(|(_, value)| value.is_string())
        .collect();
    let done = send(&app, answer(&incomplete.body, Value::Object(filled))).await;
    assert_eq!(done.body["status"], "authorized", "{}", done.body);
}

#[tokio::test]
async fn the_bootstrap_administrator_chooses_a_password_at_the_first_sign_in() {
    const CHOSEN: &str = "a-password-the-administrator-chose";
    let app = server_with(complete_profile).await;
    let started = send(
        &app,
        json_post(
            &format!("{PROTOCOL}/headless/start"),
            &json!({
                "client_id": admin_ui::CLIENT_ID,
                "response_type": "code",
                "redirect_uri": CALLBACK,
                "scope": "openid",
                "code_challenge": s256_challenge(VERIFIER),
                "code_challenge_method": "S256",
            }),
        ),
    )
    .await;
    let answer = |shown: &Value, fields: Value| {
        json_post(
            &format!("{PROTOCOL}/headless/continue"),
            &json!({
                "session": started.body["session"],
                "session_token": started.body["session_token"],
                "step": shown["step"],
                "step_token": shown["step_token"],
                "fields": fields,
            }),
        )
    };
    let asked = send(
        &app,
        answer(
            &started.body,
            json!({ "username": "admin", "password": PASSWORD }),
        ),
    )
    .await;
    assert_eq!(
        asked.body["challenge"]["type"], "update_password",
        "{}",
        asked.body
    );
    let done = send(
        &app,
        answer(
            &asked.body,
            json!({ "password-new": CHOSEN, "password-confirm": CHOSEN }),
        ),
    )
    .await;
    assert_eq!(done.body["status"], "authorized", "{}", done.body);
}

#[tokio::test]
async fn answers_without_the_logins_token_say_nothing_about_the_login() {
    let app = server().await;
    let started = send(
        &app,
        json_post(
            &format!("{PROTOCOL}/headless/start"),
            &json!({
                "client_id": admin_ui::CLIENT_ID,
                "response_type": "code",
                "redirect_uri": CALLBACK,
                "scope": "openid",
                "code_challenge": s256_challenge(VERIFIER),
                "code_challenge_method": "S256",
            }),
        ),
    )
    .await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.body);
    let guess = async |session: Value| {
        send(
            &app,
            json_post(
                &format!("{PROTOCOL}/headless/continue"),
                &json!({
                    "session": session,
                    "session_token": "not-the-token",
                    "step": started.body["step"],
                    "step_token": started.body["step_token"],
                    "fields": { "username": "admin", "password": PASSWORD },
                }),
            ),
        )
        .await
    };
    let existing = guess(started.body["session"].clone()).await;
    let missing = guess(json!(
        kc_model::AuthenticationSessionId::generate().to_string()
    ))
    .await;
    assert_ne!(existing.body["status"], "authorized", "{}", existing.body);
    assert_eq!(granted(&existing), None, "the client's origins are granted");
    assert_eq!(granted(&missing), None);
    assert_eq!(existing.status, missing.status);
    assert_eq!(existing.body, missing.body);
}

const FOREIGN_ORIGIN: &str = "https://elsewhere.example";

#[tokio::test]
async fn headless_answers_need_the_challenges_token_and_a_known_origin() {
    let app = server().await;
    let proceed = format!("{PROTOCOL}/headless/continue");
    let started = send(
        &app,
        json_post(
            &format!("{PROTOCOL}/headless/start"),
            &json!({
                "client_id": admin_ui::CLIENT_ID,
                "response_type": "code",
                "redirect_uri": CALLBACK,
                "scope": "openid",
                "code_challenge": s256_challenge(VERIFIER),
                "code_challenge_method": "S256",
            }),
        ),
    )
    .await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.body);
    let answer = |step_token: Value| {
        json!({
            "session": started.body["session"],
            "session_token": started.body["session_token"],
            "step": started.body["step"],
            "step_token": step_token,
            "fields": { "username": "admin", "password": PASSWORD },
        })
    };

    let mut without_token = answer(Value::Null);
    without_token.as_object_mut().unwrap().remove("step");
    without_token.as_object_mut().unwrap().remove("step_token");
    let bare = send(&app, json_post(&proceed, &without_token)).await;
    assert_ne!(bare.body["status"], "authorized", "{}", bare.body);

    let forged = send(&app, json_post(&proceed, &answer(json!("forged")))).await;
    assert_ne!(forged.body["status"], "authorized", "{}", forged.body);

    let right = answer(started.body["step_token"].clone());
    let foreign = send(
        &app,
        from(FOREIGN_ORIGIN, Request::post(&proceed))
            .header(CONTENT_TYPE, MediaType::Json.as_str())
            .body(Body::from(right.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN, "{}", foreign.body);
    assert_eq!(granted(&foreign), None);

    let done = send(&app, json_post(&proceed, &right)).await;
    assert_eq!(done.body["status"], "authorized", "{}", done.body);
}

#[tokio::test]
async fn headless_logins_start_only_from_the_clients_origins() {
    let app = server().await;
    let body = json!({
        "client_id": admin_ui::CLIENT_ID,
        "response_type": "code",
        "redirect_uri": CALLBACK,
        "scope": "openid",
        "code_challenge": s256_challenge(VERIFIER),
        "code_challenge_method": "S256",
    });
    let start = format!("{PROTOCOL}/headless/start");
    let foreign = send(
        &app,
        from(FOREIGN_ORIGIN, Request::post(&start))
            .header(CONTENT_TYPE, MediaType::Json.as_str())
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN, "{}", foreign.body);
    assert_eq!(foreign.body["session"], Value::Null);
    assert_eq!(granted(&foreign), None);

    let own = send(&app, json_post(&start, &body)).await;
    assert_eq!(own.status, StatusCode::OK, "{}", own.body);
    let native = send(
        &app,
        Request::post(&start)
            .header(CONTENT_TYPE, MediaType::Json.as_str())
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(native.status, StatusCode::OK, "{}", native.body);
}

#[tokio::test]
async fn paths_the_admin_api_does_not_route_answer_a_problem_the_admin_ui_can_read() {
    let app = server().await;
    let tenant = "/t/system/admin/v1";
    for path in [
        tenant.to_owned(),
        format!("{tenant}/"),
        format!("{tenant}/nothing"),
        format!("{ADMIN}/users/some-user/unheard-of/operation"),
        "/admin/v1/nothing".to_owned(),
    ] {
        let asked = send(&app, preflight(UI_ORIGIN, &path, &Method::POST)).await;
        assert_eq!(asked.status, StatusCode::NO_CONTENT, "{path}");
        assert_eq!(granted(&asked), Some(UI_ORIGIN), "{path}");

        let answer = send(&app, json_post(&path, &json!({}))).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(granted(&answer), Some(UI_ORIGIN), "{path}");
        assert_eq!(
            answer.headers[CONTENT_TYPE],
            MediaType::ProblemJson.as_str()
        );
        assert_eq!(answer.body["kind"], "not_found", "{path}");
        assert_eq!(answer.body["code"], "error-unknown-operation", "{path}");

        let foreign = send(&app, preflight(FOREIGN, &path, &Method::POST)).await;
        assert_eq!(granted(&foreign), None, "{path}");
    }
}

#[tokio::test]
async fn methods_an_admin_path_does_not_serve_answer_405_naming_those_it_does() {
    let app = server().await;
    let request = from(UI_ORIGIN, Request::patch(format!("{ADMIN}/users")))
        .body(Body::empty())
        .unwrap();
    let answer = send(&app, request).await;
    assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(answer.headers[ALLOW], "GET,HEAD,POST");
    assert_eq!(answer.body["kind"], "method_not_allowed");
    assert_eq!(granted(&answer), Some(UI_ORIGIN));
}

#[tokio::test]
async fn the_admin_ui_reads_refusals_for_its_tenant_s_rate() {
    let once = RequestRate {
        per_second: NonZeroU32::MIN,
        burst: NonZeroU32::MIN,
    };
    let limits = TenantLimits {
        admin_requests: Some(Limit::At(once)),
        ..TenantLimits::default()
    };
    let app = limited_server(limits, settled).await;
    let first = send(&app, admin_get(UI_ORIGIN, ADMIN, "none")).await;
    assert_eq!(first.status, StatusCode::UNAUTHORIZED);
    assert_eq!(granted(&first), Some(UI_ORIGIN));
    let refused = send(&app, admin_get(UI_ORIGIN, ADMIN, "none")).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(granted(&refused), Some(UI_ORIGIN));
}
