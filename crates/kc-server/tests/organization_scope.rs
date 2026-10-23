use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, Request, StatusCode};
use chrono::Utc;
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{PasswordHashing, UnverifiedJws, s256_challenge};
use kc_model::{
    Client, ClientId, Credential, CredentialData, CredentialId, GrantType, MembershipType,
    OidcSettings, Organization, OrganizationId, Realm, RealmId, Tenant, TenantId, User, UserId,
};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_server::config::StorageConfig;
use kc_server::{AppState, ServerConfig, app, open_store};
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;

const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
const REDIRECT_URI: &str = "https://app.example/cb";
const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const FORM: &str = "application/x-www-form-urlencoded";
const SESSION_MARKER: &str = "session=";

/// A realm with organizations, the client `spa`, the organizations Acme and Globex, jane in
/// both of them and joe in Acme only.
async fn server() -> Router {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let now = Utc::now();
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
    let realm = tx
        .realms()
        .update(Realm {
            organizations_enabled: true,
            ..realm
        })
        .await
        .unwrap();
    let ctx = realm.context();
    let client = realm.defaults.client_scopes.iter().fold(
        Client::new(ClientId::generate(), ctx, "spa".parse().unwrap()).with_oidc(OidcSettings {
            grant_types: [GrantType::AuthorizationCode, GrantType::RefreshToken].into(),
            redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
            ..OidcSettings::default()
        }),
        |client, (id, binding)| client.with_scope(*id, *binding),
    );
    tx.clients().create(client).await.unwrap();
    let organization = async |name: &str, alias: &str| {
        tx.organizations()
            .create(Organization::new(
                OrganizationId::generate(),
                ctx,
                name,
                alias.parse().unwrap(),
            ))
            .await
            .unwrap()
            .id
    };
    let acme = organization("Acme", "acme").await;
    let globex = organization("Globex", "globex").await;
    for (username, organizations) in [("jane", vec![acme, globex]), ("joe", vec![acme])] {
        let user = tx
            .users()
            .create(User::new(
                UserId::generate(),
                ctx,
                username.parse().unwrap(),
                now,
            ))
            .await
            .unwrap();
        tx.credentials()
            .create(Credential::new(
                CredentialId::generate(),
                ctx,
                user.id,
                CredentialData::Password(PasswordHashing::default().hash(PASSWORD).unwrap()),
                now,
            ))
            .await
            .unwrap();
        for organization in organizations {
            tx.organizations()
                .add_member(ctx, organization, user.id, MembershipType::Unmanaged)
                .await
                .unwrap();
        }
    }
    tx.commit().await.unwrap();
    app(AppState::new(store, ServerConfig::default()))
}

struct Response {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

async fn send(app: &Router, request: Request<Body>) -> Response {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Response {
        status,
        headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

fn cookies(response: &Response) -> Vec<String> {
    response
        .headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .map(str::to_owned)
        .collect()
}

fn encoded(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn form_action(html: &str) -> String {
    let session = html
        .split(SESSION_MARKER)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the page has a form");
    format!("/t/acme/realms/main/login-actions/authenticate?{SESSION_MARKER}{session}")
}

async fn post_form(
    app: &Router,
    page: &Response,
    jar: &[String],
    fields: &[(&str, &str)],
) -> Response {
    send(
        app,
        Request::post(form_action(&page.body))
            .header(CONTENT_TYPE, FORM)
            .header("origin", "null")
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, jar.join("; "))
            .body(Body::from(encoded(fields)))
            .unwrap(),
    )
    .await
}

/// `username` signs in to `spa` asking for `scope`; the response to the credentials and the
/// browser's cookies.
async fn sign_in(app: &Router, scope: &str, username: &str) -> (Response, Vec<String>) {
    let challenge = s256_challenge(VERIFIER);
    let query = encoded(&[
        (param::CLIENT_ID, "spa"),
        (param::RESPONSE_TYPE, response_type::CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::SCOPE, scope),
        (param::STATE, "st"),
        (param::CODE_CHALLENGE, &challenge),
        (param::CODE_CHALLENGE_METHOD, pkce::S256),
    ]);
    let page = send(
        app,
        Request::get(format!("{PROTOCOL}/auth?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let jar = cookies(&page);
    let answered = post_form(
        app,
        &page,
        &jar,
        &[("username", username), ("password", PASSWORD)],
    )
    .await;
    (answered, jar)
}

fn location(response: &Response) -> Url {
    assert_eq!(response.status, StatusCode::FOUND, "{}", response.body);
    Url::parse(response.headers[LOCATION].to_str().unwrap()).unwrap()
}

fn query(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

async fn token(app: &Router, fields: &[(&str, &str)]) -> Value {
    let response = send(
        app,
        Request::post(format!("{PROTOCOL}/token"))
            .header(CONTENT_TYPE, FORM)
            .body(Body::from(encoded(fields)))
            .unwrap(),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    serde_json::from_str(&response.body).unwrap()
}

async fn exchange(app: &Router, redirect: &Response) -> Value {
    let code = query(&location(redirect), param::CODE).expect("a code");
    token(
        app,
        &[
            (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
            (param::CLIENT_ID, "spa"),
            (param::CODE, &code),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::CODE_VERIFIER, VERIFIER),
        ],
    )
    .await
}

/// The `organization` claim of the response's access token.
fn organizations(tokens: &Value) -> Value {
    let jws = UnverifiedJws::parse(tokens["access_token"].as_str().unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(jws.untrusted_payload()).unwrap();
    claims["organization"].clone()
}

#[tokio::test]
async fn members_of_several_organizations_choose_one_and_refreshes_keep_it() {
    let app = server().await;
    let (asked, jar) = sign_in(&app, "openid organization", "jane").await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    assert!(asked.body.contains(r#"value="acme""#), "{}", asked.body);
    assert!(asked.body.contains(r#"value="globex""#));

    let chosen = post_form(&app, &asked, &jar, &[("organization", "globex")]).await;
    let tokens = exchange(&app, &chosen).await;
    assert_eq!(organizations(&tokens), json!(["globex"]));

    let refreshed = token(
        &app,
        &[
            (param::GRANT_TYPE, GrantType::RefreshToken.as_str()),
            (param::CLIENT_ID, "spa"),
            (
                param::REFRESH_TOKEN,
                tokens["refresh_token"].as_str().unwrap(),
            ),
        ],
    )
    .await;
    assert_eq!(organizations(&refreshed), json!(["globex"]));
}

#[tokio::test]
async fn the_scope_argument_names_the_organizations() {
    let app = server().await;
    for (scope, claim) in [
        ("openid organization:acme", json!(["acme"])),
        ("openid organization:*", json!(["acme", "globex"])),
    ] {
        let (signed_in, _) = sign_in(&app, scope, "jane").await;
        let tokens = exchange(&app, &signed_in).await;
        assert_eq!(organizations(&tokens), claim, "{scope}");
    }
    let (single, _) = sign_in(&app, "openid organization", "joe").await;
    assert_eq!(
        organizations(&exchange(&app, &single).await),
        json!(["acme"])
    );
    let (without, _) = sign_in(&app, "openid", "jane").await;
    assert_eq!(organizations(&exchange(&app, &without).await), Value::Null);
}

#[tokio::test]
async fn organizations_the_user_is_no_member_of_are_refused() {
    let app = server().await;
    let (refused, _) = sign_in(&app, "openid organization:globex", "joe").await;
    let location = location(&refused);
    assert!(location.as_str().starts_with(REDIRECT_URI));
    assert_eq!(query(&location, "error").as_deref(), Some("access_denied"));
    assert_eq!(query(&location, param::CODE), None);
}
