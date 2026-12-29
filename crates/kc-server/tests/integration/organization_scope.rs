use crate::common::complete_profile;
use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{PasswordHashing, UnverifiedJws, s256_challenge};
use kc_media::MediaType;
use kc_model::realm::Layout;
use kc_model::{
    Client, ClientId, Credential, CredentialData, CredentialId, GrantType, Group, GroupId,
    ImageDigest, ImageOwner, ImageType, MapperContainer, Mapping, MembershipType, OidcSettings,
    Organization, OrganizationDetail, OrganizationFormat, OrganizationId, OrganizationTheme,
    OrganizationsClaim, ProtocolMapper, Realm, RealmId, Role, RoleId, Tenant, TenantId, ThemeImage,
    Timestamp, TokenTarget, User, UserId,
};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_server::config::StorageConfig;
use kc_server::{AppState, ServerConfig, app, open_store};
use kc_storage::TenantTransaction;
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;

const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
const REDIRECT_URI: &str = "https://app.example/cb";
const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const ACTION_ATTRIBUTE: &str = "action=\"";
const TOKEN_VALUE: &str = "name=\"form_token\" value=\"";
const FORM_TOKEN: &str = "form_token";
const ATTRIBUTE_END: char = '"';
const ESCAPED_SLASH: &str = "&#x2f;";
const SLASH: &str = "/";
const TEAL: &str = "#0f766e";
const ACME_LOGO: &[u8] = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><text>Acme</text></svg>";
const ACME_RESOURCES: &str = "/t/acme/realms/main/resources/organizations/";
const STYLESHEET_LINK: &str = "<link rel=\"stylesheet\" href=\"";
const LOGO_SOURCE: &str = "<img class=\"logo\" src=\"";

/// A realm with organizations; the clients `spa`, `portal` (also a detailed `orgs` claim) and
/// `narrow` (the same without full scope); the organizations Acme and Globex; jane in both of
/// them and in Acme's group `support`, which grants `ticket-agent`; joe in Acme only.
async fn server() -> Router {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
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
    let realm = tx
        .realms()
        .update(Realm {
            organizations_enabled: true,
            ..realm
        })
        .await
        .unwrap();
    for client in clients(&realm) {
        tx.clients().create(client).await.unwrap();
    }
    let ctx = realm.context();
    let agent = tx
        .roles()
        .create(Role::realm_role(
            RoleId::generate(),
            ctx,
            "ticket-agent".parse().unwrap(),
        ))
        .await
        .unwrap();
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
    brand(tx.as_ref(), ctx, acme).await;
    let support = tx
        .groups()
        .create(
            Group::new(GroupId::generate(), ctx, "support".parse().unwrap())
                .in_organization(acme)
                .with_roles([agent.id]),
        )
        .await
        .unwrap();
    let jane = user(tx.as_ref(), &realm, "jane").await;
    let joe = user(tx.as_ref(), &realm, "joe").await;
    for (user, organization) in [(jane, acme), (jane, globex), (joe, acme)] {
        tx.organizations()
            .add_member(ctx, organization, user, MembershipType::Unmanaged)
            .await
            .unwrap();
    }
    tx.users().join_group(ctx, jane, support.id).await.unwrap();
    tx.commit().await.unwrap();
    app(AppState::new(store, ServerConfig::default()))
}

/// Acme's own look: centered, teal, with its logo.
async fn brand(tx: &dyn TenantTransaction, ctx: kc_model::RealmContext, acme: OrganizationId) {
    let logo: ImageDigest = kc_crypto::sha256_hex(ACME_LOGO).parse().unwrap();
    tx.theme_images()
        .put(ThemeImage::new(
            ctx,
            ImageOwner::Organization(acme),
            logo.clone(),
            ImageType::Svg,
            ACME_LOGO.to_vec(),
        ))
        .await
        .unwrap();
    let organization = tx.organizations().get(ctx, acme).await.unwrap().unwrap();
    let theme = OrganizationTheme {
        layout: Some(Layout::Centered),
        seed: Some(TEAL.parse().unwrap()),
        logo: Some(logo),
        panel: None,
    };
    tx.organizations()
        .update(Organization {
            theme,
            ..organization
        })
        .await
        .unwrap();
}

fn clients(realm: &Realm) -> [Client; 3] {
    let client = |client_id: &str| {
        realm.defaults.client_scopes.iter().fold(
            Client::new(
                ClientId::generate(),
                realm.context(),
                client_id.parse().unwrap(),
            )
            .with_oidc(OidcSettings {
                grant_types: [GrantType::AuthorizationCode, GrantType::RefreshToken].into(),
                redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
                ..OidcSettings::default()
            }),
            |client, (id, binding)| client.with_scope(*id, *binding),
        )
    };
    let detailed = ProtocolMapper::new(
        Mapping::Organizations(OrganizationsClaim {
            claim: "orgs".parse().unwrap(),
            format: OrganizationFormat::Detailed {
                details: BTreeSet::from([
                    OrganizationDetail::Id,
                    OrganizationDetail::Groups,
                    OrganizationDetail::Roles,
                ]),
            },
        }),
        [TokenTarget::AccessToken],
    );
    [
        client("spa").with_full_scope(),
        client("portal")
            .with_full_scope()
            .with_mapper("orgs".parse().unwrap(), detailed.clone()),
        Client {
            full_scope_allowed: false,
            ..client("narrow").with_mapper("orgs".parse().unwrap(), detailed)
        },
    ]
}

/// The user `username` with [`PASSWORD`].
async fn user(tx: &dyn TenantTransaction, realm: &Realm, username: &str) -> UserId {
    let now = Timestamp::now();
    let ctx = realm.context();
    let user = tx
        .users()
        .create(complete_profile(User::new(
            UserId::generate(),
            ctx,
            username.parse().unwrap(),
            now,
        )))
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
    user.id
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

/// The value following `marker` in `html`, up to the closing quote.
fn value_after<'a>(html: &'a str, marker: &str) -> Option<&'a str> {
    html.split(marker)
        .nth(1)
        .and_then(|rest| rest.split(ATTRIBUTE_END).next())
}

/// The path the page's first form posts to.
fn form_action(html: &str) -> String {
    let action = value_after(html, ACTION_ATTRIBUTE).expect("the page has a form");
    Url::parse(&action.replace(ESCAPED_SLASH, SLASH))
        .unwrap()
        .path()
        .to_owned()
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
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header("origin", "null")
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, jar.join("; "))
            .body(Body::from(encoded(
                &fields
                    .iter()
                    .copied()
                    .chain(value_after(&page.body, TOKEN_VALUE).map(|token| (FORM_TOKEN, token)))
                    .collect::<Vec<_>>(),
            )))
            .unwrap(),
    )
    .await
}

/// `username` signs in to `spa` asking for `scope`, naming themselves on the identity-first page
/// and then giving their password; the response to the credentials and the browser's cookies.
async fn sign_in(app: &Router, scope: &str, username: &str) -> (Response, Vec<String>) {
    sign_in_to(app, "spa", scope, username).await
}

async fn sign_in_to(
    app: &Router,
    client: &str,
    scope: &str,
    username: &str,
) -> (Response, Vec<String>) {
    let challenge = s256_challenge(VERIFIER);
    let query = encoded(&[
        (param::CLIENT_ID, client),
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
    let named = post_form(app, &page, &jar, &[("username", username)]).await;
    assert_eq!(named.status, StatusCode::OK, "{}", named.body);
    let answered = post_form(
        app,
        &named,
        &jar,
        &[("username", username), ("password", PASSWORD)],
    )
    .await;
    (answered, jar)
}

fn location(response: &Response) -> Url {
    assert_eq!(response.status, StatusCode::SEE_OTHER, "{}", response.body);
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
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(encoded(fields)))
            .unwrap(),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    serde_json::from_str(&response.body).unwrap()
}

async fn exchange(app: &Router, redirect: &Response) -> Value {
    exchange_for(app, "spa", redirect).await
}

async fn exchange_for(app: &Router, client: &str, redirect: &Response) -> Value {
    let code = query(&location(redirect), param::CODE).expect("a code");
    token(
        app,
        &[
            (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
            (param::CLIENT_ID, client),
            (param::CODE, &code),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::CODE_VERIFIER, VERIFIER),
        ],
    )
    .await
}

/// The `organization` claim of the response's access token.
fn organizations(tokens: &Value) -> Value {
    access_claim(tokens, "organization")
}

fn access_claim(tokens: &Value, name: &str) -> Value {
    let jws = UnverifiedJws::parse(tokens["access_token"].as_str().unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(jws.untrusted_payload()).unwrap();
    claims[name].clone()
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

#[tokio::test]
async fn detailed_claims_show_the_groups_and_roles_in_each_organization() {
    let app = server().await;
    let (signed_in, _) = sign_in_to(&app, "portal", "openid organization:*", "jane").await;
    let tokens = exchange_for(&app, "portal", &signed_in).await;
    let orgs = access_claim(&tokens, "orgs");
    assert_eq!(orgs["acme"]["groups"], json!(["/support"]));
    assert_eq!(
        orgs["acme"]["realm_access"]["roles"],
        json!(["ticket-agent"])
    );
    assert!(orgs["acme"]["id"].is_string());
    assert_eq!(orgs["globex"]["groups"], json!([]));
    assert_eq!(orgs["globex"].get("realm_access"), None);

    let (narrow, _) = sign_in_to(&app, "narrow", "openid organization:acme", "jane").await;
    let tokens = exchange_for(&app, "narrow", &narrow).await;
    let orgs = access_claim(&tokens, "orgs");
    assert_eq!(orgs["acme"]["groups"], json!(["/support"]));
    assert_eq!(
        orgs["acme"].get("realm_access"),
        None,
        "roles the client may not carry stay out"
    );
}

/// The login page of `spa` asking for `scope`, its slashes unescaped.
async fn login_page(app: &Router, scope: &str) -> String {
    let query = encoded(&[
        (param::CLIENT_ID, "spa"),
        (param::RESPONSE_TYPE, response_type::CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::SCOPE, scope),
        (param::CODE_CHALLENGE, &s256_challenge(VERIFIER)),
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
    page.body.replace(ESCAPED_SLASH, SLASH)
}

async fn fetched(app: &Router, path: &str) -> Response {
    send(app, Request::get(path).body(Body::empty()).unwrap()).await
}

#[tokio::test]
async fn logins_for_an_organization_show_its_theme() {
    let app = server().await;
    let page = login_page(&app, "openid organization:acme").await;

    assert!(page.contains(r#"data-layout="centered""#), "{page}");
    assert!(
        page.contains(r#"alt="Acme""#),
        "the logo stands for the organization's name"
    );
    let realm_stylesheet = page
        .split(STYLESHEET_LINK)
        .nth(2)
        .and_then(|rest| rest.split(ATTRIBUTE_END).next())
        .unwrap();
    assert!(
        realm_stylesheet.starts_with(ACME_RESOURCES),
        "{realm_stylesheet}"
    );
    let style = fetched(&app, realm_stylesheet).await;
    assert!(style.body.contains(TEAL), "{}", style.body);
    let logo = value_after(&page, LOGO_SOURCE).unwrap();
    assert!(logo.starts_with(ACME_RESOURCES), "{logo}");
    let image = fetched(&app, logo).await;
    assert_eq!(image.status, StatusCode::OK);
    assert_eq!(image.body.as_bytes(), ACME_LOGO);
    let theme = value_after(&page, STYLESHEET_LINK).unwrap();
    assert_eq!(
        fetched(&app, theme).await.status,
        StatusCode::OK,
        "the theme's own stylesheet loads below the organization too"
    );
}

#[tokio::test]
async fn other_logins_show_the_realm_s_theme() {
    let app = server().await;
    for scope in ["openid", "openid organization:globex"] {
        let page = login_page(&app, scope).await;
        assert!(page.contains(r#"data-layout="split""#), "{scope}: {page}");
        assert!(!page.contains(ACME_RESOURCES), "{scope}");
        assert!(!page.contains(LOGO_SOURCE), "{scope}");
        assert!(page.contains("<h1>main</h1>"), "{scope}: the realm's name");
    }
}
