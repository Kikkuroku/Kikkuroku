//! Delegation: a user consents to a delegate at login, their tokens name it in `may_act`, and
//! token exchange with the delegate's token issues tokens naming it in `act`.

use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use kc_authn::vocabulary::field;
use kc_core::{default_keys, provision_tenant, service_account};
use kc_crypto::{PasswordHashing, UnverifiedJws, hash_secret, s256_challenge};
use kc_media::MediaType;
use kc_model::authz::{AdminPermission, Grant, Policy, PolicyRule, Targets, UserAccess};
use kc_model::vocabulary::{claim, scope};
use kc_model::{
    AdminPermissionId, Client, ClientAuthentication, ClientId, ClientSecret, Credential,
    CredentialData, CredentialId, GrantType, OidcSettings, PolicyId, Realm, RealmId, StoredSecret,
    Tenant, TenantId, Timestamp, User, UserId,
};
use kc_oidc::OAuthErrorKind;
use kc_oidc::vocabulary::{exchanged_token_type, param, pkce, response_type};
use kc_server::config::StorageConfig;
use kc_server::{AppState, ServerConfig, app, open_store};
use kc_storage::TenantTransaction;
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;

use crate::common::complete_profile;

const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
const REDIRECT_URI: &str = "https://app.example/cb";
const PASSWORD: &str = "correct horse battery staple";
const SECRET: &str = "a client secret of at least thirty-two characters";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const ACTION_ATTRIBUTE: &str = "action=\"";
const TOKEN_VALUE: &str = "name=\"form_token\" value=\"";
const FORM_TOKEN: &str = "form_token";
const ATTRIBUTE_END: char = '"';
const ESCAPED_SLASH: &str = "&#x2f;";
const SLASH: &str = "/";
const PORTAL: &str = "portal";
const SPA: &str = "spa";
const AGENT: &str = "agent";
const ALICE: &str = "alice";
const BOB: &str = "bob";
const CAROL: &str = "carol";
const OPENID: &str = "openid";
const USER_CONSENT: &str = "Let another user act for you: bob";
const ACCESS_TOKEN: &str = "access_token";
const ERROR: &str = "error";

/// The ids a test checks tokens against.
struct Delegates {
    alice: UserId,
    bob: UserId,
    agent: UserId,
}

/// A realm with alice, bob and carol; `portal`, a confidential client asking for consent;
/// `spa`, one that does not ask; and `agent`, whose service account acts for users. Bob and the
/// agent may act for any user.
async fn server() -> (Router, Delegates) {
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
    let ctx = realm.context();
    tx.clients()
        .create(Client {
            consent_required: true,
            ..client(
                &realm,
                PORTAL,
                [
                    GrantType::AuthorizationCode,
                    GrantType::RefreshToken,
                    GrantType::TokenExchange,
                ],
            )
        })
        .await
        .unwrap();
    tx.clients()
        .create(client(&realm, SPA, [GrantType::AuthorizationCode]))
        .await
        .unwrap();
    let agent = tx
        .clients()
        .create(client(
            &realm,
            AGENT,
            [GrantType::ClientCredentials, GrantType::TokenExchange],
        ))
        .await
        .unwrap();
    let account = tx
        .users()
        .create(service_account(ctx, &agent, UserId::generate(), now).unwrap())
        .await
        .unwrap();
    let alice = user(tx.as_ref(), &realm, ALICE).await;
    let bob = user(tx.as_ref(), &realm, BOB).await;
    user(tx.as_ref(), &realm, CAROL).await;
    let delegates = tx
        .policies()
        .create(Policy::new(
            PolicyId::generate(),
            ctx,
            "delegates".parse().unwrap(),
            PolicyRule::Users(BTreeSet::from([bob, account.id])),
        ))
        .await
        .unwrap();
    tx.admin_permissions()
        .create(AdminPermission::new(
            AdminPermissionId::generate(),
            ctx,
            "delegation".parse().unwrap(),
            Grant::Users {
                targets: Targets::All,
                access: BTreeSet::from([UserAccess::Delegate]),
            },
            [delegates.id],
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (
        app(AppState::new(store, ServerConfig::default())),
        Delegates {
            alice,
            bob,
            agent: account.id,
        },
    )
}

/// A confidential client with [`SECRET`], full scope, the realm's default scopes and `grants`.
fn client<const N: usize>(realm: &Realm, client_id: &str, grants: [GrantType; N]) -> Client {
    realm.defaults.client_scopes.iter().fold(
        Client::new(
            ClientId::generate(),
            realm.context(),
            client_id.parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            grant_types: grants.into(),
            redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
            ..OidcSettings::default()
        })
        .with_full_scope()
        .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
            StoredSecret {
                hash: hash_secret(SECRET),
                expires_at: None,
            },
        ))),
        |client, (id, binding)| client.with_scope(*id, *binding),
    )
}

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

impl Response {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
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

fn value_after<'a>(html: &'a str, marker: &str) -> Option<&'a str> {
    html.split(marker)
        .nth(1)
        .and_then(|rest| rest.split(ATTRIBUTE_END).next())
}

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

/// `username` signs in to `client` asking for `scope`; the response to their password and the
/// browser's cookies.
async fn sign_in(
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
    let answered = post_form(
        app,
        &named,
        &jar,
        &[("username", username), ("password", PASSWORD)],
    )
    .await;
    (answered, jar)
}

/// Accepts the consent page `page` shows.
async fn consent(app: &Router, page: &Response, jar: &[String]) -> Response {
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    post_form(app, page, jar, &[(field::CONSENT, field::CONSENT_ACCEPT)]).await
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

async fn token(app: &Router, client: &str, fields: &[(&str, &str)]) -> Response {
    let credentials = [(param::CLIENT_ID, client), (param::CLIENT_SECRET, SECRET)];
    send(
        app,
        Request::post(format!("{PROTOCOL}/token"))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(encoded(
                &credentials
                    .iter()
                    .chain(fields)
                    .copied()
                    .collect::<Vec<_>>(),
            )))
            .unwrap(),
    )
    .await
}

/// The access token `client` gets for the code `redirect` carries.
async fn access_token(app: &Router, client: &str, redirect: &Response) -> String {
    let code = query(&location(redirect), param::CODE).expect("a code");
    let tokens = token(
        app,
        client,
        &[
            (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
            (param::CODE, &code),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::CODE_VERIFIER, VERIFIER),
        ],
    )
    .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    tokens.json()[ACCESS_TOKEN].as_str().unwrap().to_owned()
}

/// `username`'s access token from `portal`, consenting to whatever the login asks.
async fn signed_in(app: &Router, scope: &str, username: &str) -> String {
    let (page, jar) = sign_in(app, PORTAL, scope, username).await;
    access_token(app, PORTAL, &consent(app, &page, &jar).await).await
}

/// `client` exchanges `subject` with `actor` as the actor token.
async fn exchange(app: &Router, client: &str, subject: &str, actor: Option<&str>) -> Response {
    let actor_fields = actor.map(|actor| {
        [
            (param::ACTOR_TOKEN, actor),
            (param::ACTOR_TOKEN_TYPE, exchanged_token_type::ACCESS_TOKEN),
        ]
    });
    let fields: Vec<(&str, &str)> = [
        (param::GRANT_TYPE, GrantType::TokenExchange.as_str()),
        (param::SUBJECT_TOKEN, subject),
        (
            param::SUBJECT_TOKEN_TYPE,
            exchanged_token_type::ACCESS_TOKEN,
        ),
    ]
    .into_iter()
    .chain(actor_fields.into_iter().flatten())
    .collect();
    token(app, client, &fields).await
}

fn claims(token: &str) -> Value {
    let jws = UnverifiedJws::parse(token).unwrap();
    serde_json::from_slice(jws.untrusted_payload()).unwrap()
}

#[tokio::test]
async fn users_let_another_user_act_for_them() {
    let (app, ids) = server().await;
    let delegation = [OPENID, " ", scope::USER_DELEGATION, ":", BOB].concat();
    let (page, jar) = sign_in(&app, PORTAL, &delegation, ALICE).await;
    assert!(page.body.contains(USER_CONSENT), "{}", page.body);
    let subject = access_token(&app, PORTAL, &consent(&app, &page, &jar).await).await;
    assert_eq!(
        claims(&subject)[claim::MAY_ACT],
        json!({ claim::SUBJECT: ids.bob })
    );
    let (again, _) = sign_in(&app, PORTAL, &delegation, ALICE).await;
    assert!(
        again.body.contains(USER_CONSENT),
        "consent to a delegate is asked at every login"
    );

    let bob = signed_in(&app, OPENID, BOB).await;
    let delegated = exchange(&app, PORTAL, &subject, Some(&bob)).await;
    assert_eq!(delegated.status, StatusCode::OK, "{}", delegated.body);
    let issued = claims(delegated.json()[ACCESS_TOKEN].as_str().unwrap());
    assert_eq!(issued[claim::SUBJECT], json!(ids.alice));
    assert_eq!(issued[claim::ACTOR], json!({ claim::SUBJECT: ids.bob }));
    assert_eq!(issued.get(claim::MAY_ACT), None);

    let carol = signed_in(&app, OPENID, CAROL).await;
    let impostor = exchange(&app, PORTAL, &subject, Some(&carol)).await;
    assert_eq!(impostor.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        impostor.json()[ERROR],
        OAuthErrorKind::InvalidRequest.code()
    );
    let actorless = exchange(&app, PORTAL, &subject, None).await;
    assert_eq!(
        actorless.json()[ERROR],
        OAuthErrorKind::InvalidRequest.code()
    );
}

#[tokio::test]
async fn applications_act_for_users_through_their_service_account() {
    let (app, ids) = server().await;
    let delegation = [OPENID, " ", scope::CLIENT_DELEGATION, ":", AGENT].concat();
    let subject = signed_in(&app, &delegation, ALICE).await;
    let subject_claims = claims(&subject);
    assert_eq!(
        subject_claims[claim::MAY_ACT],
        json!({ claim::SUBJECT: ids.agent, claim::CLIENT_ID: AGENT })
    );
    assert!(
        match &subject_claims[claim::AUDIENCE] {
            Value::Array(audience) => audience.contains(&json!(AGENT)),
            audience => audience == AGENT,
        },
        "{subject_claims}"
    );

    let own = token(
        &app,
        AGENT,
        &[(param::GRANT_TYPE, GrantType::ClientCredentials.as_str())],
    )
    .await;
    assert_eq!(own.status, StatusCode::OK, "{}", own.body);
    let actor = own.json()[ACCESS_TOKEN].as_str().unwrap().to_owned();
    let delegated = exchange(&app, AGENT, &subject, Some(&actor)).await;
    assert_eq!(delegated.status, StatusCode::OK, "{}", delegated.body);
    let issued = claims(delegated.json()[ACCESS_TOKEN].as_str().unwrap());
    assert_eq!(issued[claim::SUBJECT], json!(ids.alice));
    assert_eq!(
        issued[claim::ACTOR],
        json!({ claim::SUBJECT: ids.agent, claim::CLIENT_ID: AGENT })
    );
}

#[tokio::test]
async fn delegates_need_consent_and_the_delegate_permission() {
    let (app, _) = server().await;
    for (client, delegate) in [(PORTAL, CAROL), (PORTAL, ALICE), (SPA, BOB)] {
        let delegation = [OPENID, " ", scope::USER_DELEGATION, ":", delegate].concat();
        let (refused, _) = sign_in(&app, client, &delegation, ALICE).await;
        let location = location(&refused);
        assert!(location.as_str().starts_with(REDIRECT_URI));
        assert_eq!(
            query(&location, ERROR).as_deref(),
            Some(OAuthErrorKind::InvalidScope.code()),
            "{client} {delegate}"
        );
    }
}
