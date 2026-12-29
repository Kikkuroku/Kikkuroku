//! The impersonation endpoint: a token exchange for the user `target` names, served when the
//! configuration enables it.

use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use kc_core::{built_in_client_role, default_keys, provision_tenant};
use kc_crypto::{PasswordHashing, UnverifiedJws, hash_secret, s256_challenge};
use kc_media::MediaType;
use kc_model::vocabulary::{claim, management, scope};
use kc_model::{
    Audience, AudienceClaim, Claim, ClaimPath, ClaimType, Client, ClientAuthentication, ClientId,
    ClientSecret, Credential, CredentialData, CredentialId, GrantType, HeadlessLogin,
    ImpersonationExchange, MapperContainer, Mapping, OidcSettings, ProtocolMapper, Realm, RealmId,
    Role, RoleId, SessionNoteClaim, StoredSecret, Tenant, TenantId, Timestamp, TokenTarget, User,
    UserId,
};
use kc_oidc::vocabulary::{exchanged_token_type, impersonation_note, param, pkce, response_type};
use kc_server::config::{ImpersonationConfig, StorageConfig};
use kc_server::{AppState, ServerConfig, app, open_store};
use kc_storage::TenantTransaction;
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;

use crate::common::complete_profile;

const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
const IMPERSONATE: &str = "/impersonate";
const TOKEN: &str = "/token";
const USERINFO: &str = "/userinfo";
const HEADLESS_START: &str = "/headless/start";
const HEADLESS_CONTINUE: &str = "/headless/continue";
const REDIRECT_URI: &str = "https://app.example/cb";
const PASSWORD: &str = "correct horse battery staple";
const SECRET: &str = "a client secret of at least thirty-two characters";
const WRONG_SECRET: &str = "not the client secret of at least thirty-two chars";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const APP: &str = "app";
const BACKEND: &str = "backend";
const JANE: &str = "jane";
const BOB: &str = "bob";
const CAROL: &str = "carol";
const NOBODY: &str = "nobody";
const IMPERSONATOR_ID: &str = "impersonator.id";
const IMPERSONATOR: &str = "impersonator";
const IMPERSONATE_TARGET: &str = "impersonate_target";
const ACT: &str = "act";
const ID: &str = "id";
const ACCESS_TOKEN: &str = "access_token";
const REFRESH_TOKEN: &str = "refresh_token";
const ISSUED_TOKEN_TYPE: &str = "issued_token_type";
const ERROR: &str = "error";
const ACCESS_DENIED: &str = "access_denied";
const INVALID_REQUEST: &str = "invalid_request";
const INVALID_CLIENT: &str = "invalid_client";
const BEARER: &str = "Bearer ";

struct People {
    jane: UserId,
    bob: UserId,
}

/// A realm where jane may impersonate and supervises `support`, which bob holds; carol holds
/// `auditor`, which nobody supervises. `app` signs users in without a browser, and its tokens
/// name `backend`, which may impersonate. Both show the impersonation notes.
async fn server(endpoint: bool) -> (Router, People) {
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
    let backend = tx.clients().create(backend(&realm)).await.unwrap();
    tx.clients()
        .create(signing_in(&realm, backend.id))
        .await
        .unwrap();
    let support = role(tx.as_ref(), &realm, "support", &[]).await;
    let helpdesk = role(tx.as_ref(), &realm, "helpdesk", &[support]).await;
    let auditor = role(tx.as_ref(), &realm, "auditor", &[]).await;
    let impersonation = built_in_client_role(
        realm.id,
        management::CLIENT_ID,
        management::role::IMPERSONATION,
    );
    let jane = user(tx.as_ref(), &realm, JANE, &[impersonation, helpdesk]).await;
    let bob = user(tx.as_ref(), &realm, BOB, &[support]).await;
    user(tx.as_ref(), &realm, CAROL, &[auditor]).await;
    tx.commit().await.unwrap();
    let config = ServerConfig {
        impersonation: ImpersonationConfig { endpoint },
        ..ServerConfig::default()
    };
    (app(AppState::new(store, config)), People { jane, bob })
}

/// `client` with the realm's default scopes, full scope and mappers of the impersonation notes.
fn shown(realm: &Realm, client: Client) -> Client {
    realm
        .defaults
        .client_scopes
        .iter()
        .fold(client, |client, (id, binding)| {
            client.with_scope(*id, *binding)
        })
        .with_full_scope()
        .with_mapper(
            "impersonator".parse().unwrap(),
            session_note(impersonation_note::IMPERSONATOR_ID, IMPERSONATOR_ID),
        )
        .with_mapper(
            "target".parse().unwrap(),
            session_note(impersonation_note::TARGET, IMPERSONATE_TARGET),
        )
}

fn session_note(note: &str, claim: &str) -> ProtocolMapper {
    ProtocolMapper::new(
        Mapping::SessionNote(SessionNoteClaim {
            note: note.to_owned(),
            claim: Claim::new(ClaimPath::parse(claim).unwrap(), ClaimType::String),
        }),
        [TokenTarget::AccessToken],
    )
}

fn backend(realm: &Realm) -> Client {
    shown(
        realm,
        Client::new(
            ClientId::generate(),
            realm.context(),
            BACKEND.parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            grant_types: [GrantType::TokenExchange].into(),
            impersonation: ImpersonationExchange::Enabled,
            ..OidcSettings::default()
        })
        .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
            StoredSecret {
                hash: hash_secret(SECRET),
                expires_at: None,
            },
        ))),
    )
}

fn signing_in(realm: &Realm, backend: ClientId) -> Client {
    shown(
        realm,
        Client::new(ClientId::generate(), realm.context(), APP.parse().unwrap())
            .with_oidc(OidcSettings {
                grant_types: [GrantType::AuthorizationCode, GrantType::RefreshToken].into(),
                redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
                headless_login: HeadlessLogin::Enabled,
                ..OidcSettings::default()
            })
            .with_mapper(
                "backend audience".parse().unwrap(),
                ProtocolMapper::new(
                    Mapping::Audience(AudienceClaim {
                        audience: Audience::Client(backend),
                    }),
                    [TokenTarget::AccessToken],
                ),
            ),
    )
}

async fn role(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    name: &str,
    supervised: &[RoleId],
) -> RoleId {
    let role = Role::realm_role(RoleId::generate(), realm.context(), name.parse().unwrap())
        .with_supervised(supervised.iter().copied());
    tx.roles().create(role).await.unwrap().id
}

async fn user(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    username: &str,
    roles: &[RoleId],
) -> UserId {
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
    for role in roles {
        tx.users().grant_role(ctx, user.id, *role).await.unwrap();
    }
    user.id
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn post_json(app: &Router, path: &str, body: &Value) -> Value {
    let request = Request::post(format!("{PROTOCOL}{path}"))
        .header(CONTENT_TYPE, MediaType::Json.as_str())
        .body(Body::from(body.to_string()))
        .unwrap();
    let (status, answer) = send(app, request).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    answer
}

async fn post_form(app: &Router, path: &str, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    let request = Request::post(format!("{PROTOCOL}{path}"))
        .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
        .body(Body::from(body))
        .unwrap();
    send(app, request).await
}

/// jane's tokens for `app`.
async fn signed_in(app: &Router) -> Value {
    let challenge = s256_challenge(VERIFIER);
    let started = post_json(
        app,
        HEADLESS_START,
        &json!({
            param::CLIENT_ID: APP,
            param::RESPONSE_TYPE: response_type::CODE,
            param::REDIRECT_URI: REDIRECT_URI,
            param::SCOPE: scope::OPENID,
            param::CODE_CHALLENGE: challenge,
            param::CODE_CHALLENGE_METHOD: pkce::S256,
        }),
    )
    .await;
    let done = post_json(
        app,
        HEADLESS_CONTINUE,
        &json!({
            "session": started["session"],
            "session_token": started["session_token"],
            "step": started["step"],
            "step_token": started["step_token"],
            "fields": { "username": JANE, "password": PASSWORD },
        }),
    )
    .await;
    let code = done[param::CODE].as_str().unwrap();
    let (status, tokens) = post_form(
        app,
        TOKEN,
        &[
            (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
            (param::CLIENT_ID, APP),
            (param::CODE, code),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::CODE_VERIFIER, VERIFIER),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    tokens
}

async fn impersonate(
    app: &Router,
    subject: &str,
    target: Option<&str>,
    secret: &str,
) -> (StatusCode, Value) {
    let pairs: Vec<(&str, &str)> = [
        (param::CLIENT_ID, BACKEND),
        (param::CLIENT_SECRET, secret),
        (param::SUBJECT_TOKEN, subject),
        (param::SCOPE, scope::OPENID),
    ]
    .into_iter()
    .chain(target.map(|target| (param::TARGET, target)))
    .collect();
    post_form(app, IMPERSONATE, &pairs).await
}

/// The claims of the access token of `app`'s refresh with `tokens`, and the new tokens.
async fn refreshed(app: &Router, tokens: &Value) -> (Value, Value) {
    let (status, refreshed) = post_form(
        app,
        TOKEN,
        &[
            (param::GRANT_TYPE, GrantType::RefreshToken.as_str()),
            (param::CLIENT_ID, APP),
            (
                param::REFRESH_TOKEN,
                tokens[REFRESH_TOKEN].as_str().unwrap(),
            ),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{refreshed}");
    (claims(&refreshed), refreshed)
}

fn claims(tokens: &Value) -> Value {
    let jws = UnverifiedJws::parse(tokens[ACCESS_TOKEN].as_str().unwrap()).unwrap();
    serde_json::from_slice(jws.untrusted_payload()).unwrap()
}

async fn user_info(app: &Router, tokens: &Value) -> StatusCode {
    let bearer = [BEARER, tokens[ACCESS_TOKEN].as_str().unwrap()].concat();
    let request = Request::get(format!("{PROTOCOL}{USERINFO}"))
        .header(AUTHORIZATION, bearer)
        .body(Body::empty())
        .unwrap();
    send(app, request).await.0
}

#[tokio::test]
async fn the_endpoint_impersonates_until_the_actor_names_themselves() {
    let (app, people) = server(true).await;
    let jane = signed_in(&app).await;
    let subject = jane[ACCESS_TOKEN].as_str().unwrap();

    let (status, impersonated) = impersonate(&app, subject, Some(BOB), SECRET).await;
    assert_eq!(status, StatusCode::OK, "{impersonated}");
    assert_eq!(
        impersonated[ISSUED_TOKEN_TYPE],
        exchanged_token_type::ACCESS_TOKEN
    );
    let token = claims(&impersonated);
    let jane_id = Value::String(people.jane.to_string());
    let bob_id = Value::String(people.bob.to_string());
    assert_eq!(token[claim::SUBJECT], bob_id);
    assert_eq!(token[ACT][claim::SUBJECT], jane_id);
    assert_eq!(token[IMPERSONATOR][ID], jane_id);
    assert_eq!(user_info(&app, &impersonated).await, StatusCode::OK);
    let (own, jane) = refreshed(&app, &jane).await;
    assert_eq!(own[IMPERSONATE_TARGET], bob_id);
    assert_eq!(own[claim::SUBJECT], jane_id);

    let (status, ended) = impersonate(&app, subject, Some(JANE), SECRET).await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    let token = claims(&ended);
    assert_eq!(token[claim::SUBJECT], jane_id);
    assert_eq!(token.get(ACT), None);
    assert_eq!(
        user_info(&app, &impersonated).await,
        StatusCode::UNAUTHORIZED
    );
    let (own, _) = refreshed(&app, &jane).await;
    assert_eq!(own.get(IMPERSONATE_TARGET), None);
}

#[tokio::test]
async fn the_endpoint_refuses_what_impersonation_does_not_allow() {
    let (app, _) = server(true).await;
    let jane = signed_in(&app).await;
    let subject = jane[ACCESS_TOKEN].as_str().unwrap();

    for target in [CAROL, NOBODY] {
        let (status, refused) = impersonate(&app, subject, Some(target), SECRET).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{target}: {refused}");
        assert_eq!(refused[ERROR], ACCESS_DENIED, "{target}");
    }
    let (status, refused) = impersonate(&app, subject, None, SECRET).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused[ERROR], INVALID_REQUEST);
    let (status, refused) = impersonate(&app, subject, Some(BOB), WRONG_SECRET).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused[ERROR], INVALID_CLIENT);
}

#[tokio::test]
async fn the_endpoint_is_served_only_when_enabled() {
    let (app, _) = server(false).await;
    let jane = signed_in(&app).await;
    let subject = jane[ACCESS_TOKEN].as_str().unwrap();

    let (status, _) = impersonate(&app, subject, Some(BOB), SECRET).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}
