//! A fake OpenID Provider for tests: an axum router that signs users in without asking,
//! issues authorization codes, refresh tokens and RS256 ID tokens signed with a `kc-crypto` key,
//! plus an [`HttpClient`] and a [`JwksResolver`] that reach it in process.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::missing_panics_doc,
    clippy::panic,
    clippy::unwrap_used,
    reason = "a test double that panics on misuse"
)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Query, RawForm, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http_body_util::BodyExt;
use kc_crypto::{
    Jwk, JwkSet, JwsHeader, SigningKey, UnverifiedJws, from_base64, generate_key, random_token,
    s256_challenge, sign, token_hash,
};
use kc_media::MediaType;
use kc_model::vocabulary::{claim, grant_type};
use kc_model::{
    KeyAlgorithm, RealmId, RealmKeyId, Secret, TenantContext, TenantId, TimeDelta, Timestamp,
};
use kc_oidc::client_auth::JwksResolver;
use kc_oidc::vocabulary::{
    JWT_BEARER_ASSERTION, logout_event, param, pkce, response_type, scheme, separator, token_type,
};
use kc_oidc::{Claims, OAuthResult};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tower::ServiceExt;
use url::{Position, Url, form_urlencoded};

use crate::error::{BrokerError, BrokerResult};
use crate::http::{HttpClient, HttpRequest, HttpResponse};
use crate::query::with_params;

/// Paths of the fake provider, below its issuer.
pub mod path {
    pub const DISCOVERY: &str = "/.well-known/openid-configuration";
    pub const AUTHORIZE: &str = "/authorize";
    pub const TOKEN: &str = "/token";
    pub const USERINFO: &str = "/userinfo";
    pub const JWKS: &str = "/jwks";
    pub const END_SESSION: &str = "/logout";
}

/// The query parameter naming the user who signs in at the fake provider.
pub const SUBJECT_PARAM: &str = "fake_subject";

/// Ends the access tokens the fake provider issues for refresh tokens, after the subject.
pub const REFRESHED_SUFFIX: &str = ".refreshed";

const CODE_TYPE: &str = "code+jwt";
const REFRESH_TYPE: &str = "refresh+jwt";
const ACCESS_TOKEN_PREFIX: &str = "at.";
const TOKEN_LIFESPAN_SECS: i64 = 300;
const SESSION_PREFIX: &str = "sid-";
const LOGOUT_TOKEN_ID_PREFIX: &str = "lt-";
/// Entropy of the `jti` of assertions.
const ASSERTION_ID_BYTES: usize = 16;
const ACCESS_DENIED: &str = "access_denied";
const INVALID_CLIENT: &str = "invalid_client";
const INVALID_GRANT: &str = "invalid_grant";
const INVALID_REQUEST: &str = "invalid_request";
const UNSUPPORTED_GRANT_TYPE: &str = "unsupported_grant_type";

/// How the fake provider authenticates the realm at its token endpoint.
#[derive(Debug, Clone)]
pub enum FakeClientCheck {
    /// `client_secret_basic` or `client_secret_post` with this secret.
    Secret(Secret),
    /// `private_key_jwt` with one of these keys.
    Keys(JwkSet),
    /// A signed client secret issued by `issuer` with the key `key` (`signed_client_secret`).
    SignedSecret { issuer: String, key: Jwk },
}

/// The fake provider; clones share it.
#[derive(Clone)]
pub struct FakeIdp {
    inner: Arc<Inner>,
}

struct Inner {
    issuer: String,
    key: SigningKey,
    client_id: String,
    check: FakeClientCheck,
    users: BTreeMap<String, Claims>,
    /// Parameters token requests must carry.
    token_parameters: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct Refresh {
    sub: String,
    client_id: String,
}

#[derive(Serialize, Deserialize)]
struct Code {
    sub: String,
    client_id: String,
    redirect_uri: String,
    nonce: Option<String>,
    challenge: Option<String>,
    exp: i64,
}

impl FakeIdp {
    /// A provider at `issuer` (an origin without a path) for the client `client_id`, with a
    /// fresh RS256 key.
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        check: FakeClientCheck,
    ) -> Self {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let key = generate_key(
            RealmKeyId::generate(),
            realm,
            KeyAlgorithm::Rs256,
            Timestamp::now(),
        )
        .and_then(|key| SigningKey::load(&key))
        .expect("an RS256 key can be generated");
        Self {
            inner: Arc::new(Inner {
                issuer: issuer.into(),
                key,
                client_id: client_id.into(),
                check,
                users: BTreeMap::new(),
                token_parameters: BTreeMap::new(),
            }),
        }
    }

    /// The provider knowing a user with `claims`, keyed by their `sub`; they appear in ID
    /// tokens and the userinfo.
    #[must_use]
    pub fn with_user(self, claims: Value) -> Self {
        let Value::Object(claims) = claims else {
            panic!("user claims are an object")
        };
        let subject = claims[claim::SUBJECT]
            .as_str()
            .expect("users have a sub")
            .to_owned();
        let inner = Arc::try_unwrap(self.inner).unwrap_or_else(|_| panic!("add users first"));
        Self {
            inner: Arc::new(Inner {
                users: inner.users.into_iter().chain([(subject, claims)]).collect(),
                ..inner
            }),
        }
    }

    /// The provider requiring token requests to carry `name` with `value`.
    #[must_use]
    pub fn requiring_token_parameter(self, name: &str, value: &str) -> Self {
        let inner = Arc::try_unwrap(self.inner).unwrap_or_else(|_| panic!("configure first"));
        Self {
            inner: Arc::new(Inner {
                token_parameters: inner
                    .token_parameters
                    .into_iter()
                    .chain([(name.to_owned(), value.to_owned())])
                    .collect(),
                ..inner
            }),
        }
    }

    pub fn issuer(&self) -> &str {
        &self.inner.issuer
    }

    pub fn url(&self, path: &str) -> Url {
        Url::parse(&[self.inner.issuer.as_str(), path].concat()).expect("valid issuer")
    }

    pub fn jwks_set(&self) -> JwkSet {
        JwkSet {
            keys: self.inner.key.public_jwk().into_iter().collect(),
        }
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route(path::DISCOVERY, get(discovery))
            .route(path::AUTHORIZE, get(authorize))
            .route(path::TOKEN, post(token))
            .route(path::USERINFO, get(userinfo))
            .route(path::JWKS, get(jwks))
            .route(path::END_SESSION, get(end_session))
            .with_state(self.inner.clone())
    }

    /// Reaches the provider's router without a network.
    pub fn http(&self) -> InProcess {
        InProcess(self.router())
    }

    /// The provider's keys, fetched through its router.
    pub fn jwks(&self) -> InProcess {
        self.http()
    }

    /// The browser at the provider: `subject` signs in for the authorization request
    /// `location`; returns where the provider sends the browser back to.
    pub async fn sign_in(&self, location: &Url, subject: &str) -> Url {
        let url = with_params(location.clone(), [(SUBJECT_PARAM, subject)]);
        let response = self
            .router()
            .oneshot(
                Request::get(path_and_query(&url))
                    .body(Body::empty())
                    .expect("a valid request"),
            )
            .await
            .expect("the router answers");
        assert_eq!(
            response.status(),
            StatusCode::FOUND,
            "the provider redirects"
        );
        let location = response.headers()[LOCATION]
            .to_str()
            .expect("a text location");
        Url::parse(location).expect("an absolute location")
    }
}

impl FakeIdp {
    /// The browser at the provider's end-session endpoint `location`: the provider ends the
    /// session and returns where it sends the browser back to.
    pub async fn log_out(&self, location: &Url) -> Url {
        let response = self
            .router()
            .oneshot(
                Request::get(path_and_query(location))
                    .body(Body::empty())
                    .expect("a valid request"),
            )
            .await
            .expect("the router answers");
        assert_eq!(
            response.status(),
            StatusCode::FOUND,
            "the provider redirects"
        );
        let location = response.headers()[LOCATION]
            .to_str()
            .expect("a text location");
        Url::parse(location).expect("an absolute location")
    }

    /// A logout token for `subject` and, when `session`, the session ID tokens name for them
    /// (`sid-{subject}`), as the provider sends it to back-channel logout endpoints.
    pub fn logout_token(&self, subject: &str, session: bool) -> String {
        let now = Timestamp::now();
        let claims: Claims = [
            (claim::ISSUER, json!(self.inner.issuer)),
            (claim::AUDIENCE, json!(self.inner.client_id)),
            (claim::ISSUED_AT, json!(now.unix_seconds())),
            (
                claim::EXPIRES_AT,
                json!((now + TimeDelta::seconds(TOKEN_LIFESPAN_SECS)).unix_seconds()),
            ),
            (
                claim::JWT_ID,
                json!([LOGOUT_TOKEN_ID_PREFIX, subject].concat()),
            ),
            (claim::SUBJECT, json!(subject)),
            (
                claim::EVENTS,
                Value::Object(
                    [(logout_event::BACKCHANNEL_LOGOUT.to_owned(), json!({}))]
                        .into_iter()
                        .collect(),
                ),
            ),
        ]
        .into_iter()
        .chain(session.then(|| (claim::SESSION_ID, json!([SESSION_PREFIX, subject].concat()))))
        .map(|(name, value)| (name.to_owned(), value))
        .collect();
        signed(&self.inner.key, &claims, Some(token_type::LOGOUT))
    }
}

impl FakeIdp {
    /// An assertion (RFC 7523) about `subject` for `audience`, issued now, valid for five
    /// minutes and carrying a fresh `jti`, as clients present it to the JWT bearer grant.
    pub fn assertion(&self, subject: &str, audience: &str) -> String {
        let now = Timestamp::now();
        self.signed_claims(&json!({
            claim::ISSUER: self.inner.issuer,
            claim::SUBJECT: subject,
            claim::AUDIENCE: audience,
            claim::ISSUED_AT: now.unix_seconds(),
            claim::EXPIRES_AT: (now + TimeDelta::seconds(TOKEN_LIFESPAN_SECS)).unix_seconds(),
            claim::JWT_ID: random_token(ASSERTION_ID_BYTES).expect("randomness").expose(),
        }))
    }

    /// `claims` as a JWT signed with the provider's key.
    pub fn signed_claims(&self, claims: &Value) -> String {
        signed(&self.inner.key, claims, None)
    }
}

impl fmt::Debug for FakeIdp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeIdp")
            .field("issuer", &self.inner.issuer)
            .finish_non_exhaustive()
    }
}

fn path_and_query(url: &Url) -> &str {
    &url[Position::BeforePath..Position::AfterQuery]
}

/// Sends requests to a router in process.
#[derive(Clone)]
pub struct InProcess(Router);

impl fmt::Debug for InProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InProcess")
    }
}

#[async_trait]
impl HttpClient for InProcess {
    async fn send(&self, request: HttpRequest) -> BrokerResult<HttpResponse> {
        let target = path_and_query(request.url());
        let (builder, body) = match &request {
            HttpRequest::Get { authorization, .. } => (
                with_authorization(Request::get(target), authorization.as_ref()),
                Body::empty(),
            ),
            HttpRequest::PostForm {
                authorization,
                form,
                ..
            } => (
                with_authorization(
                    Request::builder().method(Method::POST).uri(target),
                    authorization.as_ref(),
                )
                .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str()),
                Body::from(
                    form_urlencoded::Serializer::new(String::new())
                        .extend_pairs(form)
                        .finish(),
                ),
            ),
        };
        let response = self
            .0
            .clone()
            .oneshot(builder.body(body).map_err(BrokerError::unavailable)?)
            .await
            .map_err(BrokerError::unavailable)?;
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(BrokerError::unavailable)?
            .to_bytes()
            .to_vec();
        Ok(HttpResponse { status, body })
    }
}

#[async_trait]
impl JwksResolver for InProcess {
    async fn resolve(&self, url: &Url) -> OAuthResult<JwkSet> {
        let response = self
            .send(HttpRequest::Get {
                url: url.clone(),
                authorization: None,
            })
            .await
            .expect("the router answers");
        Ok(serde_json::from_slice(&response.body).expect("a JWK Set"))
    }
}

fn with_authorization(
    builder: axum::http::request::Builder,
    authorization: Option<&Secret>,
) -> axum::http::request::Builder {
    match authorization {
        Some(value) => builder.header(AUTHORIZATION, value.expose()),
        None => builder,
    }
}

async fn discovery(State(idp): State<Arc<Inner>>) -> Json<Value> {
    let url = |path: &str| [idp.issuer.as_str(), path].concat();
    Json(json!({
        "issuer": idp.issuer,
        "authorization_endpoint": url(path::AUTHORIZE),
        "token_endpoint": url(path::TOKEN),
        "userinfo_endpoint": url(path::USERINFO),
        "jwks_uri": url(path::JWKS),
        "end_session_endpoint": url(path::END_SESSION),
        "authorization_response_iss_parameter_supported": true,
    }))
}

/// Ends the session and sends the browser back to `post_logout_redirect_uri` with `state`;
/// only for the realm's client.
async fn end_session(
    State(idp): State<Arc<Inner>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let get = |name: &str| query.get(name).cloned();
    let (Some(client_id), Some(redirect_uri), Some(state)) = (
        get(param::CLIENT_ID),
        get(param::POST_LOGOUT_REDIRECT_URI),
        get(param::STATE),
    ) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(redirect_uri) = Url::parse(&redirect_uri) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if client_id != idp.client_id {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let location = with_params(redirect_uri, [(param::STATE, state.as_str())]);
    (StatusCode::FOUND, [(LOCATION, location.to_string())]).into_response()
}

async fn jwks(State(idp): State<Arc<Inner>>) -> Json<JwkSet> {
    Json(JwkSet {
        keys: idp.key.public_jwk().into_iter().collect(),
    })
}

async fn authorize(
    State(idp): State<Arc<Inner>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let get = |name: &str| query.get(name).cloned();
    let (Some(redirect_uri), Some(state), Some(subject)) = (
        get(param::REDIRECT_URI),
        get(param::STATE),
        get(SUBJECT_PARAM),
    ) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let valid = get(param::CLIENT_ID).as_deref() == Some(idp.client_id.as_str())
        && get(param::RESPONSE_TYPE).as_deref() == Some(response_type::CODE)
        && get(param::CODE_CHALLENGE)
            .is_none_or(|_| get(param::CODE_CHALLENGE_METHOD).as_deref() == Some(pkce::S256));
    let answer = if valid && idp.users.contains_key(&subject) {
        let code = Code {
            sub: subject,
            client_id: idp.client_id.clone(),
            redirect_uri: redirect_uri.clone(),
            nonce: get(param::NONCE),
            challenge: get(param::CODE_CHALLENGE),
            exp: (Timestamp::now() + TimeDelta::seconds(TOKEN_LIFESPAN_SECS)).unix_seconds(),
        };
        (param::CODE, signed(&idp.key, &code, Some(CODE_TYPE)))
    } else {
        (param::ERROR, ACCESS_DENIED.to_owned())
    };
    let Ok(redirect_uri) = Url::parse(&redirect_uri) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let location = with_params(
        redirect_uri,
        [
            (answer.0, answer.1.as_str()),
            (param::STATE, state.as_str()),
            (param::ISSUER, idp.issuer.as_str()),
        ],
    );
    (StatusCode::FOUND, [(LOCATION, location.to_string())]).into_response()
}

fn signed<T: Serialize>(key: &SigningKey, claims: &T, typ: Option<&str>) -> String {
    let header = JwsHeader::for_key(key);
    let header = match typ {
        Some(typ) => header.with_typ(typ),
        None => header,
    };
    sign(
        &header,
        &serde_json::to_vec(claims).expect("claims serialize"),
        key,
    )
    .expect("the key signs")
}

fn oauth_error(error: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response()
}

async fn token(
    State(idp): State<Arc<Inner>>,
    headers: HeaderMap,
    RawForm(body): RawForm,
) -> Response {
    let form: BTreeMap<String, String> = form_urlencoded::parse(&body).into_owned().collect();
    let get = |name: &str| form.get(name).map(String::as_str);
    if !client_authenticated(&idp, &headers, &form) {
        return oauth_error(INVALID_CLIENT);
    }
    if idp
        .token_parameters
        .iter()
        .any(|(name, value)| form.get(name) != Some(value))
    {
        return oauth_error(INVALID_REQUEST);
    }
    match get(param::GRANT_TYPE) {
        Some(grant_type::AUTHORIZATION_CODE) => code_tokens(&idp, &form),
        Some(grant_type::REFRESH_TOKEN) => refreshed_tokens(&idp, &form),
        _ => oauth_error(UNSUPPORTED_GRANT_TYPE),
    }
}

/// A fresh access token for the user of a refresh token the provider issued; no new refresh
/// or ID token.
fn refreshed_tokens(idp: &Inner, form: &BTreeMap<String, String>) -> Response {
    let refresh = form
        .get(param::REFRESH_TOKEN)
        .and_then(|token| UnverifiedJws::parse(token).ok())
        .and_then(|jws| jws.verify(&idp.key).ok())
        .and_then(|payload| serde_json::from_slice::<Refresh>(&payload).ok())
        .filter(|refresh| refresh.client_id == idp.client_id);
    let Some(refresh) = refresh else {
        return oauth_error(INVALID_GRANT);
    };
    let access_token = [ACCESS_TOKEN_PREFIX, &refresh.sub, REFRESHED_SUFFIX].concat();
    Json(json!({
        "access_token": access_token,
        "token_type": scheme::BEARER,
        "expires_in": TOKEN_LIFESPAN_SECS,
    }))
    .into_response()
}

fn code_tokens(idp: &Inner, form: &BTreeMap<String, String>) -> Response {
    let get = |name: &str| form.get(name).map(String::as_str);
    let code = get(param::CODE)
        .and_then(|code| UnverifiedJws::parse(code).ok())
        .and_then(|jws| jws.verify(&idp.key).ok())
        .and_then(|payload| serde_json::from_slice::<Code>(&payload).ok());
    let Some(code) = code else {
        return oauth_error(INVALID_GRANT);
    };
    let pkce_ok = code.challenge.as_deref().is_none_or(|challenge| {
        get(param::CODE_VERIFIER).is_some_and(|verifier| s256_challenge(verifier) == challenge)
    });
    if get(param::REDIRECT_URI) != Some(code.redirect_uri.as_str())
        || code.client_id != idp.client_id
        || code.exp < Timestamp::now().unix_seconds()
        || !pkce_ok
    {
        return oauth_error(INVALID_GRANT);
    }
    let access_token = [ACCESS_TOKEN_PREFIX, &code.sub].concat();
    let now = Timestamp::now();
    let user = idp.users[&code.sub].clone();
    let id_token: Claims = user
        .into_iter()
        .chain([
            (claim::ISSUER.to_owned(), json!(idp.issuer)),
            (claim::AUDIENCE.to_owned(), json!(idp.client_id)),
            (claim::AUTHORIZED_PARTY.to_owned(), json!(idp.client_id)),
            (claim::ISSUED_AT.to_owned(), json!(now.unix_seconds())),
            (
                claim::EXPIRES_AT.to_owned(),
                json!((now + TimeDelta::seconds(TOKEN_LIFESPAN_SECS)).unix_seconds()),
            ),
            (
                claim::SESSION_ID.to_owned(),
                json!([SESSION_PREFIX, &code.sub].concat()),
            ),
            (
                claim::ACCESS_TOKEN_HASH.to_owned(),
                json!(token_hash(KeyAlgorithm::Rs256, &access_token)),
            ),
        ])
        .chain(
            code.nonce
                .map(|nonce| (claim::NONCE.to_owned(), json!(nonce))),
        )
        .collect();
    let refresh = Refresh {
        sub: code.sub,
        client_id: idp.client_id.clone(),
    };
    Json(json!({
        "access_token": access_token,
        "token_type": scheme::BEARER,
        "expires_in": TOKEN_LIFESPAN_SECS,
        "refresh_token": signed(&idp.key, &refresh, Some(REFRESH_TYPE)),
        "id_token": signed(&idp.key, &id_token, Some(kc_oidc::vocabulary::token_type::ID)),
    }))
    .into_response()
}

fn client_authenticated(idp: &Inner, headers: &HeaderMap, form: &BTreeMap<String, String>) -> bool {
    let get = |name: &str| form.get(name).map(String::as_str);
    match &idp.check {
        FakeClientCheck::Secret(secret) => {
            let basic = headers
                .get(AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix(scheme::BASIC))
                .and_then(|encoded| from_base64(encoded.trim()).ok())
                .and_then(|decoded| String::from_utf8(decoded).ok())
                .and_then(|decoded| {
                    decoded
                        .split_once(separator::BASIC_CREDENTIALS)
                        .map(|(id, secret)| (form_decoded(id), form_decoded(secret)))
                });
            let presented = basic.or_else(|| {
                get(param::CLIENT_ID)
                    .zip(get(param::CLIENT_SECRET))
                    .map(|(id, secret)| (id.to_owned(), secret.to_owned()))
            });
            presented == Some((idp.client_id.clone(), secret.expose().to_owned()))
        }
        FakeClientCheck::Keys(keys) => {
            #[derive(Deserialize)]
            struct Assertion {
                iss: String,
                sub: String,
                aud: String,
            }
            let token_endpoint = [idp.issuer.as_str(), path::TOKEN].concat();
            get(param::CLIENT_ASSERTION_TYPE) == Some(JWT_BEARER_ASSERTION)
                && get(param::CLIENT_ASSERTION)
                    .and_then(|assertion| UnverifiedJws::parse(assertion).ok())
                    .and_then(|jws| {
                        let key: Option<&Jwk> =
                            jws.header().kid.as_deref().and_then(|kid| keys.find(kid));
                        key.cloned().and_then(|key| jws.verify(&key).ok())
                    })
                    .and_then(|payload| serde_json::from_slice::<Assertion>(&payload).ok())
                    .is_some_and(|assertion| {
                        assertion.iss == idp.client_id
                            && assertion.sub == idp.client_id
                            && assertion.aud == token_endpoint
                    })
        }
        FakeClientCheck::SignedSecret { issuer, key } => {
            #[derive(Deserialize)]
            struct Secret {
                iss: String,
                sub: String,
                aud: String,
            }
            get(param::CLIENT_ID) == Some(idp.client_id.as_str())
                && get(param::CLIENT_SECRET)
                    .and_then(|secret| UnverifiedJws::parse(secret).ok())
                    .filter(|jws| jws.header().kid == key.kid)
                    .and_then(|jws| jws.verify(key).ok())
                    .and_then(|payload| serde_json::from_slice::<Secret>(&payload).ok())
                    .is_some_and(|secret| {
                        secret.iss == *issuer
                            && secret.sub == idp.client_id
                            && secret.aud == idp.issuer
                    })
        }
    }
}

fn form_decoded(part: &str) -> String {
    form_urlencoded::parse(part.as_bytes())
        .map(|(decoded, _)| decoded.into_owned())
        .next()
        .unwrap_or_default()
}

async fn userinfo(State(idp): State<Arc<Inner>>, headers: HeaderMap) -> Response {
    let subject = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix(scheme::BEARER))
        .map(str::trim)
        .and_then(|token| token.strip_prefix(ACCESS_TOKEN_PREFIX));
    match subject.and_then(|subject| idp.users.get(subject)) {
        Some(user) => Json(Value::Object(user.clone())).into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}
