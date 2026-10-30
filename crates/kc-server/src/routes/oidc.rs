use axum::Json;
use axum::extract::rejection::RawFormRejection;
use futures::{StreamExt, TryStreamExt, stream};
use std::collections::BTreeMap;

use axum::extract::{Path, RawForm, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, PRAGMA};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use kc_core::Dispatch;
use kc_crypto::KeyRing;
use kc_login::BackchannelLogout;
use kc_model::{Alias, Client, EventId, EventKind, GrantType, LoginEvent, Timestamp};
use kc_oidc::authorize::{RequestObjectContext, push};
use kc_oidc::client_auth::{AuthContext, ClientCredentials, authenticate_client};
use kc_oidc::dpop::{DpopKey, ProofTarget, verify_proof};
use kc_oidc::endpoint::{
    EndpointContext, Endpoints, Presented, ProviderMetadata, introspect, revoke, userinfo,
};
use kc_oidc::grant::{GrantContext, authorize_device};
use kc_oidc::logout::{LoggedOut, log_out_with_refresh_token};
use kc_oidc::vocabulary::{dpop, param, scheme, separator};
use kc_oidc::{Issuer, OAuthError, OAuthResult, Params, Reason, allowed_origins};
use kc_storage::TenantTransaction;
use serde_json::Value;

use super::cors::{self, with_headers};
use super::logout;
use crate::client_certificates::ClientCertificates;
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::{CLIENT_REGISTRATIONS, DEVICE, OIDC, oidc, param as path_param};
use crate::state::AppState;
use crate::telemetry::{self, RealmLabels};

/// Cache directives of responses carrying tokens or token information (RFC 6749 5.1).
mod cache {
    pub(super) const NO_STORE: &str = "no-store";
    pub(super) const NO_CACHE: &str = "no-cache";
}

/// What a request to a realm's protocol endpoints resolves to.
pub(super) struct Protocol {
    issuer: String,
    keys: std::sync::Arc<KeyRing>,
    pub(super) now: Timestamp,
}

impl Protocol {
    pub(super) async fn load(state: &AppState, request: &RealmRequest) -> Result<Self, ApiError> {
        let keys = state
            .oidc()
            .keys
            .key_ring(request.tx.as_ref(), request.realm.context())
            .await?;
        Ok(Self {
            issuer: state.issuer(&request.tenant, &request.realm),
            keys,
            now: Utc::now(),
        })
    }

    pub(super) fn endpoint(&self, path: &str) -> String {
        [self.issuer.as_str(), OIDC, path].concat()
    }

    fn issuer(&self) -> Issuer<'_> {
        Issuer {
            url: &self.issuer,
            keys: &self.keys,
            now: self.now,
        }
    }

    /// The key the request's DPoP proof shows the client holds, for a `POST` to `endpoint`.
    async fn dpop(
        &self,
        request: &RealmRequest,
        headers: &HeaderMap,
        endpoint: &str,
    ) -> OAuthResult<Option<DpopKey>> {
        let Some(proof) = dpop_proof(headers)? else {
            return Ok(None);
        };
        let url = self.endpoint(endpoint);
        let target = ProofTarget {
            method: Method::POST.as_str(),
            url: &url,
        };
        verify_proof(
            request.tx.as_ref(),
            request.realm.context(),
            proof,
            target,
            None,
            self.now,
        )
        .await
        .map(Some)
    }

    /// The context of `client`'s request, with the DPoP key it proved.
    fn grant<'a>(
        &'a self,
        state: &'a AppState,
        request: &'a RealmRequest,
        client: &'a Client,
        dpop: Option<&'a DpopKey>,
    ) -> GrantContext<'a> {
        GrantContext {
            tx: request.tx.as_ref(),
            realm: &request.realm,
            client,
            issuer: self.issuer(),
            registry: &state.oidc().mappers,
            dpop,
            certificate: request
                .client_certificate
                .as_ref()
                .map(|chain| chain.leaf().thumbprint()),
        }
    }

    fn context<'a>(
        &'a self,
        state: &'a AppState,
        request: &'a RealmRequest,
    ) -> EndpointContext<'a> {
        EndpointContext {
            tx: request.tx.as_ref(),
            realm: &request.realm,
            issuer: self.issuer(),
            registry: &state.oidc().mappers,
        }
    }

    /// The client authenticated by the request; assertions may name the issuer, the token
    /// endpoint or the endpoint called as audience.
    pub(super) async fn client(
        &self,
        state: &AppState,
        request: &RealmRequest,
        headers: &HeaderMap,
        params: &Params,
        endpoint: &str,
    ) -> OAuthResult<Client> {
        let authorization = headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok());
        let credentials = ClientCredentials::extract(authorization, params)?;
        let token_endpoint = self.endpoint(oidc::TOKEN);
        let endpoint = self.endpoint(endpoint);
        let audiences = [self.issuer.as_str(), &token_endpoint, &endpoint];
        authenticate_client(
            &credentials,
            &AuthContext {
                tx: request.tx.as_ref(),
                realm: request.realm.context(),
                audiences: &audiences,
                jwks: state.oidc().jwks.as_ref(),
                now: self.now,
                certificate: request.client_certificate.as_ref(),
                trust: state
                    .oidc()
                    .client_certificates
                    .as_deref()
                    .and_then(ClientCertificates::trust),
            },
        )
        .await
    }
}

pub(super) fn form(body: Result<RawForm, RawFormRejection>) -> OAuthResult<Params> {
    let RawForm(bytes) = body.map_err(|_| Reason::MalformedForm)?;
    Params::parse(url::form_urlencoded::parse(&bytes).into_owned())
}

/// The request's DPoP proof: none, or exactly one (RFC 9449 section 4.3).
fn dpop_proof(headers: &HeaderMap) -> OAuthResult<Option<&str>> {
    let proofs: Vec<&HeaderValue> = headers.get_all(dpop::HEADER).iter().collect();
    match proofs.as_slice() {
        [] => Ok(None),
        [proof] => proof
            .to_str()
            .map(Some)
            .map_err(|_| Reason::InvalidDpopProof(dpop::MALFORMED).into()),
        _ => Err(Reason::InvalidDpopProof(dpop::MALFORMED).into()),
    }
}

/// The access token of the request's `Authorization` header, as a bearer token or with the
/// request's DPoP proof for `target`.
fn presented<'a>(headers: &'a HeaderMap, target: ProofTarget<'a>) -> OAuthResult<Presented<'a>> {
    let (name, token) = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(separator::SCHEME))
        .map(|(name, token)| (name, token.trim()))
        .ok_or(Reason::MissingBearerToken)?;
    if name.eq_ignore_ascii_case(scheme::BEARER) {
        Ok(Presented::Bearer(token))
    } else if name.eq_ignore_ascii_case(scheme::DPOP) {
        let proof = dpop_proof(headers)?.ok_or(Reason::InvalidToken)?;
        Ok(Presented::Dpop {
            token,
            proof,
            target,
        })
    } else {
        Err(Reason::MissingBearerToken.into())
    }
}

pub(crate) fn bearer(headers: &HeaderMap) -> OAuthResult<&str> {
    headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(separator::SCHEME))
        .filter(|(name, _)| name.eq_ignore_ascii_case(scheme::BEARER))
        .map(|(_, token)| token.trim())
        .ok_or_else(|| Reason::MissingBearerToken.into())
}

/// Commits on success, rolls back otherwise.
pub(crate) async fn settle<T>(
    tx: Box<dyn TenantTransaction>,
    result: OAuthResult<T>,
) -> Result<T, ApiError> {
    match result {
        Ok(value) => {
            tx.commit().await?;
            Ok(value)
        }
        Err(err) if err.kind().keeps_writes() => {
            tx.commit().await?;
            Err(err.into())
        }
        Err(err) => {
            tx.rollback().await?;
            Err(err.into())
        }
    }
}

pub(crate) fn no_store<T: IntoResponse>(body: T) -> impl IntoResponse {
    (
        [
            (CACHE_CONTROL, HeaderValue::from_static(cache::NO_STORE)),
            (PRAGMA, HeaderValue::from_static(cache::NO_CACHE)),
        ],
        body,
    )
}

fn error_code<T>(result: &Result<T, ApiError>) -> Option<&'static str> {
    result.as_ref().err().map(ApiError::code)
}

fn counted<T>(
    kind: EventKind,
    realm: Option<RealmLabels>,
    result: Result<T, ApiError>,
) -> Result<T, ApiError> {
    telemetry::login_event(kind, error_code(&result), realm);
    result
}

/// The realm labels of the request's events, if the server opts in.
fn realm_labels(state: &AppState, request: &RealmRequest) -> Option<RealmLabels> {
    RealmLabels::of(
        &state.config().telemetry,
        request.realm.tenant_id,
        request.realm.id,
    )
}

pub(crate) async fn discovery(
    State(state): State<AppState>,
    request: RealmRequest,
) -> Result<Json<ProviderMetadata>, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let scopes = request
        .tx
        .client_scopes()
        .list(request.realm.context())
        .await?;
    let endpoints = Endpoints {
        authorization: protocol.endpoint(oidc::AUTH),
        token: protocol.endpoint(oidc::TOKEN),
        introspection: protocol.endpoint(oidc::INTROSPECT),
        revocation: protocol.endpoint(oidc::REVOKE),
        pushed_authorization_request: protocol.endpoint(oidc::PUSHED_REQUEST),
        device_authorization: protocol.endpoint(oidc::DEVICE_AUTHORIZATION),
        backchannel_authentication: protocol.endpoint(oidc::BACKCHANNEL_AUTHENTICATION),
        userinfo: protocol.endpoint(oidc::USERINFO),
        jwks: protocol.endpoint(oidc::CERTS),
        end_session: protocol.endpoint(oidc::LOGOUT),
        registration: [protocol.issuer.as_str(), CLIENT_REGISTRATIONS].concat(),
    };
    let acr_values = state
        .oidc()
        .login
        .supported_acr_values(request.tx.as_ref(), &request.realm)
        .await?;
    Ok(Json(
        ProviderMetadata::new(
            &protocol.issuer,
            endpoints,
            state.oidc().tokens.grant_types(),
            &protocol.keys,
            &scopes,
        )
        .with_acr_values(acr_values),
    ))
}

pub(crate) async fn token(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let params = form(body);
    let grant = params
        .as_ref()
        .ok()
        .and_then(|params| params.get(param::GRANT_TYPE))
        .and_then(GrantType::parse);
    let (client, result) = async {
        let params = match params {
            Ok(params) => params,
            Err(err) => return (None, Err(err)),
        };
        let client = match protocol
            .client(&state, &request, &headers, &params, oidc::TOKEN)
            .await
        {
            Ok(client) => client,
            Err(err) => return (None, Err(err)),
        };
        let dpop = match protocol.dpop(&request, &headers, oidc::TOKEN).await {
            Ok(dpop) => dpop,
            Err(err) => return (Some(client), Err(err)),
        };
        let ctx = protocol.grant(&state, &request, &client, dpop.as_ref());
        let response = state.oidc().tokens.exchange(&ctx, &params).await;
        (Some(client), response)
    }
    .await;
    let realm = realm_labels(&state, &request);
    let settled = settle(request.tx, result).await;
    telemetry::token_request(grant, error_code(&settled), realm);
    let response = settled.map(|response| no_store(Json(response)));
    Ok(with_cors(&headers, client.as_ref(), response))
}

/// The response, with CORS headers when the request's origin is one of `client`'s.
fn with_cors(
    headers: &HeaderMap,
    client: Option<&Client>,
    response: Result<impl IntoResponse, ApiError>,
) -> Response {
    let allowed = client.map(allowed_origins).unwrap_or_default();
    let response = match response {
        Ok(response) => response.into_response(),
        Err(err) => err.into_response(),
    };
    with_headers(response, cors::grant(headers, &allowed))
}

/// Device authorization requests (RFC 8628 section 3.1).
pub(crate) async fn device_authorization(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let verification_uri = [protocol.issuer.as_str(), DEVICE].concat();
    let result = async {
        let params = form(body)?;
        let client = protocol
            .client(
                &state,
                &request,
                &headers,
                &params,
                oidc::DEVICE_AUTHORIZATION,
            )
            .await?;
        authorize_device(
            request.tx.as_ref(),
            &request.realm,
            &client,
            &params,
            &verification_uri,
            protocol.now,
        )
        .await
    }
    .await;
    settle(request.tx, result)
        .await
        .map(|authorization| no_store(Json(authorization)))
}

/// Pushed authorization requests (RFC 9126).
pub(crate) async fn pushed_request(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let result = async {
        let params = form(body)?;
        let client = protocol
            .client(&state, &request, &headers, &params, oidc::PUSHED_REQUEST)
            .await?;
        let dpop = protocol
            .dpop(&request, &headers, oidc::PUSHED_REQUEST)
            .await?;
        let objects = RequestObjectContext {
            issuer: &protocol.issuer,
            jwks: state.oidc().jwks.as_ref(),
            decryption: protocol.keys.decryption(),
            now: protocol.now,
        };
        let pushed = push(
            request.tx.as_ref(),
            &request.realm,
            &client,
            &params,
            dpop.as_ref(),
            &objects,
        )
        .await?;
        let event = LoginEvent::new(
            EventId::generate(),
            request.realm.context(),
            EventKind::PushedAuthorizationRequest,
            protocol.now,
        )
        .for_client(client.client_id.clone());
        let recorded = state
            .events()
            .record_login(request.tx.as_ref(), &request.realm, event)
            .await?;
        Ok((pushed, recorded))
    }
    .await;
    let (pushed, recorded) = settle(request.tx, result).await?;
    recorded.send().await;
    Ok((StatusCode::CREATED, no_store(Json(pushed))))
}

pub(crate) async fn introspection(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let result = async {
        let params = form(body)?;
        let client = protocol
            .client(&state, &request, &headers, &params, oidc::INTROSPECT)
            .await?;
        introspect(
            &protocol.context(&state, &request),
            &client,
            params.require(param::TOKEN)?,
            params.get(param::TOKEN_TYPE_HINT),
        )
        .await
    }
    .await;
    let realm = realm_labels(&state, &request);
    counted(
        EventKind::IntrospectToken,
        realm,
        settle(request.tx, result).await,
    )
    .map(|introspection| no_store(Json(introspection.into_json())))
}

pub(crate) async fn revocation(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let (client, result) = async {
        let params = match form(body) {
            Ok(params) => params,
            Err(err) => return (None, Err(err)),
        };
        let client = match protocol
            .client(&state, &request, &headers, &params, oidc::REVOKE)
            .await
        {
            Ok(client) => client,
            Err(err) => return (None, Err(err)),
        };
        let dpop = match protocol.dpop(&request, &headers, oidc::REVOKE).await {
            Ok(dpop) => dpop,
            Err(err) => return (Some(client), Err(err)),
        };
        let ctx = protocol.grant(&state, &request, &client, dpop.as_ref());
        let revoked = match params.require(param::TOKEN) {
            Ok(token) => revoke(&ctx, token).await,
            Err(err) => Err(err),
        };
        (Some(client), revoked)
    }
    .await;
    let realm = realm_labels(&state, &request);
    let response = counted(
        EventKind::RevokeToken,
        realm,
        settle(request.tx, result).await,
    )
    .map(|()| StatusCode::OK);
    Ok(with_cors(&headers, client.as_ref(), response))
}

/// Logout with a refresh token: the client it was issued to ends the token's user session and
/// the session's other clients are told through the back channel; `204`, or an OAuth error.
pub(crate) async fn token_logout(
    state: AppState,
    request: RealmRequest,
    headers: HeaderMap,
    pairs: Vec<(String, String)>,
) -> Result<Response, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let (client, result) = async {
        let params = match Params::parse(pairs) {
            Ok(params) => params,
            Err(err) => return (None, Err(err)),
        };
        let client = match protocol
            .client(&state, &request, &headers, &params, oidc::LOGOUT)
            .await
        {
            Ok(client) => client,
            Err(err) => return (None, Err(err)),
        };
        let dpop = match protocol.dpop(&request, &headers, oidc::LOGOUT).await {
            Ok(dpop) => dpop,
            Err(err) => return (Some(client), Err(err)),
        };
        let ctx = protocol.grant(&state, &request, &client, dpop.as_ref());
        let logged_out = match params.require(param::REFRESH_TOKEN) {
            Ok(token) => log_out_with_refresh_token(&ctx, token).await,
            Err(err) => Err(err),
        };
        let recorded = match logged_out {
            Ok(logged_out) => logout_events(&state, &request, &client, &protocol, logged_out)
                .await
                .map_err(OAuthError::from),
            Err(err) => Err(err),
        };
        (Some(client), recorded)
    }
    .await;
    let realm = realm_labels(&state, &request);
    let response = match counted(EventKind::Logout, realm, settle(request.tx, result).await) {
        Ok((logged_out, events)) => {
            logout::notify_clients(&state, &protocol.issuer(), &request.realm, &logged_out);
            futures::future::join_all(events.into_iter().map(Dispatch::send)).await;
            Ok(no_store(StatusCode::NO_CONTENT))
        }
        Err(err) => Err(err),
    };
    Ok(with_cors(&headers, client.as_ref(), response))
}

/// Stores the logout event of every session `logged_out` ended at `client`'s request.
async fn logout_events(
    state: &AppState,
    request: &RealmRequest,
    client: &Client,
    protocol: &Protocol,
    logged_out: LoggedOut,
) -> Result<(LoggedOut, Vec<Dispatch>), kc_storage::StorageError> {
    let events = stream::iter(&logged_out.sessions)
        .then(|session| {
            let event = LoginEvent::new(
                EventId::generate(),
                request.realm.context(),
                EventKind::Logout,
                protocol.now,
            )
            .for_user(session.user_id)
            .in_session(session.id)
            .for_client(client.client_id.clone());
            let event = request
                .ip_address
                .into_iter()
                .fold(event, LoginEvent::from_ip);
            state
                .events()
                .record_login(request.tx.as_ref(), &request.realm, event)
        })
        .try_collect()
        .await?;
    Ok((logged_out, events))
}

/// A back-channel logout request from the identity provider `alias` (OpenID Connect
/// Back-Channel Logout 1.0 section 2.5): 200 once the sessions it names ended and their clients
/// are being told, 400 for a request the realm does not take.
pub(crate) async fn broker_backchannel_logout(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let alias = path
        .get(path_param::ALIAS)
        .and_then(|alias| Alias::parse(alias).ok());
    let token = form(body)
        .ok()
        .and_then(|params| params.get(param::LOGOUT_TOKEN).map(str::to_owned));
    let outcome = match (alias, token) {
        (Some(alias), Some(token)) => {
            state
                .oidc()
                .login
                .backchannel_logout(&protocol.context(&state, &request), &alias, &token)
                .await?
        }
        _ => BackchannelLogout::Refused,
    };
    match outcome {
        BackchannelLogout::Done { logged_out, events } => {
            request.tx.commit().await?;
            logout::notify_clients(&state, &protocol.issuer(), &request.realm, &logged_out);
            futures::future::join_all(events.into_iter().map(Dispatch::send)).await;
            Ok((
                StatusCode::OK,
                [(CACHE_CONTROL, HeaderValue::from_static(cache::NO_STORE))],
            )
                .into_response())
        }
        BackchannelLogout::Refused => {
            request.tx.rollback().await?;
            Err(OAuthError::from(Reason::InvalidLogoutToken).into())
        }
    }
}

pub(crate) async fn user_info(
    State(state): State<AppState>,
    method: Method,
    request: RealmRequest,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let url = protocol.endpoint(oidc::USERINFO);
    let result = async {
        let target = ProofTarget {
            method: method.as_str(),
            url: &url,
        };
        userinfo(
            &protocol.context(&state, &request),
            presented(&headers, target)?,
            request
                .client_certificate
                .as_ref()
                .map(|chain| chain.leaf().thumbprint()),
        )
        .await
    }
    .await;
    let client = result.as_ref().ok().map(|info| info.client.clone());
    let realm = realm_labels(&state, &request);
    let response = counted(
        EventKind::UserInfoRequest,
        realm,
        settle(request.tx, result).await,
    )
    .map(|info| no_store(Json(Value::Object(info.claims))));
    Ok(with_cors(&headers, client.as_ref(), response))
}
