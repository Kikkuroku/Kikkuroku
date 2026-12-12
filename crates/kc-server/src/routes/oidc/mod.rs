mod authorization;
mod discovery;
mod impersonation;
mod introspection;
mod provider_tokens;
pub(crate) mod resource_set;
mod session_end;
mod settle;
mod token;
mod userinfo;

use axum::extract::rejection::RawFormRejection;

use axum::extract::RawForm;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, PRAGMA};
use axum::http::{HeaderMap, HeaderValue, Method};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use kc_crypto::KeyRing;
use kc_model::{Client, EventKind, TenantContext, Timestamp};
use kc_oidc::client_auth::{AuthContext, ClientCredentials, authenticated};
use kc_oidc::dpop::{DpopKey, ProofTarget, proven};
use kc_oidc::endpoint::{EndpointContext, Presented, proven_presentation};
use kc_oidc::grant::GrantContext;
use kc_oidc::vocabulary::{dpop, scheme, separator};
use kc_oidc::{Issuer, OAuthResult, Params, Reason, allowed_origins};
use kc_storage::TenantTransaction;

use super::cors::{self, with_headers};
use crate::client_certificates::ClientCertificates;
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::{OIDC, oidc};
use crate::state::AppState;
use crate::telemetry::{self, RealmLabels};

pub(crate) use self::authorization::{device_authorization, pushed_request};
pub(crate) use self::discovery::discovery;
pub(crate) use self::impersonation::impersonate;
pub(crate) use self::introspection::{introspection, revocation};
pub(crate) use self::provider_tokens::provider_tokens;
pub(crate) use self::session_end::{broker_backchannel_logout, token_logout};
pub(crate) use self::settle::settle;
use self::settle::{Remembering, Used, settle_used};
pub(crate) use self::token::token;
pub(crate) use self::userinfo::user_info;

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
    /// What the request's client assertion and DPoP proof used up.
    used: Used,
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
            used: Used::default(),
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
        let (key, used) = proven(
            request.tx.as_ref(),
            request.realm.context(),
            proof,
            target,
            None,
            self.now,
        )
        .await?;
        self.used.note(used);
        Ok(Some(key))
    }

    /// The key the DPoP proof of `presented` shows the request holds, once the proof is
    /// verified and used up; none for a presentation without a proof.
    pub(super) async fn proof_key(
        &self,
        state: &AppState,
        request: &RealmRequest,
        presented: Presented<'_>,
    ) -> OAuthResult<Option<DpopKey>> {
        let verified = proven_presentation(&self.context(state, request), presented).await?;
        Ok(verified.map(|(key, used)| {
            self.used.note(used);
            key
        }))
    }

    /// Settles the request's transaction `tx` with `result` ([`settle`]), keeping its client
    /// assertion and DPoP proof used up when the transaction is rolled back.
    pub(super) async fn settle<T>(
        &self,
        state: &AppState,
        tenant: TenantContext,
        tx: Box<dyn TenantTransaction>,
        result: OAuthResult<T>,
    ) -> Result<T, ApiError> {
        let remembering = Remembering {
            store: state.store(),
            tenant,
            now: self.now,
        };
        settle_used(tx, result, &self.used, remembering).await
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
            accounts: state,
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
        let (client, used) = authenticated(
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
        .await?;
        self.used.note(used);
        Ok(client)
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

pub(crate) fn no_store<T: IntoResponse>(body: T) -> impl IntoResponse {
    (
        [
            (
                CACHE_CONTROL,
                const { HeaderValue::from_static(cache::NO_STORE) },
            ),
            (PRAGMA, const { HeaderValue::from_static(cache::NO_CACHE) }),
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
