use axum::extract::rejection::RawFormRejection;
use std::collections::BTreeMap;

use axum::extract::{Path, Query, RawForm, RawQuery, State};
use axum::http::HeaderMap;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use kc_authn::Message;
use kc_login::{Login, Logout};
use kc_media::MediaType;
use kc_model::Alias;
use kc_oidc::logout::LoggedOut;
use kc_saml::vocabulary::parameter;
use kc_saml::{IdentityProvider, Received, SamlMessage, SamlResult};
use kc_xmlsec::{Limits, serialize};
use url::form_urlencoded;

use super::login::{Site, respond};
use super::logout::finish;
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::{SAML, param};
use crate::state::AppState;

/// A message of the HTTP-Redirect binding to the realm's SAML endpoint.
pub(crate) async fn endpoint_get(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let received =
        Received::from_redirect(query.as_deref().unwrap_or_default(), &Limits::default());
    Box::pin(endpoint(state, request, headers, received)).await
}

/// A message of the HTTP-POST binding to the realm's SAML endpoint.
pub(crate) async fn endpoint_post(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let pairs: Vec<(String, String)> = body
        .map(|RawForm(bytes)| form_urlencoded::parse(&bytes).into_owned().collect())
        .unwrap_or_default();
    let received = Received::from_post(
        pairs
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
        &Limits::default(),
    );
    Box::pin(endpoint(state, request, headers, received)).await
}

/// An IdP-initiated login of the provider whose such logins go by the path's name, with the
/// query's `RelayState` for it.
pub(crate) async fn initiated(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let cookies = site.cookies(&headers);
    let name = path
        .get(param::CLIENT)
        .and_then(|name| Alias::parse(name).ok());
    let login = match name {
        Some(name) => {
            let relay_state = query.get(parameter::RELAY_STATE).cloned();
            Box::pin(state.oidc().login.authorize_unsolicited(
                site.browser(request.tx.as_ref(), &cookies),
                &name,
                relay_state,
            ))
            .await?
        }
        None => Login::error(Message::InvalidRequest),
    };
    respond(&state, request, &headers, &site, login).await
}

/// Starts the login an authentication request asks for, or ends the sessions a logout request
/// names; a provider's answer to the realm's logout request is taken and gets the logged-out
/// page; anything else, a response to an authentication request among them, is an invalid
/// request.
async fn endpoint(
    state: AppState,
    request: RealmRequest,
    headers: HeaderMap,
    received: SamlResult<Received>,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let cookies = site.cookies(&headers);
    let endpoint = [site.issuer().url, SAML].concat();
    let received = match received {
        Ok(received) => received,
        Err(err) => {
            tracing::debug!(error = %err, "unreadable SAML message");
            let login = Login::error(Message::InvalidRequest);
            return respond(&state, request, &headers, &site, login).await;
        }
    };
    match received.message() {
        Some(SamlMessage::LogoutRequest) => {
            let logout = state
                .oidc()
                .login
                .log_out_saml(
                    site.browser(request.tx.as_ref(), &cookies),
                    &state.oidc().mappers,
                    &received,
                    &endpoint,
                )
                .await?;
            finish(state, site, request, headers, logout).await
        }
        Some(SamlMessage::LogoutResponse) => {
            let logout = Logout::ended_with(LoggedOut::default());
            finish(state, site, request, headers, logout).await
        }
        Some(SamlMessage::Response) => {
            let login = Login::error(Message::InvalidRequest);
            respond(&state, request, &headers, &site, login).await
        }
        Some(SamlMessage::AuthnRequest) | None => {
            let login = state
                .oidc()
                .login
                .authorize_saml(
                    site.browser(request.tx.as_ref(), &cookies),
                    &received,
                    &endpoint,
                )
                .await?;
            respond(&state, request, &headers, &site, login).await
        }
    }
}

/// The realm's SAML identity provider metadata; requests and responses of every binding go to
/// the realm's SAML endpoint.
pub(crate) async fn descriptor(
    State(state): State<AppState>,
    request: RealmRequest,
) -> Result<impl IntoResponse, ApiError> {
    let keys = state
        .oidc()
        .keys
        .key_ring(request.tx.as_ref(), request.realm.context())
        .await?;
    let issuer = state.issuer(&request.tenant, &request.realm);
    let endpoint = [issuer.as_str(), SAML].concat();
    let idp = IdentityProvider {
        entity_id: &issuer,
        single_sign_on: &endpoint,
        single_logout: &endpoint,
        keys: &keys,
    };
    Ok((
        [(CONTENT_TYPE, MediaType::SamlMetadata.as_str())],
        serialize(&idp.descriptor()),
    ))
}
