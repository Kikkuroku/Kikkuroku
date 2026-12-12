use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use kc_authn::Message;
use kc_broker::{SamlConnector, endpoint_url};
use kc_login::{Login, Logout};
use kc_media::MediaType;
use kc_model::{Alias, SamlBinding};
use kc_oidc::Params;
use kc_oidc::authorize::AuthorizationResponse;
use kc_saml::vocabulary::parameter;
use kc_saml::{Received, SamlMessage, SamlResult};
use kc_xmlsec::serialize;

use super::login::{Site, respond};
use super::logout::finish;
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::{self, param as path_param};
use crate::state::AppState;

/// The realm's metadata as the service provider of the enabled SAML provider the path's alias
/// names; not found for other providers.
pub(crate) async fn descriptor(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
) -> Result<Response, ApiError> {
    let alias = path
        .get(path_param::ALIAS)
        .and_then(|alias| Alias::parse(alias).ok())
        .ok_or_else(ApiError::not_found)?;
    let provider = request
        .tx
        .identity_providers()
        .get_by_alias(request.realm.context(), &alias)
        .await?
        .filter(|provider| provider.enabled && provider.config.saml().is_some())
        .ok_or_else(ApiError::not_found)?;
    let keys = state
        .oidc()
        .keys
        .key_ring(request.tx.as_ref(), request.realm.context())
        .await?;
    let issuer = state.issuer(&request.tenant, &request.realm);
    let descriptor = SamlConnector::descriptor(&provider, &issuer, &keys).map_err(|err| {
        tracing::error!(error = %err, "service provider metadata not built");
        ApiError::internal()
    })?;
    Ok((
        [(CONTENT_TYPE, MediaType::SamlMetadata.as_str())],
        serialize(&descriptor),
    )
        .into_response())
}

/// Whether the parameters `pairs` carry a SAML message.
pub(super) fn carries_message(pairs: &[(String, String)]) -> bool {
    pairs
        .iter()
        .any(|(name, _)| name == parameter::SAML_RESPONSE || name == parameter::SAML_REQUEST)
}

/// The SAML message `received`, of the parameters `pairs`, to the broker endpoint of `alias`:
/// a provider's response to the realm's login, posted; its logout request; or its answer to
/// the realm's logout request. Anything else is an invalid request.
pub(super) async fn answered(
    state: AppState,
    request: RealmRequest,
    headers: HeaderMap,
    site: Site,
    alias: Option<Alias>,
    pairs: Vec<(String, String)>,
    received: SamlResult<Received>,
) -> Result<Response, ApiError> {
    let received = received.ok();
    let message = received
        .as_ref()
        .and_then(|received| Some((received.binding(), received.message()?)));
    match (alias, message, received) {
        (Some(alias), Some((SamlBinding::HttpPost, SamlMessage::Response)), _) => {
            Box::pin(signed_in(state, request, headers, site, alias, pairs)).await
        }
        (Some(alias), Some((_, SamlMessage::LogoutRequest)), Some(received)) => {
            let cookies = site.cookies(&headers);
            let logout = match endpoint_url(site.issuer().url, &alias) {
                Ok(endpoint) => {
                    state
                        .oidc()
                        .login
                        .saml_provider_logout(
                            site.browser(request.tx.as_ref(), &cookies),
                            &state.oidc().mappers,
                            &alias,
                            &received,
                            endpoint.as_str(),
                        )
                        .await?
                }
                Err(_) => Logout::error(Message::InvalidRequest),
            };
            finish(state, site, request, headers, logout).await
        }
        (Some(alias), Some((_, SamlMessage::LogoutResponse)), _) => {
            let cookies = site.cookies(&headers);
            let logout = match Params::parse(pairs) {
                Ok(params) => {
                    state
                        .oidc()
                        .login
                        .broker_logged_out(
                            site.browser(request.tx.as_ref(), &cookies),
                            &alias,
                            &params,
                        )
                        .await?
                }
                Err(_) => Logout::error(Message::InvalidRequest),
            };
            finish(state, site, request, headers, logout).await
        }
        _ => {
            let login = Login::error(Message::InvalidRequest);
            respond(&state, request, &headers, &site, login).await
        }
    }
}

/// A provider's response to the realm's login: taken with the browser's cookies, else posted
/// again from the realm's page.
async fn signed_in(
    state: AppState,
    request: RealmRequest,
    headers: HeaderMap,
    site: Site,
    alias: Alias,
    pairs: Vec<(String, String)>,
) -> Result<Response, ApiError> {
    let cookies = site.cookies(&headers);
    let reposted = pairs.iter().any(|(name, _)| name == paths::REPOSTED);
    let login = if cookies.binding.is_none() && !reposted {
        match endpoint_url(site.issuer().url, &alias) {
            Ok(action) => Login::sending(AuthorizationResponse::FormPost {
                action,
                fields: pairs
                    .into_iter()
                    .chain([(paths::REPOSTED.to_owned(), paths::REPOSTED_VALUE.to_owned())])
                    .collect(),
            }),
            Err(_) => Login::error(Message::InvalidRequest),
        }
    } else {
        let answer = pairs
            .into_iter()
            .filter(|(name, _)| name != paths::REPOSTED);
        match Params::parse(answer) {
            Ok(params) => {
                Box::pin(state.oidc().login.broker_endpoint(
                    site.browser(request.tx.as_ref(), &cookies),
                    &alias,
                    &params,
                ))
                .await?
            }
            Err(_) => Login::error(Message::InvalidRequest),
        }
    };
    respond(&state, request, &headers, &site, login).await
}
