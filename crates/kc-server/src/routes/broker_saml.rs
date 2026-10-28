use axum::http::HeaderMap;
use axum::response::Response;
use kc_authn::Message;
use kc_broker::endpoint_url;
use kc_login::{Login, Logout};
use kc_model::{Alias, SamlBinding};
use kc_oidc::Params;
use kc_oidc::authorize::AuthorizationResponse;
use kc_saml::vocabulary::parameter;
use kc_saml::{Received, SamlMessage, SamlResult};

use super::login::{Site, respond};
use super::logout::finish;
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths;
use crate::state::AppState;

/// Whether the parameters `pairs` carry a SAML message.
pub(super) fn carries_message(pairs: &[(String, String)]) -> bool {
    pairs
        .iter()
        .any(|(name, _)| name == parameter::SAML_RESPONSE || name == parameter::SAML_REQUEST)
}

/// The SAML message `received`, of the parameters `pairs`, to the broker endpoint of `alias`:
/// a provider's response to the realm's login, posted, or its answer to the realm's logout
/// request; anything else is an invalid request.
pub(super) async fn answered(
    state: AppState,
    request: RealmRequest,
    headers: HeaderMap,
    site: Site,
    alias: Option<Alias>,
    pairs: Vec<(String, String)>,
    received: SamlResult<Received>,
) -> Result<Response, ApiError> {
    let message = received
        .ok()
        .and_then(|received| Some((received.binding(), received.message()?)));
    match (alias, message) {
        (Some(alias), Some((SamlBinding::HttpPost, SamlMessage::Response))) => {
            Box::pin(signed_in(state, request, headers, site, alias, pairs)).await
        }
        (Some(alias), Some((_, SamlMessage::LogoutResponse))) => {
            let cookies = site.cookies(&headers);
            let logout = match Params::parse(pairs) {
                Ok(params) => state.oidc().login.broker_logged_out(
                    site.browser(request.tx.as_ref(), &cookies),
                    &alias,
                    &params,
                ),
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
