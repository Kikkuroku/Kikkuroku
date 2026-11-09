use std::collections::BTreeMap;
use std::str::FromStr;

use axum::extract::rejection::RawFormRejection;
use axum::extract::{Path, RawForm, RawQuery, State};
use axum::http::header::LOCATION;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use kc_authn::Message;
use kc_broker::endpoint_url;
use kc_login::Login;
use kc_model::{Alias, AuthenticationSessionId};
use kc_oidc::Params;
use kc_saml::Received;
use kc_xmlsec::Limits;
use url::form_urlencoded;

use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::{login_actions, param as path_param};
use crate::routes::broker_saml;
use crate::state::AppState;

use super::Site;
use super::respond::respond;

/// Where identity providers send the browser back to.
pub(crate) async fn broker_endpoint(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let alias = path
        .get(path_param::ALIAS)
        .and_then(|alias| Alias::parse(alias).ok());
    let query = query.unwrap_or_default();
    let pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    if broker_saml::carries_message(&pairs) {
        let received = Received::from_redirect(&query, &Limits::default());
        return Box::pin(broker_saml::answered(
            state, request, headers, site, alias, pairs, received,
        ))
        .await;
    }
    let params = Params::parse(pairs);
    let login = match (alias, params) {
        (Some(alias), Ok(params)) => {
            let cookies = site.cookies(&headers);
            Box::pin(state.oidc().login.broker_endpoint(
                site.browser(request.tx.as_ref(), &cookies),
                &alias,
                &params,
            ))
            .await?
        }
        _ => Login::error(Message::InvalidRequest),
    };
    respond(&state, request, &headers, &site, login).await
}

/// The provider's answer posted by the browser (`response_mode=form_post`): the browser goes
/// on to the endpoint with the answer as its query. A post from the provider's site carries no
/// `SameSite=Lax` cookies; the top-level navigation that follows the redirect does. SAML
/// messages are taken as posted.
pub(crate) async fn broker_endpoint_post(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let alias = path
        .get(path_param::ALIAS)
        .and_then(|alias| Alias::parse(alias).ok());
    let pairs: Vec<(String, String)> = body
        .as_ref()
        .map(|RawForm(bytes)| form_urlencoded::parse(bytes).into_owned().collect())
        .unwrap_or_default();
    if broker_saml::carries_message(&pairs) {
        let received = Received::from_post(
            pairs
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
            &Limits::default(),
        );
        return Box::pin(broker_saml::answered(
            state, request, headers, site, alias, pairs, received,
        ))
        .await;
    }
    request.tx.rollback().await?;
    let endpoint = alias.and_then(|alias| endpoint_url(site.issuer().url, &alias).ok());
    let Some(mut endpoint) = endpoint else {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    };
    let query = body.map_or_else(
        |_| String::new(),
        |RawForm(bytes)| {
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs(form_urlencoded::parse(&bytes))
                .finish()
        },
    );
    endpoint.set_query(Some(&query));
    Ok(match HeaderValue::from_str(endpoint.as_str()) {
        Ok(location) => (StatusCode::SEE_OTHER, [(LOCATION, location)]).into_response(),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    })
}

/// The login page's button for an identity provider: signs the login in through it.
pub(crate) async fn broker_login(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let alias = path
        .get(path_param::ALIAS)
        .and_then(|alias| Alias::parse(alias).ok());
    let login = match (alias, session_of(query.as_deref())) {
        (Some(alias), Some(session)) => {
            let cookies = site.cookies(&headers);
            Box::pin(state.oidc().login.broker_login(
                site.browser(request.tx.as_ref(), &cookies),
                session,
                &alias,
            ))
            .await?
        }
        _ => Login::error(Message::InvalidRequest),
    };
    respond(&state, request, &headers, &site, login).await
}

/// The session a login action's path names.
pub(super) fn session_in(path: &BTreeMap<String, String>) -> Option<AuthenticationSessionId> {
    path.get(path_param::SESSION)
        .and_then(|session| AuthenticationSessionId::from_str(session).ok())
}

/// The session a provider's login button names in its query.
fn session_of(query: Option<&str>) -> Option<AuthenticationSessionId> {
    query_value(query, login_actions::SESSION)
        .and_then(|value| AuthenticationSessionId::from_str(&value).ok())
}

pub(super) fn query_value(query: Option<&str>, name: &str) -> Option<String> {
    form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}
