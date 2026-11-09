use axum::extract::rejection::RawFormRejection;
use axum::extract::{RawForm, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use kc_authn::Message;
use kc_core::Dispatch;
use kc_login::Login;
use kc_oidc::Params;
use kc_oidc::vocabulary::param;
use kc_theme::View;
use url::form_urlencoded;

use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::DEVICE;
use crate::routes::brand;
use crate::state::AppState;

use super::Site;
use super::page::{html, texts};
use super::render::render;
use super::respond::{offered_providers, respond};

pub(crate) async fn authorize_get(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let pairs = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .into_owned()
        .collect();
    Box::pin(authorize(state, request, headers, pairs)).await
}

pub(crate) async fn authorize_post(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let pairs = body
        .map(|RawForm(bytes)| form_urlencoded::parse(&bytes).into_owned().collect())
        .unwrap_or_default();
    Box::pin(authorize(state, request, headers, pairs)).await
}

pub(super) async fn authorize(
    state: AppState,
    request: RealmRequest,
    headers: HeaderMap,
    pairs: Vec<(String, String)>,
) -> Result<Response, ApiError> {
    let picked = pairs
        .iter()
        .find(|(name, _)| name == param::LOCALE)
        .map(|(_, value)| value.as_str());
    let site = Site::load(&state, &request).await?.picking(picked);
    let cookies = site.cookies(&headers);
    let login = match Params::parse(pairs) {
        Ok(params) => {
            state
                .oidc()
                .login
                .authorize(site.browser(request.tx.as_ref(), &cookies), &params)
                .await?
        }
        Err(_) => Login::error(Message::InvalidRequest),
    };
    respond(&state, request, &headers, &site, login).await
}

/// The device verification page: asks for the user code, then signs the user in to approve
/// the device.
pub(crate) async fn device(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let user_code = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(name, _)| name == param::USER_CODE)
        .map(|(_, value)| value.into_owned());
    let texts = texts(&state, &request, &headers, &[]).await?;
    let Some(user_code) = user_code else {
        request.tx.rollback().await?;
        let action = [site.issuer.as_str(), DEVICE].concat();
        return Ok(html(
            &state,
            &site,
            &texts,
            StatusCode::OK,
            View::DeviceEntry {
                action: &action,
                message: None,
            },
        ));
    };
    let cookies = site.cookies(&headers);
    let login = Box::pin(
        state
            .oidc()
            .login
            .verify_device(site.browser(request.tx.as_ref(), &cookies), &user_code),
    )
    .await?;
    let providers = offered_providers(&state, &request, &login).await?;
    let site = site.branded(brand::of(&request, &login).await?);
    request.tx.commit().await?;
    let response = render(&state, &site, &texts, &login, &providers);
    futures::future::join_all(login.events.into_iter().map(Dispatch::send)).await;
    Ok(response)
}
