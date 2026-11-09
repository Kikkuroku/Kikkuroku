use std::collections::BTreeMap;

use axum::extract::rejection::RawFormRejection;
use axum::extract::{Path, RawForm, RawQuery, State};
use axum::http::HeaderMap;
use axum::response::Response;
use kc_authn::{Form, Message};
use kc_login::vocabulary::field as login_field;
use kc_login::{FormToken, Login, LoginFlow, Posted, Step};
use kc_oidc::vocabulary::param;
use url::form_urlencoded;

use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::param as path_param;
use crate::state::AppState;

use super::Site;
use super::broker::{query_value, session_in};
use super::respond::respond;

/// The answer to a page of an authentication session, posted from the realm's own pages with
/// the page's token.
pub(crate) async fn authenticate(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let step = path
        .get(path_param::STEP)
        .and_then(|step| step.parse::<Step>().ok());
    let form = body
        .ok()
        .filter(|_| site.same_origin(&headers))
        .map(|RawForm(bytes)| Form::new(form_urlencoded::parse(&bytes).into_owned()));
    let posted = step.zip(form.as_ref()).and_then(|(step, form)| {
        form.get(login_field::FORM_TOKEN).map(|token| Posted {
            step,
            token: FormToken::new(token),
        })
    });
    let login = match (session_in(&path), posted, form) {
        (Some(session), Some(posted), Some(form)) => {
            let cookies = site.cookies(&headers);
            Box::pin(state.oidc().login.answer_page(
                site.browser(request.tx.as_ref(), &cookies),
                session,
                &posted,
                form,
            ))
            .await?
        }
        _ => Login::error(Message::InvalidRequest),
    };
    respond(&state, request, &headers, &site, login).await
}

/// The page an authentication session is at, e.g. in the locale the query picks (`kc_locale`).
pub(crate) async fn current(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let picked = query_value(query.as_deref(), param::LOCALE);
    let site = Site::load(&state, &request)
        .await?
        .picking(picked.as_deref());
    let login = match session_in(&path) {
        Some(session) => {
            let cookies = site.cookies(&headers);
            Box::pin(
                state
                    .oidc()
                    .login
                    .current(site.browser(request.tx.as_ref(), &cookies), session),
            )
            .await?
        }
        None => Login::error(Message::InvalidRequest),
    };
    respond(&state, request, &headers, &site, login).await
}

/// Shows the login form of a session (back from registration or credential reset).
pub(crate) async fn login_form(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    Box::pin(switch(state, request, headers, &path, LoginFlow::Browser)).await
}

pub(crate) async fn registration(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    Box::pin(switch(
        state,
        request,
        headers,
        &path,
        LoginFlow::Registration,
    ))
    .await
}

pub(crate) async fn reset_credentials(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    Box::pin(switch(
        state,
        request,
        headers,
        &path,
        LoginFlow::ResetCredentials,
    ))
    .await
}

async fn switch(
    state: AppState,
    request: RealmRequest,
    headers: HeaderMap,
    path: &BTreeMap<String, String>,
    flow: LoginFlow,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let login = match session_in(path) {
        Some(session) => {
            let cookies = site.cookies(&headers);
            state
                .oidc()
                .login
                .switch(site.browser(request.tx.as_ref(), &cookies), session, flow)
                .await?
        }
        None => Login::error(Message::InvalidRequest),
    };
    respond(&state, request, &headers, &site, login).await
}
