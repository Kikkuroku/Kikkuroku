use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::extract::rejection::RawFormRejection;
use axum::extract::{Path, RawForm, RawQuery, State};
use axum::http::header::{CONTENT_SECURITY_POLICY, SET_COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use kc_authn::Message;
use kc_core::Dispatch;
use kc_login::vocabulary::field;
use kc_login::{Logout, LogoutOutcome};
use kc_model::{Alias, EventKind, Realm};
use kc_oidc::logout::{BackchannelOutcome, BackchannelReport, LoggedOut, notify_backchannel};
use kc_oidc::{Issuer, Params};
use kc_theme::View;
use tracing::Instrument;
use url::{Url, form_urlencoded};

use super::cors::with_headers;
use super::csp;
use super::login::{BrowserCookies, Site, Texts, html, page_headers, redirect, texts};
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::param as path_param;
use crate::state::AppState;
use crate::telemetry;

/// RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0) with query parameters.
pub(crate) async fn logout_get(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let pairs = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .into_owned()
        .collect();
    Box::pin(logout(state, request, headers, pairs)).await
}

/// RP-initiated logout with form parameters.
pub(crate) async fn logout_post(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let pairs = body
        .map(|RawForm(bytes)| form_urlencoded::parse(&bytes).into_owned().collect())
        .unwrap_or_default();
    Box::pin(logout(state, request, headers, pairs)).await
}

async fn logout(
    state: AppState,
    request: RealmRequest,
    headers: HeaderMap,
    pairs: Vec<(String, String)>,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let cookies = BrowserCookies::of(&headers);
    let logout = match Params::parse(pairs) {
        Ok(params) => {
            state
                .oidc()
                .login
                .log_out(
                    site.browser(request.tx.as_ref(), &cookies),
                    &state.oidc().mappers,
                    &params,
                )
                .await?
        }
        Err(_) => Logout::error(Message::InvalidRequest),
    };
    finish(state, site, request, headers, logout).await
}

/// Where an identity provider sends the browser back to after logging it out: the logout goes
/// on to where it was headed.
pub(crate) async fn broker_logged_out(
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
    let params =
        Params::parse(form_urlencoded::parse(query.unwrap_or_default().as_bytes()).into_owned());
    let cookies = BrowserCookies::of(&headers);
    let logout = match (alias, params) {
        (Some(alias), Ok(params)) => state.oidc().login.broker_logged_out(
            site.browser(request.tx.as_ref(), &cookies),
            &alias,
            &params,
        ),
        _ => Logout::error(Message::InvalidRequest),
    };
    finish(state, site, request, headers, logout).await
}

/// The answer to the logout confirmation page: accepted only from the realm's own pages and
/// from the browser signed in with the session it names.
pub(crate) async fn confirm(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let confirmation =
        body.ok()
            .filter(|_| site.same_origin(&headers))
            .and_then(|RawForm(bytes)| {
                form_urlencoded::parse(&bytes)
                    .find(|(name, _)| name == field::LOGOUT_CONFIRMATION)
                    .map(|(_, value)| value.into_owned())
            });
    let cookies = BrowserCookies::of(&headers);
    let logout = match confirmation {
        Some(confirmation) => {
            state
                .oidc()
                .login
                .confirm_log_out(
                    site.browser(request.tx.as_ref(), &cookies),
                    &state.oidc().mappers,
                    &confirmation,
                )
                .await?
        }
        None => Logout::error(Message::InvalidRequest),
    };
    finish(state, site, request, headers, logout).await
}

/// Commits the logout, then tells the clients and answers the browser.
async fn finish(
    state: AppState,
    site: Site,
    request: RealmRequest,
    headers: HeaderMap,
    logout: Logout,
) -> Result<Response, ApiError> {
    let texts = texts(&state, &request, &headers, &logout.ui_locales).await?;
    request.tx.commit().await?;
    if let LogoutOutcome::LoggedOut { logged_out, .. } = &logout.outcome {
        notify(&state, &site, logged_out);
        logged_out
            .sessions
            .iter()
            .for_each(|_| telemetry::login_event(EventKind::Logout, None));
    }
    let response = render(&state, &site, &texts, &logout.outcome);
    futures::future::join_all(logout.events.into_iter().map(Dispatch::send)).await;
    Ok(response)
}

/// Sends the logout tokens in the background: the browser does not wait for the clients.
fn notify(state: &AppState, site: &Site, logged_out: &LoggedOut) {
    notify_clients(state, &site.issuer(), site.realm(), logged_out);
}

/// Sends the logout tokens of `logged_out` to its clients in the background.
pub(crate) fn notify_clients(
    state: &AppState,
    issuer: &Issuer<'_>,
    realm: &Realm,
    logged_out: &LoggedOut,
) {
    match logged_out.backchannel_deliveries(issuer, realm) {
        Ok(deliveries) if deliveries.is_empty() => {}
        Ok(deliveries) => {
            let notifier = Arc::clone(&state.oidc().backchannel);
            tokio::spawn(
                async move {
                    notify_backchannel(notifier.as_ref(), deliveries)
                        .await
                        .iter()
                        .for_each(log_report);
                }
                .in_current_span(),
            );
        }
        Err(err) => tracing::error!(error = %err, "signing logout tokens failed"),
    }
}

fn log_report(report: &BackchannelReport) {
    match report.outcome {
        BackchannelOutcome::Delivered => tracing::debug!(
            client = %report.client,
            session = %report.session,
            "logout token delivered"
        ),
        outcome => tracing::warn!(
            client = %report.client,
            session = %report.session,
            ?outcome,
            "logout token not delivered"
        ),
    }
}

fn render(state: &AppState, site: &Site, texts: &Texts, outcome: &LogoutOutcome) -> Response {
    let page = |status: StatusCode, view: View<'_>| {
        with_headers(
            html(state, site, texts, status, view),
            page_headers(site.realm()),
        )
    };
    match outcome {
        LogoutOutcome::Confirm { confirmation } => {
            let action = site.logout_action();
            page(
                StatusCode::OK,
                View::ConfirmLogout {
                    action: &action,
                    confirmation,
                },
            )
        }
        LogoutOutcome::LoggedOut {
            logged_out,
            redirect: location,
        } => {
            let urls = logged_out.frontchannel_urls(site.issuer().url);
            let response = match (urls.is_empty(), &location) {
                (false, _) => with_headers(
                    html(
                        state,
                        site,
                        texts,
                        StatusCode::OK,
                        View::FrontchannelLogout {
                            urls: &urls,
                            redirect: location.as_ref(),
                        },
                    ),
                    framing_headers(site.realm(), &urls),
                ),
                (true, Some(location)) => {
                    with_headers(redirect(location), page_headers(site.realm()))
                }
                (true, None) => page(StatusCode::OK, View::LoggedOut),
            };
            with_headers(
                response,
                site.cleared_identity().map(|cookie| (SET_COOKIE, cookie)),
            )
        }
        LogoutOutcome::Error(message) => {
            page(StatusCode::BAD_REQUEST, View::Error { message: *message })
        }
    }
}

/// The page headers, with the realm's Content Security Policy letting the page frame `urls`.
fn framing_headers<'a>(
    realm: &'a Realm,
    urls: &[Url],
) -> impl Iterator<Item = (HeaderName, HeaderValue)> + 'a {
    let sources: BTreeSet<String> = urls
        .iter()
        .map(Url::origin)
        .filter(url::Origin::is_tuple)
        .map(|origin| origin.ascii_serialization())
        .collect();
    page_headers(realm).map(move |(name, value)| {
        let framing = (name == CONTENT_SECURITY_POLICY)
            .then(|| value.to_str().ok())
            .flatten()
            .and_then(|policy| HeaderValue::from_str(&csp::allow_frames(policy, &sources)).ok());
        (name, framing.unwrap_or(value))
    })
}
