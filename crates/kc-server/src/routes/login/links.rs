use axum::extract::rejection::RawFormRejection;
use axum::extract::{RawForm, RawQuery, State};
use axum::http::HeaderMap;
use axum::response::Response;
use kc_authn::Message;
use kc_login::Login;
use kc_login::vocabulary::link;
use url::form_urlencoded;

use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::state::AppState;

use super::Site;
use super::respond::respond;

/// Opens an e-mailed action link.
pub(crate) async fn action_token(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let key = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(name, _)| name == link::KEY)
        .map(|(_, value)| value.into_owned());
    Box::pin(open_link(state, request, headers, key, false)).await
}

/// Opens an action link the user confirmed to open in this browser.
pub(crate) async fn action_token_confirmed(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let key = body.ok().and_then(|RawForm(bytes)| {
        form_urlencoded::parse(&bytes)
            .find(|(name, _)| name == link::KEY)
            .map(|(_, value)| value.into_owned())
    });
    Box::pin(open_link(state, request, headers, key, true)).await
}

async fn open_link(
    state: AppState,
    request: RealmRequest,
    headers: HeaderMap,
    key: Option<String>,
    confirmed: bool,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let allowed = !confirmed || site.same_origin(&headers);
    let login = match key.filter(|_| allowed) {
        Some(key) => {
            let cookies = site.cookies(&headers);
            state
                .oidc()
                .login
                .open_link(site.browser(request.tx.as_ref(), &cookies), &key, confirmed)
                .await?
        }
        None => Login::error(Message::ExpiredLink),
    };
    respond(&state, request, &headers, &site, login).await
}
