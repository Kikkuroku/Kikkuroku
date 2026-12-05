use axum::extract::rejection::RawFormRejection;
use futures::{StreamExt, TryStreamExt, stream};
use std::collections::BTreeMap;

use axum::extract::{Path, RawForm, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use kc_core::Dispatch;
use kc_login::BackchannelLogout;
use kc_model::{Alias, Client, EventId, EventKind, LoginEvent};
use kc_oidc::logout::{LoggedOut, log_out_with_refresh_token};
use kc_oidc::vocabulary::param;
use kc_oidc::{OAuthError, Params, Reason};

use super::{Protocol, cache, counted, form, no_store, realm_labels, with_cors};
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::{oidc, param as path_param};
use crate::routes::logout;
use crate::state::AppState;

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
    let settled = protocol
        .settle(&state, request.tenant.context(), request.tx, result)
        .await;
    let response = match counted(EventKind::Logout, realm, settled) {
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
                [(
                    CACHE_CONTROL,
                    const { HeaderValue::from_static(cache::NO_STORE) },
                )],
            )
                .into_response())
        }
        BackchannelLogout::Refused => {
            request.tx.rollback().await?;
            Err(OAuthError::from(Reason::InvalidLogoutToken).into())
        }
    }
}
