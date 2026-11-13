use std::cmp::Reverse;
use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{Client, ClientSession, EventKind, SessionKind, UserSession, UserSessionId};
use kc_oidc::logout::{BackchannelReport, LoggedOut, log_out_session, notify_backchannel};
use kc_openapi::{Doc, delete, get};
use schemars::JsonSchema;
use serde::Deserialize;

use super::route;
use crate::error::AccountError;
use crate::extract::Ids;
use crate::openapi::Api;
use crate::representation::SessionRepresentation;
use crate::request::{AccountRequest, EndSessions, ViewProfile};
use crate::state::AccountState;
use crate::vocabulary::{path, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct SessionPath {
    session: UserSessionId,
}

pub(super) fn routes() -> Api {
    let session = |rest: &[&str]| route(&[&[path::SESSIONS, path::SESSION], rest].concat());
    Api::new(tag::SESSIONS)
        .route(
            &route(&[path::SESSIONS]),
            get(
                list,
                Doc::new(
                    "List the user's sessions: where and with what they signed in, and the \
                     applications using them",
                )
                .ok::<Vec<SessionRepresentation>>(),
            )
            .delete(
                end_others,
                Doc::new("End every session but the current one").no_content(),
            ),
        )
        .route(
            &session(&[]),
            delete(end, Doc::new("End a session").no_content()),
        )
}

/// The user's online sessions, the current one first, then the most recently used.
async fn list(
    request: AccountRequest<ViewProfile>,
    State(state): State<AccountState>,
) -> Result<Json<Vec<SessionRepresentation>>, AccountError> {
    let current = request.session().map(|session| session.id);
    let sessions = online_sessions(&request).await?;
    let represented: Vec<SessionRepresentation> = stream::iter(sessions.iter().map(Ok))
        .and_then(|session| async {
            let clients = clients(&request, session).await?;
            Ok::<_, AccountError>(SessionRepresentation::of(
                session,
                Some(session.id) == current,
                state.devices(),
                &clients,
            ))
        })
        .try_collect()
        .await?;
    request.close().await?;
    let ordered: BTreeMap<_, SessionRepresentation> = represented
        .into_iter()
        .map(|session| {
            (
                (
                    Reverse(session.current),
                    Reverse(session.last_access),
                    session.id,
                ),
                session,
            )
        })
        .collect();
    Ok(Json(ordered.into_values().collect()))
}

/// Ends the user's online sessions but the token's own, after a step-up when there are any.
async fn end_others(
    request: AccountRequest<EndSessions>,
    State(state): State<AccountState>,
) -> Result<StatusCode, AccountError> {
    let current = request.session().map(|session| session.id);
    let others: Vec<UserSessionId> = online_sessions(&request)
        .await?
        .into_iter()
        .map(|session| session.id)
        .filter(|id| Some(*id) != current)
        .collect();
    if !others.is_empty() {
        request.step_up()?;
    }
    Box::pin(end_sessions(request, &state, others)).await
}

/// Ends one of the user's online sessions: the token's own, or another after a step-up.
async fn end(
    request: AccountRequest<EndSessions>,
    State(state): State<AccountState>,
    Ids(path): Ids<SessionPath>,
) -> Result<StatusCode, AccountError> {
    let session = request
        .tx
        .user_sessions()
        .get(request.realm.context(), path.session, request.now)
        .await?
        .filter(|session| session.user_id == request.user.id)
        .filter(|session| session.kind == SessionKind::Online)
        .ok_or_else(AccountError::not_found)?;
    if request.session().map(|own| own.id) != Some(session.id) {
        request.step_up()?;
    }
    Box::pin(end_sessions(request, &state, vec![session.id])).await
}

/// Ends `sessions`, recording a logout each, and tells their clients after the commit.
async fn end_sessions<P>(
    request: AccountRequest<P>,
    state: &AccountState,
    sessions: Vec<UserSessionId>,
) -> Result<StatusCode, AccountError> {
    let ctx = request.endpoint(state.mappers());
    let logged_out = stream::iter(sessions)
        .then(|session| log_out_session(&ctx, session))
        .try_fold(LoggedOut::default(), |all, ended| async move {
            Ok(all.and(ended))
        })
        .await?;
    let deliveries = logged_out.backchannel_deliveries(&ctx.issuer, &request.realm)?;
    let events: Vec<_> = logged_out
        .sessions
        .iter()
        .map(|ended| request.event(EventKind::Logout).in_session(ended.id))
        .collect();
    request.commit(events).await?;
    notify_backchannel(state.backchannel(), deliveries)
        .await
        .iter()
        .for_each(BackchannelReport::log);
    Ok(StatusCode::NO_CONTENT)
}

async fn online_sessions<P>(request: &AccountRequest<P>) -> Result<Vec<UserSession>, AccountError> {
    Ok(request
        .tx
        .user_sessions()
        .list_for_user(request.realm.context(), request.user.id, request.now)
        .await?
        .into_iter()
        .filter(|session| session.kind == SessionKind::Online)
        .collect())
}

/// The client parts of `session` with their clients.
async fn clients<P>(
    request: &AccountRequest<P>,
    session: &UserSession,
) -> Result<Vec<(ClientSession, Client)>, AccountError> {
    let ctx = request.realm.context();
    let parts = request
        .tx
        .client_sessions()
        .list_for_session(ctx, session.id, request.now)
        .await?;
    stream::iter(parts)
        .then(|part| async move {
            let client = request.tx.clients().get(ctx, part.client_id).await?;
            Ok::<_, AccountError>(client.map(|client| (part, client)))
        })
        .try_filter_map(|found| async move { Ok(found) })
        .try_collect()
        .await
}
