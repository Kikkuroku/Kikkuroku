use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use futures::future::try_join_all;
use kc_model::{
    Client, ClientId, ClientIdentifier, ClientScope, ClientScopeId, EventKind, SessionKind,
    UserConsent,
};
use kc_oidc::logout::{BackchannelReport, SessionScope, log_out_client, notify_backchannel};
use kc_openapi::{Doc, delete, get};
use schemars::JsonSchema;
use serde::Deserialize;

use super::route;
use crate::error::AccountError;
use crate::extract::Ids;
use crate::openapi::Api;
use crate::representation::{ApplicationRepresentation, Usage};
use crate::request::{AccountRequest, ManageAccount, ViewProfile};
use crate::state::AccountState;
use crate::vocabulary::{event_detail, path, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct ApplicationPath {
    client: ClientIdentifier,
}

pub(super) fn routes() -> Api {
    let application =
        |rest: &[&str]| route(&[&[path::APPLICATIONS, path::APPLICATION], rest].concat());
    Api::new(tag::APPLICATIONS)
        .route(
            &route(&[path::APPLICATIONS]),
            get(
                list,
                Doc::new(
                    "List the applications the user signed in to, holds offline tokens of or \
                     consented to",
                )
                .ok::<Vec<ApplicationRepresentation>>(),
            ),
        )
        .route(
            &application(&[path::CONSENT]),
            delete(
                revoke_consent,
                Doc::new("Revoke the consent to an application and its offline access")
                    .no_content(),
            ),
        )
        .route(
            &application(&[path::SESSIONS]),
            delete(
                revoke_sessions,
                Doc::new("End the application's part of every session, offline ones included")
                    .no_content(),
            ),
        )
}

/// The applications with a part in the user's online or offline sessions or a consent of the
/// user, by client id; deleted clients are left out.
async fn list(
    request: AccountRequest<ViewProfile>,
) -> Result<Json<Vec<ApplicationRepresentation>>, AccountError> {
    let ctx = request.realm.context();
    let usage = usage(&request).await?;
    let consents: BTreeMap<ClientId, UserConsent> = request
        .tx
        .user_consents()
        .list_for_user(ctx, request.user.id)
        .await?
        .into_iter()
        .map(|consent| (consent.client_id, consent))
        .collect();
    let scopes: BTreeMap<ClientScopeId, ClientScope> = request
        .tx
        .client_scopes()
        .list(ctx)
        .await?
        .into_iter()
        .map(|scope| (scope.id, scope))
        .collect();
    let ids: BTreeSet<ClientId> = usage.keys().chain(consents.keys()).copied().collect();
    let clients = existing(&request, ids).await?;
    request.close().await?;
    let applications: BTreeMap<ClientIdentifier, ApplicationRepresentation> = clients
        .iter()
        .map(|client| {
            let application = ApplicationRepresentation::of(
                client,
                usage.get(&client.id).copied().unwrap_or_default(),
                consents.get(&client.id),
                &scopes,
            );
            (client.client_id.clone(), application)
        })
        .collect();
    Ok(Json(applications.into_values().collect()))
}

/// Revokes the user's consent to the application, and with it its offline access: its part of
/// the user's offline sessions ends, as do offline sessions left without applications.
async fn revoke_consent(
    request: AccountRequest<ManageAccount>,
    State(state): State<AccountState>,
    Ids(path): Ids<ApplicationPath>,
) -> Result<StatusCode, AccountError> {
    let client = find(&request, &path.client)
        .await?
        .ok_or_else(AccountError::not_found)?;
    request
        .tx
        .user_consents()
        .delete(request.realm.context(), request.user.id, client.id)
        .await?;
    let ctx = request.endpoint(state.mappers());
    log_out_client(&ctx, request.user.id, &client, SessionScope::Offline).await?;
    let event = request
        .event(EventKind::RevokeGrant)
        .with_detail(event_detail::REVOKED_CLIENT, client.client_id.as_str());
    request.commit([event]).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ends the application's part of the user's online and offline sessions, recording a logout
/// for each; sessions left without applications end. An unknown application is answered the
/// same way, so that the endpoint tells nothing about which clients exist.
async fn revoke_sessions(
    request: AccountRequest<ManageAccount>,
    State(state): State<AccountState>,
    Ids(path): Ids<ApplicationPath>,
) -> Result<StatusCode, AccountError> {
    let Some(client) = find(&request, &path.client).await? else {
        request.close().await?;
        return Ok(StatusCode::NO_CONTENT);
    };
    let ctx = request.endpoint(state.mappers());
    let revoked = log_out_client(&ctx, request.user.id, &client, SessionScope::All).await?;
    let deliveries = revoked
        .logged_out
        .backchannel_deliveries(&ctx.issuer, &request.realm)?;
    let events: Vec<_> = revoked
        .parts
        .iter()
        .map(|session| {
            request
                .event(EventKind::Logout)
                .in_session(*session)
                .with_detail(event_detail::REVOKED_CLIENT, client.client_id.as_str())
        })
        .collect();
    request.commit(events).await?;
    notify_backchannel(state.backchannel(), deliveries)
        .await
        .iter()
        .for_each(BackchannelReport::log);
    Ok(StatusCode::NO_CONTENT)
}

/// Which clients have a part in the user's online and offline sessions.
async fn usage<P>(request: &AccountRequest<P>) -> Result<BTreeMap<ClientId, Usage>, AccountError> {
    let ctx = request.realm.context();
    let sessions = request
        .tx
        .user_sessions()
        .list_for_user(ctx, request.user.id, request.now)
        .await?;
    let parts: Vec<(SessionKind, ClientId)> = try_join_all(sessions.iter().map(|session| async {
        let parts = request
            .tx
            .client_sessions()
            .list_for_session(ctx, session.id, request.now)
            .await?;
        Ok::<_, AccountError>(
            parts
                .into_iter()
                .map(|part| (session.kind, part.client_id))
                .collect::<Vec<_>>(),
        )
    }))
    .await?
    .into_iter()
    .flatten()
    .collect();
    Ok(parts
        .into_iter()
        .fold(BTreeMap::new(), |usage, (kind, client)| {
            let known: Usage = usage.get(&client).copied().unwrap_or_default();
            let used = match kind {
                SessionKind::Online => Usage {
                    online: true,
                    ..known
                },
                SessionKind::Offline => Usage {
                    offline: true,
                    ..known
                },
            };
            usage.into_iter().chain([(client, used)]).collect()
        }))
}

async fn existing<P>(
    request: &AccountRequest<P>,
    ids: BTreeSet<ClientId>,
) -> Result<Vec<Client>, AccountError> {
    let ctx = request.realm.context();
    let found = try_join_all(ids.into_iter().map(|id| request.tx.clients().get(ctx, id))).await?;
    Ok(found.into_iter().flatten().collect())
}

async fn find<P>(
    request: &AccountRequest<P>,
    client: &ClientIdentifier,
) -> Result<Option<Client>, AccountError> {
    Ok(request
        .tx
        .clients()
        .get_by_client_id(request.realm.context(), client)
        .await?)
}
