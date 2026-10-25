use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::http::StatusCode;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{
    AdminResource, ClientId, ClientIdentifier, ClientScopeId, ScopeName, SessionKind, Timestamp,
    User, UserId, UserSession, UserSessionId,
};
use kc_oidc::endpoint::EndpointContext;
use kc_oidc::logout::{
    BackchannelDelivery, BackchannelNotifier, BackchannelOutcome, SessionScope, log_out_session,
    log_out_user, notify_backchannel,
};
use kc_oidc::{Issuer, MapperRegistry};
use kc_storage::{Position, SessionQuery};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use super::users::{self, UserPath, user_route};
use crate::api::{Api, Doc, delete, get};
use crate::error::AdminError;
use crate::extract::{Ids, Params};
use crate::paging::{CursorPage, CursorParams, Keyset, LISTING};
use crate::representation::{
    SessionKindRepresentation, UserConsentRepresentation, UserSessionRepresentation,
};
use crate::request::{AdminRequest, Change, ManageUser, ManageUsers, ViewUser, ViewUsers};
use crate::vocabulary::{capture, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct SessionPath {
    session: UserSessionId,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ConsentPath {
    client: ClientId,
}

/// Which of a user's sessions an admin ends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Ending {
    /// Online sessions; offline sessions keep backing offline tokens.
    #[default]
    Online,
    /// Every session, and every token issued to the user so far.
    All,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct EndOptions {
    #[serde(default)]
    scope: Ending,
}

/// Unset filters match every live session of the realm.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct SessionFilter {
    user: Option<UserId>,
    /// Sessions this client (by id) takes part in.
    client: Option<ClientId>,
    kind: Option<SessionKindRepresentation>,
}

/// Where a listing of sessions stopped, as its cursor holds it.
type SessionCursor = (Timestamp, UserSessionId);

/// The sessions an admin ends.
enum Target {
    Session(UserSessionId),
    User(UserId, SessionScope),
}

pub(super) fn routes() -> Api {
    Api::new(tag::SESSIONS)
        .route(
            &user_route(&[segment::SESSIONS]),
            get(
                list,
                Doc::new("List the user's online and offline sessions")
                    .ok::<Vec<UserSessionRepresentation>>(),
            )
            .delete(
                end_user_sessions,
                Doc::new("End the user's sessions; with scope=all also every token issued so far")
                    .query::<EndOptions>()
                    .no_content(),
            ),
        )
        .route(
            &realm_route(&[segment::SESSIONS]),
            get(
                realm_sessions,
                Doc::new("List the realm's live sessions, oldest first")
                    .query::<SessionFilter>()
                    .query::<CursorParams>()
                    .ok::<CursorPage<UserSessionRepresentation>>(),
            ),
        )
        .route(
            &realm_route(&[segment::SESSIONS, capture::SESSION]),
            delete(end_session, Doc::new("End a session").no_content()),
        )
        .route(
            &user_route(&[segment::CONSENTS]),
            get(
                consents,
                Doc::new("List the user's consents").ok::<Vec<UserConsentRepresentation>>(),
            ),
        )
        .route(
            &user_route(&[segment::CONSENTS, capture::CLIENT]),
            delete(
                revoke_consent,
                Doc::new("Revoke a consent and with it the client's offline access").no_content(),
            ),
        )
}

/// The user's online and offline sessions, oldest first.
async fn list(
    request: AdminRequest<ViewUser>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<UserSessionRepresentation>>, AdminError> {
    let user = users::find(&request, path.user).await?;
    let sessions = request
        .tx
        .user_sessions()
        .list_for_user(request.context(), user.id, request.now)
        .await?;
    let representations = stream::iter(sessions.iter().map(Ok))
        .and_then(|session| represented(&request, session))
        .try_collect()
        .await?;
    request.close().await?;
    Ok(Json(representations))
}

/// The realm's live sessions, oldest first; the cursor continues the listing.
async fn realm_sessions(
    request: AdminRequest<ViewUsers>,
    Params(filter): Params<SessionFilter>,
    Params(page): Params<CursorParams>,
) -> Result<Json<CursorPage<UserSessionRepresentation>>, AdminError> {
    let keyset: Keyset<SessionCursor> = page.keyset(LISTING)?;
    let query = SessionQuery {
        user: filter.user,
        client: filter.client,
        kind: filter.kind.map(SessionKind::from),
        after: keyset.after.map(Position::from),
        broker: None,
    };
    let sessions = request
        .tx
        .user_sessions()
        .list(request.context(), &query, keyset.probe(), request.now)
        .await?;
    let page = keyset.finish(sessions, |s| (s.started_at, s.id), |s| s)?;
    let items = stream::iter(page.items.iter().map(Ok))
        .and_then(|session| represented(&request, session))
        .try_collect()
        .await?;
    request.close().await?;
    Ok(Json(CursorPage {
        items,
        cursor: page.cursor,
    }))
}

async fn represented<P>(
    request: &AdminRequest<P>,
    session: &UserSession,
) -> Result<UserSessionRepresentation, AdminError> {
    let parts = request
        .tx
        .client_sessions()
        .list_for_session(request.context(), session.id, request.now)
        .await?;
    let clients: BTreeSet<ClientId> = parts.iter().map(|part| part.client_id).collect();
    let client_ids: BTreeSet<ClientIdentifier> = stream::iter(clients.into_iter().map(Ok))
        .and_then(|client| async move {
            let found = request.tx.clients().get(request.context(), client).await?;
            Ok::<_, AdminError>(found.map(|client| client.client_id))
        })
        .try_filter_map(|client| async move { Ok(client) })
        .try_collect()
        .await?;
    Ok(UserSessionRepresentation::of(
        session,
        client_ids.into_iter().collect(),
    ))
}

/// Ends the user's online sessions, or with `scope=all` every session and every token issued
/// to the user so far; clients using back-channel logout are told after the commit.
async fn end_user_sessions(
    request: AdminRequest<ManageUser>,
    Ids(path): Ids<UserPath>,
    Params(options): Params<EndOptions>,
) -> Result<StatusCode, AdminError> {
    let user = users::find(&request, path.user).await?;
    let scope = match options.scope {
        Ending::Online => SessionScope::Online,
        Ending::All => SessionScope::All,
    };
    let deliveries = end(&request, Target::User(user.id, scope)).await?;
    if options.scope == Ending::All {
        let revoked = User {
            revoked_before: Some(request.now),
            ..user.clone()
        };
        request.tx.users().update(revoked).await?;
    }
    let id = user.id.to_string();
    let change = Change::delete(
        AdminResource::UserSession,
        &[segment::USERS, &id, segment::SESSIONS],
    );
    let notifier = request.state.backchannel();
    request.commit([change]).await?;
    notify(notifier.as_ref(), deliveries).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Ends one session, online or offline.
async fn end_session(
    request: AdminRequest<ManageUsers>,
    Ids(path): Ids<SessionPath>,
) -> Result<StatusCode, AdminError> {
    request
        .tx
        .user_sessions()
        .get(request.context(), path.session, request.now)
        .await?
        .ok_or_else(AdminError::not_found)?;
    let deliveries = end(&request, Target::Session(path.session)).await?;
    let id = path.session.to_string();
    let change = Change::delete(AdminResource::UserSession, &[segment::SESSIONS, &id]);
    let notifier = request.state.backchannel();
    request.commit([change]).await?;
    notify(notifier.as_ref(), deliveries).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Ends the sessions of `target` in the request's transaction; the logout tokens for the
/// clients to tell, signed by the realm.
async fn end<P>(
    request: &AdminRequest<P>,
    target: Target,
) -> Result<Vec<BackchannelDelivery>, AdminError> {
    let keys = request
        .state
        .keys()
        .key_ring(request.tx.as_ref(), request.context())
        .await?;
    let url = request.issuer();
    let registry = MapperRegistry::default();
    let ctx = EndpointContext {
        tx: request.tx.as_ref(),
        realm: &request.realm,
        issuer: Issuer {
            url: &url,
            keys: &keys,
            now: request.now,
        },
        registry: &registry,
    };
    let logged_out = match target {
        Target::Session(session) => log_out_session(&ctx, session).await?,
        Target::User(user, scope) => log_out_user(&ctx, user, scope).await?,
    };
    Ok(logged_out.backchannel_deliveries(&ctx.issuer, &request.realm)?)
}

/// Sends the logout tokens; a client that cannot be told is logged, not an error.
async fn notify(notifier: &dyn BackchannelNotifier, deliveries: Vec<BackchannelDelivery>) {
    stream::iter(notify_backchannel(notifier, deliveries).await)
        .filter(|report| std::future::ready(report.outcome != BackchannelOutcome::Delivered))
        .for_each(|report| async move {
            tracing::warn!(
                client = %report.client,
                session = %report.session,
                outcome = ?report.outcome,
                "back-channel logout failed"
            );
        })
        .await;
}

/// What the user consented to, by client.
async fn consents(
    request: AdminRequest<ViewUser>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<UserConsentRepresentation>>, AdminError> {
    let user = users::find(&request, path.user).await?;
    let consents = request
        .tx
        .user_consents()
        .list_for_user(request.context(), user.id)
        .await?;
    let scope_names: BTreeMap<ClientScopeId, ScopeName> = request
        .tx
        .client_scopes()
        .list(request.context())
        .await?
        .into_iter()
        .map(|scope| (scope.id, scope.name))
        .collect();
    let representations = stream::iter(consents.iter().map(Ok))
        .and_then(|consent| {
            let request = &request;
            let scope_names = &scope_names;
            async move {
                let client = request
                    .tx
                    .clients()
                    .get(request.context(), consent.client_id)
                    .await?;
                Ok::<_, AdminError>(
                    client
                        .map(|client| UserConsentRepresentation::of(consent, &client, scope_names)),
                )
            }
        })
        .try_filter_map(|consent| async move { Ok(consent) })
        .try_collect()
        .await?;
    request.close().await?;
    Ok(Json(representations))
}

/// Revokes the user's consent to the client, and with it the client's offline access: its
/// part of the user's offline sessions ends, as do offline sessions left without clients.
async fn revoke_consent(
    request: AdminRequest<ManageUser>,
    Ids(user_path): Ids<UserPath>,
    Ids(path): Ids<ConsentPath>,
) -> Result<StatusCode, AdminError> {
    let user = users::find(&request, user_path.user).await?;
    if !request
        .tx
        .user_consents()
        .delete(request.context(), user.id, path.client)
        .await?
    {
        return Err(AdminError::not_found());
    }
    revoke_offline_access(&request, user.id, path.client).await?;
    let (user_id, client_id) = (user.id.to_string(), path.client.to_string());
    let change = Change::delete(
        AdminResource::User,
        &[segment::USERS, &user_id, segment::CONSENTS, &client_id],
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_offline_access<P>(
    request: &AdminRequest<P>,
    user: UserId,
    client: ClientId,
) -> Result<(), AdminError> {
    let realm = request.context();
    let offline: Vec<UserSession> = request
        .tx
        .user_sessions()
        .list_for_user(realm, user, request.now)
        .await?
        .into_iter()
        .filter(|session| session.kind == SessionKind::Offline)
        .collect();
    stream::iter(offline.into_iter().map(Ok))
        .try_for_each(|session| async move {
            request
                .tx
                .client_sessions()
                .delete(realm, session.id, client)
                .await?;
            let remaining = request
                .tx
                .client_sessions()
                .list_for_session(realm, session.id, request.now)
                .await?;
            if remaining.is_empty() {
                request.tx.user_sessions().delete(realm, session.id).await?;
            }
            Ok::<_, AdminError>(())
        })
        .await
}
