use std::collections::BTreeSet;

use axum::Json;
use futures::{TryStreamExt, stream};
use kc_model::{ClientId, ClientIdentifier, SessionKind, UserSession};
use kc_storage::{Position, SessionQuery};

use super::super::users::{self, UserPath};
use crate::error::AdminError;
use crate::extract::{Ids, Params};
use crate::paging::{CursorPage, CursorParams, Keyset, LISTING};
use crate::representation::{ImpersonatorRepresentation, UserSessionRepresentation};
use crate::request::{AdminRequest, ViewUser, ViewUsers};

use super::{SessionCursor, SessionFilter};

/// The user's online and offline sessions, oldest first.
pub(super) async fn list(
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
pub(super) async fn realm_sessions(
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
        ImpersonatorRepresentation::of(session, &request.tenant.name, &request.realm.name),
    ))
}
