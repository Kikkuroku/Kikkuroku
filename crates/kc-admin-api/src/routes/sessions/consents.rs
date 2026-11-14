use std::collections::BTreeMap;

use axum::Json;
use axum::http::StatusCode;
use futures::{TryStreamExt, stream};
use kc_model::{AdminResource, ClientScopeId, ScopeName};
use kc_oidc::logout::SessionScope;

use super::super::users::{self, UserPath};
use crate::error::AdminError;
use crate::extract::Ids;
use crate::representation::UserConsentRepresentation;
use crate::request::{AdminRequest, Change, ManageUser, ViewUser};
use crate::vocabulary::segment;

use super::ending::end;
use super::{ConsentPath, Target};

/// What the user consented to, by client.
pub(super) async fn consents(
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
pub(super) async fn revoke_consent(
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
    if let Some(client) = request
        .tx
        .clients()
        .get(request.context(), path.client)
        .await?
    {
        end(
            &request,
            Target::Client(user.id, &client, SessionScope::Offline),
        )
        .await?;
    }
    let (user_id, client_id) = (user.id.to_string(), path.client.to_string());
    let change = Change::delete(
        AdminResource::User,
        &[segment::USERS, &user_id, segment::CONSENTS, &client_id],
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
