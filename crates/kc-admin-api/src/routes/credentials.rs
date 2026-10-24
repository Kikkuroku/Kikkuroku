use axum::Json;
use axum::http::StatusCode;
use futures::{TryStreamExt, stream};
use kc_model::validation::Refused;
use kc_model::{AdminResource, Credential, CredentialId, CredentialKind, UserId};
use schemars::JsonSchema;
use serde::Deserialize;

use super::users::{self, UserPath, user_route};
use crate::api::{Api, Doc, delete, get, put};
use crate::error::AdminError;
use crate::extract::{Body, Ids, Params};
use crate::representation::{CredentialLabel, CredentialRepresentation};
use crate::request::{AdminRequest, Change, ManageUsers, ViewUsers};
use crate::violation::Refusal;
use crate::vocabulary::{capture, field, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct CredentialPath {
    user: UserId,
    credential: CredentialId,
}

/// The kind of credentials to delete at once.
#[derive(Debug, Deserialize, JsonSchema)]
struct KindFilter {
    kind: CredentialKind,
}

pub(super) fn routes() -> Api {
    let credential =
        |rest: &[&str]| user_route(&[&[segment::CREDENTIALS, capture::CREDENTIAL], rest].concat());
    Api::new(tag::CREDENTIALS)
        .route(
            &user_route(&[segment::CREDENTIALS]),
            get(
                list,
                Doc::new("List the user's credentials, without secrets")
                    .ok::<Vec<CredentialRepresentation>>(),
            )
            .delete(
                remove_kind,
                Doc::new("Delete every credential of one kind")
                    .query::<KindFilter>()
                    .no_content(),
            ),
        )
        .route(
            &credential(&[]),
            delete(remove, Doc::new("Delete a credential").no_content()),
        )
        .route(
            &credential(&[segment::LABEL]),
            put(
                relabel,
                Doc::new("Relabel a credential")
                    .body::<CredentialLabel>()
                    .ok::<CredentialRepresentation>(),
            ),
        )
}

/// The user's credentials without their secrets, by kind and then creation time; the password
/// history is internal and left out.
async fn list(
    request: AdminRequest<ViewUsers>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<CredentialRepresentation>>, AdminError> {
    let user = users::find(&request, path.user).await?;
    let credentials = request
        .tx
        .credentials()
        .list_for_user(request.context(), user.id)
        .await?;
    request.close().await?;
    Ok(Json(
        credentials
            .iter()
            .filter(|credential| addressable(credential))
            .map(CredentialRepresentation::from)
            .collect(),
    ))
}

/// Deletes one credential of the user; the password takes the password history along.
async fn remove(
    request: AdminRequest<ManageUsers>,
    Ids(path): Ids<CredentialPath>,
) -> Result<StatusCode, AdminError> {
    let credential = find(&request, &path).await?;
    let deleted = delete_credentials(&request, path.user, |candidate| {
        candidate.id == credential.id
    })
    .await?;
    request.commit(deletions(&deleted)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes every credential of one kind, e.g. all OTP devices of a user who lost them.
async fn remove_kind(
    request: AdminRequest<ManageUsers>,
    Ids(path): Ids<UserPath>,
    Params(filter): Params<KindFilter>,
) -> Result<StatusCode, AdminError> {
    if filter.kind == CredentialKind::PasswordHistory {
        return Err(AdminError::validation(vec![Refused::new(
            field::KIND,
            Refusal::HistoryNotAddressable,
        )]));
    }
    let user = users::find(&request, path.user).await?;
    let deleted = delete_credentials(&request, user.id, |candidate| {
        candidate.kind() == filter.kind
    })
    .await?;
    request.commit(deletions(&deleted)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Renames a credential, e.g. so that the user can tell two authenticators apart.
async fn relabel(
    request: AdminRequest<ManageUsers>,
    Ids(path): Ids<CredentialPath>,
    Body(body): Body<CredentialLabel>,
) -> Result<Json<CredentialRepresentation>, AdminError> {
    let label = body.validated()?;
    let credential = find(&request, &path).await?;
    let updated = request
        .tx
        .credentials()
        .update(credential.with_label(label))
        .await?;
    let representation = CredentialRepresentation::from(&updated);
    let change = Change::update(AdminResource::Credential, &resource_path(&updated))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok(Json(representation))
}

/// The addressed credential of the addressed user.
async fn find(
    request: &AdminRequest<ManageUsers>,
    path: &CredentialPath,
) -> Result<Credential, AdminError> {
    users::find(request, path.user).await?;
    request
        .tx
        .credentials()
        .get(request.context(), path.credential)
        .await?
        .filter(|credential| credential.user_id == path.user && addressable(credential))
        .ok_or_else(AdminError::not_found)
}

/// Deletes the credentials of `user` that `selected` picks, and the password history when the
/// password goes; returns what was deleted.
async fn delete_credentials(
    request: &AdminRequest<ManageUsers>,
    user: UserId,
    selected: impl Fn(&Credential) -> bool,
) -> Result<Vec<Credential>, AdminError> {
    let credentials = request
        .tx
        .credentials()
        .list_for_user(request.context(), user)
        .await?;
    let picked = |credential: &Credential| addressable(credential) && selected(credential);
    let password_goes = credentials
        .iter()
        .any(|credential| picked(credential) && credential.kind() == CredentialKind::Password);
    let doomed: Vec<Credential> = credentials
        .into_iter()
        .filter(|credential| picked(credential) || (password_goes && !addressable(credential)))
        .collect();
    stream::iter(doomed.iter().map(Ok))
        .try_for_each(|credential| async move {
            request
                .tx
                .credentials()
                .delete(request.context(), credential.id)
                .await
                .map(|_| ())
        })
        .await?;
    Ok(doomed)
}

/// The password history is part of the password, not a credential of its own.
fn addressable(credential: &Credential) -> bool {
    credential.kind() != CredentialKind::PasswordHistory
}

fn deletions(deleted: &[Credential]) -> Vec<Change> {
    deleted
        .iter()
        .filter(|credential| addressable(credential))
        .map(|credential| Change::delete(AdminResource::Credential, &resource_path(credential)))
        .collect()
}

fn resource_path(credential: &Credential) -> [String; 4] {
    [
        segment::USERS.to_owned(),
        credential.user_id.to_string(),
        segment::CREDENTIALS.to_owned(),
        credential.id.to_string(),
    ]
}
