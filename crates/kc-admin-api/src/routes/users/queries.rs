use axum::Json;

use crate::error::AdminError;
use crate::extract::{Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::{Count, ProfileMetadataRepresentation, UserRepresentation};
use crate::request::{AdminRequest, ViewUser, ViewUsers};
use crate::version::Versioned;

use super::federation::locked;
use super::filter::UserFilter;
use super::{UserPath, find};

pub(super) async fn list(
    request: AdminRequest<ViewUsers>,
    Params(filter): Params<UserFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<UserRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let users = request
        .tx
        .users()
        .search(request.context(), &filter.into(), paging.probe())
        .await?;
    let page = paging.finish(users, |user| UserRepresentation::of(&user, &request.realm));
    request.close().await?;
    Ok(Json(page))
}

pub(super) async fn count(
    request: AdminRequest<ViewUsers>,
    Params(filter): Params<UserFilter>,
) -> Result<Json<Count>, AdminError> {
    let count = request
        .tx
        .users()
        .count(request.context(), &filter.into())
        .await?;
    request.close().await?;
    Ok(Json(Count { count }))
}

pub(super) async fn read(
    request: AdminRequest<ViewUser>,
    Ids(path): Ids<UserPath>,
) -> Result<Versioned<UserRepresentation>, AdminError> {
    let user = find(&request, path.user).await?;
    let representation = UserRepresentation::of(&user, &request.realm);
    request.close().await?;
    Versioned::new(representation)
}

/// What administrators may do with the user's profile attributes.
pub(super) async fn profile(
    request: AdminRequest<ViewUser>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<ProfileMetadataRepresentation>, AdminError> {
    let user = find(&request, path.user).await?;
    let locked = locked(&request, &user).await?.attributes;
    let metadata = ProfileMetadataRepresentation::of(&request.realm, &user, &locked);
    request.close().await?;
    Ok(Json(metadata))
}
