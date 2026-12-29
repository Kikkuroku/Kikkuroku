use axum::Json;

use super::super::group_owners::GroupOwner;
use crate::error::AdminError;
use crate::extract::{Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::{GroupRepresentation, UserRepresentation};
use crate::request::AdminRequest;
use crate::version::Versioned;

use super::{GroupFilter, GroupPath, find};

/// Admins whose roles do not let them view users get the topmost groups their permissions let
/// them view, with their paths.
pub(super) async fn list<O: GroupOwner>(
    request: AdminRequest<O::List>,
    Ids(owner): Ids<O::Path>,
    Params(filter): Params<GroupFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<GroupRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let owner = O::load(&request, owner).await?;
    if let Some(shown) = owner.delegated(&request).await? {
        request.close().await?;
        let search = filter.search.unwrap_or_default();
        return Ok(Json(paging.of(
            shown.into_iter().filter(|shown| shown.matches(&search)),
            |shown| GroupRepresentation::from(&shown.group).with_path(Some(shown.path)),
        )));
    }
    let groups = request
        .tx
        .groups()
        .list_children(
            request.context(),
            owner.root(),
            filter.search.as_deref(),
            paging.probe(),
        )
        .await?;
    request.close().await?;
    Ok(Json(
        paging.finish(groups, |group| GroupRepresentation::from(&group)),
    ))
}

pub(super) async fn read<O: GroupOwner>(
    request: AdminRequest<O::ViewOne>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<GroupPath>,
) -> Result<Versioned<GroupRepresentation>, AdminError> {
    let owner = O::load(&request, owner).await?;
    let group = find(&request, &owner, path.group).await?;
    let group_path = request
        .tx
        .groups()
        .path(request.context(), group.id)
        .await?;
    request.close().await?;
    Versioned::new(GroupRepresentation::from(&group).with_path(group_path))
}

/// Direct members, sorted by username.
pub(super) async fn members<O: GroupOwner>(
    request: AdminRequest<O::View>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<GroupPath>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<UserRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let owner = O::load(&request, owner).await?;
    let group = find(&request, &owner, path.group).await?;
    let members = request
        .tx
        .users()
        .group_members(request.context(), group.id, paging.probe())
        .await?;
    let page = paging.finish(members, |member| {
        UserRepresentation::of(&member, &request.realm)
    });
    request.close().await?;
    Ok(Json(page))
}
