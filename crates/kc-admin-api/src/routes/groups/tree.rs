use axum::Json;
use futures::future::{self, BoxFuture};
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::validation::Refused;
use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::{EntityKind, Group, Invalid};
use kc_storage::{GroupParent, Page};

use super::super::group_owners::GroupOwner;
use crate::error::AdminError;
use crate::extract::{Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::GroupRepresentation;
use crate::request::{AdminRequest, Authority, Permission};
use crate::vocabulary::field;

use super::{GroupFilter, GroupPath, PathLookup, find};

/// Fails unless the parent a representation names is a group of `owner`.
pub(super) async fn check_parent<O: GroupOwner, P>(
    request: &AdminRequest<P>,
    owner: &O,
    body: &GroupRepresentation,
) -> Result<Option<Group>, AdminError> {
    match body.parent_id {
        None => Ok(None),
        Some(parent) => find(request, owner, parent).await.map(Some).map_err(|_| {
            AdminError::validation(vec![Refused::new(
                field::PARENT_ID,
                Invalid::Unknown {
                    kind: EntityKind::Group,
                },
            )])
        }),
    }
}

/// The group at a path such as `engineering/backend`, with its path.
pub(super) async fn by_path<O: GroupOwner>(
    request: AdminRequest<O::View>,
    Ids(owner): Ids<O::Path>,
    Ids(lookup): Ids<PathLookup>,
) -> Result<Json<GroupRepresentation>, AdminError> {
    let owner = O::load(&request, owner).await?;
    let names: Vec<&str> = lookup
        .path
        .split(GROUP_PATH)
        .filter(|name| !name.is_empty())
        .collect();
    let group = descend(&request, owner.root(), &names)
        .await?
        .ok_or_else(AdminError::not_found)?;
    request.close().await?;
    let path = names
        .iter()
        .flat_map(|name| [GROUP_PATH.to_string(), (*name).to_owned()])
        .collect();
    Ok(Json(
        GroupRepresentation::from(&group).with_path(Some(path)),
    ))
}

/// The group `names` lead to from `parent`, one name per level.
fn descend<'a, P: Send + Sync>(
    request: &'a AdminRequest<P>,
    parent: GroupParent,
    names: &'a [&'a str],
) -> BoxFuture<'a, Result<Option<Group>, AdminError>> {
    Box::pin(async move {
        let Some((name, rest)) = names.split_first() else {
            return Ok(None);
        };
        let found = request
            .tx
            .groups()
            .list_children(request.context(), parent, Some(name), Page::ALL)
            .await?
            .into_iter()
            .find(|group| group.name.as_str() == *name);
        match found {
            Some(group) if !rest.is_empty() => {
                descend(request, GroupParent::Group(group.id), rest).await
            }
            found => Ok(found),
        }
    })
}

/// Admins acting through fine-grained permissions get the subgroups they may view, so a page
/// may hold fewer than `max`.
pub(super) async fn children<O: GroupOwner>(
    request: AdminRequest<O::ViewOne>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<GroupPath>,
    Params(filter): Params<GroupFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<GroupRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let owner = O::load(&request, owner).await?;
    let group = find(&request, &owner, path.group).await?;
    let children = request
        .tx
        .groups()
        .list_children(
            request.context(),
            GroupParent::Group(group.id),
            filter.search.as_deref(),
            paging.probe(),
        )
        .await?;
    let Paged { items, next } = paging.finish(children, |child| child);
    let visible = visible(&request, &owner, items).await?;
    request.close().await?;
    Ok(Json(Paged {
        items: visible.iter().map(GroupRepresentation::from).collect(),
        next,
    }))
}

/// Those of `groups` the request's actor may view.
async fn visible<O: GroupOwner>(
    request: &AdminRequest<O::ViewOne>,
    owner: &O,
    groups: Vec<Group>,
) -> Result<Vec<Group>, AdminError> {
    if request.authority == Authority::Roles {
        return Ok(groups);
    }
    stream::iter(groups)
        .then(|group| async move {
            let target = owner.guard(request.context(), Some(group.id));
            let viewable = request
                .may(<O::ViewOne as Permission>::ACTIONS, target)
                .await?;
            Ok::<_, AdminError>(viewable.then_some(group))
        })
        .try_filter_map(|group| future::ready(Ok(group)))
        .try_collect()
        .await
}
