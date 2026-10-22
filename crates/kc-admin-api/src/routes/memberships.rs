use axum::Json;
use axum::http::StatusCode;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::AdminResource;

use super::groups::{self, GroupPath};
use super::realm_route;
use super::users::{self, UserPath};
use crate::api::{Api, Doc, get, put};
use crate::error::AdminError;
use crate::extract::Ids;
use crate::representation::GroupRepresentation;
use crate::request::{AdminRequest, Change, ManageUsers, ViewUsers};
use crate::vocabulary::{capture, segment, tag};

pub(super) fn routes() -> Api {
    let groups = |rest: &[&str]| {
        realm_route(&[&[segment::USERS, capture::USER, segment::GROUPS], rest].concat())
    };
    Api::new(tag::USERS)
        .route(
            &groups(&[]),
            get(
                list,
                Doc::new("List the user's groups").ok::<Vec<GroupRepresentation>>(),
            ),
        )
        .route(
            &groups(&[capture::GROUP]),
            put(join, Doc::new("Add the user to a group").no_content())
                .delete(leave, Doc::new("Remove the user from a group").no_content()),
        )
}

/// The realm groups the user is a direct member of, sorted by name, with their paths.
async fn list(
    request: AdminRequest<ViewUsers>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<GroupRepresentation>>, AdminError> {
    let user = users::find(&request, path.user).await?;
    let ids = request
        .tx
        .users()
        .group_memberships(request.context(), user.id)
        .await?;
    let groups = request
        .tx
        .groups()
        .get_many(request.context(), &ids)
        .await?;
    let represented: Vec<GroupRepresentation> = stream::iter(
        groups
            .iter()
            .filter(|group| group.organization_id.is_none()),
    )
    .then(|group| {
        let request = &request;
        async move {
            let path = request
                .tx
                .groups()
                .path(request.context(), group.id)
                .await?;
            Ok::<_, AdminError>(GroupRepresentation::from(group).with_path(path))
        }
    })
    .try_collect()
    .await?;
    request.close().await?;
    Ok(Json(represented))
}

/// Idempotent.
async fn join(
    request: AdminRequest<ManageUsers>,
    Ids(user): Ids<UserPath>,
    Ids(group): Ids<GroupPath>,
) -> Result<StatusCode, AdminError> {
    let user = users::find(&request, user.user).await?;
    let group = groups::find(&request, group.group).await?;
    request
        .tx
        .users()
        .join_group(request.context(), user.id, group.id)
        .await?;
    let (user_id, group_id) = (user.id.to_string(), group.id.to_string());
    let change = Change::create(
        AdminResource::GroupMembership,
        &[segment::USERS, &user_id, segment::GROUPS, &group_id],
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn leave(
    request: AdminRequest<ManageUsers>,
    Ids(user): Ids<UserPath>,
    Ids(group): Ids<GroupPath>,
) -> Result<StatusCode, AdminError> {
    let user = users::find(&request, user.user).await?;
    let group = groups::find(&request, group.group).await?;
    if !request
        .tx
        .users()
        .leave_group(request.context(), user.id, group.id)
        .await?
    {
        return Err(AdminError::not_found());
    }
    let (user_id, group_id) = (user.id.to_string(), group.id.to_string());
    let change = Change::delete(
        AdminResource::GroupMembership,
        &[segment::USERS, &user_id, segment::GROUPS, &group_id],
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
