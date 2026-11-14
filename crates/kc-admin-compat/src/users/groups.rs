use axum::extract::{OriginalUri, Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::{Json, Router};
use kc_admin_api::representation::GroupRepresentation;

use crate::error::CompatError;
use crate::groups::KcGroup;
use crate::native::Native;
use crate::vocabulary::{SEPARATOR, segment};

use super::{MembershipPath, UserPath};

/// Adds `user` to the group at the Keycloak path `group`.
pub(super) async fn join_group(
    native: &Native,
    user: &str,
    group: &str,
) -> Result<(), CompatError> {
    let found: GroupRepresentation = native
        .expect(
            Method::GET,
            &[segment::GROUP_BY_PATH, group.trim_start_matches(SEPARATOR)],
            &[],
            None::<&()>,
        )
        .await?;
    let group_id = found.id.map(|id| id.to_string()).unwrap_or_default();
    native
        .empty(
            Method::PUT,
            &[segment::USERS, user, segment::GROUPS, &group_id],
            None::<&()>,
        )
        .await
        .map(|_| ())
}

pub(super) async fn groups(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<UserPath>,
) -> Result<Json<Vec<KcGroup>>, CompatError> {
    let native = Native::new(router, &uri, &headers, &path.realm);
    let groups: Vec<GroupRepresentation> = native
        .expect(
            Method::GET,
            &[segment::USERS, &path.user, segment::GROUPS],
            &[],
            None::<&()>,
        )
        .await?;
    Ok(Json(groups.into_iter().map(KcGroup::from).collect()))
}

pub(super) async fn join(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<MembershipPath>,
) -> Result<StatusCode, CompatError> {
    membership(router, &uri, &headers, &path, Method::PUT).await
}

pub(super) async fn leave(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<MembershipPath>,
) -> Result<StatusCode, CompatError> {
    membership(router, &uri, &headers, &path, Method::DELETE).await
}

async fn membership(
    router: Router,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    path: &MembershipPath,
    method: Method,
) -> Result<StatusCode, CompatError> {
    let native = Native::new(router, uri, headers, &path.realm);
    native
        .empty(
            method,
            &[segment::USERS, &path.user, segment::GROUPS, &path.group],
            None::<&()>,
        )
        .await
}
