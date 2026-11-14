use std::collections::BTreeMap;

use axum::extract::{OriginalUri, Path, Query, State};
use axum::http::header::LOCATION;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use futures::{TryStreamExt, stream};
use kc_admin_api::representation::{Count, UserRepresentation};

use crate::credentials::NativePassword;
use crate::error::CompatError;
use crate::native::Native;
use crate::vocabulary;
use crate::vocabulary::segment;

use super::groups::join_group;
use super::representation::KcUser;
use super::{RealmPath, UserPath, user_query};

pub(super) async fn list(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<RealmPath>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcUser>>, CompatError> {
    let native = Native::new(router, &uri, &headers, &path.realm);
    let (filters, first, max) = user_query(&query);
    let users: Vec<UserRepresentation> = native
        .collect(&[segment::USERS], &filters, first, max)
        .await?;
    Ok(Json(users.into_iter().map(KcUser::from).collect()))
}

pub(super) async fn count(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<RealmPath>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<u64>, CompatError> {
    let native = Native::new(router, &uri, &headers, &path.realm);
    let (filters, _, _) = user_query(&query);
    let counted: Count = native
        .expect(
            Method::GET,
            &[segment::USERS, segment::COUNT],
            &filters,
            None::<&()>,
        )
        .await?;
    Ok(Json(counted.count))
}

pub(super) async fn read(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<UserPath>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<KcUser>, CompatError> {
    let native = Native::new(router, &uri, &headers, &path.realm);
    let user: UserRepresentation = native
        .expect(Method::GET, &[segment::USERS, &path.user], &[], None::<&()>)
        .await?;
    let wants_metadata = query
        .get(vocabulary::profile::METADATA_PARAM)
        .is_some_and(|value| value == vocabulary::attribute::TRUE);
    let user_profile_metadata = if wants_metadata {
        Some(crate::profile::metadata(&native, &path.user).await?)
    } else {
        None
    };
    Ok(Json(KcUser {
        user_profile_metadata,
        ..user.into()
    }))
}

/// Creates the user, then sets its password and joins its groups; when a later step fails, the
/// user is deleted again.
pub(super) async fn create(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<RealmPath>,
    Json(body): Json<KcUser>,
) -> Result<Response, CompatError> {
    let native = Native::new(router, &uri, &headers, &path.realm);
    let id = create_user(&native, body).await?;
    Ok((
        StatusCode::CREATED,
        [(LOCATION, native.location(&[segment::USERS, &id]))],
    )
        .into_response())
}

/// Creates the user `body` describes, then sets its password and joins its groups; when a later
/// step fails, the user is deleted again. The new user's id.
pub(crate) async fn create_user(native: &Native, body: KcUser) -> Result<String, CompatError> {
    let password = body.password()?;
    let groups = body.groups.clone();
    let created: UserRepresentation = native
        .expect(
            Method::POST,
            &[segment::USERS],
            &[],
            Some(&body.into_native()?),
        )
        .await?;
    let id = created.id.map(|id| id.to_string()).unwrap_or_default();
    if let Err(err) = complete(native, &id, password, &groups).await {
        native
            .call(Method::DELETE, &[segment::USERS, &id], &[], None::<&()>)
            .await?;
        return Err(err);
    }
    Ok(id)
}

async fn complete(
    native: &Native,
    id: &str,
    password: Option<NativePassword>,
    groups: &[String],
) -> Result<(), CompatError> {
    if let Some(password) = password {
        native
            .empty(
                Method::PUT,
                &[segment::USERS, id, password.segment()],
                Some(&password),
            )
            .await?;
    }
    stream::iter(groups.iter().map(Ok))
        .try_for_each(|group: &String| join_group(native, id, group))
        .await
}

/// Keycloak's partial update: members left out keep their values, an empty string clears a
/// text member, and `attributes` replaces every attribute.
pub(super) async fn update(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<UserPath>,
    Json(body): Json<KcUser>,
) -> Result<StatusCode, CompatError> {
    let native = Native::new(router, &uri, &headers, &path.realm);
    let user = [segment::USERS, path.user.as_str()];
    let read = native.read::<UserRepresentation>(&user).await?;
    let merged = body.merged_into(read.value)?;
    native
        .replace(&user, &merged, read.version.as_ref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn remove(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<UserPath>,
) -> Result<StatusCode, CompatError> {
    let native = Native::new(router, &uri, &headers, &path.realm);
    native
        .empty(Method::DELETE, &[segment::USERS, &path.user], None::<&()>)
        .await
}
