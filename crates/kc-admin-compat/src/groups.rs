use std::collections::BTreeMap;

use axum::extract::{Path, Query};
use axum::http::header::LOCATION;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use kc_admin_api::representation::{GroupRepresentation, UserRepresentation};
use kc_model::{GroupId, GroupName};
use serde::{Deserialize, Serialize};

use crate::context::Ctx;
use crate::error::CompatError;
use crate::native::Native;
use crate::roles::page;
use crate::users::{KcUser, realm_path};
use crate::vocabulary::{SEPARATOR, capture, param, segment};

const INVALID_NAME: &str = "invalid group name";

/// The native path of the group at the Keycloak path `path` (`/staff/leads`), each of its names
/// one segment.
pub(crate) fn below_group_by_path(path: &str) -> Vec<&str> {
    std::iter::once(segment::GROUP_BY_PATH)
        .chain(path.trim_start_matches(SEPARATOR).split(SEPARATOR))
        .collect()
}

/// Keycloak's `GroupRepresentation`, with the members applications use.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcGroup {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sub_group_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attributes: Option<kc_model::Attributes>,
}

impl From<GroupRepresentation> for KcGroup {
    fn from(group: GroupRepresentation) -> Self {
        Self {
            id: group.id.map(|id| id.to_string()),
            name: Some(group.name.to_string()),
            path: group.path,
            parent_id: group.parent_id.map(|id| id.to_string()),
            sub_group_count: None,
            attributes: Some(group.attributes).filter(|attributes| !attributes.is_empty()),
        }
    }
}

pub(crate) fn routes(prefix: &str) -> Router<Router> {
    let realm = [prefix, &realm_path()].concat();
    let at = |rest: &[&str]| {
        rest.iter().fold(realm.clone(), |path, part| {
            [&path, SEPARATOR, part].concat()
        })
    };
    Router::new()
        .route(&at(&[segment::GROUPS]), get(list).post(create))
        .route(
            &at(&[segment::GROUPS, capture::GROUP]),
            get(read).delete(remove),
        )
        .route(
            &at(&[segment::GROUPS, capture::GROUP, segment::CHILDREN]),
            get(children).post(create_child),
        )
        .route(
            &at(&[segment::GROUPS, capture::GROUP, segment::MEMBERS]),
            get(members),
        )
        .route(&at(&[segment::GROUP_BY_PATH, capture::PATH]), get(by_path))
}

fn group(params: &BTreeMap<String, String>) -> &str {
    params.get(param::GROUP).map_or("", String::as_str)
}

/// `group` with the number of its subgroups.
async fn counted(native: &Native, group: GroupRepresentation) -> Result<KcGroup, CompatError> {
    let id = group.id.map(|id| id.to_string()).unwrap_or_default();
    let children: Vec<GroupRepresentation> = native
        .collect(&[segment::GROUPS, &id, segment::CHILDREN], &[], 0, None)
        .await?;
    Ok(KcGroup {
        sub_group_count: Some(u64::try_from(children.len()).unwrap_or(u64::MAX)),
        ..KcGroup::from(group)
    })
}

async fn list(
    Ctx(native): Ctx,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcGroup>>, CompatError> {
    let filters: Vec<(&'static str, String)> = query
        .get(param::SEARCH)
        .map(|search| (param::SEARCH, search.clone()))
        .into_iter()
        .collect();
    let (first, max) = page(&query);
    let groups: Vec<GroupRepresentation> = native
        .collect(&[segment::GROUPS], &filters, first, max)
        .await?;
    Ok(Json(groups.into_iter().map(KcGroup::from).collect()))
}

async fn read(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<KcGroup>, CompatError> {
    let found: GroupRepresentation = native
        .expect(
            Method::GET,
            &[segment::GROUPS, group(&params)],
            &[],
            None::<&()>,
        )
        .await?;
    Ok(Json(counted(&native, found).await?))
}

async fn by_path(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<KcGroup>, CompatError> {
    let path = params.get(param::PATH).map_or("", String::as_str);
    let found: GroupRepresentation = native
        .expect(Method::GET, &below_group_by_path(path), &[], None::<&()>)
        .await?;
    Ok(Json(counted(&native, found).await?))
}

async fn create(Ctx(native): Ctx, Json(body): Json<KcGroup>) -> Result<Response, CompatError> {
    created(&native, body, None).await
}

async fn create_child(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Json(body): Json<KcGroup>,
) -> Result<Response, CompatError> {
    let parent = group(&params)
        .parse::<GroupId>()
        .map_err(|_| CompatError::status(StatusCode::NOT_FOUND, INVALID_NAME))?;
    created(&native, body, Some(parent)).await
}

async fn created(
    native: &Native,
    body: KcGroup,
    parent: Option<GroupId>,
) -> Result<Response, CompatError> {
    let id = create_group(native, body, parent).await?;
    Ok((
        StatusCode::CREATED,
        [(LOCATION, native.location(&[segment::GROUPS, &id]))],
    )
        .into_response())
}

/// Creates the group `body` describes below `parent`, or at the top; its id.
pub(crate) async fn create_group(
    native: &Native,
    body: KcGroup,
    parent: Option<GroupId>,
) -> Result<String, CompatError> {
    let name = body
        .name
        .as_deref()
        .and_then(|name| GroupName::parse(name).ok())
        .ok_or_else(|| CompatError::status(StatusCode::BAD_REQUEST, INVALID_NAME))?;
    let group = GroupRepresentation {
        id: None,
        name,
        description: None,
        parent_id: parent,
        organization_id: None,
        attributes: body.attributes.unwrap_or_default(),
        path: None,
    };
    let stored: GroupRepresentation = native
        .expect(Method::POST, &[segment::GROUPS], &[], Some(&group))
        .await?;
    Ok(stored.id.map(|id| id.to_string()).unwrap_or_default())
}

async fn remove(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<StatusCode, CompatError> {
    native
        .empty(
            Method::DELETE,
            &[segment::GROUPS, group(&params)],
            None::<&()>,
        )
        .await
}

async fn children(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcGroup>>, CompatError> {
    let (first, max) = page(&query);
    let groups: Vec<GroupRepresentation> = native
        .collect(
            &[segment::GROUPS, group(&params), segment::CHILDREN],
            &[],
            first,
            max,
        )
        .await?;
    Ok(Json(groups.into_iter().map(KcGroup::from).collect()))
}

async fn members(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcUser>>, CompatError> {
    let (first, max) = page(&query);
    let users: Vec<UserRepresentation> = native
        .collect(
            &[segment::GROUPS, group(&params), segment::MEMBERS],
            &[],
            first,
            max,
        )
        .await?;
    Ok(Json(users.into_iter().map(KcUser::from).collect()))
}
