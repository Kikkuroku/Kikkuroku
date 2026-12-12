use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, Query};
use axum::http::header::LOCATION;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use kc_admin_api::representation::{RoleRepresentation, UserRepresentation};

use crate::context::Ctx;
use crate::error::CompatError;
use crate::native::Native;
use crate::users::KcUser;
use crate::vocabulary::{param, segment};
use crate::window::Window;

use super::model::{KcRole, Owner};
use super::{NO_NAME, find_role, parts, role_name, role_path, valid_name};

pub(super) async fn list(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcRole>>, CompatError> {
    let realm = params.get(param::REALM).cloned().unwrap_or_default();
    let owner = Owner::of(&params);
    let filters: Vec<(&'static str, String)> = query
        .get(param::SEARCH)
        .map(|search| (param::SEARCH, search.clone()))
        .into_iter()
        .collect();
    let roles: Vec<RoleRepresentation> = native
        .collect(&parts(&owner.roles()), &filters, Window::of(&query))
        .await?;
    Ok(Json(
        roles
            .into_iter()
            .map(|role| KcRole::of(role, &realm))
            .collect(),
    ))
}

pub(super) async fn create(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Json(body): Json<KcRole>,
) -> Result<Response, CompatError> {
    let owner = Owner::of(&params);
    let name = create_role(&native, &owner, body).await?;
    let location: Vec<String> = owner.roles().into_iter().chain([name]).collect();
    Ok((
        StatusCode::CREATED,
        [(LOCATION, native.location(&parts(&location)))],
    )
        .into_response())
}

/// Creates `role` of `owner`, without composites; the new role's name.
pub(crate) async fn create_role(
    native: &Native,
    owner: &Owner,
    role: KcRole,
) -> Result<String, CompatError> {
    let name = role
        .name
        .ok_or_else(|| CompatError::status(StatusCode::BAD_REQUEST, NO_NAME))?;
    let native_role = RoleRepresentation {
        id: None,
        name: valid_name(&name)?,
        description: role.description,
        attributes: role.attributes.unwrap_or_default(),
        client: None,
        composite: false,
    };
    native
        .expect::<RoleRepresentation>(
            Method::POST,
            &parts(&owner.roles()),
            &[],
            Some(&native_role),
        )
        .await?;
    Ok(name)
}

pub(super) async fn read(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<KcRole>, CompatError> {
    let realm = params.get(param::REALM).cloned().unwrap_or_default();
    let role = find_role(&native, &Owner::of(&params), role_name(&params)).await?;
    Ok(Json(KcRole::of(role, &realm)))
}

/// Keycloak's partial update: members left out keep their values.
pub(super) async fn update(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Json(body): Json<KcRole>,
) -> Result<StatusCode, CompatError> {
    let owner = Owner::of(&params);
    let found = find_role(&native, &owner, role_name(&params)).await?;
    let id = found.id.map(|id| id.to_string()).unwrap_or_default();
    let path: Vec<String> = owner.roles().into_iter().chain([id]).collect();
    let read = native.read::<RoleRepresentation>(&parts(&path)).await?;
    let current = read.value;
    let name = body
        .name
        .as_deref()
        .map(valid_name)
        .transpose()?
        .unwrap_or(current.name);
    let updated = RoleRepresentation {
        id: None,
        name,
        description: body.description.or(current.description),
        attributes: body.attributes.unwrap_or(current.attributes),
        client: None,
        composite: false,
    };
    native
        .replace(&parts(&path), &updated, read.version.as_ref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn remove(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<StatusCode, CompatError> {
    let path = role_path(&native, &params, &[]).await?;
    native
        .empty(Method::DELETE, &parts(&path), None::<&()>)
        .await
}

pub(super) async fn users(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcUser>>, CompatError> {
    let path = role_path(&native, &params, &[segment::USERS]).await?;
    let users: Vec<UserRepresentation> = native
        .collect(&parts(&path), &[], Window::of(&query))
        .await?;
    Ok(Json(users.into_iter().map(KcUser::from).collect()))
}
