use axum::Json;
use axum::http::StatusCode;
use kc_model::AdminResource;

use super::owners::{MapperOwner, find, find_changed, owner_path, owner_route};
use super::roles::{RolePath, find_any as find_role};
use crate::api::{Api, Doc, get, put};
use crate::error::AdminError;
use crate::extract::Ids;
use crate::representation::RoleRepresentation;
use crate::request::{AdminRequest, Change};
use crate::vocabulary::{capture, segment};

pub(super) fn routes<O: MapperOwner>() -> Api {
    Api::new(O::TAG)
        .route(
            &owner_route::<O>(&[segment::SCOPE_MAPPINGS]),
            get(
                list::<O>,
                Doc::new("List the scope mappings").ok::<Vec<RoleRepresentation>>(),
            ),
        )
        .route(
            &owner_route::<O>(&[segment::SCOPE_MAPPINGS, capture::ROLE]),
            put(add::<O>, Doc::new("Add a scope mapping").no_content())
                .delete(remove::<O>, Doc::new("Remove a scope mapping").no_content()),
        )
}

/// The roles the owner lets into tokens of clients without full scope, without composites.
async fn list<O: MapperOwner>(
    request: AdminRequest<O::View>,
    Ids(path): Ids<O::Path>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminError> {
    let owner: O = find(&request, path).await?;
    let roles = request
        .tx
        .roles()
        .get_many(request.context(), owner.scope_mappings())
        .await?;
    request.close().await?;
    Ok(Json(roles.iter().map(RoleRepresentation::from).collect()))
}

async fn add<O: MapperOwner>(
    request: AdminRequest<O::Manage>,
    Ids(path): Ids<O::Path>,
    Ids(role): Ids<RolePath>,
) -> Result<StatusCode, AdminError> {
    let owner: O = find_changed(&request, path).await?;
    let role = find_role(&request, role.role).await?;
    request.may_carry([role.id]).await?;
    let stored = O::store(request.tx.as_ref(), owner.with_scope_mapping(role.id)).await?;
    let role = role.id.to_string();
    let change = Change::create(
        AdminResource::ScopeMapping,
        &owner_path(&stored, &[segment::SCOPE_MAPPINGS, &role]),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove<O: MapperOwner>(
    request: AdminRequest<O::Manage>,
    Ids(path): Ids<O::Path>,
    Ids(role): Ids<RolePath>,
) -> Result<StatusCode, AdminError> {
    let owner: O = find_changed(&request, path).await?;
    if !owner.scope_mappings().contains(&role.role) {
        return Err(AdminError::not_found());
    }
    let stored = O::store(request.tx.as_ref(), owner.without_scope_mapping(role.role)).await?;
    let role = role.role.to_string();
    let change = Change::delete(
        AdminResource::ScopeMapping,
        &owner_path(&stored, &[segment::SCOPE_MAPPINGS, &role]),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
