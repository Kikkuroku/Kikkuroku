mod composites;
mod entries;
mod mappings;
mod model;

use std::collections::BTreeMap;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use kc_admin_api::representation::RoleRepresentation;
use kc_model::RoleName;

use crate::error::CompatError;
use crate::native::Native;
use crate::users::realm_path;
use crate::vocabulary::{SEPARATOR, capture, param, segment};

use self::composites::{
    add_composites, client_composites, composites, realm_composites, remove_composites,
};
pub(crate) use self::entries::page;
use self::entries::{create, list, read, remove, update, users};
pub(crate) use self::mappings::{KcMappings, mappings, of_owner};
pub(crate) use self::model::{KcRole, Owner, link_roles};

const NO_ROLE: &str = "role not found";

pub(super) const NO_NAME: &str = "a role needs a name";

pub(crate) fn parts(path: &[String]) -> Vec<&str> {
    path.iter().map(String::as_str).collect()
}

/// The owner's role named `name`.
pub(crate) async fn find_role(
    native: &Native,
    owner: &Owner,
    name: &str,
) -> Result<RoleRepresentation, CompatError> {
    let roles = owner.roles();
    let candidates: Vec<RoleRepresentation> = native
        .collect(&parts(&roles), &[(param::SEARCH, name.to_owned())], 0, None)
        .await?;
    candidates
        .into_iter()
        .find(|role| role.name.as_str() == name)
        .ok_or_else(|| CompatError::status(StatusCode::NOT_FOUND, NO_ROLE))
}

/// The internal id of a role a Keycloak client names in a body: its `id`, or its `name` within
/// its container (`owner` when the body does not say).
pub(crate) async fn role_id(
    native: &Native,
    role: &KcRole,
    owner: &Owner,
) -> Result<String, CompatError> {
    match (&role.id, &role.name) {
        (Some(id), _) => Ok(id.clone()),
        (None, Some(name)) => find_role(native, &role.owner_or(owner), name)
            .await
            .map(|found| found.id.map(|id| id.to_string()).unwrap_or_default()),
        (None, None) => Err(CompatError::status(StatusCode::BAD_REQUEST, NO_NAME)),
    }
}

pub(super) fn valid_name(name: &str) -> Result<RoleName, CompatError> {
    RoleName::parse(name).map_err(|_| CompatError::status(StatusCode::BAD_REQUEST, NO_NAME))
}

pub(crate) fn routes(prefix: &str) -> Router<Router> {
    let realm = [prefix, &realm_path()].concat();
    let at = |base: &[&str], rest: &[&str]| {
        base.iter().chain(rest).fold(realm.clone(), |path, part| {
            [&path, SEPARATOR, part].concat()
        })
    };
    let realm_roles = [segment::ROLES];
    let client_roles = [segment::CLIENTS, capture::CLIENT, segment::ROLES];
    [&realm_roles[..], &client_roles[..]]
        .into_iter()
        .fold(Router::new(), |router, base| {
            router
                .route(&at(base, &[]), get(list).post(create))
                .route(
                    &at(base, &[capture::ROLE_NAME]),
                    get(read).put(update).delete(remove),
                )
                .route(
                    &at(base, &[capture::ROLE_NAME, segment::COMPOSITES]),
                    get(composites)
                        .post(add_composites)
                        .delete(remove_composites),
                )
                .route(
                    &at(
                        base,
                        &[capture::ROLE_NAME, segment::COMPOSITES, segment::REALM],
                    ),
                    get(realm_composites),
                )
                .route(
                    &at(
                        base,
                        &[
                            capture::ROLE_NAME,
                            segment::COMPOSITES,
                            segment::CLIENTS,
                            capture::OTHER_CLIENT,
                        ],
                    ),
                    get(client_composites),
                )
                .route(&at(base, &[capture::ROLE_NAME, segment::USERS]), get(users))
        })
}

/// The native path of the addressed role followed by `rest`.
pub(super) async fn role_path(
    native: &Native,
    params: &BTreeMap<String, String>,
    rest: &[&str],
) -> Result<Vec<String>, CompatError> {
    role_path_of(native, &Owner::of(params), role_name(params), rest).await
}

/// The native path of `owner`'s role `name` followed by `rest`.
pub(crate) async fn role_path_of(
    native: &Native,
    owner: &Owner,
    name: &str,
    rest: &[&str],
) -> Result<Vec<String>, CompatError> {
    let role = find_role(native, owner, name).await?;
    Ok(owner
        .roles()
        .into_iter()
        .chain(role.id.map(|id| id.to_string()))
        .chain(rest.iter().map(|part| (*part).to_owned()))
        .collect())
}

pub(super) fn role_name(params: &BTreeMap<String, String>) -> &str {
    params.get(param::ROLE_NAME).map_or("", String::as_str)
}
