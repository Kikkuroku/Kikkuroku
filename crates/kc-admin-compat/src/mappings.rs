use std::collections::BTreeMap;

use axum::extract::Path;
use axum::http::{Method, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use futures::{TryStreamExt, stream};
use kc_admin_api::representation::RoleRepresentation;

use crate::context::Ctx;
use crate::error::CompatError;
use crate::native::Native;
use crate::roles::{KcMappings, KcRole, Owner, mappings, of_owner, role_id};
use crate::users::realm_path;
use crate::vocabulary::{SEPARATOR, capture, param, segment};

pub(crate) fn routes(prefix: &str) -> Router<Router> {
    let base = [
        prefix,
        &realm_path(),
        SEPARATOR,
        segment::USERS,
        SEPARATOR,
        capture::USER,
        SEPARATOR,
        segment::ROLE_MAPPINGS,
    ]
    .concat();
    let at = |rest: &[&str]| {
        rest.iter()
            .fold(base.clone(), |path, part| [&path, SEPARATOR, part].concat())
    };
    Router::new()
        .route(&at(&[]), get(all))
        .route(
            &at(&[segment::REALM]),
            get(direct).post(grant).delete(revoke),
        )
        .route(&at(&[segment::REALM, segment::COMPOSITE]), get(effective))
        .route(
            &at(&[segment::CLIENTS, capture::CLIENT]),
            get(direct).post(grant).delete(revoke),
        )
        .route(
            &at(&[segment::CLIENTS, capture::CLIENT, segment::COMPOSITE]),
            get(effective),
        )
}

fn user(params: &BTreeMap<String, String>) -> &str {
    params.get(param::USER).map_or("", String::as_str)
}

fn realm(params: &BTreeMap<String, String>) -> &str {
    params.get(param::REALM).map_or("", String::as_str)
}

async fn native_mappings(
    native: &Native,
    params: &BTreeMap<String, String>,
    effective: bool,
) -> Result<Vec<RoleRepresentation>, CompatError> {
    let user = user(params);
    let path: Vec<&str> = [segment::USERS, user, segment::ROLE_MAPPINGS]
        .into_iter()
        .chain(effective.then_some(segment::EFFECTIVE))
        .collect();
    native.expect(Method::GET, &path, &[], None::<&()>).await
}

async fn all(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<KcMappings>, CompatError> {
    let roles = native_mappings(&native, &params, false).await?;
    Ok(Json(mappings(&native, realm(&params), roles).await?))
}

async fn direct(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcRole>>, CompatError> {
    let roles = native_mappings(&native, &params, false).await?;
    Ok(Json(of_owner(roles, &owner(&params), realm(&params))))
}

async fn effective(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcRole>>, CompatError> {
    let roles = native_mappings(&native, &params, true).await?;
    Ok(Json(of_owner(roles, &owner(&params), realm(&params))))
}

/// The realm, or the client the path names.
fn owner(params: &BTreeMap<String, String>) -> Owner {
    params
        .get(param::CLIENT)
        .map_or(Owner::Realm, |client| Owner::Client(client.clone()))
}

async fn grant(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Json(body): Json<Vec<KcRole>>,
) -> Result<StatusCode, CompatError> {
    change(&native, &params, &body, Method::PUT).await
}

async fn revoke(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Json(body): Json<Vec<KcRole>>,
) -> Result<StatusCode, CompatError> {
    change(&native, &params, &body, Method::DELETE).await
}

/// One native call per role in the body, as the native API maps roles one at a time.
async fn change(
    native: &Native,
    params: &BTreeMap<String, String>,
    roles: &[KcRole],
    method: Method,
) -> Result<StatusCode, CompatError> {
    let owner = owner(params);
    let user = user(params);
    stream::iter(roles.iter().map(Ok))
        .try_for_each(|role| {
            let owner = &owner;
            let method = method.clone();
            async move {
                let id = role_id(native, role, owner).await?;
                native
                    .empty(
                        method,
                        &[segment::USERS, user, segment::ROLE_MAPPINGS, &id],
                        None::<&()>,
                    )
                    .await
                    .map(|_| ())
            }
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
