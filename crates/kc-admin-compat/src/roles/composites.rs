use std::collections::BTreeMap;

use axum::Json;
use axum::extract::Path;
use axum::http::{Method, StatusCode};
use kc_admin_api::representation::RoleRepresentation;

use crate::context::Ctx;
use crate::error::CompatError;
use crate::native::Native;
use crate::vocabulary::{param, segment};

use super::model::{KcRole, Owner, link_roles};
use super::{parts, role_path};

async fn composite_roles(
    native: &Native,
    params: &BTreeMap<String, String>,
) -> Result<Vec<RoleRepresentation>, CompatError> {
    let path = role_path(native, params, &[segment::COMPOSITES]).await?;
    native
        .expect(Method::GET, &parts(&path), &[], None::<&()>)
        .await
}

pub(super) async fn composites(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcRole>>, CompatError> {
    filtered_composites(&native, &params, |_| true).await
}

pub(super) async fn realm_composites(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcRole>>, CompatError> {
    filtered_composites(&native, &params, |role| Owner::Realm.matches(role)).await
}

pub(super) async fn client_composites(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcRole>>, CompatError> {
    let client = Owner::Client(params.get(param::OTHER_CLIENT).cloned().unwrap_or_default());
    filtered_composites(&native, &params, |role| client.matches(role)).await
}

async fn filtered_composites(
    native: &Native,
    params: &BTreeMap<String, String>,
    keep: impl Fn(&RoleRepresentation) -> bool,
) -> Result<Json<Vec<KcRole>>, CompatError> {
    let realm = params.get(param::REALM).cloned().unwrap_or_default();
    let roles = composite_roles(native, params).await?;
    Ok(Json(
        roles
            .into_iter()
            .filter(|role| keep(role))
            .map(|role| KcRole::of(role, &realm))
            .collect(),
    ))
}

pub(super) async fn add_composites(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Json(body): Json<Vec<KcRole>>,
) -> Result<StatusCode, CompatError> {
    change_composites(&native, &params, &body, Method::PUT).await
}

pub(super) async fn remove_composites(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Json(body): Json<Vec<KcRole>>,
) -> Result<StatusCode, CompatError> {
    change_composites(&native, &params, &body, Method::DELETE).await
}

/// One native call per role in the body, as the native API changes composites one at a time.
async fn change_composites(
    native: &Native,
    params: &BTreeMap<String, String>,
    roles: &[KcRole],
    method: Method,
) -> Result<StatusCode, CompatError> {
    let path = role_path(native, params, &[segment::COMPOSITES]).await?;
    link_roles(native, &parts(&path), roles, &Owner::of(params), method).await
}
