use axum::Json;
use axum::http::StatusCode;
use kc_core::{RealmBlueprint, create_realm, default_keys};
use kc_model::validation::Refused;
use kc_model::{AdminResource, Invalid, Quota, Realm, RealmId, RealmName};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realms_route;
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::{Body, Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::quota::admit;
use crate::representation::RealmRepresentation;
use crate::request::{Change, ManageRealms, TenantRequest, ViewRealms};
use crate::violation::Refusal;
use crate::vocabulary::{field, segment, tag};

pub(super) fn routes() -> Api {
    Api::new(tag::REALMS).route(
        &realms_route(),
        get(
            list,
            Doc::new("List the tenant's realms")
                .query::<PageParams>()
                .ok::<Paged<RealmRepresentation>>(),
        )
        .post(
            create,
            Doc::new("Create a realm from the blueprint, with fresh keys")
                .body::<RealmRepresentation>()
                .created::<RealmRepresentation>(),
        ),
    )
}

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct RealmNamePath {
    realm: String,
}

/// The tenant's realms, by name.
async fn list(
    request: TenantRequest<ViewRealms>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<RealmRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let realms = request.tx.realms().list().await?;
    request.close().await?;
    Ok(Json(
        paging.of(realms, |realm| RealmRepresentation::from(&realm)),
    ))
}

/// A new realm from the blueprint (built-in clients, roles, scopes, flows and required
/// actions) with fresh signing keys.
async fn create(
    request: TenantRequest<ManageRealms>,
    Body(body): Body<RealmRepresentation>,
) -> Result<(StatusCode, Json<RealmRepresentation>), AdminError> {
    let name = body.name.clone().ok_or_else(|| {
        AdminError::validation(vec![Refused::new(field::NAME, Invalid::Required)])
    })?;
    let id = RealmId::generate();
    let realm = body.apply(Realm::new(id, request.tenant.context(), name))?;
    let quotas = request.state.quotas(&request.tenant);
    admit(request.tx.as_ref(), quotas, Quota::Realms, 1).await?;
    let keys = default_keys(request.tenant.context().realm(id), request.now).await?;
    let created = create_realm(request.tx.as_ref(), RealmBlueprint::new(realm), keys).await?;
    let representation = RealmRepresentation::from(&created);
    let change = Change::create(AdminResource::Realm, &realm_path(&created.name))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

/// Deletes the realm with everything in it; the tenant's admin realm stays.
pub(super) async fn remove(
    request: TenantRequest<ManageRealms>,
    Ids(path): Ids<RealmNamePath>,
) -> Result<StatusCode, AdminError> {
    let name = RealmName::parse(&path.realm).map_err(|_| AdminError::not_found())?;
    if name == *request.state.tenancy().admin_realm() {
        return Err(AdminError::conflict(&Refusal::AdminRealm));
    }
    let realm = request
        .tx
        .realms()
        .get_by_name(&name)
        .await?
        .ok_or_else(AdminError::not_found)?;
    request.tx.realms().delete(realm.context()).await?;
    request
        .commit([Change::delete(AdminResource::Realm, &realm_path(&name))])
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The resource path of a realm, below its tenant.
pub(super) fn realm_path(name: &RealmName) -> [&str; 2] {
    [segment::REALMS, name.as_str()]
}
