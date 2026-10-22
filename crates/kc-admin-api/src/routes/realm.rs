use axum::routing::get;
use axum::{Json, Router};
use kc_model::AdminResource;

use super::realm_route;
use crate::error::AdminError;
use crate::extract::Body;
use crate::representation::RealmRepresentation;
use crate::request::{AdminRequest, Change, ManageRealm, REALM_PATH, ViewRealm};
use crate::state::AdminState;

pub(super) fn routes() -> Router<AdminState> {
    Router::new().route(
        &realm_route(&[]),
        get(read).put(update).delete(super::realms::remove),
    )
}

async fn read(request: AdminRequest<ViewRealm>) -> Result<Json<RealmRepresentation>, AdminError> {
    let realm = RealmRepresentation::from(&request.realm);
    request.close().await?;
    Ok(Json(realm))
}

async fn update(
    request: AdminRequest<ManageRealm>,
    Body(body): Body<RealmRepresentation>,
) -> Result<Json<RealmRepresentation>, AdminError> {
    let updated = body.apply(request.realm.clone())?;
    let stored = request.tx.realms().update(updated).await?;
    let response = RealmRepresentation::from(&stored);
    request
        .with_realm(stored)
        .commit([Change::update(AdminResource::Realm, &REALM_PATH).with_representation(&response)])
        .await?;
    Ok(Json(response))
}
