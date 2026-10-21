use axum::routing::get;
use axum::{Json, Router};
use kc_model::AdminResource;

use super::realm_route;
use crate::error::AdminError;
use crate::extract::Body;
use crate::representation::settings::{
    AcrLevelsRepresentation, BruteForceRepresentation, EventSettingsRepresentation,
    LoginSettingsRepresentation, OtpPolicyRepresentation, PasswordPolicyRepresentation,
    SessionSettingsRepresentation, SettingsGroup, TokenSettingsRepresentation,
};
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::state::AdminState;
use crate::vocabulary::segment;

pub(super) fn routes() -> Router<AdminState> {
    Router::new()
        .merge(group::<LoginSettingsRepresentation>())
        .merge(group::<SessionSettingsRepresentation>())
        .merge(group::<TokenSettingsRepresentation>())
        .merge(group::<BruteForceRepresentation>())
        .merge(group::<PasswordPolicyRepresentation>())
        .merge(group::<OtpPolicyRepresentation>())
        .merge(group::<EventSettingsRepresentation>())
        .merge(group::<AcrLevelsRepresentation>())
}

fn group<G: SettingsGroup>() -> Router<AdminState> {
    Router::new().route(
        &realm_route(&[segment::SETTINGS, G::SEGMENT]),
        get(read::<G>).put(replace::<G>),
    )
}

async fn read<G: SettingsGroup>(request: AdminRequest<ViewRealm>) -> Result<Json<G>, AdminError> {
    let settings = G::read(&request.realm);
    request.close().await?;
    Ok(Json(settings))
}

async fn replace<G: SettingsGroup>(
    request: AdminRequest<ManageRealm>,
    Body(body): Body<G>,
) -> Result<Json<G>, AdminError> {
    let updated = body.apply(request.realm.clone())?;
    let stored = request.tx.realms().update(updated).await?;
    let response = G::read(&stored);
    let change = Change::update(AdminResource::Realm, &[segment::SETTINGS, G::SEGMENT])
        .with_representation(&response);
    request.with_realm(stored).commit([change]).await?;
    Ok(Json(response))
}
