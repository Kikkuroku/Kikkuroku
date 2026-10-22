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
    UserProfileRepresentation,
};
use crate::request::{
    AdminRequest, Change, ManageEvents, ManageRealm, Permission, ViewEvents, ViewRealm,
};
use crate::state::AdminState;
use crate::vocabulary::segment;

pub(super) fn routes() -> Router<AdminState> {
    Router::new()
        .merge(realm_group::<LoginSettingsRepresentation>())
        .merge(realm_group::<SessionSettingsRepresentation>())
        .merge(realm_group::<TokenSettingsRepresentation>())
        .merge(realm_group::<BruteForceRepresentation>())
        .merge(realm_group::<PasswordPolicyRepresentation>())
        .merge(realm_group::<OtpPolicyRepresentation>())
        .merge(group::<EventSettingsRepresentation, ViewEvents, ManageEvents>())
        .merge(realm_group::<AcrLevelsRepresentation>())
        .merge(realm_group::<UserProfileRepresentation>())
}

fn realm_group<G: SettingsGroup>() -> Router<AdminState> {
    group::<G, ViewRealm, ManageRealm>()
}

/// The routes of a settings group, read with `V` and replaced with `M`.
fn group<G: SettingsGroup, V: Permission + 'static, M: Permission + 'static>() -> Router<AdminState>
{
    Router::new().route(
        &realm_route(&[segment::SETTINGS, G::SEGMENT]),
        get(read::<G, V>).put(replace::<G, M>),
    )
}

async fn read<G: SettingsGroup, V: Permission>(
    request: AdminRequest<V>,
) -> Result<Json<G>, AdminError> {
    let settings = G::read(&request.realm);
    request.close().await?;
    Ok(Json(settings))
}

async fn replace<G: SettingsGroup, M: Permission>(
    request: AdminRequest<M>,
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
