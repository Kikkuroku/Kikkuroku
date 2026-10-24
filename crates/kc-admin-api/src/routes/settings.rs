use axum::Json;
use kc_model::AdminResource;

use super::realm_route;
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::Body;
use crate::representation::settings::{
    AcrLevelsRepresentation, BruteForceRepresentation, DefaultClientScopesRepresentation,
    DefaultGroupsRepresentation, EventSettingsRepresentation, LoginSettingsRepresentation,
    OtpPolicyRepresentation, PasswordPolicyRepresentation, SessionSettingsRepresentation,
    SettingsGroup, TokenSettingsRepresentation, UserProfileRepresentation,
};
use crate::request::{
    AdminRequest, Change, ManageEvents, ManageRealm, Permission, ViewEvents, ViewRealm,
};
use crate::vocabulary::{segment, tag};
use schemars::JsonSchema;

pub(super) fn routes() -> Api {
    realm_group::<LoginSettingsRepresentation>()
        .merge(realm_group::<SessionSettingsRepresentation>())
        .merge(realm_group::<TokenSettingsRepresentation>())
        .merge(realm_group::<BruteForceRepresentation>())
        .merge(realm_group::<PasswordPolicyRepresentation>())
        .merge(realm_group::<OtpPolicyRepresentation>())
        .merge(group::<EventSettingsRepresentation, ViewEvents, ManageEvents>())
        .merge(realm_group::<AcrLevelsRepresentation>())
        .merge(realm_group::<UserProfileRepresentation>())
        .merge(realm_group::<DefaultClientScopesRepresentation>())
        .merge(realm_group::<DefaultGroupsRepresentation>())
}

fn realm_group<G: SettingsGroup + JsonSchema>() -> Api {
    group::<G, ViewRealm, ManageRealm>()
}

/// The routes of a settings group, read with `V` and replaced with `M`.
fn group<G, V, M>() -> Api
where
    G: SettingsGroup + JsonSchema,
    V: Permission + 'static,
    M: Permission + 'static,
{
    Api::new(tag::SETTINGS).route(
        &realm_route(&[segment::SETTINGS, G::SEGMENT]),
        get(
            read::<G, V>,
            Doc::new("Read a group of realm settings").ok::<G>(),
        )
        .put(
            replace::<G, M>,
            Doc::new("Replace a group of realm settings")
                .body::<G>()
                .ok::<G>(),
        ),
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
    body.verify(request.tx.as_ref(), request.context()).await?;
    let updated = body.apply(request.realm.clone())?;
    let stored = request.tx.realms().update(updated).await?;
    let response = G::read(&stored);
    let change = Change::update(AdminResource::Realm, &[segment::SETTINGS, G::SEGMENT])
        .with_representation(&response);
    request.with_realm(stored).commit([change]).await?;
    Ok(Json(response))
}
