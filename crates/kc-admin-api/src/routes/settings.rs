use kc_model::AdminResource;

use super::realm_route;
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::Body;
use crate::representation::settings::{
    AccountSettingsRepresentation, AcrLevelsRepresentation, AdminSettingsRepresentation,
    BruteForceRepresentation, ClientPoliciesRepresentation, ClientRegistrationRepresentation,
    DefaultClientScopesRepresentation, DefaultGroupsRepresentation, EmailSettingsRepresentation,
    EventSettingsRepresentation, LocaleSettingsRepresentation, LoginSettingsRepresentation,
    OAuthPoliciesRepresentation, OtpPolicyRepresentation, PasswordPolicyRepresentation,
    SecurityHeadersRepresentation, SessionSettingsRepresentation, SettingsGroup,
    ThemeSettingsRepresentation, TokenSettingsRepresentation, UserProfileRepresentation,
    WebAuthnSettingsRepresentation,
};
use crate::request::{
    AdminRequest, AdministerRealm, Change, ManageEvents, ManageRealm, Permission, ViewEvents,
    ViewRealm,
};
use crate::usage::check_uses;
use crate::version::{Precondition, Versioned};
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
        .merge(realm_group::<EmailSettingsRepresentation>())
        .merge(realm_group::<AccountSettingsRepresentation>())
        .merge(group::<
            AdminSettingsRepresentation,
            ViewRealm,
            AdministerRealm,
        >())
        .merge(realm_group::<LocaleSettingsRepresentation>())
        .merge(realm_group::<SecurityHeadersRepresentation>())
        .merge(realm_group::<WebAuthnSettingsRepresentation>())
        .merge(realm_group::<OAuthPoliciesRepresentation>())
        .merge(realm_group::<ClientRegistrationRepresentation>())
        .merge(realm_group::<ClientPoliciesRepresentation>())
        .merge(realm_group::<ThemeSettingsRepresentation>())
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
            Doc::new("Read a group of realm settings")
                .ok::<G>()
                .versioned(),
        )
        .put(
            replace::<G, M>,
            Doc::new("Replace a group of realm settings")
                .body::<G>()
                .ok::<G>()
                .versioned(),
        ),
    )
}

async fn read<G: SettingsGroup, V: Permission>(
    request: AdminRequest<V>,
) -> Result<Versioned<G>, AdminError> {
    let settings = G::read(&request.realm);
    request.close().await?;
    Versioned::new(settings)
}

async fn replace<G: SettingsGroup, M: Permission>(
    request: AdminRequest<M>,
    precondition: Precondition,
    Body(body): Body<G>,
) -> Result<Versioned<G>, AdminError> {
    precondition.check(&G::read(&request.realm))?;
    body.verify(
        request.tx.as_ref(),
        request.context(),
        &request.actor,
        request.now,
    )
    .await?;
    check_uses(&request, body.component_uses()).await?;
    let updated = body.apply(request.realm.clone())?;
    let stored = request.tx.realms().update(updated).await?;
    let response = G::read(&stored);
    let change = Change::update(AdminResource::Realm, &[segment::SETTINGS, G::SEGMENT])
        .with_representation(&response);
    request.with_realm(stored).commit([change]).await?;
    Versioned::new(response)
}
