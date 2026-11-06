use std::collections::BTreeMap;

use axum::Json;
use axum::http::StatusCode;
use kc_authn::RequiredActions;
use kc_model::validation::Refused;
use kc_model::{AdminResource, Alias, RequiredActionId};
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get, put};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{
    RequiredActionChange, RequiredActionRegistration, RequiredActionRepresentation,
};
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::usage::{RealmInstallations, usage};
use crate::violation::Refusal;
use crate::vocabulary::{capture, field, segment, tag};

#[derive(Debug, Deserialize)]
struct ActionPath {
    action: Alias,
}

pub(super) fn routes() -> Api {
    let actions = |rest: &[&str]| {
        realm_route(&[&[segment::AUTHENTICATION, segment::REQUIRED_ACTIONS], rest].concat())
    };
    Api::new(tag::AUTHENTICATION)
        .route(
            &actions(&[]),
            get(
                required_actions,
                Doc::new("List the required actions, in order")
                    .ok::<Vec<RequiredActionRepresentation>>(),
            )
            .post(
                register,
                Doc::new(
                    "Register a required action of a provider the server offers or of one of \
                     the realm's installations",
                )
                .body::<RequiredActionRegistration>()
                .created::<RequiredActionRepresentation>(),
            ),
        )
        .route(
            &actions(&[capture::ACTION]),
            put(
                change_required_action,
                Doc::new("Enable, order or configure a required action")
                    .body::<RequiredActionChange>()
                    .ok::<RequiredActionRepresentation>(),
            )
            .delete(
                unregister,
                Doc::new("Remove a required action that is not built in").no_content(),
            ),
        )
}

/// By priority, lowest first.
async fn required_actions(
    request: AdminRequest<ViewRealm>,
) -> Result<Json<Vec<RequiredActionRepresentation>>, AdminError> {
    let actions = request
        .tx
        .required_actions()
        .list(request.context())
        .await?;
    request.close().await?;
    let ordered: BTreeMap<(i32, Alias), RequiredActionRepresentation> = actions
        .iter()
        .map(|action| {
            (
                (action.priority, action.alias.clone()),
                RequiredActionRepresentation::from(action),
            )
        })
        .collect();
    Ok(Json(ordered.into_values().collect()))
}

/// The alias is unique within the realm.
async fn register(
    request: AdminRequest<ManageRealm>,
    Body(body): Body<RequiredActionRegistration>,
) -> Result<(StatusCode, Json<RequiredActionRepresentation>), AdminError> {
    let offered = request
        .state
        .required_actions()
        .ids()
        .any(|id| *id == body.provider);
    match installations(&request)
        .action(request.state.required_actions(), &body.provider)
        .await?
    {
        Some(component) => usage(component.as_ref(), &body.config)?,
        None if offered => {}
        None => {
            let unknown = Refused::new(field::PROVIDER, Refusal::UnknownProvider);
            return Err(AdminError::validation([unknown].into_iter().collect()));
        }
    }
    let last = request
        .tx
        .required_actions()
        .list(request.context())
        .await?
        .iter()
        .map(|action| action.priority)
        .max();
    let action = body.action(RequiredActionId::generate(), request.context(), last)?;
    let created = request.tx.required_actions().create(action).await?;
    let representation = RequiredActionRepresentation::from(&created);
    let change = Change::create(AdminResource::RequiredAction, &action_path(&created.alias))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

/// The settings of an action of one of the realm's installations are checked against its
/// usage schema.
async fn change_required_action(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ActionPath>,
    Body(body): Body<RequiredActionChange>,
) -> Result<Json<RequiredActionRepresentation>, AdminError> {
    let action = request
        .tx
        .required_actions()
        .get_by_alias(request.context(), &path.action)
        .await?
        .ok_or_else(AdminError::not_found)?;
    let installed = installations(&request)
        .action(request.state.required_actions(), &action.provider)
        .await?;
    if let Some(component) = installed {
        usage(component.as_ref(), &body.config)?;
    }
    let updated = request
        .tx
        .required_actions()
        .update(body.apply(action)?)
        .await?;
    let representation = RequiredActionRepresentation::from(&updated);
    let change = Change::update(AdminResource::RequiredAction, &action_path(&updated.alias))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok(Json(representation))
}

/// Built-in actions stay; they can be disabled.
async fn unregister(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ActionPath>,
) -> Result<StatusCode, AdminError> {
    let action = request
        .tx
        .required_actions()
        .get_by_alias(request.context(), &path.action)
        .await?
        .ok_or_else(AdminError::not_found)?;
    if RequiredActions::built_in()
        .ids()
        .any(|id| *id == action.provider)
    {
        return Err(AdminError::conflict(&Refusal::BuiltIn));
    }
    request
        .tx
        .required_actions()
        .delete(request.context(), action.id)
        .await?;
    request
        .commit([Change::delete(
            AdminResource::RequiredAction,
            &action_path(&action.alias),
        )])
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn installations<P>(request: &AdminRequest<P>) -> RealmInstallations<'_> {
    RealmInstallations {
        tx: request.tx.as_ref(),
        realm: request.context(),
        components: request.state.components(),
    }
}

fn action_path(alias: &Alias) -> [&str; 3] {
    [
        segment::AUTHENTICATION,
        segment::REQUIRED_ACTIONS,
        alias.as_str(),
    ]
}
