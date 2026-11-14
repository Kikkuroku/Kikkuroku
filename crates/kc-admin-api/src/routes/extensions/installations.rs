use std::collections::BTreeMap;

use axum::Json;
use axum::http::StatusCode;
use kc_model::validation::{FieldPath, Refused};
use kc_model::{
    AdminResource, ExtensionSettings, Invalid, Quota, RealmExtension, RealmExtensionId,
};
use serde_json::Value;

use crate::components::InspectedComponent;
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::quota::admit;
use crate::representation::ExtensionRepresentation;
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::version::{Precondition, Versioned};
use crate::vocabulary::field;

use super::modules::inspected;
use super::{ExtensionPath, HOST_SETTING_END, HOST_SETTING_START, extension_path, find, refused};

/// Sorted by name.
pub(super) async fn list(
    request: AdminRequest<ViewRealm>,
) -> Result<Json<Vec<ExtensionRepresentation>>, AdminError> {
    let extensions = request.tx.extensions().list(request.context()).await?;
    request.close().await?;
    Ok(Json(
        extensions
            .iter()
            .map(ExtensionRepresentation::from)
            .collect(),
    ))
}

pub(super) async fn create(
    request: AdminRequest<ManageRealm>,
    Body(body): Body<ExtensionRepresentation>,
) -> Result<(StatusCode, Json<ExtensionRepresentation>), AdminError> {
    if request.state.components().provides(&body.name) {
        return Err(refused(
            FieldPath::member(field::NAME),
            field::SERVER_PROVIDER,
        ));
    }
    let (_, component) = inspected(&request, &body.module).await?;
    let settings = body
        .settings(component.as_ref(), &ExtensionSettings::default())
        .map_err(AdminError::validation)?;
    let quotas = request.state.quotas(&request.tenant);
    admit(request.tx.as_ref(), quotas, Quota::Extensions, 1).await?;
    let created = request
        .tx
        .extensions()
        .create(RealmExtension {
            enabled: body.enabled,
            settings,
            ..RealmExtension::new(
                RealmExtensionId::generate(),
                request.context(),
                body.name.clone(),
                body.module.clone(),
                request.now,
            )
        })
        .await?;
    let representation = ExtensionRepresentation::from(&created);
    let change = Change::create(AdminResource::Extension, &extension_path(&created.name))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

pub(super) async fn read(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<ExtensionPath>,
) -> Result<Versioned<ExtensionRepresentation>, AdminError> {
    let extension = find(&request, &path.extension).await?;
    request.close().await?;
    Versioned::new(ExtensionRepresentation::from(&extension))
}

pub(super) async fn update(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ExtensionPath>,
    precondition: Precondition,
    Body(body): Body<ExtensionRepresentation>,
) -> Result<Versioned<ExtensionRepresentation>, AdminError> {
    let existing = find(&request, &path.extension).await?;
    precondition.check(&ExtensionRepresentation::from(&existing))?;
    if body.name != existing.name {
        return Err(AdminError::validation(vec![Refused::new(
            FieldPath::member(field::NAME),
            Invalid::Immutable,
        )]));
    }
    let (_, component) = inspected(&request, &body.module).await?;
    let kept = if same_destination(&existing, &body, component.as_ref()) {
        existing.settings.clone()
    } else {
        ExtensionSettings {
            secrets: BTreeMap::new(),
            ..existing.settings.clone()
        }
    };
    let settings = body
        .settings(component.as_ref(), &kept)
        .map_err(AdminError::validation)?;
    let updated = request
        .tx
        .extensions()
        .update(RealmExtension {
            module: body.module.clone(),
            enabled: body.enabled,
            settings,
            updated_at: request.now,
            ..existing
        })
        .await?;
    let representation = ExtensionRepresentation::from(&updated);
    let change = Change::update(AdminResource::Extension, &extension_path(&updated.name))
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

/// Whether secret settings kept from `existing` go where they went: the same module, and the
/// same values of the settings the component's declared hosts name (`{setting}`).
fn same_destination(
    existing: &RealmExtension,
    body: &ExtensionRepresentation,
    component: &dyn InspectedComponent,
) -> bool {
    let named = component.installation_settings(Value::Object(body.settings.clone()));
    body.module == existing.module
        && component
            .description()
            .hosts
            .iter()
            .filter_map(|host| {
                host.strip_prefix(HOST_SETTING_START)
                    .and_then(|rest| rest.strip_suffix(HOST_SETTING_END))
            })
            .all(|setting| named.get(setting) == existing.settings.values.get(setting))
}

pub(super) async fn remove(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ExtensionPath>,
) -> Result<StatusCode, AdminError> {
    let removed = request
        .tx
        .extensions()
        .delete(request.context(), &path.extension)
        .await?;
    if !removed {
        return Err(AdminError::not_found());
    }
    request
        .commit([Change::delete(
            AdminResource::Extension,
            &extension_path(&path.extension),
        )])
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
