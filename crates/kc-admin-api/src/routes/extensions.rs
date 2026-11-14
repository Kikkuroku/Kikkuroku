use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::http::StatusCode;
use chrono::TimeDelta;
use kc_crypto::fingerprint;
use kc_model::validation::{FieldPath, Refused};
use kc_model::{
    AdminResource, ExtensionModule, ExtensionSettings, Invalid, ModuleHash, ProviderId, Quota,
    RealmExtension, RealmExtensionId, SaturatingTime,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use super::realm_route;
use crate::api::{Api, Binary, Doc, WASM_MODULE, get, post};
use crate::components::InspectedComponent;
use crate::error::AdminError;
use crate::extract::{Body, Ids, WasmModule};
use crate::quota::admit;
use crate::representation::{ExtensionModuleRepresentation, ExtensionRepresentation};
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::scanning::admitted;
use crate::version::{Precondition, Versioned};
use crate::vocabulary::{capture, field, segment, tag};

/// How long an uploaded module waits for an installation before later uploads delete it.
const UNUSED_MODULES_KEPT: TimeDelta = TimeDelta::hours(1);
/// Around the setting a declared host stands for, as `{url}`.
const HOST_SETTING_START: char = '{';
const HOST_SETTING_END: char = '}';

#[derive(Debug, Deserialize, JsonSchema)]
struct ModulePath {
    module: ModuleHash,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ExtensionPath {
    extension: ProviderId,
}

pub(super) fn routes() -> Api {
    Api::new(tag::EXTENSIONS)
        .route(
            &realm_route(&[segment::EXTENSION_MODULES]),
            post(
                upload,
                Doc::new("Upload a WebAssembly component's module")
                    .body_in::<Binary>(WASM_MODULE)
                    .created::<ExtensionModuleRepresentation>(),
            ),
        )
        .route(
            &realm_route(&[segment::EXTENSION_MODULES, capture::MODULE]),
            get(
                describe,
                Doc::new("Describe an uploaded module").ok::<ExtensionModuleRepresentation>(),
            ),
        )
        .route(
            &realm_route(&[segment::EXTENSIONS]),
            get(
                list,
                Doc::new("List the realm's WebAssembly components")
                    .ok::<Vec<ExtensionRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Install a WebAssembly component in the realm")
                    .body::<ExtensionRepresentation>()
                    .created::<ExtensionRepresentation>(),
            ),
        )
        .route(
            &realm_route(&[segment::EXTENSIONS, capture::EXTENSION]),
            get(
                read,
                Doc::new("Read a WebAssembly component of the realm")
                    .ok::<ExtensionRepresentation>()
                    .versioned(),
            )
            .put(
                update,
                Doc::new("Update a WebAssembly component of the realm")
                    .body::<ExtensionRepresentation>()
                    .ok::<ExtensionRepresentation>()
                    .versioned(),
            )
            .delete(
                remove,
                Doc::new("Remove a WebAssembly component from the realm").no_content(),
            ),
        )
}

fn refused(at: FieldPath, reason: &str) -> AdminError {
    AdminError::validation(vec![Refused::new(
        at,
        Invalid::Malformed {
            reason: reason.to_owned(),
        },
    )])
}

fn module_path(hash: &ModuleHash) -> [String; 2] {
    [segment::EXTENSION_MODULES.to_owned(), hash.to_string()]
}

fn extension_path(name: &ProviderId) -> [String; 2] {
    [segment::EXTENSIONS.to_owned(), name.to_string()]
}

/// The component of the module `hash` the realm holds, compiled.
async fn inspected<P>(
    request: &AdminRequest<P>,
    hash: &ModuleHash,
) -> Result<(ExtensionModule, Arc<dyn InspectedComponent>), AdminError> {
    let at = || FieldPath::member(field::MODULE);
    let module = request
        .tx
        .extensions()
        .get_module(request.context(), hash)
        .await?
        .ok_or_else(|| refused(at(), field::UNKNOWN_MODULE))?;
    let component = request
        .state
        .components()
        .inspect(hash, module.bytes.clone())
        .await
        .map_err(|reason| refused(at(), &reason))?;
    Ok((module, component))
}

/// Stores the uploaded module once its component compiles and describes itself, within the
/// tenant's quota of module bytes; modules uploaded more than an hour ago that no installation
/// runs go first.
async fn upload(
    request: AdminRequest<ManageRealm>,
    WasmModule(bytes): WasmModule,
) -> Result<(StatusCode, Json<ExtensionModuleRepresentation>), AdminError> {
    let bytes = bytes.to_vec();
    admitted(request.state.scanner(), &bytes).await?;
    let hash: ModuleHash = fingerprint(&bytes)
        .parse()
        .map_err(|_| AdminError::invalid_request("the module's hash is malformed"))?;
    let component = request
        .state
        .components()
        .inspect(&hash, bytes.clone())
        .await
        .map_err(|reason| refused(FieldPath::member(field::MODULE), &reason))?;
    let size = bytes.len();
    let extensions = request.tx.extensions();
    extensions
        .delete_unused_modules(
            request.context(),
            request.now.saturating_sub(UNUSED_MODULES_KEPT),
        )
        .await?;
    if extensions
        .get_module(request.context(), &hash)
        .await?
        .is_none()
    {
        let quotas = request.state.quotas(&request.tenant);
        let more = u64::try_from(size).unwrap_or(u64::MAX);
        admit(
            request.tx.as_ref(),
            quotas,
            Quota::ExtensionModuleBytes,
            more,
        )
        .await?;
    }
    extensions
        .put_module(ExtensionModule::new(
            request.context(),
            hash.clone(),
            bytes,
            request.now,
        ))
        .await?;
    let representation = ExtensionModuleRepresentation {
        hash: hash.clone(),
        size,
        component: component.description(),
    };
    let change = Change::create(AdminResource::Extension, &module_path(&hash))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn describe(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<ModulePath>,
) -> Result<Json<ExtensionModuleRepresentation>, AdminError> {
    let (module, component) = inspected(&request, &path.module)
        .await
        .map_err(|_| AdminError::not_found())?;
    request.close().await?;
    Ok(Json(ExtensionModuleRepresentation {
        hash: module.hash,
        size: module.bytes.len(),
        component: component.description(),
    }))
}

/// Sorted by name.
async fn list(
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

async fn create(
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

async fn find<P>(
    request: &AdminRequest<P>,
    name: &ProviderId,
) -> Result<RealmExtension, AdminError> {
    request
        .tx
        .extensions()
        .get_by_name(request.context(), name)
        .await?
        .ok_or_else(AdminError::not_found)
}

async fn read(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<ExtensionPath>,
) -> Result<Versioned<ExtensionRepresentation>, AdminError> {
    let extension = find(&request, &path.extension).await?;
    request.close().await?;
    Versioned::new(ExtensionRepresentation::from(&extension))
}

async fn update(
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

async fn remove(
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
