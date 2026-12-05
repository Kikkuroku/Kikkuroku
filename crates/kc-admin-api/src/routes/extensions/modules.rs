use std::sync::Arc;

use axum::Json;
use axum::http::StatusCode;
use kc_crypto::fingerprint;
use kc_model::validation::FieldPath;
use kc_model::{AdminResource, ExtensionModule, ModuleHash, Quota, SaturatingTime};

use crate::components::InspectedComponent;
use crate::error::AdminError;
use crate::extract::{Ids, WasmModule};
use crate::quota::admit;
use crate::representation::ExtensionModuleRepresentation;
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::scanning::admitted;
use crate::vocabulary::field;

use super::{ModulePath, UNUSED_MODULES_KEPT, module_path, refused};

/// The component of the module `hash` the realm holds, compiled.
pub(super) async fn inspected<P>(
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
        .inspect(request.context().tenant_id(), hash, module.bytes.clone())
        .await
        .map_err(|reason| refused(at(), &reason))?;
    Ok((module, component))
}

/// Stores the uploaded module once its component compiles and describes itself, within the
/// tenant's quota of module bytes; modules uploaded more than an hour ago that no installation
/// runs go first. The quota is asked before anything compiles, so a tenant at its quota costs
/// the server no compilation.
pub(super) async fn upload(
    request: AdminRequest<ManageRealm>,
    WasmModule(bytes): WasmModule,
) -> Result<(StatusCode, Json<ExtensionModuleRepresentation>), AdminError> {
    let bytes = bytes.to_vec();
    admitted(request.state.scanner(), &bytes).await?;
    let hash: ModuleHash = fingerprint(&bytes)
        .parse()
        .map_err(|_| AdminError::invalid_request("the module's hash is malformed"))?;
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
    let component = request
        .state
        .components()
        .inspect(request.context().tenant_id(), &hash, bytes.clone())
        .await
        .map_err(|reason| refused(FieldPath::member(field::MODULE), &reason))?;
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

pub(super) async fn describe(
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
