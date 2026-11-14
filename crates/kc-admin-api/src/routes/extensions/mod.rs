mod installations;
mod modules;

use chrono::TimeDelta;
use kc_model::validation::{FieldPath, Refused};
use kc_model::{Invalid, ModuleHash, ProviderId, RealmExtension};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Binary, Doc, WASM_MODULE, get, post};
use crate::error::AdminError;
use crate::representation::{ExtensionModuleRepresentation, ExtensionRepresentation};
use crate::request::AdminRequest;
use crate::vocabulary::{capture, segment, tag};

use self::installations::{create, list, read, remove, update};
use self::modules::{describe, upload};

/// How long an uploaded module waits for an installation before later uploads delete it.
pub(super) const UNUSED_MODULES_KEPT: TimeDelta = TimeDelta::hours(1);

/// Around the setting a declared host stands for, as `{url}`.
pub(super) const HOST_SETTING_START: char = '{';

pub(super) const HOST_SETTING_END: char = '}';

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct ModulePath {
    module: ModuleHash,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct ExtensionPath {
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

pub(super) fn refused(at: FieldPath, reason: &str) -> AdminError {
    AdminError::validation(vec![Refused::new(
        at,
        Invalid::Malformed {
            reason: reason.to_owned(),
        },
    )])
}

pub(super) fn module_path(hash: &ModuleHash) -> [String; 2] {
    [segment::EXTENSION_MODULES.to_owned(), hash.to_string()]
}

pub(super) fn extension_path(name: &ProviderId) -> [String; 2] {
    [segment::EXTENSIONS.to_owned(), name.to_string()]
}

pub(super) async fn find<P>(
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
