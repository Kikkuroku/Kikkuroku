mod documents;
mod entries;

use axum::Json;
use kc_model::validation::Refused;
use kc_model::{Invalid, Tenant, TenantName};
use schemars::JsonSchema;
use serde::Deserialize;

use super::tenant_route;
use super::transfers::ExportParams;
use crate::api::{Api, DOCUMENTS, Doc, get, post};
use crate::error::AdminError;
use crate::paging::{PageParams, Paged};
use crate::representation::{NewTenant, ServerInfoRepresentation, TenantRepresentation};
use crate::request::{OperatorRequest, ViewTenants};
use crate::transfer::{TenantDocument, TenantImportReport};
use crate::vocabulary::{capture, field, segment, tag};

use self::documents::{TenantImportOptions, export_document, import_document};
use self::entries::{create, list, read, remove, update};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct TenantPath {
    managed_tenant: String,
}

pub(super) fn routes() -> Api {
    Api::new(tag::TENANTS)
        .route(
            &tenant_route(&[segment::SERVER_INFO]),
            get(
                server_info,
                Doc::new("What the installation runs and supports")
                    .ok::<ServerInfoRepresentation>(),
            ),
        )
        .route(
            &tenant_route(&[segment::TENANTS]),
            get(
                list,
                Doc::new("List the installation's tenants")
                    .query::<PageParams>()
                    .ok::<Paged<TenantRepresentation>>(),
            )
            .post(
                create,
                Doc::new(
                    "Create a tenant with its admin realm and, optionally, its first \
                     administrator",
                )
                .body::<NewTenant>()
                .created::<TenantRepresentation>(),
            ),
        )
        .route(
            &tenant_route(&[segment::TENANT_IMPORTS]),
            post(
                import_document,
                Doc::new(
                    "Create a tenant with its realms from a tenant document; the tenant is \
                     deleted again when a realm cannot be imported",
                )
                .query::<TenantImportOptions>()
                .body_in::<TenantDocument>(DOCUMENTS)
                .created::<TenantImportReport>(),
            ),
        )
        .route(
            &tenant_route(&[segment::TENANTS, capture::MANAGED_TENANT, segment::DOCUMENT]),
            get(
                export_document,
                Doc::new("The tenant with every realm as a tenant document")
                    .query::<ExportParams>()
                    .ok_in::<TenantDocument>(DOCUMENTS),
            ),
        )
        .route(
            &tenant_route(&[segment::TENANTS, capture::MANAGED_TENANT]),
            get(
                read,
                Doc::new("Read a tenant")
                    .ok::<TenantRepresentation>()
                    .versioned(),
            )
            .put(
                update,
                Doc::new("Rename for display, suspend or resume a tenant")
                    .body::<TenantRepresentation>()
                    .ok::<TenantRepresentation>()
                    .versioned(),
            )
            .delete(
                remove,
                Doc::new("Delete a tenant with everything it holds").no_content(),
            ),
        )
}

async fn server_info(
    request: OperatorRequest<ViewTenants>,
) -> Result<Json<ServerInfoRepresentation>, AdminError> {
    let info =
        ServerInfoRepresentation::of(request.state.authenticators(), request.state.providers());
    request.close().await?;
    Ok(Json(info))
}

/// Refuses domains the server answers itself, e.g. below its domain for tenants.
pub(super) fn unreserved<P>(
    request: &OperatorRequest<P>,
    tenant: &Tenant,
) -> Result<(), AdminError> {
    let reserved: Vec<String> = tenant
        .domains
        .hosts()
        .filter(|domain| request.state.tenancy().reserves(domain))
        .map(ToString::to_string)
        .collect();
    if reserved.is_empty() {
        Ok(())
    } else {
        Err(AdminError::validation(vec![
            Refused::new(field::DOMAINS, Invalid::Reserved).with_parameters(reserved),
        ]))
    }
}

pub(super) async fn find<P>(
    request: &OperatorRequest<P>,
    path: &TenantPath,
) -> Result<Tenant, AdminError> {
    let name = TenantName::parse(&path.managed_tenant).map_err(|_| AdminError::not_found())?;
    let sys = request.state.store().begin_system().await?;
    let tenant = sys.tenants().get_by_name(&name).await?;
    sys.rollback().await?;
    tenant.ok_or_else(AdminError::not_found)
}

/// The resource path of a tenant, below the system tenant.
pub(super) fn tenant_path(name: &TenantName) -> [&str; 2] {
    [segment::TENANTS, name.as_str()]
}
