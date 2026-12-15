use axum::Json;
use axum::http::StatusCode;
use kc_model::AdminResource;
use schemars::JsonSchema;
use serde::Deserialize;

use super::super::transfers::ExportParams;
use crate::error::AdminError;
use crate::extract::{Document, Ids, Params};
use crate::negotiation::{Accepted, Formatted};
use crate::request::{Change, ManageTenants, OperatorRequest};
use crate::transfer::{
    ImportStrategy, TenantDocument, TenantImport, TenantImportReport, export_tenant, import_tenant,
    tenant_with_hashed_passwords, tenant_within_one_import,
};
use crate::unheld::Unheld;

use super::{TenantPath, find, tenant_path};

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct TenantImportOptions {
    /// What happens to the blueprint's entities the realm documents name.
    #[serde(default)]
    strategy: ImportStrategy,
}

/// A new tenant with the realms of `document`, for moving tenants between installations.
pub(super) async fn import_document(
    unheld: Unheld<OperatorRequest<ManageTenants>, Document<TenantDocument>>,
) -> Result<(StatusCode, Json<TenantImportReport>), AdminError> {
    let (Document(document), reopening) = unheld.split();
    let Params(options): Params<TenantImportOptions> = reopening.extract().await?;
    tenant_within_one_import(&document)?;
    let document = tenant_with_hashed_passwords(document, reopening.state.hashing()).await?;
    let request = reopening.open().await?;
    let import = TenantImport {
        strategy: options.strategy,
        hashing: request.state.hashing(),
        verifiers: request.state.verifiers(),
        presets: request.state.presets(),
        validators: request.state.validators(),
        default_limits: request.state.default_limits(),
        components: request.state.components(),
        scanner: request.state.scanner(),
        now: request.now,
    };
    let (tenant, report) = Box::pin(import_tenant(
        request.state.store(),
        request.state.tenancy(),
        &document,
        import,
    ))
    .await?;
    let change = Change::create(AdminResource::Tenant, &tenant_path(&tenant.name))
        .with_representation(&report.tenant);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(report)))
}

/// The tenant with its realms, users and secrets as the parameters ask.
pub(super) async fn export_document(
    request: OperatorRequest<ManageTenants>,
    Ids(path): Ids<TenantPath>,
    Params(params): Params<ExportParams>,
    Accepted(format): Accepted,
) -> Result<Formatted<TenantDocument>, AdminError> {
    let tenant = find(&request, &path).await?;
    let document = export_tenant(
        request.state.store(),
        request.state.tenancy(),
        &tenant,
        params.options(),
    )
    .await?;
    request.close().await?;
    Ok(Formatted(format, document))
}
