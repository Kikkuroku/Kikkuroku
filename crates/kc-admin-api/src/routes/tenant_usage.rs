use axum::Json;
use kc_core::usage;

use super::tenant_route;
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::representation::TenantUsageRepresentation;
use crate::request::{TenantRequest, ViewRealms};
use crate::vocabulary::{segment, tag};

pub(super) fn routes() -> Api {
    Api::new(tag::TENANTS).route(
        &tenant_route(&[segment::USAGE]),
        get(
            tenant_usage,
            Doc::new("What the tenant holds against its quotas").ok::<TenantUsageRepresentation>(),
        ),
    )
}

/// Counted now, so the answer is outdated as soon as anything is created or deleted.
async fn tenant_usage(
    request: TenantRequest<ViewRealms>,
) -> Result<Json<TenantUsageRepresentation>, AdminError> {
    let quotas = request.state.quotas(&request.tenant);
    let used = usage(request.tx.as_ref()).await?;
    request.close().await?;
    Ok(Json(TenantUsageRepresentation::of(used, quotas)))
}
