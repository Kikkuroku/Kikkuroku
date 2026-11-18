use axum::Json;
use chrono::TimeDelta;

use super::tenant_route;
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::representation::ClusterRepresentation;
use crate::request::{OperatorRequest, ViewTenants};
use crate::vocabulary::{segment, tag};

/// How recent an instance's report must be for the instance to be listed.
const RECENT: TimeDelta = TimeDelta::minutes(5);

pub(super) fn routes() -> Api {
    Api::new(tag::TENANTS).route(
        &tenant_route(&[segment::CLUSTER]),
        get(
            cluster,
            Doc::new("The instances sharing the storage, as they last reported")
                .ok::<ClusterRepresentation>(),
        ),
    )
}

async fn cluster(
    request: OperatorRequest<ViewTenants>,
) -> Result<Json<ClusterRepresentation>, AdminError> {
    let now = request.now;
    let since = now.checked_sub_signed(RECENT).unwrap_or(now);
    let sys = request.state.store().begin_system().await?;
    let reports = sys.instance_reports().list(since).await;
    let leases = sys.job_leases().list().await;
    sys.rollback().await?;
    request.close().await?;
    Ok(Json(ClusterRepresentation::of(reports?, &leases?, now)))
}
