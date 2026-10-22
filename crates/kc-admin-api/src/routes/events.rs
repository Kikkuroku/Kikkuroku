use axum::routing::get;
use axum::{Json, Router};
use kc_model::{AdminEvent, AdminOperation, AdminResource, Timestamp, UserId};
use kc_storage::AdminEventQuery;
use serde::Deserialize;

use super::realm_route;
use crate::error::AdminError;
use crate::extract::Params;
use crate::paging::{PageParams, Paged};
use crate::representation::AdminEventRepresentation;
use crate::request::{AdminRequest, ViewEvents};
use crate::state::AdminState;
use crate::vocabulary::segment;

pub(super) fn routes() -> Router<AdminState> {
    Router::new().route(&realm_route(&[segment::ADMIN_EVENTS]), get(admin_events))
}

/// Unset filters match everything; `from` and `to` are inclusive.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdminEventFilter {
    operation: Option<AdminOperation>,
    resource: Option<AdminResource>,
    actor: Option<UserId>,
    from: Option<Timestamp>,
    to: Option<Timestamp>,
}

impl From<AdminEventFilter> for AdminEventQuery {
    fn from(filter: AdminEventFilter) -> Self {
        Self {
            operations: filter.operation.into_iter().collect(),
            resources: filter.resource.into_iter().collect(),
            actor: filter.actor,
            from: filter.from,
            to: filter.to,
        }
    }
}

/// Newest first.
async fn admin_events(
    request: AdminRequest<ViewEvents>,
    Params(filter): Params<AdminEventFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<AdminEventRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let events = request
        .tx
        .events()
        .admin_events(request.context(), &filter.into(), paging.probe())
        .await?;
    request.close().await?;
    Ok(Json(paging.finish(events, |event: AdminEvent| {
        AdminEventRepresentation::from(&event)
    })))
}
