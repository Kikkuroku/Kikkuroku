use axum::Json;
use kc_model::{
    AdminEvent, AdminOperation, AdminResource, ClientIdentifier, EventKind, LoginEvent, Timestamp,
    UserId,
};
use kc_storage::{AdminEventQuery, LoginEventQuery};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::Params;
use crate::paging::{PageParams, Paged};
use crate::representation::{AdminEventRepresentation, LoginEventRepresentation};
use crate::request::{AdminRequest, ViewEvents};
use crate::vocabulary::{segment, tag};

pub(super) fn routes() -> Api {
    Api::new(tag::EVENTS)
        .route(
            &realm_route(&[segment::EVENTS]),
            get(
                login_events,
                Doc::new("Query login events, newest first")
                    .query::<LoginEventFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<LoginEventRepresentation>>(),
            ),
        )
        .route(
            &realm_route(&[segment::ADMIN_EVENTS]),
            get(
                admin_events,
                Doc::new("Query admin events, newest first")
                    .query::<AdminEventFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<AdminEventRepresentation>>(),
            ),
        )
}

/// Unset filters match everything; `from` and `to` are inclusive.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct LoginEventFilter {
    kind: Option<EventKind>,
    user: Option<UserId>,
    client: Option<ClientIdentifier>,
    from: Option<Timestamp>,
    to: Option<Timestamp>,
}

impl From<LoginEventFilter> for LoginEventQuery {
    fn from(filter: LoginEventFilter) -> Self {
        Self {
            kinds: filter.kind.into_iter().collect(),
            user: filter.user,
            client: filter.client,
            from: filter.from,
            to: filter.to,
        }
    }
}

/// Newest first.
async fn login_events(
    request: AdminRequest<ViewEvents>,
    Params(filter): Params<LoginEventFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<LoginEventRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let events = request
        .tx
        .events()
        .login_events(request.context(), &filter.into(), paging.probe())
        .await?;
    request.close().await?;
    Ok(Json(paging.finish(events, |event: LoginEvent| {
        LoginEventRepresentation::from(&event)
    })))
}

/// Unset filters match everything; `from` and `to` are inclusive.
#[derive(Debug, Default, Deserialize, JsonSchema)]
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
