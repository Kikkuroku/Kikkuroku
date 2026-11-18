use axum::Json;
use kc_model::{
    AdminEvent, AdminOperation, AdminResource, ClientIdentifier, EventId, EventKind, LoginEvent,
    Timestamp, UserId,
};
use kc_storage::{AdminEventQuery, LoginEventQuery, Position, ResourcePathPrefix};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::Params;
use crate::paging::{CursorPage, CursorParams, Keyset, LISTING};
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
                    .query::<CursorParams>()
                    .ok::<CursorPage<LoginEventRepresentation>>(),
            ),
        )
        .route(
            &realm_route(&[segment::ADMIN_EVENTS]),
            get(
                admin_events,
                Doc::new("Query admin events, newest first")
                    .query::<AdminEventFilter>()
                    .query::<CursorParams>()
                    .ok::<CursorPage<AdminEventRepresentation>>(),
            ),
        )
}

/// Where a listing of events stopped, as its cursor holds it.
type EventCursor = (Timestamp, EventId);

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
            ..Self::default()
        }
    }
}

/// Newest first; the cursor continues the listing.
async fn login_events(
    request: AdminRequest<ViewEvents>,
    Params(filter): Params<LoginEventFilter>,
    Params(page): Params<CursorParams>,
) -> Result<Json<CursorPage<LoginEventRepresentation>>, AdminError> {
    let keyset: Keyset<EventCursor> = page.keyset(LISTING)?;
    let query = LoginEventQuery {
        after: keyset.after.map(Position::from),
        ..filter.into()
    };
    let events = request
        .tx
        .events()
        .login_events(request.context(), &query, keyset.probe())
        .await?;
    request.close().await?;
    Ok(Json(keyset.finish(
        events,
        |event| (event.time, event.id),
        |event: LoginEvent| LoginEventRepresentation::from(&event),
    )?))
}

/// Unset filters match everything; `from` and `to` are inclusive.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct AdminEventFilter {
    operation: Option<AdminOperation>,
    resource: Option<AdminResource>,
    /// The events of this resource path and of the paths below it, whole segments only:
    /// `clients/{id}` matches `clients/{id}/roles/admin`, not another client's id starting the
    /// same way. The history of one entity.
    resource_path: Option<String>,
    actor: Option<UserId>,
    from: Option<Timestamp>,
    to: Option<Timestamp>,
}

impl From<AdminEventFilter> for AdminEventQuery {
    fn from(filter: AdminEventFilter) -> Self {
        Self {
            operations: filter.operation.into_iter().collect(),
            resources: filter.resource.into_iter().collect(),
            resource_path: filter
                .resource_path
                .as_deref()
                .and_then(ResourcePathPrefix::new),
            actor: filter.actor,
            from: filter.from,
            to: filter.to,
            ..Self::default()
        }
    }
}

/// Newest first; the cursor continues the listing.
async fn admin_events(
    request: AdminRequest<ViewEvents>,
    Params(filter): Params<AdminEventFilter>,
    Params(page): Params<CursorParams>,
) -> Result<Json<CursorPage<AdminEventRepresentation>>, AdminError> {
    let keyset: Keyset<EventCursor> = page.keyset(LISTING)?;
    let query = AdminEventQuery {
        after: keyset.after.map(Position::from),
        ..filter.into()
    };
    let events = request
        .tx
        .events()
        .admin_events(request.context(), &query, keyset.probe())
        .await?;
    request.close().await?;
    Ok(Json(keyset.finish(
        events,
        |event| (event.time, event.id),
        |event: AdminEvent| AdminEventRepresentation::from(&event),
    )?))
}
