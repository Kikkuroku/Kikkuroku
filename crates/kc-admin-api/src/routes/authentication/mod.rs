mod bindings;
mod checks;
mod flows;

use axum::Json;
use kc_model::{AuthenticationFlow, AuthenticationFlowId, FlowKind};
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get, post};
use crate::error::AdminError;
use crate::representation::{
    FlowBindingsRepresentation, FlowCopy, FlowRepresentation, ProviderRepresentation,
};
use crate::request::{AdminRequest, ViewRealm};
use crate::violation::Refusal;
use crate::vocabulary::{capture, segment, tag};

use self::bindings::{bind, bindings};
use self::flows::{copy_flow, create_flow, list_flows, read_flow, remove_flow, update_flow};

#[derive(Debug, Deserialize)]
pub(super) struct FlowPath {
    flow: AuthenticationFlowId,
}

pub(super) fn routes() -> Api {
    let authentication = |rest: &[&str]| realm_route(&[&[segment::AUTHENTICATION], rest].concat());
    let flows = |rest: &[&str]| authentication(&[&[segment::FLOWS], rest].concat());
    Api::new(tag::AUTHENTICATION)
        .route(
            &flows(&[]),
            get(
                list_flows,
                Doc::new("List the realm's flows").ok::<Vec<FlowRepresentation>>(),
            )
            .post(
                create_flow,
                Doc::new("Create a flow, checked against the server's providers")
                    .body::<FlowRepresentation>()
                    .created::<FlowRepresentation>(),
            ),
        )
        .route(
            &flows(&[capture::FLOW]),
            get(
                read_flow,
                Doc::new("Read a flow")
                    .ok::<FlowRepresentation>()
                    .versioned(),
            )
            .put(
                update_flow,
                Doc::new("Replace a flow's alias, description and steps")
                    .body::<FlowRepresentation>()
                    .ok::<FlowRepresentation>()
                    .versioned(),
            )
            .delete(
                remove_flow,
                Doc::new("Delete a flow nothing is bound to").no_content(),
            ),
        )
        .route(
            &flows(&[capture::FLOW, segment::COPIES]),
            post(
                copy_flow,
                Doc::new("Copy a flow under another alias")
                    .body::<FlowCopy>()
                    .created::<FlowRepresentation>(),
            ),
        )
        .route(
            &authentication(&[segment::BINDINGS]),
            get(
                bindings,
                Doc::new("Read which flows the realm runs")
                    .ok::<FlowBindingsRepresentation>()
                    .versioned(),
            )
            .put(
                bind,
                Doc::new("Choose the flows the realm runs")
                    .body::<FlowBindingsRepresentation>()
                    .ok::<FlowBindingsRepresentation>()
                    .versioned(),
            ),
        )
        .route(
            &authentication(&[segment::PROVIDERS]),
            get(
                providers,
                Doc::new("List the flow step providers the server offers")
                    .ok::<Vec<ProviderRepresentation>>(),
            ),
        )
}

pub(super) async fn find<P>(
    request: &AdminRequest<P>,
    id: AuthenticationFlowId,
) -> Result<AuthenticationFlow, AdminError> {
    request
        .tx
        .authentication_flows()
        .get(request.context(), id)
        .await?
        .ok_or_else(AdminError::not_found)
}

/// Refuses built-in and client authentication flows.
pub(super) fn editable(flow: AuthenticationFlow) -> Result<AuthenticationFlow, AdminError> {
    match (flow.built_in, flow.kind) {
        (true, _) => Err(AdminError::conflict(&Refusal::BuiltIn)),
        (false, FlowKind::Client) => Err(AdminError::conflict(&Refusal::ClientFlow)),
        (false, FlowKind::User) => Ok(flow),
    }
}

pub(super) async fn providers(
    request: AdminRequest<ViewRealm>,
) -> Result<Json<Vec<ProviderRepresentation>>, AdminError> {
    let providers = ProviderRepresentation::all(request.state.authenticators());
    request.close().await?;
    Ok(Json(providers))
}

pub(super) fn flow_path(id: AuthenticationFlowId) -> [String; 3] {
    [
        segment::AUTHENTICATION.to_owned(),
        segment::FLOWS.to_owned(),
        id.to_string(),
    ]
}
