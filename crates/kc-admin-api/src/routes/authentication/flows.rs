use axum::Json;
use axum::http::StatusCode;
use kc_model::{AdminResource, AuthenticationFlow, AuthenticationFlowId, FlowKind, FlowStepId};

use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{FlowCopy, FlowRepresentation, renumbered};
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;

use super::checks::checked;
use super::{FlowPath, editable, find, flow_path};

pub(super) async fn list_flows(
    request: AdminRequest<ViewRealm>,
) -> Result<Json<Vec<FlowRepresentation>>, AdminError> {
    let flows = request
        .tx
        .authentication_flows()
        .list(request.context())
        .await?;
    request.close().await?;
    Ok(Json(flows.iter().map(FlowRepresentation::from).collect()))
}

pub(super) async fn read_flow(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<FlowPath>,
) -> Result<Versioned<FlowRepresentation>, AdminError> {
    let flow = find(&request, path.flow).await?;
    request.close().await?;
    Versioned::new(FlowRepresentation::from(&flow))
}

/// A user flow; client authentication flows are built in.
pub(super) async fn create_flow(
    request: AdminRequest<ManageRealm>,
    Body(body): Body<FlowRepresentation>,
) -> Result<(StatusCode, Json<FlowRepresentation>), AdminError> {
    let base = AuthenticationFlow::new(
        AuthenticationFlowId::generate(),
        request.context(),
        body.alias.clone(),
        FlowKind::User,
    );
    let flow = checked(&request, body.apply(&base, &mut FlowStepId::generate)?).await?;
    let created = request.tx.authentication_flows().create(flow).await?;
    let representation = FlowRepresentation::from(&created);
    let change = Change::create(AdminResource::AuthenticationFlow, &flow_path(created.id))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

pub(super) async fn update_flow(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<FlowPath>,
    precondition: Precondition,
    Body(body): Body<FlowRepresentation>,
) -> Result<Versioned<FlowRepresentation>, AdminError> {
    let existing = editable(find(&request, path.flow).await?)?;
    precondition.check(&FlowRepresentation::from(&existing))?;
    let flow = checked(&request, body.apply(&existing, &mut FlowStepId::generate)?).await?;
    let updated = request.tx.authentication_flows().update(flow).await?;
    let representation = FlowRepresentation::from(&updated);
    let change = Change::update(AdminResource::AuthenticationFlow, &flow_path(updated.id))
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

/// Storage refuses flows bound to the realm, a client or an identity provider.
pub(super) async fn remove_flow(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<FlowPath>,
) -> Result<StatusCode, AdminError> {
    let flow = editable(find(&request, path.flow).await?)?;
    request
        .tx
        .authentication_flows()
        .delete(request.context(), flow.id)
        .await?;
    let change = Change::delete(AdminResource::AuthenticationFlow, &flow_path(flow.id));
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The copy is not built in and has fresh step ids.
pub(super) async fn copy_flow(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<FlowPath>,
    Body(body): Body<FlowCopy>,
) -> Result<(StatusCode, Json<FlowRepresentation>), AdminError> {
    let original = find(&request, path.flow).await?;
    if original.kind == FlowKind::Client {
        return Err(AdminError::conflict(&Refusal::ClientFlow));
    }
    let copy = AuthenticationFlow {
        description: body.description.or(original.description.clone()),
        ..AuthenticationFlow::new(
            AuthenticationFlowId::generate(),
            request.context(),
            body.alias,
            original.kind,
        )
        .with_steps(renumbered(&original.steps, &mut FlowStepId::generate))
    };
    let created = request.tx.authentication_flows().create(copy).await?;
    let representation = FlowRepresentation::from(&created);
    let change = Change::create(AdminResource::AuthenticationFlow, &flow_path(created.id))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}
