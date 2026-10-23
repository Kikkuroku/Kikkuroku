use std::collections::BTreeMap;

use axum::Json;
use axum::http::StatusCode;
use kc_authn::{FlowProblem, StepProblem};
use kc_model::{
    AdminResource, Alias, AuthenticationFlow, AuthenticationFlowId, FlowKind, FlowStepId, Realm,
};
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get, post, put};
use crate::error::{AdminError, FieldError, FieldErrors};
use crate::extract::{Body, Ids};
use crate::representation::{
    FlowBindingsRepresentation, FlowCopy, FlowRepresentation, ProviderRepresentation,
    RequiredActionChange, RequiredActionRepresentation, renumbered,
};
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::vocabulary::separator::{FIELD, INDEX_CLOSE, INDEX_OPEN};
use crate::vocabulary::{capture, field, segment, tag};

const BUILT_IN: &str = "built-in flows cannot be changed or deleted; copy one instead";
const CLIENT_FLOW: &str = "client authentication flows are built in";
const UNKNOWN_FLOW: &str = "unknown flow";
const WRONG_KIND: &str = "a flow of another kind";
const UNKNOWN_PROVIDER: &str = "no provider is registered under this id";
const FORM_AS_STEP: &str = "a form renders a sub-flow; set it as the sub-flow's form";
const CONDITION_OUTSIDE: &str = "conditions belong in conditional sub-flows";
const FORM_ACTION_OUTSIDE: &str = "form actions belong in sub-flows rendered by a form";
const NOT_A_FORM_ACTION: &str = "a sub-flow rendered by a form holds form actions only";
const NOT_A_FORM: &str = "not a form provider";

#[derive(Debug, Deserialize)]
struct FlowPath {
    flow: AuthenticationFlowId,
}

#[derive(Debug, Deserialize)]
struct ActionPath {
    action: Alias,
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
                Doc::new("Read a flow").ok::<FlowRepresentation>(),
            )
            .put(
                update_flow,
                Doc::new("Replace a flow's alias, description and steps")
                    .body::<FlowRepresentation>()
                    .ok::<FlowRepresentation>(),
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
                Doc::new("Read which flows the realm runs").ok::<FlowBindingsRepresentation>(),
            )
            .put(
                bind,
                Doc::new("Choose the flows the realm runs")
                    .body::<FlowBindingsRepresentation>()
                    .ok::<FlowBindingsRepresentation>(),
            ),
        )
        .route(
            &authentication(&[segment::REQUIRED_ACTIONS]),
            get(
                required_actions,
                Doc::new("List the required actions, in order")
                    .ok::<Vec<RequiredActionRepresentation>>(),
            ),
        )
        .route(
            &authentication(&[segment::REQUIRED_ACTIONS, capture::ACTION]),
            put(
                change_required_action,
                Doc::new("Enable, order or configure a required action")
                    .body::<RequiredActionChange>()
                    .ok::<RequiredActionRepresentation>(),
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

async fn list_flows(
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

async fn find<P>(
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

async fn read_flow(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<FlowPath>,
) -> Result<Json<FlowRepresentation>, AdminError> {
    let flow = find(&request, path.flow).await?;
    request.close().await?;
    Ok(Json(FlowRepresentation::from(&flow)))
}

/// A user flow; client authentication flows are built in.
async fn create_flow(
    request: AdminRequest<ManageRealm>,
    Body(body): Body<FlowRepresentation>,
) -> Result<(StatusCode, Json<FlowRepresentation>), AdminError> {
    let base = AuthenticationFlow::new(
        AuthenticationFlowId::generate(),
        request.context(),
        body.alias.clone(),
        FlowKind::User,
    );
    let flow = checked(&request, body.apply(&base, &mut FlowStepId::generate)?)?;
    let created = request.tx.authentication_flows().create(flow).await?;
    let representation = FlowRepresentation::from(&created);
    let change = Change::create(AdminResource::AuthenticationFlow, &flow_path(created.id))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn update_flow(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<FlowPath>,
    Body(body): Body<FlowRepresentation>,
) -> Result<Json<FlowRepresentation>, AdminError> {
    let existing = editable(find(&request, path.flow).await?)?;
    let flow = checked(&request, body.apply(&existing, &mut FlowStepId::generate)?)?;
    let updated = request.tx.authentication_flows().update(flow).await?;
    let representation = FlowRepresentation::from(&updated);
    let change = Change::update(AdminResource::AuthenticationFlow, &flow_path(updated.id))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok(Json(representation))
}

/// Storage refuses flows bound to the realm, a client or an identity provider.
async fn remove_flow(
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
async fn copy_flow(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<FlowPath>,
    Body(body): Body<FlowCopy>,
) -> Result<(StatusCode, Json<FlowRepresentation>), AdminError> {
    let original = find(&request, path.flow).await?;
    if original.kind == FlowKind::Client {
        return Err(AdminError::conflict(CLIENT_FLOW));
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

/// Refuses built-in and client authentication flows.
fn editable(flow: AuthenticationFlow) -> Result<AuthenticationFlow, AdminError> {
    match (flow.built_in, flow.kind) {
        (true, _) => Err(AdminError::conflict(BUILT_IN)),
        (false, FlowKind::Client) => Err(AdminError::conflict(CLIENT_FLOW)),
        (false, FlowKind::User) => Ok(flow),
    }
}

/// `flow` unless its steps name providers the server does not offer, or misplace them.
fn checked<P>(
    request: &AdminRequest<P>,
    flow: AuthenticationFlow,
) -> Result<AuthenticationFlow, AdminError> {
    let errors: FieldErrors = request
        .state
        .authenticators()
        .check(&flow.steps)
        .iter()
        .map(problem_error)
        .collect();
    if errors.is_empty() {
        Ok(flow)
    } else {
        Err(AdminError::validation(errors))
    }
}

fn problem_error(found: &FlowProblem) -> FieldError {
    let step = found
        .path
        .iter()
        .map(|index| format!("{}{INDEX_OPEN}{index}{INDEX_CLOSE}", field::STEPS))
        .collect::<Vec<_>>()
        .join(FIELD);
    let (member, message) = match found.problem {
        StepProblem::UnknownProvider => (field::PROVIDER, UNKNOWN_PROVIDER),
        StepProblem::FormAsStep => (field::PROVIDER, FORM_AS_STEP),
        StepProblem::ConditionOutsideConditional => (field::PROVIDER, CONDITION_OUTSIDE),
        StepProblem::FormActionOutsideForm => (field::PROVIDER, FORM_ACTION_OUTSIDE),
        StepProblem::NotAFormAction => (field::PROVIDER, NOT_A_FORM_ACTION),
        StepProblem::NotAForm => (field::FORM, NOT_A_FORM),
    };
    FieldError::new([step.as_str(), FIELD, member].concat(), message)
}

async fn bindings(
    request: AdminRequest<ViewRealm>,
) -> Result<Json<FlowBindingsRepresentation>, AdminError> {
    let bindings = FlowBindingsRepresentation::from(&request.realm.flows);
    request.close().await?;
    Ok(Json(bindings))
}

/// Every bound flow must exist and be of the binding's kind.
async fn bind(
    request: AdminRequest<ManageRealm>,
    Body(body): Body<FlowBindingsRepresentation>,
) -> Result<Json<FlowBindingsRepresentation>, AdminError> {
    let flows = request
        .tx
        .authentication_flows()
        .list(request.context())
        .await?;
    let errors: FieldErrors = body
        .members()
        .into_iter()
        .filter_map(|(member, id, kind)| {
            let id = id?;
            match flows.iter().find(|flow| flow.id == id) {
                None => Some(FieldError::new(member, UNKNOWN_FLOW)),
                Some(flow) if flow.kind != kind => Some(FieldError::new(member, WRONG_KIND)),
                Some(_) => None,
            }
        })
        .collect();
    if !errors.is_empty() {
        return Err(AdminError::validation(errors));
    }
    let realm = request
        .tx
        .realms()
        .update(Realm {
            flows: body.into(),
            ..request.realm.clone()
        })
        .await?;
    let representation = FlowBindingsRepresentation::from(&realm.flows);
    let change = Change::update(
        AdminResource::Realm,
        &[segment::AUTHENTICATION, segment::BINDINGS],
    )
    .with_representation(&representation);
    request.with_realm(realm).commit([change]).await?;
    Ok(Json(representation))
}

/// By priority, lowest first.
async fn required_actions(
    request: AdminRequest<ViewRealm>,
) -> Result<Json<Vec<RequiredActionRepresentation>>, AdminError> {
    let actions = request
        .tx
        .required_actions()
        .list(request.context())
        .await?;
    request.close().await?;
    let ordered: BTreeMap<(i32, Alias), RequiredActionRepresentation> = actions
        .iter()
        .map(|action| {
            (
                (action.priority, action.alias.clone()),
                RequiredActionRepresentation::from(action),
            )
        })
        .collect();
    Ok(Json(ordered.into_values().collect()))
}

async fn change_required_action(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ActionPath>,
    Body(body): Body<RequiredActionChange>,
) -> Result<Json<RequiredActionRepresentation>, AdminError> {
    let action = request
        .tx
        .required_actions()
        .get_by_alias(request.context(), &path.action)
        .await?
        .ok_or_else(AdminError::not_found)?;
    let updated = request
        .tx
        .required_actions()
        .update(body.apply(action)?)
        .await?;
    let representation = RequiredActionRepresentation::from(&updated);
    let change = Change::update(
        AdminResource::RequiredAction,
        &[
            segment::AUTHENTICATION,
            segment::REQUIRED_ACTIONS,
            updated.alias.as_str(),
        ],
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    Ok(Json(representation))
}

async fn providers(
    request: AdminRequest<ViewRealm>,
) -> Result<Json<Vec<ProviderRepresentation>>, AdminError> {
    let providers = ProviderRepresentation::all(request.state.authenticators());
    request.close().await?;
    Ok(Json(providers))
}

fn flow_path(id: AuthenticationFlowId) -> [String; 3] {
    [
        segment::AUTHENTICATION.to_owned(),
        segment::FLOWS.to_owned(),
        id.to_string(),
    ]
}
