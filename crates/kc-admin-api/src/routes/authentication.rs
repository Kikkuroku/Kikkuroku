use std::collections::BTreeMap;

use axum::Json;
use axum::http::StatusCode;
use kc_authn::{ConfigErrorKind, FlowProblem, StepProblem};
use kc_model::validation::{Refusals, Refused};
use kc_model::{
    AdminResource, Alias, AuthenticationFlow, AuthenticationFlowId, EntityKind, FieldPath,
    FlowKind, FlowStepId, Invalid, Realm,
};
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get, post, put};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{
    FlowBindingsRepresentation, FlowCopy, FlowRepresentation, ProviderRepresentation,
    RequiredActionChange, RequiredActionRepresentation, renumbered,
};
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::usage::RealmInstallations;
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;
use crate::vocabulary::{capture, field, segment, tag};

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
) -> Result<Versioned<FlowRepresentation>, AdminError> {
    let flow = find(&request, path.flow).await?;
    request.close().await?;
    Versioned::new(FlowRepresentation::from(&flow))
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
    let flow = checked(&request, body.apply(&base, &mut FlowStepId::generate)?).await?;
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

/// Refuses built-in and client authentication flows.
fn editable(flow: AuthenticationFlow) -> Result<AuthenticationFlow, AdminError> {
    match (flow.built_in, flow.kind) {
        (true, _) => Err(AdminError::conflict(&Refusal::BuiltIn)),
        (false, FlowKind::Client) => Err(AdminError::conflict(&Refusal::ClientFlow)),
        (false, FlowKind::User) => Ok(flow),
    }
}

/// `flow` unless its steps name providers neither the server nor the realm's installations
/// offer, misplace them, or configure them as they do not take.
async fn checked<P>(
    request: &AdminRequest<P>,
    flow: AuthenticationFlow,
) -> Result<AuthenticationFlow, AdminError> {
    let installations = RealmInstallations {
        tx: request.tx.as_ref(),
        realm: request.context(),
        components: request.state.components(),
    };
    let errors: Refusals = installations
        .with_steps(request.state.authenticators(), &flow.steps)
        .await?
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

fn problem_error(found: &FlowProblem) -> Refused {
    let step = found.path.iter().fold(FieldPath::root(), |path, index| {
        path.at(field::STEPS).index(*index)
    });
    let (member, refusal) = match &found.problem {
        StepProblem::InvalidConfig(error) => {
            let config = step.at(field::CONFIG);
            let at = error
                .key()
                .map_or_else(|| config.clone(), |key| config.at(key));
            return match error.kind() {
                ConfigErrorKind::Missing => Refused::new(at, Invalid::Required),
                _ => Refused::new(
                    at,
                    Invalid::Malformed {
                        reason: error.to_string(),
                    },
                ),
            };
        }
        StepProblem::UnknownProvider => (field::PROVIDER, Refusal::UnknownProvider),
        StepProblem::FormAsStep => (field::PROVIDER, Refusal::FormAsStep),
        StepProblem::ConditionOutsideConditional => (field::PROVIDER, Refusal::ConditionOutside),
        StepProblem::FormActionOutsideForm => (field::PROVIDER, Refusal::FormActionOutside),
        StepProblem::NotAFormAction => (field::PROVIDER, Refusal::NotAFormAction),
        StepProblem::NotAForm => (field::FORM, Refusal::NotAForm),
    };
    Refused::new(step.at(member), refusal)
}

async fn bindings(
    request: AdminRequest<ViewRealm>,
) -> Result<Versioned<FlowBindingsRepresentation>, AdminError> {
    let bindings = FlowBindingsRepresentation::from(&request.realm.flows);
    request.close().await?;
    Versioned::new(bindings)
}

/// Every bound flow must exist and be of the binding's kind.
async fn bind(
    request: AdminRequest<ManageRealm>,
    precondition: Precondition,
    Body(body): Body<FlowBindingsRepresentation>,
) -> Result<Versioned<FlowBindingsRepresentation>, AdminError> {
    precondition.check(&FlowBindingsRepresentation::from(&request.realm.flows))?;
    let flows = request
        .tx
        .authentication_flows()
        .list(request.context())
        .await?;
    let errors: Refusals = body
        .members()
        .into_iter()
        .filter_map(|(member, id, kind)| {
            let id = id?;
            match flows.iter().find(|flow| flow.id == id) {
                None => Some(Refused::new(
                    member,
                    Invalid::Unknown {
                        kind: EntityKind::AuthenticationFlow,
                    },
                )),
                Some(flow) if flow.kind != kind => Some(Refused::new(member, Refusal::WrongKind)),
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
    Versioned::new(representation)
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
