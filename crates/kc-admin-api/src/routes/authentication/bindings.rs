use kc_model::validation::{Refusals, Refused};
use kc_model::{AdminResource, EntityKind, Invalid, Realm};

use crate::error::AdminError;
use crate::extract::Body;
use crate::representation::FlowBindingsRepresentation;
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;
use crate::vocabulary::segment;

pub(super) async fn bindings(
    request: AdminRequest<ViewRealm>,
) -> Result<Versioned<FlowBindingsRepresentation>, AdminError> {
    let bindings = FlowBindingsRepresentation::from(&request.realm.flows);
    request.close().await?;
    Versioned::new(bindings)
}

/// Every bound flow must exist and be of the binding's kind.
pub(super) async fn bind(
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
