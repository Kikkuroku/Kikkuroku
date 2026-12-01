use axum::Json;
use kc_authz::protection::Protection;
use kc_core::{AuthorizationFacts, Reference, StoredFacts};
use kc_model::FieldPath;

use super::{ServerPath, authorization_route, server};
use crate::api::{Api, Doc, post};
use crate::auth::{AdminAction, AdminArea, AdminTarget};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{EvaluationRepresentation, EvaluationRequest};
use crate::request::{AdminRequest, ViewClient};
use crate::vocabulary::{field, segment, tag};

pub(super) fn routes() -> Api {
    Api::new(tag::AUTHORIZATION).route(
        &authorization_route(&[segment::EVALUATIONS]),
        post(
            evaluate,
            Doc::new("What the resource server's permissions decide for a user the caller may view, and why")
                .body::<EvaluationRequest>()
                .ok::<EvaluationRepresentation>(),
        ),
    )
}

/// Decides as for a token of the user issued to the request's client (the resource server
/// by default), carrying the request's client scopes and claims. Writes nothing. The actor
/// must also be allowed to view the user, whose roles, groups and organizations decide.
async fn evaluate(
    request: AdminRequest<ViewClient>,
    Ids(path): Ids<ServerPath>,
    Body(body): Body<EvaluationRequest>,
) -> Result<Json<EvaluationRepresentation>, AdminError> {
    let (_, settings, at) = server(&request, path.client).await?;
    let client = body.client.unwrap_or(path.client);
    let subject = AdminTarget::User {
        realm: at.realm(),
        user: body.user,
    };
    request
        .require(&[AdminAction::View(AdminArea::Users)], subject)
        .await?;
    request
        .known(vec![
            (FieldPath::member(field::USER), Reference::User(body.user)),
            (FieldPath::member(field::CLIENT), Reference::Client(client)),
        ])
        .await?;
    let requested = body.requested().map_err(AdminError::validation)?;
    let resources = request.tx.resources().list(at).await?;
    let permissions = request.tx.resource_permissions().list(at).await?;
    let policies = request.tx.policies().list(at.realm(), at.owner()).await?;
    let protection =
        Protection::compile(settings, resources, permissions, &policies).map_err(|error| {
            tracing::warn!(client = %path.client, %error, "the resource server's policies do not compile");
            AdminError::internal()
        })?;
    let identity = StoredFacts(request.tx.as_ref())
        .identity(at.realm(), body.user, Some(client), request.now)
        .await?
        .with_scopes(body.scopes.iter().copied())
        .with_claims(body.claims.clone());
    let evaluation = protection.evaluate(&identity, &requested);
    request.close().await?;
    Ok(Json(EvaluationRepresentation::from(&evaluation)))
}
