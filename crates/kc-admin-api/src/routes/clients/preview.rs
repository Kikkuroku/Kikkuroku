use axum::Json;
use kc_model::validation::Refused;
use kc_model::{Client, ClientProtocol, ClientScope, User, UserId};
use kc_oidc::preview::{PreviewRequest, preview};
use kc_oidc::{OAuthError, Reason, ScopeRequest};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::error::AdminError;
use crate::extract::{Ids, Params};
use crate::representation::TokenPreviewRepresentation;
use crate::request::{AdminRequest, PreviewTokens};
use crate::violation::Refusal;
use crate::vocabulary::{field, separator};

use super::{ClientPath, find};

#[derive(Debug, Deserialize, JsonSchema)]
pub(in crate::routes) struct Previewed {
    /// The user the tokens would be issued to; the client's service account for the client
    /// credentials grant.
    user: UserId,
    /// The scope the authorization request would ask for, space-separated; the client's default
    /// scopes apply either way.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    scope: ScopeRequest,
}

/// What the client's tokens would say about the user, whom the actor must be allowed to view
/// too. Writes nothing.
pub(super) async fn token_preview(
    request: AdminRequest<PreviewTokens>,
    Ids(path): Ids<ClientPath>,
    Params(previewed): Params<Previewed>,
) -> Result<Json<TokenPreviewRepresentation>, AdminError> {
    request.may_view(previewed.user).await?;
    let client = find(&request, path.client).await?;
    if let ClientProtocol::Saml(_) = client.protocol {
        return Err(AdminError::conflict(&Refusal::NotOpenIdConnect));
    }
    let user = request
        .tx
        .users()
        .get(request.context(), previewed.user)
        .await?
        .ok_or_else(AdminError::not_found)?;
    let representation = computed(&request, &client, &user, &previewed.scope).await?;
    request.close().await?;
    Ok(Json(representation))
}

async fn computed(
    request: &AdminRequest<PreviewTokens>,
    client: &Client,
    user: &User,
    scope: &ScopeRequest,
) -> Result<TokenPreviewRepresentation, AdminError> {
    let preview = preview(&PreviewRequest {
        tx: request.tx.as_ref(),
        realm: &request.realm,
        client,
        user,
        scope,
        issuer: &request.issuer(),
        registry: request.state.mappers(),
        now: request.now,
    })
    .await
    .map_err(refused)?;
    let scopes: Vec<ClientScope> = request.tx.client_scopes().list(request.context()).await?;
    Ok(TokenPreviewRepresentation::of(preview, client, &scopes))
}

/// The scopes the login would refuse as errors of the `scope` parameter.
fn refused(error: OAuthError) -> AdminError {
    let refusal = match error.reason() {
        Reason::UnknownScopes(names) => Refusal::UnknownScopes {
            scopes: names.join(separator::LIST),
        },
        Reason::AccessDenied => Refusal::ForeignOrganization,
        _ => return AdminError::from(error),
    };
    AdminError::validation(vec![Refused::new(field::SCOPE, refusal)])
}
