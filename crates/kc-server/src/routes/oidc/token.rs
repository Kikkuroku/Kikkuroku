use axum::Json;
use axum::extract::rejection::RawFormRejection;

use axum::extract::{RawForm, State};
use axum::http::HeaderMap;
use axum::response::Response;
use kc_model::GrantType;
use kc_oidc::grant::TokenAnswer;
use kc_oidc::vocabulary::param;
use kc_oidc::{OAuthResult, Params, token_response_for};

use super::{Protocol, error_code, form, no_store, realm_labels, with_cors};
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::oidc;
use crate::state::AppState;
use crate::telemetry::{self};

pub(crate) async fn token(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    answer(&state, request, &headers, form(body), oidc::TOKEN).await
}

/// Answers the token request `params` posted to `endpoint`, the path below the realm's
/// protocol that client assertions and DPoP proofs may name.
pub(super) async fn answer(
    state: &AppState,
    request: RealmRequest,
    headers: &HeaderMap,
    params: OAuthResult<Params>,
    endpoint: &str,
) -> Result<Response, ApiError> {
    let protocol = Protocol::load(state, &request).await?;
    let grant = params
        .as_ref()
        .ok()
        .and_then(|params| params.get(param::GRANT_TYPE))
        .and_then(GrantType::parse);
    let (client, result) = async {
        let params = match params {
            Ok(params) => params,
            Err(err) => return (None, Err(err)),
        };
        let client = match protocol
            .client(state, &request, headers, &params, endpoint)
            .await
        {
            Ok(client) => client,
            Err(err) => return (None, Err(err)),
        };
        let dpop = match protocol.dpop(&request, headers, endpoint).await {
            Ok(dpop) => dpop,
            Err(err) => return (Some(client), Err(err)),
        };
        let ctx = protocol.grant(state, &request, &client, dpop.as_ref());
        let response = match state.oidc().tokens.answer(&ctx, &params).await {
            Ok(TokenAnswer::Tokens(response)) => {
                token_response_for(&client, response, state.oidc().jwks.as_ref())
                    .await
                    .map(TokenAnswer::Tokens)
            }
            Ok(answer) => Ok(answer),
            Err(err) => Err(err),
        };
        (Some(client), response)
    }
    .await;
    let realm = realm_labels(state, &request);
    let settled = protocol
        .settle(state, request.tenant.context(), request.tx, result)
        .await;
    telemetry::token_request(grant, error_code(&settled), realm);
    let response = settled.map(|response| no_store(Json(response)));
    Ok(with_cors(headers, client.as_ref(), response))
}
