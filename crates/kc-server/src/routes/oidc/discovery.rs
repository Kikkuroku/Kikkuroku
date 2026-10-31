use axum::Json;

use axum::extract::State;
use kc_oidc::endpoint::{Endpoints, ProviderMetadata};

use super::Protocol;
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::{CLIENT_REGISTRATIONS, oidc};
use crate::state::AppState;

pub(crate) async fn discovery(
    State(state): State<AppState>,
    request: RealmRequest,
) -> Result<Json<ProviderMetadata>, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let scopes = request
        .tx
        .client_scopes()
        .list(request.realm.context())
        .await?;
    let endpoints = Endpoints {
        authorization: protocol.endpoint(oidc::AUTH),
        token: protocol.endpoint(oidc::TOKEN),
        introspection: protocol.endpoint(oidc::INTROSPECT),
        revocation: protocol.endpoint(oidc::REVOKE),
        pushed_authorization_request: protocol.endpoint(oidc::PUSHED_REQUEST),
        device_authorization: protocol.endpoint(oidc::DEVICE_AUTHORIZATION),
        backchannel_authentication: protocol.endpoint(oidc::BACKCHANNEL_AUTHENTICATION),
        userinfo: protocol.endpoint(oidc::USERINFO),
        jwks: protocol.endpoint(oidc::CERTS),
        end_session: protocol.endpoint(oidc::LOGOUT),
        registration: [protocol.issuer.as_str(), CLIENT_REGISTRATIONS].concat(),
    };
    let acr_values = state
        .oidc()
        .login
        .supported_acr_values(request.tx.as_ref(), &request.realm)
        .await?;
    Ok(Json(
        ProviderMetadata::new(
            &protocol.issuer,
            endpoints,
            state.oidc().tokens.grant_types(),
            &protocol.keys,
            &scopes,
        )
        .with_acr_values(acr_values),
    ))
}
