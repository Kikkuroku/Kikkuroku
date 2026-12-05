use axum::Json;
use axum::extract::rejection::RawFormRejection;

use axum::extract::{RawForm, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use kc_model::{EventId, EventKind, LoginEvent};
use kc_oidc::authorize::{RequestObjectContext, push};
use kc_oidc::grant::authorize_device;

use super::{Protocol, form, no_store};
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::{DEVICE, oidc};
use crate::state::AppState;

/// Device authorization requests (RFC 8628 section 3.1).
pub(crate) async fn device_authorization(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let verification_uri = [protocol.issuer.as_str(), DEVICE].concat();
    let result = async {
        let params = form(body)?;
        let client = protocol
            .client(
                &state,
                &request,
                &headers,
                &params,
                oidc::DEVICE_AUTHORIZATION,
            )
            .await?;
        authorize_device(
            request.tx.as_ref(),
            &request.realm,
            &client,
            &params,
            &verification_uri,
            protocol.now,
        )
        .await
    }
    .await;
    protocol
        .settle(&state, request.tenant.context(), request.tx, result)
        .await
        .map(|authorization| no_store(Json(authorization)))
}

/// Pushed authorization requests (RFC 9126).
pub(crate) async fn pushed_request(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let result = async {
        let params = form(body)?;
        let client = protocol
            .client(&state, &request, &headers, &params, oidc::PUSHED_REQUEST)
            .await?;
        let dpop = protocol
            .dpop(&request, &headers, oidc::PUSHED_REQUEST)
            .await?;
        let objects = RequestObjectContext {
            issuer: &protocol.issuer,
            jwks: state.oidc().jwks.as_ref(),
            decryption: protocol.keys.decryption(),
            now: protocol.now,
        };
        let pushed = push(
            request.tx.as_ref(),
            &request.realm,
            &client,
            &params,
            dpop.as_ref(),
            &objects,
        )
        .await?;
        let event = LoginEvent::new(
            EventId::generate(),
            request.realm.context(),
            EventKind::PushedAuthorizationRequest,
            protocol.now,
        )
        .for_client(client.client_id.clone());
        let recorded = state
            .events()
            .record_login(request.tx.as_ref(), &request.realm, event)
            .await?;
        Ok((pushed, recorded))
    }
    .await;
    let (pushed, recorded) = protocol
        .settle(&state, request.tenant.context(), request.tx, result)
        .await?;
    recorded.send().await;
    Ok((StatusCode::CREATED, no_store(Json(pushed))))
}
