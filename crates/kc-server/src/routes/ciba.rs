//! Client-initiated backchannel authentication (CIBA): the requests of clients and the
//! decisions of users' authentication devices.

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::RawFormRejection;
use axum::extract::{RawForm, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use kc_core::Dispatch;
use kc_model::{EventId, Timestamp};
use kc_oidc::grant::ciba::{
    ChannelDelivery, ChannelResponse, Ping, decide_authentication, start_authentication,
};
use kc_oidc::logout::BackchannelOutcome;
use kc_oidc::{OAuthError, OAuthResult, Reason};

use super::oidc::{Protocol, bearer, form, no_store, settle};
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::oidc;
use crate::state::AppState;

/// Backchannel authentication requests (CIBA section 7.1): stored, then announced to the
/// user's authentication device. A request the channel does not deliver is withdrawn and
/// answered with 503.
pub(crate) async fn backchannel_authentication(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let callback_uri = protocol.endpoint(oidc::BACKCHANNEL_CALLBACK);
    let result = async {
        let params = form(body)?;
        let client = protocol
            .client(
                &state,
                &request,
                &headers,
                &params,
                oidc::BACKCHANNEL_AUTHENTICATION,
            )
            .await?;
        start_authentication(
            request.tx.as_ref(),
            &request.realm,
            &client,
            &params,
            &callback_uri,
            protocol.now,
        )
        .await
    }
    .await;
    let started = protocol
        .settle(&state, request.tenant.context(), request.tx, result)
        .await?;
    match state
        .oidc()
        .channel
        .request_authentication(&started.channel)
        .await
    {
        ChannelDelivery::Delivered => Ok(no_store(Json(started.response))),
        ChannelDelivery::Refused | ChannelDelivery::Unreachable => {
            let tx = state.store().begin(request.tenant.context()).await?;
            let withdrawn = started
                .withdraw(tx.as_ref(), &request.realm, protocol.now)
                .await;
            settle(tx, withdrawn).await?;
            Err(OAuthError::from(Reason::AuthenticationChannelUnavailable).into())
        }
    }
}

/// The decision of a user's authentication device on a backchannel authentication request: a
/// JSON object with its `status`, authenticated by the bearer token the device was handed.
/// Approvals and refusals are recorded as login events. Once the decision is committed, a client
/// in the ping mode is told; the device's answer does not depend on that.
pub(crate) async fn callback(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let now = Timestamp::now();
    let result: OAuthResult<(Dispatch, Option<Ping>)> = async {
        let token = bearer(&headers)?;
        let response: ChannelResponse =
            serde_json::from_slice(&body).map_err(|_| Reason::InvalidChannelResponse)?;
        let decision =
            decide_authentication(request.tx.as_ref(), &request.realm, token, response, now)
                .await?;
        let event = decision.event(EventId::generate(), request.realm.context(), now);
        let recorded = state
            .events()
            .record_login(request.tx.as_ref(), &request.realm, event)
            .await?;
        Ok((recorded, decision.ping))
    }
    .await;
    let (recorded, ping) = settle(request.tx, result).await?;
    recorded.send().await;
    if let Some(ping) = ping {
        let outcome = state.oidc().client_notifier.ping(&ping).await;
        if outcome != BackchannelOutcome::Delivered {
            tracing::warn!(?ping, ?outcome, "the client was not told about a decision");
        }
    }
    Ok(no_store(StatusCode::OK))
}
