use axum::Json;

use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, Method};
use axum::response::{IntoResponse, Response};
use kc_media::MediaType;
use kc_model::EventKind;
use kc_oidc::dpop::ProofTarget;
use kc_oidc::endpoint::userinfo;
use kc_oidc::{UserInfoResponse, userinfo_response_for};
use serde_json::Value;

use super::{Protocol, counted, no_store, presented, realm_labels, settle, with_cors};
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::oidc;
use crate::state::AppState;

pub(crate) async fn user_info(
    State(state): State<AppState>,
    method: Method,
    request: RealmRequest,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let url = protocol.endpoint(oidc::USERINFO);
    let result = async {
        let target = ProofTarget {
            method: method.as_str(),
            url: &url,
        };
        let info = userinfo(
            &protocol.context(&state, &request),
            presented(&headers, target)?,
            request
                .client_certificate
                .as_ref()
                .map(|chain| chain.leaf().thumbprint()),
        )
        .await?;
        let response =
            userinfo_response_for(&info.client, info.claims, state.oidc().jwks.as_ref()).await?;
        Ok((info.client, response))
    }
    .await;
    let client = result.as_ref().ok().map(|(client, _)| client.clone());
    let realm = realm_labels(&state, &request);
    let response = counted(
        EventKind::UserInfoRequest,
        realm,
        settle(request.tx, result).await,
    )
    .map(|(_, response)| match response {
        UserInfoResponse::Json(claims) => no_store(Json(Value::Object(claims))).into_response(),
        UserInfoResponse::Encrypted(jwe) => no_store((
            [(
                CONTENT_TYPE,
                const { HeaderValue::from_static(MediaType::Jwt.as_str()) },
            )],
            jwe,
        ))
        .into_response(),
    });
    Ok(with_cors(&headers, client.as_ref(), response))
}
