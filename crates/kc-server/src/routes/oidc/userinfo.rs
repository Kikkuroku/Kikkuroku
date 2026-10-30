use axum::Json;

use axum::extract::State;
use axum::http::{HeaderMap, Method};
use axum::response::Response;
use kc_model::EventKind;
use kc_oidc::dpop::ProofTarget;
use kc_oidc::endpoint::userinfo;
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
        userinfo(
            &protocol.context(&state, &request),
            presented(&headers, target)?,
            request
                .client_certificate
                .as_ref()
                .map(|chain| chain.leaf().thumbprint()),
        )
        .await
    }
    .await;
    let client = result.as_ref().ok().map(|info| info.client.clone());
    let realm = realm_labels(&state, &request);
    let response = counted(
        EventKind::UserInfoRequest,
        realm,
        settle(request.tx, result).await,
    )
    .map(|info| no_store(Json(Value::Object(info.claims))));
    Ok(with_cors(&headers, client.as_ref(), response))
}
