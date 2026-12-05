use axum::Json;
use axum::extract::rejection::RawFormRejection;

use axum::extract::{RawForm, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use kc_model::EventKind;
use kc_oidc::endpoint::{introspect, revoke};
use kc_oidc::vocabulary::param;

use super::{Protocol, counted, form, no_store, realm_labels, with_cors};
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::oidc;
use crate::state::AppState;

pub(crate) async fn introspection(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let result = async {
        let params = form(body)?;
        let client = protocol
            .client(&state, &request, &headers, &params, oidc::INTROSPECT)
            .await?;
        introspect(
            &protocol.context(&state, &request),
            &client,
            params.require(param::TOKEN)?,
            params.get(param::TOKEN_TYPE_HINT),
        )
        .await
    }
    .await;
    let realm = realm_labels(&state, &request);
    counted(
        EventKind::IntrospectToken,
        realm,
        protocol
            .settle(&state, request.tenant.context(), request.tx, result)
            .await,
    )
    .map(|introspection| no_store(Json(introspection.into_json())))
}

pub(crate) async fn revocation(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let (client, result) = async {
        let params = match form(body) {
            Ok(params) => params,
            Err(err) => return (None, Err(err)),
        };
        let client = match protocol
            .client(&state, &request, &headers, &params, oidc::REVOKE)
            .await
        {
            Ok(client) => client,
            Err(err) => return (None, Err(err)),
        };
        let dpop = match protocol.dpop(&request, &headers, oidc::REVOKE).await {
            Ok(dpop) => dpop,
            Err(err) => return (Some(client), Err(err)),
        };
        let ctx = protocol.grant(&state, &request, &client, dpop.as_ref());
        let revoked = match params.require(param::TOKEN) {
            Ok(token) => revoke(&ctx, token).await,
            Err(err) => Err(err),
        };
        (Some(client), revoked)
    }
    .await;
    let realm = realm_labels(&state, &request);
    let response = counted(
        EventKind::RevokeToken,
        realm,
        protocol
            .settle(&state, request.tenant.context(), request.tx, result)
            .await,
    )
    .map(|()| StatusCode::OK);
    Ok(with_cors(&headers, client.as_ref(), response))
}
