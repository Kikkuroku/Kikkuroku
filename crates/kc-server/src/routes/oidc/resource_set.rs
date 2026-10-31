//! The resource registration endpoint of resource servers.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use kc_model::ResourceId;
use kc_oidc::endpoint::active_access_token;
use kc_oidc::resource_set::{ResourceQuery, ResourceRegistrar, ResourceSet};
use kc_oidc::{OAuthResult, Reason};

use super::{Protocol, bearer, settle};
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::param;
use crate::state::AppState;

/// Runs `operation` for the resource server whose service account's bearer token the request
/// carries, committing what it wrote when it succeeds.
async fn registered<T>(
    state: &AppState,
    request: RealmRequest,
    headers: &HeaderMap,
    operation: impl AsyncFnOnce(ResourceRegistrar<'_>) -> OAuthResult<T>,
) -> Result<T, ApiError> {
    let protocol = Protocol::load(state, &request).await?;
    let result = async {
        let ctx = protocol.context(state, &request);
        let token = active_access_token(&ctx, bearer(headers)?).await?;
        operation(ResourceRegistrar::authorized(request.tx.as_ref(), &token)?).await
    }
    .await;
    settle(request.tx, result).await
}

/// The resource the path names.
fn resource(path: &BTreeMap<String, String>) -> OAuthResult<ResourceId> {
    path.get(param::RESOURCE)
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| Reason::UnknownResourceSet.into())
}

pub(crate) async fn list(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    query: Result<Query<ResourceQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let listing = registered(&state, request, &headers, async |registrar| {
        let Query(query) = query.map_err(|_| Reason::MalformedResourceQuery)?;
        registrar.list(&query).await
    })
    .await?;
    Ok(Json(listing).into_response())
}

pub(crate) async fn create(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<Json<ResourceSet>, JsonRejection>,
) -> Result<Response, ApiError> {
    let id = ResourceId::generate();
    let created = registered(&state, request, &headers, async |registrar| {
        let Json(set) = body.map_err(|_| Reason::MalformedResourceSet)?;
        registrar.create(id, set).await
    })
    .await?;
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

pub(crate) async fn get(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let read = registered(&state, request, &headers, async |registrar| {
        registrar.read(resource(&path)?).await
    })
    .await?;
    Ok(Json(read).into_response())
}

pub(crate) async fn put(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<Json<ResourceSet>, JsonRejection>,
) -> Result<Response, ApiError> {
    let replaced = registered(&state, request, &headers, async |registrar| {
        let Json(set) = body.map_err(|_| Reason::MalformedResourceSet)?;
        registrar.replace(resource(&path)?, set).await
    })
    .await?;
    Ok(Json(replaced).into_response())
}

pub(crate) async fn delete(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    registered(&state, request, &headers, async |registrar| {
        registrar.delete(resource(&path)?).await
    })
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
