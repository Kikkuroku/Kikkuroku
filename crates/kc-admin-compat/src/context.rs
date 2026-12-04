use std::collections::BTreeMap;

use axum::Router;
use axum::extract::{FromRequestParts, OriginalUri, Path};
use axum::http::StatusCode;
use axum::http::request::Parts;

use crate::caller::Caller;
use crate::error::CompatError;
use crate::native::Native;
use crate::vocabulary::param;

const NO_REALM: &str = "the path names no realm";

/// The native API of the realm a Keycloak-style request addresses.
pub(crate) struct Ctx(pub(crate) Native);

/// The native admin API of the tenant a Keycloak-style request addresses.
pub(crate) struct TenantCtx(pub(crate) Native);

/// The native admin API of the realm whose own resource (`…/realms/{realm}/…`) a request
/// addresses, as an extension of Keycloak served it.
pub(crate) struct ResourceCtx(pub(crate) Native);

impl FromRequestParts<Router> for TenantCtx {
    type Rejection = CompatError;

    async fn from_request_parts(parts: &mut Parts, state: &Router) -> Result<Self, CompatError> {
        let OriginalUri(uri) = OriginalUri::from_request_parts(parts, state)
            .await
            .map_err(CompatError::internal)?;
        Ok(Self(Native::admin(state.clone(), &uri, &Caller::of(parts))))
    }
}

impl FromRequestParts<Router> for Ctx {
    type Rejection = CompatError;

    async fn from_request_parts(parts: &mut Parts, state: &Router) -> Result<Self, CompatError> {
        let Path(params): Path<BTreeMap<String, String>> = Path::from_request_parts(parts, state)
            .await
            .map_err(|_| CompatError::status(StatusCode::NOT_FOUND, NO_REALM))?;
        let realm = params
            .get(param::REALM)
            .ok_or_else(|| CompatError::status(StatusCode::NOT_FOUND, NO_REALM))?;
        let OriginalUri(uri) = OriginalUri::from_request_parts(parts, state)
            .await
            .map_err(CompatError::internal)?;
        Ok(Self(Native::new(
            state.clone(),
            &uri,
            &Caller::of(parts),
            realm,
        )))
    }
}

impl FromRequestParts<Router> for ResourceCtx {
    type Rejection = CompatError;

    async fn from_request_parts(parts: &mut Parts, state: &Router) -> Result<Self, CompatError> {
        let Path(params): Path<BTreeMap<String, String>> = Path::from_request_parts(parts, state)
            .await
            .map_err(|_| CompatError::status(StatusCode::NOT_FOUND, NO_REALM))?;
        let realm = params
            .get(param::REALM)
            .ok_or_else(|| CompatError::status(StatusCode::NOT_FOUND, NO_REALM))?;
        let OriginalUri(uri) = OriginalUri::from_request_parts(parts, state)
            .await
            .map_err(CompatError::internal)?;
        Ok(Self(Native::for_realm_resource(
            state.clone(),
            &uri,
            &Caller::of(parts),
            realm,
        )))
    }
}
