use std::collections::BTreeMap;
use std::fmt;

use axum::extract::{FromRequestParts, Path};
use axum::http::header::HOST;
use axum::http::request::Parts;
use kc_model::{Realm, RealmName, Tenant};
use kc_storage::TenantTransaction;

use crate::error::ApiError;
use crate::paths::param;
use crate::state::AppState;
use crate::telemetry;

/// A request addressed to an enabled realm of an enabled tenant, with a transaction bound to
/// that tenant — the per-request context (Keycloak's `KeycloakSession`).
pub(crate) struct RealmRequest {
    pub(crate) tenant: Tenant,
    pub(crate) realm: Realm,
    pub(crate) tx: Box<dyn TenantTransaction>,
}

impl FromRequestParts<AppState> for RealmRequest {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Path(params) = Path::<BTreeMap<String, String>>::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::not_found())?;
        let host = parts.headers.get(HOST).and_then(|host| host.to_str().ok());
        let tenant_name = state
            .config()
            .tenancy
            .resolution
            .tenant_name(host, params.get(param::TENANT).map(String::as_str))
            .ok_or_else(ApiError::not_found)?;
        let realm_name = params
            .get(param::REALM)
            .and_then(|realm| RealmName::parse(realm).ok())
            .ok_or_else(ApiError::not_found)?;
        let tenant = state.tenant(&tenant_name).await?;
        let tx = state.store().begin(tenant.context()).await?;
        let realm = tx
            .realms()
            .get_by_name(&realm_name)
            .await?
            .filter(|realm| realm.enabled)
            .ok_or_else(ApiError::not_found)?;
        telemetry::record_realm(&tenant.name, &realm.name);
        Ok(Self { tenant, realm, tx })
    }
}

impl fmt::Debug for RealmRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealmRequest")
            .field("tenant", &self.tenant.name)
            .field("realm", &self.realm.name)
            .finish_non_exhaustive()
    }
}
