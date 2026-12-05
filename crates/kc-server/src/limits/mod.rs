//! How many requests each instance serves a tenant: buckets per tenant and class of request,
//! per address for realm requests and for admin requests that were not authenticated, at the
//! rate of the tenant's
//! own limits or else the server's defaults, read on every request: changed limits apply at
//! once.

mod gcra;
mod limiter;
mod realm;
mod source;

use std::collections::BTreeMap;
use std::time::Duration;

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, Request, State};
use axum::http::header::{HOST, RETRY_AFTER};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use kc_model::{
    AuthenticationMark, ClientAddress, Limit, RequestRate, ResolvedTenant, TenantLimits,
};
use serde::Serialize;

use kc_storage::{ErrorKind, StorageError};

use self::limiter::Counted;
pub use self::limiter::RequestLimiter;
use crate::error::ApiError;
use crate::paths::param;
use crate::state::AppState;
use crate::telemetry;

/// What a refused request is answered with.
mod vocabulary {
    pub(super) const ERROR: &str = "temporarily_unavailable";
    pub(super) const DESCRIPTION: &str = "too many requests; try again later";
}

/// The requests a tenant's rate applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestClass {
    /// Protocol endpoints, logins and the account API of its realms.
    Realm,
    /// Its admin API.
    Admin,
}

impl RequestClass {
    /// The rate of this class under `limits`; none is unlimited.
    pub(crate) fn rate(self, limits: &TenantLimits) -> Option<RequestRate> {
        let limit = match self {
            Self::Realm => limits.realm_requests,
            Self::Admin => limits.admin_requests,
        };
        match limit {
            Some(Limit::At(rate)) => Some(rate),
            Some(Limit::Unlimited) | None => None,
        }
    }

    /// The answer to a request of this class whose storage failed before its handler ran:
    /// problem details for the admin API, an OAuth error otherwise, both with `Retry-After`
    /// when the storage is unavailable.
    pub(crate) fn failed(self, error: StorageError) -> Response {
        match self {
            Self::Admin => kc_admin_api::AdminError::from(error).into_response(),
            Self::Realm => ApiError::from(error).into_response(),
        }
    }
}

/// Refuses requests of `class` beyond their tenant's rate with 429 and `Retry-After`. Requests
/// whose tenant is unknown pass on to be answered as such; when the storage cannot tell, they
/// are answered as unavailable at once rather than waiting for it again. Realm requests are
/// taken from their address's bucket before the tenant's. Admin requests count
/// once answered: against the tenant when the admin API authenticated their caller (it sets
/// the request's [`AuthenticationMark`]), so anonymous traffic cannot use up the rate of the
/// tenant's admins; else, whatever their answer, against their address (the network of an
/// IPv6 address), beyond whose rate the answer becomes a 429. Addresses are often shared (a
/// proxy not trusted), so they never hold up an authenticated request.
pub(crate) async fn limit_requests(
    State((state, class)): State<(AppState, RequestClass)>,
    params: Result<Path<BTreeMap<String, String>>, PathRejection>,
    mut request: Request,
    next: Next,
) -> Response {
    let host = request
        .headers()
        .get(HOST)
        .and_then(|host| host.to_str().ok());
    let tenant_param = params
        .as_ref()
        .ok()
        .and_then(|Path(params)| params.get(param::TENANT))
        .map(String::as_str);
    let address = state
        .config()
        .tenancy
        .resolution
        .address(host, tenant_param);
    let resolved = match address {
        Some(address) => match state.enabled_tenant(&address).await {
            Ok(tenant) => tenant.map(|tenant| ResolvedTenant::new(address, tenant)),
            Err(error) if error.kind() == ErrorKind::Unavailable => return class.failed(error),
            Err(_) => None,
        },
        None => None,
    };
    let tenant_limits = resolved
        .as_ref()
        .map(ResolvedTenant::tenant)
        .map(|tenant| (tenant.id, state.limits(tenant)));
    if let Some(resolved) = resolved {
        request.extensions_mut().insert(resolved);
    }
    let limiter = state.limiter();
    let address = request
        .extensions()
        .get::<ClientAddress>()
        .and_then(|address| address.ip());
    let rated = tenant_limits.map(|(tenant, limits)| (tenant, limits, class.rate(&limits)));
    match (class, rated) {
        (_, None) | (RequestClass::Admin, Some((_, _, None))) => next.run(request).await,
        (RequestClass::Realm, Some((tenant, limits, _))) => {
            match realm::admit(limiter, tenant, &limits, address) {
                Ok(()) => next.run(request).await,
                Err(wait) => refused(class, wait),
            }
        }
        (RequestClass::Admin, Some((tenant, _, Some(rate)))) => {
            let address = address.map(source::source);
            let authenticated = AuthenticationMark::default();
            request.extensions_mut().insert(authenticated.clone());
            let admins = Counted::Requests(class);
            if let Err(wait) = limiter.room(tenant, admins, rate) {
                return refused(class, wait);
            }
            let response = next.run(request).await;
            if authenticated.is_set() {
                let _served = limiter.take(tenant, admins, rate);
                response
            } else {
                match limiter.take(tenant, Counted::Unauthenticated(address), rate) {
                    Ok(()) => response,
                    Err(wait) => refused(class, wait),
                }
            }
        }
    }
}

fn refused(class: RequestClass, wait: Duration) -> Response {
    telemetry::request_limited(class);
    TooManyRequests(wait).into_response()
}

/// A request refused for its tenant's rate, to be tried again after the wait.
struct TooManyRequests(Duration);

#[derive(Serialize)]
struct Body {
    error: &'static str,
    error_description: &'static str,
}

impl IntoResponse for TooManyRequests {
    fn into_response(self) -> Response {
        let seconds = self
            .0
            .as_secs()
            .saturating_add(u64::from(self.0.subsec_nanos() > 0));
        (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, HeaderValue::from(seconds.max(1)))],
            Json(Body {
                error: vocabulary::ERROR,
                error_description: vocabulary::DESCRIPTION,
            }),
        )
            .into_response()
    }
}
