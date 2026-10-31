//! How many requests each instance serves a tenant: buckets per tenant and class of request,
//! at the rate of the tenant's own limits or else the server's defaults, read on every request:
//! changed limits apply at once.

mod gcra;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, Request, State};
use axum::http::header::{HOST, RETRY_AFTER};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use kc_model::{Limit, RequestRate, ResolvedTenant, TenantId, TenantLimits};
use moka::sync::Cache;
use serde::Serialize;

use crate::paths::param;
use crate::state::AppState;
use crate::telemetry;

/// What a refused request is answered with.
mod vocabulary {
    pub(super) const ERROR: &str = "temporarily_unavailable";
    pub(super) const DESCRIPTION: &str = "too many requests; try again later";
}

/// Buckets kept at most; the least recently used go first.
const MAX_BUCKETS: u64 = 100_000;
/// A bucket unused this long is dropped; a dropped bucket starts full again.
const IDLE: Duration = Duration::from_secs(600);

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
}

/// This instance's buckets.
pub struct RequestLimiter {
    buckets: Cache<(TenantId, RequestClass), Arc<AtomicU64>>,
    started: Instant,
}

impl Default for RequestLimiter {
    fn default() -> Self {
        Self {
            buckets: Cache::builder()
                .max_capacity(MAX_BUCKETS)
                .time_to_idle(IDLE)
                .build(),
            started: Instant::now(),
        }
    }
}

impl RequestLimiter {
    /// Takes a request of `tenant` from its bucket of `class` at `rate`, or tells how long it
    /// has to wait.
    pub fn admit(
        &self,
        tenant: TenantId,
        class: RequestClass,
        rate: RequestRate,
    ) -> Result<(), Duration> {
        let bucket = self
            .buckets
            .get_with((tenant, class), || Arc::new(AtomicU64::new(0)));
        let now = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let mut arrival = bucket.load(Ordering::Acquire);
        loop {
            let Some(next) = gcra::admitted(arrival, now, rate) else {
                return Err(gcra::wait(arrival, now, rate));
            };
            match bucket.compare_exchange_weak(arrival, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(()),
                Err(current) => arrival = current,
            }
        }
    }
}

impl std::fmt::Debug for RequestLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestLimiter")
            .field("buckets", &self.buckets.entry_count())
            .finish_non_exhaustive()
    }
}

/// Refuses requests of `class` beyond their tenant's rate with 429 and `Retry-After`. Requests
/// whose tenant is unknown pass on to be answered as such; the others carry their
/// [`ResolvedTenant`].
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
        Some(address) => state
            .tenant(&address)
            .await
            .ok()
            .map(|tenant| ResolvedTenant::new(address, tenant)),
        None => None,
    };
    let refused = resolved
        .as_ref()
        .map(ResolvedTenant::tenant)
        .and_then(|tenant| {
            class
                .rate(&state.limits(tenant))
                .and_then(|rate| state.limiter().admit(tenant.id, class, rate).err())
        });
    if let Some(wait) = refused {
        telemetry::request_limited(class);
        return TooManyRequests(wait).into_response();
    }
    if let Some(resolved) = resolved {
        request.extensions_mut().insert(resolved);
    }
    next.run(request).await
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
