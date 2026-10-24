use axum::extract::{Request, State};
use axum::http::header::HOST;
use axum::http::uri::PathAndQuery;
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use kc_model::{DomainName, TenantAddress};

use crate::paths::separator;
use crate::state::AppState;
use crate::tenancy::{host_domain, origin};

/// Sends browsers arriving at an alias that redirects on to the same path on the tenant's
/// canonical domain, so logins, cookies and discovery live on the issuer's host.
pub(crate) async fn canonical_host(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let domain = request
        .headers()
        .get(HOST)
        .and_then(|host| host.to_str().ok())
        .and_then(host_domain);
    let path = request
        .uri()
        .path_and_query()
        .map_or(separator::PATH, PathAndQuery::as_str)
        .to_owned();
    let location = match domain {
        Some(domain) => elsewhere(&state, domain, &path).await,
        None => None,
    };
    match location {
        Some(location) => Redirect::temporary(&location).into_response(),
        None => next.run(request).await,
    }
}

/// The URL on the canonical domain, when `domain` is an alias redirecting there.
async fn elsewhere(state: &AppState, domain: DomainName, path: &str) -> Option<String> {
    let tenant = state
        .tenant(&TenantAddress::Domain(domain.clone()))
        .await
        .ok()?;
    let canonical = tenant.domains.redirect(&domain)?;
    Some(
        [
            origin(&state.config().http.public_url, canonical.as_str()).as_str(),
            path,
        ]
        .concat(),
    )
}
