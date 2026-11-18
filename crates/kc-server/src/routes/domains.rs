use axum::extract::{Request, State};
use axum::http::header::HOST;
use axum::http::uri::PathAndQuery;
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use kc_model::{DomainName, TenantAddress};
use kc_storage::{ErrorKind, StorageResult};

use crate::limits::RequestClass;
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
        Some(domain) => match elsewhere(&state, domain, &path).await {
            Ok(location) => location,
            Err(error) => return RequestClass::Realm.failed(error),
        },
        None => None,
    };
    match location {
        Some(location) => Redirect::temporary(&location).into_response(),
        None => next.run(request).await,
    }
}

/// The URL on the canonical domain, when `domain` is an alias redirecting there; a storage
/// that cannot tell fails the request at once.
async fn elsewhere(
    state: &AppState,
    domain: DomainName,
    path: &str,
) -> StorageResult<Option<String>> {
    let tenant = match state
        .enabled_tenant(&TenantAddress::Domain(domain.clone()))
        .await
    {
        Ok(tenant) => tenant,
        Err(error) if error.kind() == ErrorKind::Unavailable => return Err(error),
        Err(_) => None,
    };
    Ok(tenant.and_then(|tenant| {
        let canonical = tenant.domains.redirect(&domain)?;
        Some(
            [
                origin(&state.config().http.public_url, canonical.as_str()).as_str(),
                path,
            ]
            .concat(),
        )
    }))
}
