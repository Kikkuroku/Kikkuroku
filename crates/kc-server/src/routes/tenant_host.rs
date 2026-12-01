use std::collections::BTreeMap;

use axum::extract::rejection::PathRejection;
use axum::extract::{Path, Request, State};
use axum::http::header::HOST;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use kc_model::{DomainName, Tenant};
use kc_storage::StorageResult;

use crate::config::PublicUrl;
use crate::error::ApiError;
use crate::paths::param;
use crate::state::AppState;
use crate::tenancy::host_domain;

/// Answers the `/t/{tenant}` routes with 404 on a host that is the own domain (canonical or
/// alias) of another tenant than the path names, so no tenant is served under another's
/// origin. A storage that cannot tell whose the host is fails the request.
pub(crate) async fn path_tenant_owns_host(
    State(state): State<AppState>,
    params: Result<Path<BTreeMap<String, String>>, PathRejection>,
    request: Request,
    next: Next,
) -> Response {
    let named = params
        .as_ref()
        .ok()
        .and_then(|Path(params)| params.get(param::TENANT))
        .map(String::as_str);
    let host = request
        .headers()
        .get(HOST)
        .and_then(|host| host.to_str().ok())
        .and_then(|host| foreign_domain(&state.config().http.public_url, host));
    let owner = match host {
        Some(domain) => match owner(&state, &domain).await {
            Ok(owner) => owner,
            Err(error) => return ApiError::from(error).into_response(),
        },
        None => None,
    };
    if serves(owner.as_ref(), named) {
        next.run(request).await
    } else {
        ApiError::not_found().into_response()
    }
}

/// `host` as a domain, unless it is the server's public host, which is no tenant's.
fn foreign_domain(public_url: &PublicUrl, host: &str) -> Option<DomainName> {
    host_domain(host).filter(|domain| domain.as_str() != public_url.host())
}

/// Whether a host owned by `owner` (by nobody when `None`) serves the tenant the path names.
fn serves(owner: Option<&Tenant>, named: Option<&str>) -> bool {
    owner.is_none_or(|owner| named == Some(owner.name.as_str()))
}

/// The tenant with `domain` among its domains, enabled or not.
async fn owner(state: &AppState, domain: &DomainName) -> StorageResult<Option<Tenant>> {
    let sys = state.store().begin_system().await?;
    let tenant = sys.tenants().get_by_domain(domain).await?;
    sys.rollback().await?;
    Ok(tenant)
}

#[cfg(test)]
mod tests {
    use chrono::DateTime;
    use kc_model::TenantId;

    use super::*;

    #[test]
    fn the_public_host_is_no_tenant_s_domain() {
        let public = PublicUrl::parse("https://auth.example.com:8443/").unwrap();
        assert_eq!(foreign_domain(&public, "auth.example.com:8443"), None);
        assert_eq!(foreign_domain(&public, "auth.example.com"), None);
        assert_eq!(
            foreign_domain(&public, "login.acme.example:8443"),
            Some("login.acme.example".parse().unwrap())
        );
        assert_eq!(foreign_domain(&public, "not a host"), None);
    }

    #[test]
    fn a_tenant_s_host_serves_that_tenant_only() {
        let acme = Tenant::new(
            TenantId::generate(),
            "acme".parse().unwrap(),
            DateTime::UNIX_EPOCH,
        );
        assert!(serves(Some(&acme), Some("acme")));
        assert!(!serves(Some(&acme), Some("other")));
        assert!(!serves(Some(&acme), None));
        assert!(serves(None, Some("other")));
    }
}
