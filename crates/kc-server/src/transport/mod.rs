//! Whether a request reached the server as its realm's `tls` setting asks: over TLS, or from a
//! client that is not external.

#[cfg(feature = "keycloak-compat")]
mod carried;
mod forwarded;

use std::collections::BTreeMap;
use std::net::IpAddr;

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use kc_model::realm::TlsRequirement;
use kc_model::{RealmName, ResolvedTenant, Tenant};
use kc_storage::{ErrorKind, StorageResult};
use serde::Serialize;

use crate::config::ProxyConfig;
use crate::limits::RequestClass;
use crate::paths::param;
use crate::state::AppState;

#[cfg(feature = "keycloak-compat")]
pub(crate) use self::carried::ConnectionFacts;

/// What a refused request is answered with.
mod vocabulary {
    pub(super) const ERROR: &str = "invalid_request";
    pub(super) const DESCRIPTION: &str = "HTTPS required";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheme {
    Http,
    Https,
}

/// Where a request came from, as far as the server can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    /// A public address, or one the server cannot tell.
    External,
    /// A loopback, private or other address that is not public.
    Internal,
}

/// How a request reached the server: its scheme, as trusted proxies forward it (the server
/// itself speaks plain HTTP), and its client's origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Transport {
    pub(crate) scheme: Scheme,
    pub(crate) origin: Origin,
}

impl Transport {
    /// The transport of a request from `peer` whose client is `client` (unknown when a
    /// forwarding header named none).
    pub(crate) fn of(
        proxies: &ProxyConfig,
        peer: IpAddr,
        client: Option<IpAddr>,
        headers: &HeaderMap,
    ) -> Self {
        let scheme = if proxies.trusts(peer) {
            forwarded::scheme(proxies.header, headers)
        } else {
            Scheme::Http
        };
        let origin = match client {
            Some(address) if !kc_net::public(address) => Origin::Internal,
            Some(_) | None => Origin::External,
        };
        Self { scheme, origin }
    }

    /// Whether `requirement` lets the request in.
    pub(crate) fn meets(self, requirement: TlsRequirement) -> bool {
        match (self.scheme, requirement, self.origin) {
            (Scheme::Https, _, _) | (Scheme::Http, TlsRequirement::External, Origin::Internal) => {
                true
            }
            (Scheme::Http, TlsRequirement::All, _)
            | (Scheme::Http, TlsRequirement::External, Origin::External) => false,
        }
    }
}

/// Refuses requests to a realm that do not meet its `tls` setting with 403. Requests without a
/// known transport (no peer address), tenant or realm pass on to be answered as such.
pub(crate) async fn require_tls(
    State((state, class)): State<(AppState, RequestClass)>,
    params: Result<Path<BTreeMap<String, String>>, PathRejection>,
    request: Request,
    next: Next,
) -> Response {
    let transport = request.extensions().get::<Transport>().copied();
    let tenant = request
        .extensions()
        .get::<ResolvedTenant>()
        .map(ResolvedTenant::tenant);
    let realm = params
        .as_ref()
        .ok()
        .and_then(|Path(params)| params.get(param::REALM))
        .and_then(|name| name.parse::<RealmName>().ok());
    let refused = match (transport, tenant, realm) {
        (Some(transport), Some(tenant), Some(realm)) if transport.scheme == Scheme::Http => {
            match requirement(&state, tenant, &realm).await {
                Ok(requirement) => {
                    requirement.is_some_and(|requirement| !transport.meets(requirement))
                }
                Err(error) if error.kind() == ErrorKind::Unavailable => {
                    return class.failed(error);
                }
                Err(_) => false,
            }
        }
        _ => false,
    };
    if refused {
        https_required()
    } else {
        next.run(request).await
    }
}

/// The `tls` setting of the enabled realm `name` of `tenant`.
async fn requirement(
    state: &AppState,
    tenant: &Tenant,
    name: &RealmName,
) -> StorageResult<Option<TlsRequirement>> {
    let tx = state.store().begin(tenant.context()).await?;
    let realm = tx.realms().get_by_name(name).await?;
    tx.rollback().await?;
    Ok(realm.filter(|realm| realm.enabled).map(|realm| realm.tls))
}

#[derive(Serialize)]
struct Body {
    error: &'static str,
    error_description: &'static str,
}

fn https_required() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(Body {
            error: vocabulary::ERROR,
            error_description: vocabulary::DESCRIPTION,
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_passes_only_internal_clients_of_realms_that_allow_it() {
        let transport = |scheme, origin| Transport { scheme, origin };
        for origin in [Origin::External, Origin::Internal] {
            for requirement in [TlsRequirement::All, TlsRequirement::External] {
                assert!(transport(Scheme::Https, origin).meets(requirement));
            }
            assert!(!transport(Scheme::Http, origin).meets(TlsRequirement::All));
        }
        assert!(transport(Scheme::Http, Origin::Internal).meets(TlsRequirement::External));
        assert!(!transport(Scheme::Http, Origin::External).meets(TlsRequirement::External));
    }

    #[test]
    fn the_scheme_is_believed_from_trusted_proxies_only() {
        let proxies = ProxyConfig {
            trusted: ["10.0.0.0/8".parse().unwrap()].into(),
            ..ProxyConfig::default()
        };
        let forwarded = HeaderMap::from_iter([(
            "x-forwarded-proto".parse().unwrap(),
            "https".parse().unwrap(),
        )]);
        let proxy = "10.0.0.1".parse().unwrap();
        let client: IpAddr = "1.1.1.1".parse().unwrap();
        let through_proxy = Transport::of(&proxies, proxy, Some(client), &forwarded);
        assert_eq!(through_proxy.scheme, Scheme::Https);
        assert_eq!(through_proxy.origin, Origin::External);
        let direct = Transport::of(&proxies, client, Some(client), &forwarded);
        assert_eq!(
            direct.scheme,
            Scheme::Http,
            "a client forwards nothing itself"
        );
        let local = Transport::of(&proxies, proxy, Some(proxy), &HeaderMap::new());
        assert_eq!(local.origin, Origin::Internal);
        let unknown = Transport::of(&proxies, proxy, None, &HeaderMap::new());
        assert_eq!(unknown.origin, Origin::External);
    }
}
