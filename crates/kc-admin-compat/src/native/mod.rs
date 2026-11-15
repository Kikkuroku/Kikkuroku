mod calls;
mod reading;

use axum::Router;
use axum::http::header::{AUTHORIZATION, HOST};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use serde_json::Value;

use crate::vocabulary::{SEPARATOR, segment};

/// The native admin API of the tenant or realm a Keycloak-style request addresses, called in
/// process with the caller's credentials.
#[derive(Clone)]
pub(crate) struct Native {
    router: Router,
    /// The native path, e.g. `/t/acme/admin/v1` or `/t/acme/admin/v1/realms/main`.
    base: String,
    /// The Keycloak-style path, e.g. `/t/acme/admin/realms/main`, for `Location` headers.
    compat_base: String,
    forwarded: HeaderMap,
}

/// A native answer.
pub(crate) struct Answer {
    pub(crate) status: StatusCode,
    pub(crate) body: Value,
    /// The version of the representation answered (`ETag`), if it has one.
    pub(crate) version: Option<HeaderValue>,
}

/// A native representation with the version it was read at.
pub(crate) struct Read<T> {
    pub(crate) value: T,
    pub(crate) version: Option<HeaderValue>,
}

/// The part of `uri`'s path before `marker`: the tenant's prefix, empty when tenants come from
/// the host.
fn prefix_before<'a>(uri: &'a Uri, marker: &str) -> &'a str {
    uri.path()
        .find(marker)
        .and_then(|at| uri.path().get(..at))
        .unwrap_or_default()
}

#[derive(serde::Deserialize)]
pub(super) struct Page<T> {
    items: Vec<T>,
    next: Option<u32>,
}

#[derive(serde::Deserialize)]
pub(super) struct CursorPage<T> {
    items: Vec<T>,
    cursor: Option<String>,
}

impl Native {
    /// The native API behind the Keycloak-style request to `uri`, which addresses `realm`.
    pub(crate) fn new(router: Router, uri: &Uri, headers: &HeaderMap, realm: &str) -> Self {
        Self::admin(router, uri, headers).realms().realm(realm)
    }

    /// The tenant's native admin API (`.../admin/v1`) behind the Keycloak-style request to `uri`.
    pub(crate) fn admin(router: Router, uri: &Uri, headers: &HeaderMap) -> Self {
        let compat_realms = [SEPARATOR, segment::ADMIN, SEPARATOR, segment::REALMS].concat();
        Self::below_prefix(router, prefix_before(uri, &compat_realms), headers)
    }

    /// The native admin API of `realm` behind a request to one of the realm's own resources
    /// (`…/realms/{realm}/…`, outside Keycloak's admin paths), which an extension served there.
    pub(crate) fn for_realm_resource(
        router: Router,
        uri: &Uri,
        headers: &HeaderMap,
        realm: &str,
    ) -> Self {
        let realms = [SEPARATOR, segment::REALMS, SEPARATOR].concat();
        Self::below_prefix(router, prefix_before(uri, &realms), headers)
            .realms()
            .realm(realm)
    }

    /// The native admin API of the tenant whose routes start with `prefix`.
    fn below_prefix(router: Router, prefix: &str, headers: &HeaderMap) -> Self {
        let compat_admin = [SEPARATOR, segment::ADMIN].concat();
        let base = [
            prefix,
            SEPARATOR,
            segment::ADMIN,
            SEPARATOR,
            segment::NATIVE_VERSION,
        ]
        .concat();
        let forwarded = [AUTHORIZATION, HOST]
            .into_iter()
            .filter_map(|name| headers.get(&name).map(|value| (name, value.clone())))
            .collect();
        Self {
            router,
            base,
            compat_base: [prefix, &compat_admin].concat(),
            forwarded,
        }
    }

    /// The tenant's realms, from its admin API.
    pub(crate) fn realms(&self) -> Self {
        self.below(segment::REALMS)
    }

    /// The native API of `realm`, from the tenant's realms.
    pub(crate) fn realm(&self, realm: &str) -> Self {
        self.below(realm)
    }

    fn below(&self, segment: &str) -> Self {
        Self {
            base: [&self.base, SEPARATOR, segment].concat(),
            compat_base: [&self.compat_base, SEPARATOR, segment].concat(),
            ..self.clone()
        }
    }

    /// The Keycloak-style URL of `path` below the realm (or the tenant's realms).
    pub(crate) fn location(&self, path: &[&str]) -> String {
        path.iter().fold(self.compat_base.clone(), |url, part| {
            [&url, SEPARATOR, part].concat()
        })
    }
}
