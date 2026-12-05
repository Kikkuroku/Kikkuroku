mod calls;
mod reading;

use std::borrow::Cow;

use axum::Router;
use axum::http::{HeaderValue, StatusCode, Uri};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;

use crate::caller::Caller;
use crate::vocabulary::{DOT_SEGMENTS, PATH_SEGMENT, SEPARATOR, segment};

/// The native admin API of the tenant or realm a Keycloak-style request addresses, called in
/// process with the caller's credentials.
#[derive(Clone)]
pub(crate) struct Native {
    router: Router,
    /// The native path, e.g. `/t/acme/admin/v1` or `/t/acme/admin/v1/realms/main`.
    base: String,
    /// The Keycloak-style path, e.g. `/t/acme/admin/realms/main`, for `Location` headers.
    compat_base: String,
    caller: Caller,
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

/// `segment` as one segment of a URL path, whatever it holds: a separator, a query or a
/// fragment inside it stays part of the name, and a dot segment names instead of walking.
fn as_segment(segment: &str) -> Cow<'_, str> {
    if DOT_SEGMENTS.contains(&segment) {
        utf8_percent_encode(segment, NON_ALPHANUMERIC).into()
    } else {
        utf8_percent_encode(segment, PATH_SEGMENT).into()
    }
}

/// `base` with `path` below it, each part one segment.
fn joined(base: &str, path: &[&str]) -> String {
    path.iter().fold(base.to_owned(), |url, part| {
        [url.as_str(), SEPARATOR, as_segment(part).as_ref()].concat()
    })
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
    pub(crate) fn new(router: Router, uri: &Uri, caller: &Caller, realm: &str) -> Self {
        Self::admin(router, uri, caller).realms().realm(realm)
    }

    /// The tenant's native admin API (`.../admin/v1`) behind the Keycloak-style request to `uri`.
    pub(crate) fn admin(router: Router, uri: &Uri, caller: &Caller) -> Self {
        let compat_realms = [SEPARATOR, segment::ADMIN, SEPARATOR, segment::REALMS].concat();
        Self::below_prefix(router, prefix_before(uri, &compat_realms), caller)
    }

    /// The native admin API of `realm` behind a request to one of the realm's own resources
    /// (`…/realms/{realm}/…`, outside Keycloak's admin paths), which an extension served there.
    pub(crate) fn for_realm_resource(
        router: Router,
        uri: &Uri,
        caller: &Caller,
        realm: &str,
    ) -> Self {
        let realms = [SEPARATOR, segment::REALMS, SEPARATOR].concat();
        Self::below_prefix(router, prefix_before(uri, &realms), caller)
            .realms()
            .realm(realm)
    }

    /// The native admin API of the tenant whose routes start with `prefix`.
    fn below_prefix(router: Router, prefix: &str, caller: &Caller) -> Self {
        let compat_admin = [SEPARATOR, segment::ADMIN].concat();
        let base = [
            prefix,
            SEPARATOR,
            segment::ADMIN,
            SEPARATOR,
            segment::NATIVE_VERSION,
        ]
        .concat();
        Self {
            router,
            base,
            compat_base: [prefix, &compat_admin].concat(),
            caller: caller.clone(),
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
            base: joined(&self.base, &[segment]),
            compat_base: joined(&self.compat_base, &[segment]),
            ..self.clone()
        }
    }

    /// The native URL of `path` below the realm (or the tenant's realms), each part one segment.
    fn target(&self, path: &[&str]) -> String {
        joined(&self.base, path)
    }

    /// The Keycloak-style URL of `path` below the realm (or the tenant's realms).
    pub(crate) fn location(&self, path: &[&str]) -> String {
        joined(&self.compat_base, path)
    }
}
