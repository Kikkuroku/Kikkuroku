use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, ETAG, HOST, IF_MATCH};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri};
use futures::future::BoxFuture;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tower::ServiceExt;

use kc_media::MediaType;

use crate::error::CompatError;
use crate::vocabulary::{MAX_BODY_BYTES, NATIVE_PAGE_SIZE, QUERY_START, SEPARATOR, param, segment};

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

    /// Sends `method` to `path` below the realm, with `query` and an optional JSON `body`.
    pub(crate) async fn call(
        &self,
        method: Method,
        path: &[&str],
        query: &[(&str, String)],
        body: Option<&impl Serialize>,
    ) -> Result<Answer, CompatError> {
        self.call_if(method, path, query, body, None).await
    }

    /// [`Native::call`] applying only while the resource is at `version` (`If-Match`).
    async fn call_if(
        &self,
        method: Method,
        path: &[&str],
        query: &[(&str, String)],
        body: Option<&impl Serialize>,
        version: Option<&HeaderValue>,
    ) -> Result<Answer, CompatError> {
        let target = path.iter().fold(self.base.clone(), |url, part| {
            [&url, SEPARATOR, part].concat()
        });
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(query.iter().map(|(name, value)| (*name, value.as_str())))
            .finish();
        let uri = if encoded.is_empty() {
            target
        } else {
            [target, QUERY_START.to_owned(), encoded].concat()
        };
        let payload = body
            .map(serde_json::to_vec)
            .transpose()
            .map_err(CompatError::internal)?;
        let request = self
            .forwarded
            .iter()
            .fold(
                Request::builder().method(method).uri(uri),
                |builder, (name, value)| builder.header(name, value),
            )
            .header(
                CONTENT_TYPE,
                const { HeaderValue::from_static(MediaType::Json.as_str()) },
            );
        let request = version
            .into_iter()
            .fold(request, |builder, version| {
                builder.header(IF_MATCH, version)
            })
            .body(payload.map_or_else(Body::empty, Body::from))
            .map_err(CompatError::internal)?;
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .map_err(CompatError::internal)?;
        let status = response.status();
        let version = response.headers().get(ETAG).cloned();
        let bytes = axum::body::to_bytes(response.into_body(), MAX_BODY_BYTES)
            .await
            .map_err(CompatError::internal)?;
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).map_err(CompatError::internal)?
        };
        Ok(Answer {
            status,
            body,
            version,
        })
    }

    /// Like [`Native::call`] for answers without a body: `204 No Content` when it succeeded.
    pub(crate) async fn empty(
        &self,
        method: Method,
        path: &[&str],
        body: Option<&impl Serialize>,
    ) -> Result<StatusCode, CompatError> {
        let answer = self.call(method, path, &[], body).await?;
        if answer.status.is_success() {
            Ok(StatusCode::NO_CONTENT)
        } else {
            Err(CompatError::from_native(&answer))
        }
    }

    /// Like [`Native::call`], refusing unsuccessful answers and reading the body as `T`.
    pub(crate) async fn expect<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &[&str],
        query: &[(&str, String)],
        body: Option<&impl Serialize>,
    ) -> Result<T, CompatError> {
        let answer = self.call(method, path, query, body).await?;
        if answer.status.is_success() {
            serde_json::from_value(answer.body).map_err(CompatError::internal)
        } else {
            Err(CompatError::from_native(&answer))
        }
    }

    /// The representation at `path` with its version, to replace it with [`Native::replace`].
    pub(crate) async fn read<T: DeserializeOwned>(
        &self,
        path: &[&str],
    ) -> Result<Read<T>, CompatError> {
        let answer = self.call(Method::GET, path, &[], None::<&()>).await?;
        if answer.status.is_success() {
            Ok(Read {
                value: serde_json::from_value(answer.body).map_err(CompatError::internal)?,
                version: answer.version,
            })
        } else {
            Err(CompatError::from_native(&answer))
        }
    }

    /// Replaces the representation at `path` with `body`, unless it changed since it was read
    /// at `version`.
    pub(crate) async fn replace(
        &self,
        path: &[&str],
        body: &impl Serialize,
        version: Option<&HeaderValue>,
    ) -> Result<(), CompatError> {
        let answer = self
            .call_if(Method::PUT, path, &[], Some(body), version)
            .await?;
        if answer.status.is_success() {
            Ok(())
        } else {
            Err(CompatError::from_native(&answer))
        }
    }

    /// Every item of a paged native listing from `first`, at most `max`.
    pub(crate) fn collect<'a, T: DeserializeOwned + Send + 'a>(
        &'a self,
        path: &'a [&'a str],
        filters: &'a [(&'static str, String)],
        first: u32,
        max: Option<u32>,
    ) -> BoxFuture<'a, Result<Vec<T>, CompatError>> {
        let wanted = max.map_or(usize::MAX, |max| usize::try_from(max).unwrap_or(usize::MAX));
        self.pages(path, filters, Some(first), wanted, Vec::new())
    }

    /// Every entry of the native keyset listing at `path` from the `first`th on, at most `max`:
    /// Keycloak pages by offset, so the entries before `first` are read and dropped.
    pub(crate) fn collect_listed<'a, T: DeserializeOwned + Send + 'a>(
        &'a self,
        path: &'a [&'a str],
        filters: &'a [(&'static str, String)],
        first: u32,
        max: Option<u32>,
    ) -> BoxFuture<'a, Result<Vec<T>, CompatError>> {
        let skipped = usize::try_from(first).unwrap_or(usize::MAX);
        let wanted = max.map_or(usize::MAX, |max| usize::try_from(max).unwrap_or(usize::MAX));
        Box::pin(async move {
            let listed = self
                .cursor_pages(
                    path,
                    filters,
                    None,
                    skipped.saturating_add(wanted),
                    Vec::new(),
                )
                .await?;
            Ok(listed.into_iter().skip(skipped).take(wanted).collect())
        })
    }

    fn cursor_pages<'a, T: DeserializeOwned + Send + 'a>(
        &'a self,
        path: &'a [&'a str],
        filters: &'a [(&'static str, String)],
        cursor: Option<String>,
        wanted: usize,
        collected: Vec<T>,
    ) -> BoxFuture<'a, Result<Vec<T>, CompatError>> {
        Box::pin(async move {
            let query: Vec<(&str, String)> = filters
                .iter()
                .cloned()
                .chain([(param::MAX, NATIVE_PAGE_SIZE.to_string())])
                .chain(cursor.map(|cursor| (param::CURSOR, cursor)))
                .collect();
            let page: CursorPage<T> = self.expect(Method::GET, path, &query, None::<&()>).await?;
            let collected: Vec<T> = collected.into_iter().chain(page.items).collect();
            match page.cursor.filter(|_| collected.len() < wanted) {
                Some(cursor) => {
                    self.cursor_pages(path, filters, Some(cursor), wanted, collected)
                        .await
                }
                None => Ok(collected),
            }
        })
    }

    fn pages<'a, T: DeserializeOwned + Send + 'a>(
        &'a self,
        path: &'a [&'a str],
        filters: &'a [(&'static str, String)],
        next: Option<u32>,
        wanted: usize,
        collected: Vec<T>,
    ) -> BoxFuture<'a, Result<Vec<T>, CompatError>> {
        Box::pin(async move {
            let Some(offset) = next.filter(|_| collected.len() < wanted) else {
                return Ok(collected.into_iter().take(wanted).collect());
            };
            let query: Vec<(&str, String)> = filters
                .iter()
                .cloned()
                .chain([
                    (param::FIRST, offset.to_string()),
                    (param::MAX, NATIVE_PAGE_SIZE.to_string()),
                ])
                .collect();
            let page: Page<T> = self.expect(Method::GET, path, &query, None::<&()>).await?;
            let collected = collected.into_iter().chain(page.items).collect();
            self.pages(path, filters, page.next, wanted, collected)
                .await
        })
    }
}

#[derive(serde::Deserialize)]
struct Page<T> {
    items: Vec<T>,
    next: Option<u32>,
}

#[derive(serde::Deserialize)]
struct CursorPage<T> {
    items: Vec<T>,
    cursor: Option<String>,
}
