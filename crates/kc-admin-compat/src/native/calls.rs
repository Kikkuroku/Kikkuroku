use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, ETAG, IF_MATCH};
use axum::http::{HeaderValue, Method, Request, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tower::ServiceExt;

use kc_media::MediaType;

use crate::error::CompatError;
use crate::vocabulary::{MAX_BODY_BYTES, QUERY_START, SEPARATOR};

use super::{Answer, Native};

impl Native {
    /// `request` with what the server established about the caller's connection.
    fn carrying(&self, request: Request<Body>) -> Request<Body> {
        let (mut parts, body) = request.into_parts();
        parts.extensions.extend(self.caller.carried.clone());
        Request::from_parts(parts, body)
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
    pub(super) async fn call_if(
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
            .caller
            .headers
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
            .map(|request| self.carrying(request))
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
}

#[cfg(test)]
mod tests {
    use axum::Json;
    use axum::Router;
    use axum::http::{Extensions, HeaderMap, Uri};
    use serde_json::json;

    use crate::caller::Caller;

    use super::*;

    const COMPAT_URI: &str = "/t/acme/admin/realms/main/users";
    const REALM: &str = "main";
    const USERS: &str = "users";

    /// A fact the server established about the caller's connection.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Reached(&'static str);

    const OVER_HTTP: Reached = Reached("http");

    /// A native router answering what it was asked.
    async fn asked(request: Request<Body>) -> Json<Value> {
        Json(json!({
            "path": request.uri().path(),
            "query": request.uri().query(),
            "reached": request.extensions().get::<Reached>().map(|reached| reached.0),
        }))
    }

    fn native(carried: Extensions) -> Native {
        let caller = Caller {
            headers: HeaderMap::new(),
            carried,
        };
        Native::new(
            Router::new().fallback(asked),
            &Uri::from_static(COMPAT_URI),
            &caller,
            REALM,
        )
    }

    #[tokio::test]
    async fn native_calls_carry_what_the_server_established_about_the_caller() {
        let mut carried = Extensions::new();
        carried.insert(OVER_HTTP);
        let answer = native(carried)
            .call(Method::GET, &[USERS], &[], None::<&()>)
            .await
            .unwrap();
        assert_eq!(answer.body["path"], "/t/acme/admin/v1/realms/main/users");
        assert_eq!(answer.body["reached"], OVER_HTTP.0);
    }
}
