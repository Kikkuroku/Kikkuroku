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
}
