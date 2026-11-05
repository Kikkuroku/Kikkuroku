use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::HeaderMap;
use axum::http::header::CONTENT_TYPE;
use axum::http::request::Parts;
use serde::de::DeserializeOwned;

use kc_media::MediaType;
use kc_model::Invalid;
use kc_model::validation::Refused;
use kc_xmlsec::Limits;

use crate::components::DISABLED;
use crate::error::AdminError;
use crate::state::AdminState;
use crate::transfer::{DocumentError, DocumentFormat};

/// A JSON request body; deserialization errors are field errors with the failing path.
#[derive(Debug)]
pub(crate) struct Body<T>(pub(crate) T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Body<T> {
    type Rejection = AdminError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        if content_format(request.headers()) != Some(DocumentFormat::Json) {
            return Err(AdminError::unsupported_media_type());
        }
        let bytes = body_bytes(request, state).await?;
        parse(DocumentFormat::Json, &bytes).map(Self)
    }
}

/// A WebAssembly component's bytes (`application/wasm`), at most as many as the server's
/// components runtime takes.
#[derive(Debug)]
pub(crate) struct WasmModule(pub(crate) Bytes);

impl FromRequest<AdminState> for WasmModule {
    type Rejection = AdminError;

    async fn from_request(request: Request, state: &AdminState) -> Result<Self, Self::Rejection> {
        if media_type(request.headers()) != Some(MediaType::Wasm) {
            return Err(AdminError::unsupported_media_type());
        }
        let limit = state
            .components()
            .module_limit()
            .ok_or_else(|| AdminError::invalid_request(DISABLED))?;
        axum::body::to_bytes(request.into_body(), limit)
            .await
            .map(Self)
            .map_err(|_| AdminError::invalid_request(format!("a module has at most {limit} bytes")))
    }
}

/// A document request body, JSON or YAML as its `Content-Type` says, at most as large as the
/// server takes, parsed off the runtime's threads; deserialization errors are field errors with
/// the failing path.
#[derive(Debug)]
pub(crate) struct Document<T>(pub(crate) T);

impl<T: DeserializeOwned + Send + 'static> FromRequest<AdminState> for Document<T> {
    type Rejection = AdminError;

    async fn from_request(request: Request, state: &AdminState) -> Result<Self, Self::Rejection> {
        let format =
            content_format(request.headers()).ok_or_else(AdminError::unsupported_media_type)?;
        let limit = state.document_limit();
        let bytes = axum::body::to_bytes(request.into_body(), limit)
            .await
            .map_err(|_| {
                AdminError::invalid_request(format!("a document has at most {limit} bytes"))
            })?;
        tokio::task::spawn_blocking(move || parse(format, &bytes))
            .await
            .map_err(|_| AdminError::internal())?
            .map(Self)
    }
}

/// An XML request body, SAML metadata or generic XML as its `Content-Type` says, parsed within
/// the default [`Limits`]; a document that does not parse is an invalid request.
#[derive(Debug)]
pub(crate) struct Xml(pub(crate) kc_xmlsec::Document);

impl<S: Send + Sync> FromRequest<S> for Xml {
    type Rejection = AdminError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let xml = matches!(
            media_type(request.headers()),
            Some(MediaType::SamlMetadata | MediaType::Xml | MediaType::TextXml)
        );
        if !xml {
            return Err(AdminError::unsupported_media_type());
        }
        let bytes = body_bytes(request, state).await?;
        kc_xmlsec::parse(&bytes, &Limits::default())
            .map(Self)
            .map_err(|err| AdminError::invalid_request(err.to_string()))
    }
}

/// The document format the `Content-Type` names, if any.
fn content_format(headers: &HeaderMap) -> Option<DocumentFormat> {
    media_type(headers).and_then(DocumentFormat::of)
}

pub(crate) fn media_type(headers: &HeaderMap) -> Option<MediaType> {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(MediaType::of)
}

async fn body_bytes<S: Send + Sync>(request: Request, state: &S) -> Result<Bytes, AdminError> {
    Bytes::from_request(request, state)
        .await
        .map_err(|rejection| AdminError::invalid_request(rejection.body_text()))
}

fn parse<T: DeserializeOwned>(format: DocumentFormat, bytes: &[u8]) -> Result<T, AdminError> {
    format
        .parse(bytes)
        .map_err(|error: DocumentError| match error.at() {
            Some(at) => AdminError::validation(vec![Refused::new(
                at,
                Invalid::Malformed {
                    reason: error.message().to_owned(),
                },
            )]),
            None => AdminError::invalid_request(error.message().to_owned()),
        })
}

/// Ids from the path; a malformed id is a missing resource.
#[derive(Debug)]
pub(crate) struct Ids<T>(pub(crate) T);

impl<S: Send + Sync, T: DeserializeOwned + Send> FromRequestParts<S> for Ids<T> {
    type Rejection = AdminError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Path::<T>::from_request_parts(parts, state)
            .await
            .map(|Path(ids)| Self(ids))
            .map_err(|_| AdminError::not_found())
    }
}

/// Query parameters.
#[derive(Debug)]
pub(crate) struct Params<T>(pub(crate) T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequestParts<S> for Params<T> {
    type Rejection = AdminError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(params)| Self(params))
            .map_err(|rejection| AdminError::invalid_request(rejection.body_text()))
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;
    use crate::error::AdminErrorKind;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Outer {
        #[expect(dead_code, reason = "only deserialized")]
        inner: Inner,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Inner {
        #[expect(dead_code, reason = "only deserialized")]
        values: Vec<u8>,
    }

    #[test]
    fn errors_name_the_failing_field() {
        let parse = |bytes: &[u8]| parse::<Outer>(DocumentFormat::Json, bytes);
        let err = parse(br#"{"inner": {"values": [1, "x"]}}"#).unwrap_err();
        assert_eq!(err.kind(), AdminErrorKind::InvalidRequest);
        assert_eq!(err.field_errors()[0].at().to_string(), "inner.values[1]");
        let unknown = parse(br#"{"inner": {"values": []}, "extra": 1}"#).unwrap_err();
        assert_eq!(unknown.field_errors()[0].at().to_string(), "extra");
        assert_eq!(parse(b"{").unwrap_err().field_errors(), []);
        assert!(parse(br#"{"inner": {"values": []}} x"#).is_err());
    }
}
