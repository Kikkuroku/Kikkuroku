use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::header::CONTENT_TYPE;
use axum::http::request::Parts;
use serde::de::DeserializeOwned;
use serde_json::error::Category;

use kc_model::Invalid;

use crate::error::{AdminError, FieldError};
use crate::vocabulary::media_type;

/// Root of the field paths `serde_path_to_error` reports.
const ROOT_PATH: &str = ".";

/// A JSON request body; deserialization errors are field errors with the failing path.
#[derive(Debug)]
pub(crate) struct Body<T>(pub(crate) T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Body<T> {
    type Rejection = AdminError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let is_json = request
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(media_type::PARAMETERS).next())
            .is_some_and(|essence| essence.trim().eq_ignore_ascii_case(media_type::JSON));
        if !is_json {
            return Err(AdminError::unsupported_media_type());
        }
        let bytes = Bytes::from_request(request, state)
            .await
            .map_err(|rejection| AdminError::invalid_request(rejection.body_text()))?;
        parse(&bytes).map(Self)
    }
}

fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, AdminError> {
    let deserializer = &mut serde_json::Deserializer::from_slice(bytes);
    serde_path_to_error::deserialize(&mut *deserializer)
        .map_err(|err| {
            let path = err.path().to_string();
            let inner = err.into_inner();
            match inner.classify() {
                Category::Data if path != ROOT_PATH => {
                    AdminError::validation(vec![FieldError::new(
                        path,
                        Invalid::Malformed {
                            reason: inner.to_string(),
                        },
                    )])
                }
                _ => AdminError::invalid_request(inner.to_string()),
            }
        })
        .and_then(|value| {
            deserializer
                .end()
                .map(|()| value)
                .map_err(|err| AdminError::invalid_request(err.to_string()))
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
        let err = parse::<Outer>(br#"{"inner": {"values": [1, "x"]}}"#).unwrap_err();
        assert_eq!(err.kind(), AdminErrorKind::InvalidRequest);
        assert_eq!(err.field_errors()[0].at().to_string(), "inner.values[1]");
        let unknown = parse::<Outer>(br#"{"inner": {"values": []}, "extra": 1}"#).unwrap_err();
        assert_eq!(unknown.field_errors()[0].at().to_string(), "extra");
        assert_eq!(parse::<Outer>(b"{").unwrap_err().field_errors(), []);
        assert!(parse::<Outer>(br#"{"inner": {"values": []}} x"#).is_err());
    }
}
