//! Documents answered in the format the request accepts: JSON, or YAML for clients asking for
//! it.

use std::future::{self, Future};

use axum::Json;
use axum::extract::FromRequestParts;
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::error::AdminError;
use crate::transfer::DocumentFormat;
use crate::vocabulary::media_type;

/// The document format `Accept` prefers: the named format of the highest weight, the first of
/// equal weights, JSON when it names neither.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Accepted(pub(crate) DocumentFormat);

impl<S: Send + Sync> FromRequestParts<S> for Accepted {
    type Rejection = AdminError;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Self, AdminError>> + Send {
        let accept = parts
            .headers
            .get_all(ACCEPT)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(media_type::RANGES));
        future::ready(Ok(Self(preferred(accept))))
    }
}

fn preferred<'a>(ranges: impl Iterator<Item = &'a str>) -> DocumentFormat {
    ranges
        .filter_map(|range| {
            let mut parts = range.split(media_type::PARAMETERS);
            let format = DocumentFormat::of_media_type(parts.next()?)?;
            let quality = parts
                .find_map(|parameter| parameter.trim().strip_prefix(media_type::QUALITY))
                .and_then(|quality| quality.trim().parse::<f32>().ok())
                .unwrap_or(media_type::FULL_QUALITY);
            Some((format, quality))
        })
        .fold(
            None,
            |best: Option<(DocumentFormat, f32)>, candidate| match best {
                Some(kept) if kept.1 >= candidate.1 => Some(kept),
                _ => Some(candidate),
            },
        )
        .map_or(DocumentFormat::Json, |(format, _)| format)
}

/// A document answered in a format.
#[derive(Debug)]
pub(crate) struct Formatted<T>(pub(crate) DocumentFormat, pub(crate) T);

impl<T: Serialize> IntoResponse for Formatted<T> {
    fn into_response(self) -> Response {
        let Self(format, document) = self;
        match format {
            DocumentFormat::Json => Json(document).into_response(),
            DocumentFormat::Yaml => match format.render(&document) {
                Ok(text) => ([(CONTENT_TYPE, format.media_type())], text).into_response(),
                Err(_) => AdminError::internal().into_response(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(accept: &str) -> DocumentFormat {
        preferred(accept.split(media_type::RANGES))
    }

    #[test]
    fn accept_prefers_the_heaviest_named_format() {
        assert_eq!(of("application/yaml"), DocumentFormat::Yaml);
        assert_eq!(of("*/*"), DocumentFormat::Json);
        assert_eq!(
            of("application/json, application/yaml"),
            DocumentFormat::Json
        );
        assert_eq!(
            of("application/json;q=0.5, application/yaml"),
            DocumentFormat::Yaml
        );
        assert_eq!(of("text/yaml; q=0.9, */*"), DocumentFormat::Yaml);
    }
}
