//! The media types the server reads and writes.

#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

use std::fmt;

/// Separates a media type from its parameters, e.g. `; charset=utf-8`.
pub const PARAMETERS: char = ';';

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MediaType {
    Json,
    /// RFC 9457.
    ProblemJson,
    /// RFC 9512; older names are read too.
    Yaml,
    Xml,
    TextXml,
    SamlMetadata,
    FormUrlEncoded,
    Jwt,
    Wasm,
    Html,
    Css,
    JavaScript,
    /// The Prometheus text exposition format.
    PrometheusText,
    Png,
    Jpeg,
    Webp,
    Svg,
}

impl MediaType {
    pub const ALL: [Self; 17] = [
        Self::Json,
        Self::ProblemJson,
        Self::Yaml,
        Self::Xml,
        Self::TextXml,
        Self::SamlMetadata,
        Self::FormUrlEncoded,
        Self::Jwt,
        Self::Wasm,
        Self::Html,
        Self::Css,
        Self::JavaScript,
        Self::PrometheusText,
        Self::Png,
        Self::Jpeg,
        Self::Webp,
        Self::Svg,
    ];

    /// The `Content-Type` the server sends, with its parameters.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Html => "text/html; charset=utf-8",
            Self::Css => "text/css; charset=utf-8",
            Self::JavaScript => "text/javascript; charset=utf-8",
            Self::PrometheusText => "text/plain; version=0.0.4; charset=utf-8",
            Self::SamlMetadata => "application/samlmetadata+xml; charset=utf-8",
            other => other.essence(),
        }
    }

    /// `type/subtype`, without parameters.
    pub const fn essence(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::ProblemJson => "application/problem+json",
            Self::Yaml => "application/yaml",
            Self::Xml => "application/xml",
            Self::TextXml => "text/xml",
            Self::SamlMetadata => "application/samlmetadata+xml",
            Self::FormUrlEncoded => "application/x-www-form-urlencoded",
            Self::Jwt => "application/jwt",
            Self::Wasm => "application/wasm",
            Self::Html => "text/html",
            Self::Css => "text/css",
            Self::JavaScript => "text/javascript",
            Self::PrometheusText => "text/plain",
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
            Self::Svg => "image/svg+xml",
        }
    }

    pub const fn aliases(self) -> &'static [&'static str] {
        match self {
            Self::Yaml => &["application/x-yaml", "text/yaml", "text/x-yaml"],
            _ => &[],
        }
    }

    /// Whether `essence` names it, ignoring case.
    pub fn named(self, essence: &str) -> bool {
        std::iter::once(self.essence())
            .chain(self.aliases().iter().copied())
            .any(|name| name.eq_ignore_ascii_case(essence))
    }

    /// The media type a `Content-Type` value names, its parameters and case ignored.
    pub fn of(value: &str) -> Option<Self> {
        let essence = value.split(PARAMETERS).next().unwrap_or_default().trim();
        Self::ALL.into_iter().find(|media| media.named(essence))
    }
}

impl fmt::Display for MediaType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_types_name_their_media_type_whatever_their_parameters_and_case() {
        assert_eq!(MediaType::of("application/json"), Some(MediaType::Json));
        assert_eq!(
            MediaType::of("Application/JSON; charset=utf-8"),
            Some(MediaType::Json)
        );
        assert_eq!(MediaType::of(" text/yaml "), Some(MediaType::Yaml));
        assert_eq!(MediaType::of("text/xml"), Some(MediaType::TextXml));
        assert_eq!(
            MediaType::of(MediaType::Html.as_str()),
            Some(MediaType::Html)
        );
        assert_eq!(MediaType::of("image/png"), Some(MediaType::Png));
        assert_eq!(MediaType::of("image/gif"), None);
    }

    #[test]
    fn every_media_type_reads_back_from_what_it_sends() {
        assert!(
            MediaType::ALL
                .into_iter()
                .all(|media| MediaType::of(media.as_str()) == Some(media))
        );
    }
}
