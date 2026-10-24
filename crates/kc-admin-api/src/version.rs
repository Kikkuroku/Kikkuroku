//! Conditional changes (RFC 9110 section 13): a resource read and replaced as one representation
//! answers its version as `ETag`, and a change sent with `If-Match` applies only while the
//! resource is still at one of the versions it names.

use std::future::{self, Future};

use axum::Json;
use axum::extract::FromRequestParts;
use axum::http::header::{ETAG, IF_MATCH};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use kc_crypto::fingerprint;
use serde::Serialize;

use crate::error::AdminError;
use crate::violation::Refusal;
use crate::vocabulary::entity_tag::{ANY, LIST, QUOTE, WEAK};

/// The version of a representation: a fingerprint of its JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Version(String);

impl Version {
    pub(crate) fn of(representation: &impl Serialize) -> Result<Self, AdminError> {
        serde_json::to_vec(representation)
            .map(|json| Self(fingerprint(&json)))
            .map_err(|_| AdminError::internal())
    }

    /// The version as a strong entity tag.
    fn tag(&self) -> Result<HeaderValue, AdminError> {
        HeaderValue::try_from(format!("{QUOTE}{}{QUOTE}", self.0))
            .map_err(|_| AdminError::internal())
    }
}

/// The versions `If-Match` lets a change apply to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum Precondition {
    /// No `If-Match`: whatever version is current.
    #[default]
    Unconditional,
    /// `If-Match: *`: any version.
    Any,
    /// Only these versions; weak tags in the header match none.
    Versions(Vec<Version>),
}

impl Precondition {
    /// The precondition of the `If-Match` header values; `None` unless they hold `*` alone or
    /// entity tags only.
    fn parse<'a>(values: impl IntoIterator<Item = &'a str>) -> Option<Self> {
        let tags: Vec<&str> = values
            .into_iter()
            .flat_map(|value| value.split(LIST))
            .map(str::trim)
            .filter(|tag| !tag.is_empty())
            .collect();
        match tags.as_slice() {
            [] => None,
            [ANY] => Some(Self::Any),
            tags => tags
                .iter()
                .map(|tag| EntityTag::parse(tag))
                .collect::<Option<Vec<_>>>()
                .map(|tags| {
                    Self::Versions(tags.into_iter().filter_map(EntityTag::version).collect())
                }),
        }
    }

    /// Fails with 412 when the change names versions of a resource that does not exist.
    pub(crate) fn check_absent(&self) -> Result<(), AdminError> {
        match self {
            Self::Unconditional => Ok(()),
            Self::Any | Self::Versions(_) => {
                Err(AdminError::precondition_failed(&Refusal::Outdated))
            }
        }
    }

    /// Fails with 412 unless the change may apply to `current`, the representation a read of
    /// the resource answers now.
    pub(crate) fn check(&self, current: &impl Serialize) -> Result<(), AdminError> {
        match self {
            Self::Unconditional | Self::Any => Ok(()),
            Self::Versions(versions) if versions.contains(&Version::of(current)?) => Ok(()),
            Self::Versions(_) => Err(AdminError::precondition_failed(&Refusal::Outdated)),
        }
    }
}

/// One entity tag of `If-Match`.
enum EntityTag {
    Strong(Version),
    /// Never matches `If-Match` (strong comparison).
    Weak,
}

impl EntityTag {
    /// The tag `raw` writes, if it is one.
    fn parse(raw: &str) -> Option<Self> {
        let (weak, quoted) = raw
            .strip_prefix(WEAK)
            .map_or((false, raw), |quoted| (true, quoted));
        quoted
            .strip_prefix(QUOTE)
            .and_then(|rest| rest.strip_suffix(QUOTE))
            .filter(|opaque| !opaque.contains(QUOTE))
            .map(|opaque| {
                if weak {
                    Self::Weak
                } else {
                    Self::Strong(Version(opaque.to_owned()))
                }
            })
    }

    fn version(self) -> Option<Version> {
        match self {
            Self::Strong(version) => Some(version),
            Self::Weak => None,
        }
    }
}

impl Precondition {
    /// The precondition `headers` set; absent `If-Match` sets none.
    fn of(headers: &HeaderMap) -> Result<Self, AdminError> {
        let values: Vec<&str> = headers
            .get_all(IF_MATCH)
            .iter()
            .map(|value| value.to_str().ok())
            .collect::<Option<_>>()
            .ok_or_else(not_an_entity_tag)?;
        if values.is_empty() {
            Ok(Self::Unconditional)
        } else {
            Self::parse(values).ok_or_else(not_an_entity_tag)
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Precondition {
    type Rejection = AdminError;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Self, AdminError>> + Send {
        future::ready(Self::of(&parts.headers))
    }
}

fn not_an_entity_tag() -> AdminError {
    AdminError::invalid(&Refusal::NotAnEntityTag)
}

/// A representation answered with its version as `ETag`.
#[derive(Debug)]
pub(crate) struct Versioned<T> {
    body: T,
    version: Version,
}

impl<T: Serialize> Versioned<T> {
    pub(crate) fn new(body: T) -> Result<Self, AdminError> {
        Ok(Self {
            version: Version::of(&body)?,
            body,
        })
    }
}

impl<T> Versioned<T> {
    /// `body` answered with `version`, the version of the resource's representation when
    /// `body` adds to it (e.g. a secret shown once).
    pub(crate) const fn with(body: T, version: Version) -> Self {
        Self { body, version }
    }
}

impl<T: Serialize> IntoResponse for Versioned<T> {
    fn into_response(self) -> Response {
        match self.version.tag() {
            Ok(tag) => ([(ETAG, tag)], Json(self.body)).into_response(),
            Err(error) => error.into_response(),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn if_match_names_strong_versions_or_any() {
        let current = json!({"name": "web"});
        let version = Version::of(&current).unwrap();
        let tag = format!("{QUOTE}{}{QUOTE}", version.0);
        let listed = format!("{QUOTE}other{QUOTE}{LIST} {tag}");
        assert_eq!(
            Precondition::parse([listed.as_str()])
                .unwrap()
                .check(&current)
                .ok(),
            Some(())
        );
        let weak = format!("{WEAK}{tag}");
        assert!(
            Precondition::parse([weak.as_str()])
                .unwrap()
                .check(&current)
                .is_err()
        );
        assert_eq!(Precondition::parse([ANY]), Some(Precondition::Any));
        assert_eq!(Precondition::parse(["unquoted"]), None);
        assert_eq!(Precondition::parse([""]), None);
    }

    #[test]
    fn versions_change_with_the_representation() {
        assert_ne!(
            Version::of(&json!({"name": "web"})).unwrap(),
            Version::of(&json!({"name": "app"})).unwrap()
        );
    }
}
