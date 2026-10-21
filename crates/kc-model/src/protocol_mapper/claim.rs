use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::ValidationError;

/// A claim name. Dots separate nested objects; a backslash makes the next character literal,
/// so `a\.b` is the single claim `a.b`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ClaimPath(Vec<String>);

impl ClaimPath {
    pub fn parse(path: &str) -> Result<Self, ValidationError> {
        let (segments, current, escaped) = path.chars().fold(
            (Vec::new(), String::new(), false),
            |(segments, current, escaped), c| match (escaped, c) {
                (false, '\\') => (segments, current, true),
                (false, '.') => (push_segment(segments, current), String::new(), false),
                (_, c) => (segments, push(current, c), false),
            },
        );
        let segments = push_segment(segments, current);
        if escaped {
            Err(ValidationError::malformed(
                "claim path",
                "ends with an escape character",
            ))
        } else if segments.iter().any(String::is_empty) {
            Err(ValidationError::malformed("claim path", "empty segment"))
        } else {
            Ok(Self(segments))
        }
    }

    pub fn segments(&self) -> &[String] {
        &self.0
    }

    /// The path with `placeholder` replaced by `value` in every segment.
    #[must_use]
    pub fn substitute(&self, placeholder: &str, value: &str) -> Self {
        Self(
            self.0
                .iter()
                .map(|segment| segment.replace(placeholder, value))
                .collect(),
        )
    }
}

fn push(current: String, c: char) -> String {
    current + c.to_string().as_str()
}

fn push_segment(segments: Vec<String>, segment: String) -> Vec<String> {
    segments.into_iter().chain([segment]).collect()
}

impl fmt::Display for ClaimPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let escaped: Vec<String> = self
            .0
            .iter()
            .map(|segment| segment.replace('\\', "\\\\").replace('.', "\\."))
            .collect();
        f.write_str(&escaped.join("."))
    }
}

impl FromStr for ClaimPath {
    type Err = ValidationError;

    fn from_str(path: &str) -> Result<Self, Self::Err> {
        Self::parse(path)
    }
}

impl TryFrom<String> for ClaimPath {
    type Error = ValidationError;

    fn try_from(path: String) -> Result<Self, Self::Error> {
        Self::parse(&path)
    }
}

impl From<ClaimPath> for String {
    fn from(path: ClaimPath) -> Self {
        path.to_string()
    }
}

/// JSON type a claim value is converted to; values that do not convert are left out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimType {
    #[default]
    String,
    Long,
    Int,
    Boolean,
    Json,
}

/// Where and how a mapper writes its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub path: ClaimPath,
    #[serde(rename = "type", default)]
    pub claim_type: ClaimType,
    /// Values form an array, merged with values other mappers wrote to the same claim.
    #[serde(default)]
    pub multivalued: bool,
}

impl Claim {
    #[must_use]
    pub fn new(path: ClaimPath, claim_type: ClaimType) -> Self {
        Self {
            path,
            claim_type,
            multivalued: false,
        }
    }

    #[must_use]
    pub fn multivalued(self) -> Self {
        Self {
            multivalued: true,
            ..self
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_split_on_unescaped_dots() {
        let path = ClaimPath::parse("resource_access.${client_id}.roles").unwrap();
        assert_eq!(
            path.segments(),
            ["resource_access", "${client_id}", "roles"]
        );
        assert_eq!(
            ClaimPath::parse(r"https://example\.com/claims.groups")
                .unwrap()
                .segments(),
            ["https://example.com/claims", "groups"]
        );
        assert!(ClaimPath::parse("").is_err());
        assert!(ClaimPath::parse("a..b").is_err());
        assert!(ClaimPath::parse(r"a\").is_err());
    }

    #[test]
    fn display_round_trips() {
        for raw in [r"a\.b.c", "realm_access.roles", r"x\\y"] {
            let path = ClaimPath::parse(raw).unwrap();
            assert_eq!(ClaimPath::parse(&path.to_string()).unwrap(), path);
        }
    }

    #[test]
    fn substitution_replaces_placeholders() {
        let path = ClaimPath::parse("resource_access.${client_id}.roles").unwrap();
        assert_eq!(
            path.substitute("${client_id}", "app").to_string(),
            "resource_access.app.roles"
        );
    }
}
