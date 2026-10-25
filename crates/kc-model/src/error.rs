use std::borrow::Cow;
use std::error::Error;
use std::fmt;

use crate::validation::{Invalid, Violation};

/// A value refused while parsing it into a model type: the field it was for and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    field: &'static str,
    reason: Invalid,
}

impl ValidationError {
    pub(crate) const fn empty(field: &'static str) -> Self {
        Self {
            field,
            reason: Invalid::Empty,
        }
    }

    pub(crate) const fn too_short(field: &'static str, min: usize) -> Self {
        Self {
            field,
            reason: Invalid::TooShort { min },
        }
    }

    pub(crate) const fn too_long(field: &'static str, max: usize) -> Self {
        Self {
            field,
            reason: Invalid::TooLong { max },
        }
    }

    pub(crate) const fn characters(field: &'static str, allowed: &'static str) -> Self {
        Self {
            field,
            reason: Invalid::Characters { allowed },
        }
    }

    pub(crate) const fn reserved(field: &'static str) -> Self {
        Self {
            field,
            reason: Invalid::Reserved,
        }
    }

    pub fn malformed(field: &'static str, reason: impl Into<String>) -> Self {
        Self {
            field,
            reason: Invalid::Malformed {
                reason: reason.into(),
            },
        }
    }

    pub const fn field(&self) -> &'static str {
        self.field
    }

    pub const fn reason(&self) -> &Invalid {
        &self.reason
    }
}

impl Violation for ValidationError {
    fn key(&self) -> Cow<'_, str> {
        self.reason.key()
    }

    fn arguments(&self) -> Vec<String> {
        self.reason.arguments()
    }

    fn template(&self) -> Cow<'_, str> {
        self.reason.template()
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.field, self.reason.text())
    }
}

impl Error for ValidationError {}
