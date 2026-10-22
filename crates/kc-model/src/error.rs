use std::error::Error;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    field: &'static str,
    reason: Reason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Reason {
    Empty,
    TooShort { min: usize },
    TooLong { max: usize },
    Characters { allowed: &'static str },
    Malformed(String),
}

impl ValidationError {
    pub(crate) const fn empty(field: &'static str) -> Self {
        Self {
            field,
            reason: Reason::Empty,
        }
    }

    pub(crate) const fn too_short(field: &'static str, min: usize) -> Self {
        Self {
            field,
            reason: Reason::TooShort { min },
        }
    }

    pub(crate) const fn too_long(field: &'static str, max: usize) -> Self {
        Self {
            field,
            reason: Reason::TooLong { max },
        }
    }

    pub(crate) const fn characters(field: &'static str, allowed: &'static str) -> Self {
        Self {
            field,
            reason: Reason::Characters { allowed },
        }
    }

    pub fn malformed(field: &'static str, reason: impl Into<String>) -> Self {
        Self {
            field,
            reason: Reason::Malformed(reason.into()),
        }
    }

    pub const fn field(&self) -> &'static str {
        self.field
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.reason {
            Reason::Empty => write!(f, "{} must not be empty", self.field),
            Reason::TooShort { min } => {
                write!(f, "{} must be at least {min} characters long", self.field)
            }
            Reason::TooLong { max } => {
                write!(f, "{} must be at most {max} characters long", self.field)
            }
            Reason::Characters { allowed } => {
                write!(f, "{} may only contain {allowed}", self.field)
            }
            Reason::Malformed(reason) => write!(f, "{} is malformed: {reason}", self.field),
        }
    }
}

impl Error for ValidationError {}
