use kc_core::profile_pattern;
use kc_model::realm::{FiniteF64, Validation};
use kc_model::validation::Refused;
use kc_model::{FieldPath, Invalid, ProviderId, StringMap};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::violation::Refusal;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ValidationRepresentation {
    Length {
        min: Option<u32>,
        max: Option<u32>,
    },
    Pattern {
        pattern: String,
        error_message: Option<String>,
    },
    Email,
    Uri,
    Integer {
        min: Option<i64>,
        max: Option<i64>,
    },
    Double {
        min: Option<FiniteF64>,
        max: Option<FiniteF64>,
    },
    /// An ISO 8601 calendar date (`YYYY-MM-DD`).
    LocalDate,
    Options {
        values: Vec<String>,
    },
    PersonNameProhibitedCharacters,
    UsernameProhibitedCharacters,
    UsernameNotIdnHomograph,
    Custom {
        validator: ProviderId,
        #[serde(default)]
        config: StringMap,
    },
}

impl ValidationRepresentation {
    /// Why the validation accepts no value or its pattern does not compile, refused `at`.
    pub(super) fn error(&self, at: &FieldPath) -> Option<Refused> {
        let inverted = |min_above_max: bool| {
            min_above_max.then(|| Refused::new(at.clone(), Refusal::InvertedBounds))
        };
        match self {
            Self::Pattern { pattern, .. } => profile_pattern(pattern).err().map(|err| {
                Refused::new(
                    at.clone(),
                    Invalid::Malformed {
                        reason: err.to_string(),
                    },
                )
            }),
            Self::Length {
                min: Some(min),
                max: Some(max),
            } => inverted(min > max),
            Self::Integer {
                min: Some(min),
                max: Some(max),
            } => inverted(min > max),
            Self::Double {
                min: Some(min),
                max: Some(max),
            } => inverted(min.get() > max.get()),
            Self::Options { values } if values.is_empty() => {
                Some(Refused::new(at.clone(), Invalid::Empty))
            }
            _ => None,
        }
    }
}

impl From<&Validation> for ValidationRepresentation {
    fn from(validation: &Validation) -> Self {
        match validation.clone() {
            Validation::Length { min, max } => Self::Length { min, max },
            Validation::Pattern {
                pattern,
                error_message,
            } => Self::Pattern {
                pattern,
                error_message,
            },
            Validation::Email => Self::Email,
            Validation::Uri => Self::Uri,
            Validation::Integer { min, max } => Self::Integer { min, max },
            Validation::Double { min, max } => Self::Double { min, max },
            Validation::LocalDate => Self::LocalDate,
            Validation::Options(values) => Self::Options { values },
            Validation::PersonNameProhibitedCharacters => Self::PersonNameProhibitedCharacters,
            Validation::UsernameProhibitedCharacters => Self::UsernameProhibitedCharacters,
            Validation::UsernameNotIdnHomograph => Self::UsernameNotIdnHomograph,
            Validation::Custom { validator, config } => Self::Custom { validator, config },
        }
    }
}

impl From<ValidationRepresentation> for Validation {
    fn from(validation: ValidationRepresentation) -> Self {
        match validation {
            ValidationRepresentation::Length { min, max } => Self::Length { min, max },
            ValidationRepresentation::Pattern {
                pattern,
                error_message,
            } => Self::Pattern {
                pattern,
                error_message,
            },
            ValidationRepresentation::Email => Self::Email,
            ValidationRepresentation::Uri => Self::Uri,
            ValidationRepresentation::Integer { min, max } => Self::Integer { min, max },
            ValidationRepresentation::Double { min, max } => Self::Double { min, max },
            ValidationRepresentation::LocalDate => Self::LocalDate,
            ValidationRepresentation::Options { values } => Self::Options(values),
            ValidationRepresentation::PersonNameProhibitedCharacters => {
                Self::PersonNameProhibitedCharacters
            }
            ValidationRepresentation::UsernameProhibitedCharacters => {
                Self::UsernameProhibitedCharacters
            }
            ValidationRepresentation::UsernameNotIdnHomograph => Self::UsernameNotIdnHomograph,
            ValidationRepresentation::Custom { validator, config } => {
                Self::Custom { validator, config }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(pattern: &str) -> bool {
        ValidationRepresentation::Pattern {
            pattern: pattern.to_owned(),
            error_message: None,
        }
        .error(&FieldPath::root())
        .is_some()
    }

    #[test]
    fn patterns_over_the_limits_are_refused() {
        assert!(!refused(r"[\pL '-]{2,100}"));
        assert!(refused("("));
        assert!(refused(&"a".repeat(kc_core::MAX_PATTERN_CHARS + 1)));
        assert!(refused(r"(?:\pL{100}){100}"));
    }
}
