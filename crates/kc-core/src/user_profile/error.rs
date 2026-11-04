use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::iter;

use kc_model::ProviderId;
use kc_model::Violation;
use kc_model::realm::FiniteF64;
use kc_model::vocabulary::attribute;

use super::vocabulary::{message, template};

/// A rejected attribute and why it was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    attribute: String,
    kind: FieldErrorKind,
}

/// Why an attribute was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldErrorKind {
    Required,
    /// The attribute cannot be changed in this context.
    ReadOnly,
    /// The attribute is not part of the profile in this context, and unmanaged attributes
    /// cannot be changed here.
    UnknownAttribute,
    ValueCount {
        min: usize,
        max: usize,
    },
    /// Measured in characters, without leading and trailing whitespace.
    Length {
        min: Option<u32>,
        max: Option<u32>,
    },
    Pattern {
        pattern: String,
        /// Replaces the default message key.
        message: Option<String>,
    },
    Email,
    Uri,
    UriScheme,
    Number,
    IntegerRange {
        min: Option<i64>,
        max: Option<i64>,
    },
    DoubleRange {
        min: Option<FiniteF64>,
        max: Option<FiniteF64>,
    },
    Date,
    NotAnOption,
    PersonNameCharacters,
    UsernameCharacters,
    Custom(CustomViolation),
    /// The profile refers to a custom validator that is not registered; values are rejected.
    UnknownValidator(ProviderId),
    /// Another user has the value; reported by callers that check uniqueness.
    AlreadyInUse,
    /// The e-mail address is in none of the domains the user's organizations require.
    OrganizationDomain,
}

/// Why a custom validator rejected a value: a message key and its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomViolation {
    pub message: String,
    pub parameters: Vec<String>,
}

impl CustomViolation {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            parameters: Vec::new(),
        }
    }

    /// The value is refused without saying why, e.g. because the validator could not decide.
    pub fn invalid_value() -> Self {
        Self::new(message::INVALID_VALUE)
    }

    #[must_use]
    pub fn with_parameters(self, parameters: impl IntoIterator<Item = String>) -> Self {
        Self {
            parameters: parameters.into_iter().collect(),
            ..self
        }
    }
}

impl FieldError {
    pub fn new(attribute: impl Into<String>, kind: FieldErrorKind) -> Self {
        Self {
            attribute: attribute.into(),
            kind,
        }
    }

    pub fn attribute(&self) -> &str {
        &self.attribute
    }

    pub fn kind(&self) -> &FieldErrorKind {
        &self.kind
    }

    fn message_key(&self) -> &str {
        match (&self.kind, self.attribute.as_str()) {
            (FieldErrorKind::Required, attribute::USERNAME) => message::MISSING_USERNAME,
            (FieldErrorKind::Required, attribute::EMAIL) => message::MISSING_EMAIL,
            (FieldErrorKind::ReadOnly, attribute::USERNAME) => message::READ_ONLY_USERNAME,
            (FieldErrorKind::AlreadyInUse, attribute::USERNAME) => message::USERNAME_EXISTS,
            (FieldErrorKind::AlreadyInUse, attribute::EMAIL) => message::EMAIL_EXISTS,
            (kind, _) => kind.message_key(),
        }
    }
}

/// Keycloak's message keys and arguments: the attribute as `{0}`, the kind's parameters from
/// `{1}` on; pages show the attribute's label in place of `{0}`.
impl Violation for FieldError {
    fn key(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.message_key())
    }

    fn arguments(&self) -> Vec<String> {
        iter::once(self.attribute.clone())
            .chain(self.kind.parameters())
            .collect()
    }

    fn template(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.kind.template())
    }
}

impl FieldErrorKind {
    fn template(&self) -> &'static str {
        match self {
            Self::Required => template::REQUIRED,
            Self::ReadOnly => template::READ_ONLY,
            Self::UnknownAttribute => template::UNKNOWN_ATTRIBUTE,
            Self::ValueCount { .. } => template::VALUE_COUNT,
            Self::Length { min, max } => range_message(
                min.is_some(),
                max.is_some(),
                [
                    template::LENGTH,
                    template::LENGTH_TOO_SHORT,
                    template::LENGTH_TOO_LONG,
                ],
            ),
            Self::Pattern { .. } => template::PATTERN,
            Self::Email => template::EMAIL,
            Self::Uri => template::URI,
            Self::UriScheme => template::URI_SCHEME,
            Self::Number => template::NUMBER,
            Self::IntegerRange { min, max } => number_range_template(min.is_some(), max.is_some()),
            Self::DoubleRange { min, max } => number_range_template(min.is_some(), max.is_some()),
            Self::Date => template::DATE,
            Self::NotAnOption | Self::UnknownValidator(_) | Self::Custom(_) => {
                template::INVALID_VALUE
            }
            Self::AlreadyInUse => template::ALREADY_IN_USE,
            Self::OrganizationDomain => template::ORGANIZATION_DOMAIN,
            Self::PersonNameCharacters => template::PERSON_NAME_CHARACTERS,
            Self::UsernameCharacters => template::USERNAME_CHARACTERS,
        }
    }

    fn message_key(&self) -> &str {
        match self {
            Self::Required => message::REQUIRED,
            Self::ReadOnly => message::READ_ONLY,
            Self::UnknownAttribute => message::UNKNOWN_ATTRIBUTE,
            Self::ValueCount { .. } => message::VALUE_COUNT,
            Self::Length { min, max } => range_message(
                min.is_some(),
                max.is_some(),
                [
                    message::LENGTH,
                    message::LENGTH_TOO_SHORT,
                    message::LENGTH_TOO_LONG,
                ],
            ),
            Self::Pattern { message, .. } => message.as_deref().unwrap_or(message::PATTERN),
            Self::Email => message::EMAIL,
            Self::Uri => message::URI,
            Self::UriScheme => message::URI_SCHEME,
            Self::Number => message::NUMBER,
            Self::IntegerRange { min, max } => number_range_message(min.is_some(), max.is_some()),
            Self::DoubleRange { min, max } => number_range_message(min.is_some(), max.is_some()),
            Self::Date => message::DATE,
            Self::NotAnOption | Self::UnknownValidator(_) | Self::AlreadyInUse => {
                message::INVALID_VALUE
            }
            Self::PersonNameCharacters => message::PERSON_NAME_CHARACTERS,
            Self::UsernameCharacters => message::USERNAME_CHARACTERS,
            Self::OrganizationDomain => message::ORGANIZATION_DOMAIN,
            Self::Custom(violation) => &violation.message,
        }
    }

    fn parameters(&self) -> Vec<String> {
        match self {
            Self::ValueCount { min, max } => vec![min.to_string(), max.to_string()],
            Self::Length { min, max } => bounds(*min, *max),
            Self::IntegerRange { min, max } => bounds(*min, *max),
            Self::DoubleRange { min, max } => bounds(*min, *max),
            Self::Pattern { pattern, .. } => vec![pattern.clone()],
            Self::Custom(violation) => violation.parameters.clone(),
            _ => Vec::new(),
        }
    }
}

/// `[both, only min, only max]`.
fn range_message(min: bool, max: bool, keys: [&'static str; 3]) -> &'static str {
    let [both, too_short, too_long] = keys;
    match (min, max) {
        (true, false) => too_short,
        (false, true) => too_long,
        _ => both,
    }
}

fn number_range_template(min: bool, max: bool) -> &'static str {
    range_message(
        min,
        max,
        [
            template::NUMBER_RANGE,
            template::NUMBER_TOO_SMALL,
            template::NUMBER_TOO_BIG,
        ],
    )
}

fn number_range_message(min: bool, max: bool) -> &'static str {
    range_message(
        min,
        max,
        [
            message::NUMBER_RANGE,
            message::NUMBER_TOO_SMALL,
            message::NUMBER_TOO_BIG,
        ],
    )
}

/// Missing bounds render as empty arguments so that `{1}` is always the minimum.
fn bounds<T: ToString>(min: Option<T>, max: Option<T>) -> Vec<String> {
    [min, max]
        .into_iter()
        .map(|bound| bound.map(|value| value.to_string()).unwrap_or_default())
        .collect()
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.attribute, self.message_key())
    }
}

impl Error for FieldError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key and the arguments after the attribute.
    fn rendered(attribute: &str, kind: FieldErrorKind) -> (String, Vec<String>) {
        let error = FieldError::new(attribute, kind);
        let arguments = error.arguments().into_iter().skip(1).collect();
        (error.key().into_owned(), arguments)
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn identity_attributes_have_their_own_messages() {
        assert_eq!(
            rendered(attribute::USERNAME, FieldErrorKind::Required).0,
            message::MISSING_USERNAME
        );
        assert_eq!(
            rendered(attribute::EMAIL, FieldErrorKind::Required).0,
            message::MISSING_EMAIL
        );
        assert_eq!(
            rendered(attribute::USERNAME, FieldErrorKind::ReadOnly).0,
            message::READ_ONLY_USERNAME
        );
        assert_eq!(
            rendered(attribute::EMAIL, FieldErrorKind::ReadOnly).0,
            message::READ_ONLY
        );
        assert_eq!(
            rendered(attribute::FIRST_NAME, FieldErrorKind::Required).0,
            message::REQUIRED
        );
        assert_eq!(
            rendered(attribute::USERNAME, FieldErrorKind::AlreadyInUse).0,
            message::USERNAME_EXISTS
        );
        assert_eq!(
            rendered(attribute::EMAIL, FieldErrorKind::AlreadyInUse).0,
            message::EMAIL_EXISTS
        );
        assert_eq!(
            rendered("employeeNumber", FieldErrorKind::AlreadyInUse).0,
            message::INVALID_VALUE
        );
    }

    #[test]
    fn ranges_pick_their_message_by_bounds() {
        let length = |min, max| rendered("x", FieldErrorKind::Length { min, max });
        assert_eq!(
            length(Some(3), Some(9)),
            (message::LENGTH.to_owned(), strings(&["3", "9"]))
        );
        assert_eq!(
            length(Some(3), None),
            (message::LENGTH_TOO_SHORT.to_owned(), strings(&["3", ""]))
        );
        assert_eq!(
            length(None, Some(9)),
            (message::LENGTH_TOO_LONG.to_owned(), strings(&["", "9"]))
        );
        assert_eq!(
            rendered(
                "x",
                FieldErrorKind::IntegerRange {
                    min: Some(-1),
                    max: Some(1)
                }
            ),
            (message::NUMBER_RANGE.to_owned(), strings(&["-1", "1"]))
        );
        assert_eq!(
            rendered(
                "x",
                FieldErrorKind::IntegerRange {
                    min: Some(-1),
                    max: None
                }
            ),
            (message::NUMBER_TOO_SMALL.to_owned(), strings(&["-1", ""]))
        );
        assert_eq!(
            rendered(
                "x",
                FieldErrorKind::DoubleRange {
                    min: None,
                    max: FiniteF64::new(2.5)
                }
            ),
            (message::NUMBER_TOO_BIG.to_owned(), strings(&["", "2.5"]))
        );
        assert_eq!(
            rendered("x", FieldErrorKind::ValueCount { min: 0, max: 1 }),
            (message::VALUE_COUNT.to_owned(), strings(&["0", "1"]))
        );
    }

    #[test]
    fn configured_messages_replace_the_defaults() {
        let pattern = |message: Option<&str>| {
            rendered(
                "x",
                FieldErrorKind::Pattern {
                    pattern: "[a-z]+".to_owned(),
                    message: message.map(str::to_owned),
                },
            )
        };
        assert_eq!(
            pattern(None),
            (message::PATTERN.to_owned(), strings(&["[a-z]+"]))
        );
        assert_eq!(
            pattern(Some("lowercase")),
            ("lowercase".to_owned(), strings(&["[a-z]+"]))
        );
        assert_eq!(
            rendered(
                "x",
                FieldErrorKind::Custom(
                    CustomViolation::new("custom").with_parameters(["1".to_owned()])
                )
            ),
            ("custom".to_owned(), strings(&["1"]))
        );
    }

    #[test]
    fn plain_kinds_have_fixed_messages() {
        let provider = ProviderId::parse("missing").unwrap();
        for (kind, key) in [
            (FieldErrorKind::UnknownAttribute, message::UNKNOWN_ATTRIBUTE),
            (FieldErrorKind::Email, message::EMAIL),
            (FieldErrorKind::Uri, message::URI),
            (FieldErrorKind::UriScheme, message::URI_SCHEME),
            (FieldErrorKind::Number, message::NUMBER),
            (FieldErrorKind::Date, message::DATE),
            (FieldErrorKind::NotAnOption, message::INVALID_VALUE),
            (
                FieldErrorKind::UnknownValidator(provider),
                message::INVALID_VALUE,
            ),
            (
                FieldErrorKind::PersonNameCharacters,
                message::PERSON_NAME_CHARACTERS,
            ),
            (
                FieldErrorKind::UsernameCharacters,
                message::USERNAME_CHARACTERS,
            ),
        ] {
            assert_eq!(rendered("x", kind), (key.to_owned(), Vec::new()));
        }
    }

    #[test]
    fn errors_display_attribute_and_key() {
        let error = FieldError::new(attribute::FIRST_NAME, FieldErrorKind::Required);
        assert_eq!(error.attribute(), attribute::FIRST_NAME);
        assert_eq!(error.kind(), &FieldErrorKind::Required);
        assert_eq!(
            error.to_string(),
            "firstName: error-user-attribute-required"
        );
    }
}
