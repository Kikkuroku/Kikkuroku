//! Refusing input: what is wrong with a value (a [`Violation`]), where in the input it is (a
//! [`FieldPath`]), every refusal of an input at once ([`Refusals`], [`Validated`]), and the
//! rules values are checked by ([`Rule`]).

mod invalid;
mod path;
mod refused;
mod rule;

use std::borrow::Cow;
use std::fmt;

pub use self::invalid::Invalid;
pub use self::path::FieldPath;
pub use self::refused::{Refusals, Refused, Validated, all, both, check, validated, within};
pub use self::rule::{Blank, Length, NotBlank, OutOfRange, Range, Rule};
use crate::vocabulary::separator::{PLACEHOLDER_CLOSE, PLACEHOLDER_OPEN};

/// Why a value is refused, as clients see it: a message key to match and translate (Keycloak's
/// key where Keycloak refuses the same way), the arguments the message names, and the message
/// in English.
pub trait Violation: fmt::Debug + Send + Sync {
    fn key(&self) -> Cow<'_, str>;

    /// What the message names, in order.
    fn arguments(&self) -> Vec<String>;

    /// The English message; `{0}`, `{1}`, … stand for the arguments.
    fn template(&self) -> Cow<'_, str>;

    fn text(&self) -> String {
        fill(&self.template(), &self.arguments())
    }
}

/// `template` with each `{i}` replaced by `arguments[i]`.
fn fill(template: &str, arguments: &[String]) -> String {
    arguments
        .iter()
        .enumerate()
        .fold(template.to_owned(), |text, (index, argument)| {
            text.replace(
                &format!("{PLACEHOLDER_OPEN}{index}{PLACEHOLDER_CLOSE}"),
                argument,
            )
        })
}

/// Declares violations as an enum, each variant with the name of its key and English template in
/// the vocabulary modules `keys` and `templates` (in scope where the macro is used); the fields
/// of a variant are its arguments, in order.
#[macro_export]
macro_rules! violations {
    (
        keys: $keys:ident, templates: $templates:ident;
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $(
                $(#[$variant_meta:meta])*
                $variant:ident $({ $($field:ident : $ty:ty),* $(,)? })? = $constant:ident
            ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        $vis enum $name {
            $(
                $(#[$variant_meta])*
                $variant $({ $($field: $ty),* })?
            ),*
        }

        impl $crate::validation::Violation for $name {
            fn key(&self) -> ::std::borrow::Cow<'_, str> {
                match self {
                    $(Self::$variant { .. } => ::std::borrow::Cow::Borrowed($keys::$constant)),*
                }
            }

            fn arguments(&self) -> ::std::vec::Vec<::std::string::String> {
                match self {
                    $(
                        Self::$variant $({ $($field),* })? => ::std::vec![
                            $($(::std::string::ToString::to_string($field)),*)?
                        ]
                    ),*
                }
            }

            fn template(&self) -> ::std::borrow::Cow<'_, str> {
                match self {
                    $(
                        Self::$variant { .. } => {
                            ::std::borrow::Cow::Borrowed($templates::$constant)
                        }
                    ),*
                }
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_name_the_arguments() {
        let too_long = Invalid::TooLong { max: 255 };
        assert_eq!(too_long.arguments(), ["255"]);
        assert_eq!(too_long.text(), "must be at most 255 characters long");
        assert_eq!(Invalid::Required.arguments(), Vec::<String>::new());
        assert_eq!(Invalid::Required.text(), "required");
    }
}
