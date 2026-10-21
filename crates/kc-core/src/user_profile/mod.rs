//! The user profile engine: which attributes a context shows, lets edit and requires, and
//! validation of submitted changes against the realm's
//! [`UserProfileConfig`](kc_model::realm::UserProfileConfig). Pure; nothing is stored.

mod error;
mod rules;
mod vocabulary;

pub use self::error::{CustomViolation, FieldError, FieldErrorKind};
pub use self::rules::{CustomValidator, ValidatorRegistry, ValueRule};
