//! Secret settings given by reference.

use std::env::VarError;
use std::fmt;
use std::path::PathBuf;

use serde::Deserializer;
use serde::de::{self, DeserializeOwned, IntoDeserializer, Visitor};

use super::source;

/// How a secret setting is given.
#[derive(Debug, PartialEq, Eq)]
enum Given {
    Value(String),
    /// `file:<path>`: the file's content, line breaks at its end dropped.
    File(PathBuf),
    /// `env:<VARIABLE>`: the environment variable's value.
    Variable(String),
}

impl From<String> for Given {
    fn from(text: String) -> Self {
        if let Some(path) = text.strip_prefix(source::FILE_REFERENCE) {
            Self::File(PathBuf::from(path))
        } else if let Some(variable) = text.strip_prefix(source::ENV_REFERENCE) {
            Self::Variable(variable.to_owned())
        } else {
            Self::Value(text)
        }
    }
}

impl Given {
    /// The secret: the value, or what the reference points to. Files are read synchronously,
    /// while the configuration loads; errors name the reference, not the content.
    fn resolved(self) -> Result<String, String> {
        match self {
            Self::Value(value) => Ok(value),
            Self::File(path) => std::fs::read_to_string(&path)
                .map(|content| content.trim_end_matches(LINE_BREAKS).to_owned())
                .map_err(|err| format!("cannot read the secret file {}: {err}", path.display())),
            Self::Variable(variable) => std::env::var(&variable).map_err(|err| match err {
                VarError::NotPresent => format!("the secret variable {variable} is not set"),
                VarError::NotUnicode(_) => {
                    format!("the secret variable {variable} is not valid UTF-8")
                }
            }),
        }
    }
}

const LINE_BREAKS: [char; 2] = ['\n', '\r'];

/// A secret given by value or by reference (`file:`, `env:`), resolved; errors name the
/// reference, never a value.
#[cfg(feature = "wasm")]
pub(crate) fn resolve(text: String) -> Result<String, String> {
    Given::from(text).resolved()
}

/// Deserializes a secret setting given by value or by reference (`file:`, `env:`).
pub(super) fn secret<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let text = deserializer.deserialize_string(Text)?;
    taken(text)
}

fn taken<T: DeserializeOwned, E: de::Error>(text: String) -> Result<T, E> {
    let value = Given::from(text).resolved().map_err(E::custom)?;
    T::deserialize(IntoDeserializer::<E>::into_deserializer(value))
}

/// [`secret`] of an optional setting.
pub(super) fn optional_secret<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    deserializer
        .deserialize_option(OptionalText)?
        .map(taken)
        .transpose()
}

/// The text of a secret setting. A value of another type is refused without being shown: a
/// number or a boolean where a secret belongs is most likely the secret itself, unquoted.
struct Text;

impl Visitor<'_> for Text {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(TEXT_EXPECTED)
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<String, E> {
        Ok(text.to_owned())
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<String, E> {
        Err(E::custom(NOT_TEXT))
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<String, E> {
        Err(E::custom(NOT_TEXT))
    }

    fn visit_i128<E: de::Error>(self, _: i128) -> Result<String, E> {
        Err(E::custom(NOT_TEXT))
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<String, E> {
        Err(E::custom(NOT_TEXT))
    }

    fn visit_u128<E: de::Error>(self, _: u128) -> Result<String, E> {
        Err(E::custom(NOT_TEXT))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<String, E> {
        Err(E::custom(NOT_TEXT))
    }
}

/// [`Text`] of a setting that may be left out.
struct OptionalText;

impl<'de> Visitor<'de> for OptionalText {
    type Value = Option<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(TEXT_EXPECTED)
    }

    fn visit_none<E: de::Error>(self) -> Result<Option<String>, E> {
        Ok(None)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Option<String>, E> {
        Ok(None)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Option<String>, D::Error> {
        deserializer.deserialize_string(Text).map(Some)
    }
}

const TEXT_EXPECTED: &str = "a secret as text";
const NOT_TEXT: &str = "a secret setting must be text, in quotes where the format reads it as a \
                        number or a boolean otherwise; its value is not shown";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_are_told_from_values() {
        assert_eq!(
            Given::from("file:/run/secrets/db".to_owned()),
            Given::File(PathBuf::from("/run/secrets/db"))
        );
        assert_eq!(
            Given::from("env:DB_PASSWORD".to_owned()),
            Given::Variable("DB_PASSWORD".to_owned())
        );
        assert_eq!(
            Given::from("postgres://kc@db/kc".to_owned()),
            Given::Value("postgres://kc@db/kc".to_owned())
        );
    }
}
