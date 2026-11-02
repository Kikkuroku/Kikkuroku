//! Secret settings given by reference.

use std::env::VarError;
use std::path::PathBuf;

use serde::de::{DeserializeOwned, Error as _, IntoDeserializer};
use serde::{Deserialize, Deserializer};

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
    let given = Given::from(String::deserialize(deserializer)?);
    let value = given.resolved().map_err(D::Error::custom)?;
    T::deserialize(IntoDeserializer::<D::Error>::into_deserializer(value))
}

/// [`secret`] of an optional setting.
pub(super) fn optional_secret<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    Option::<String>::deserialize(deserializer)?
        .map(|text| {
            let value = Given::from(text).resolved().map_err(D::Error::custom)?;
            T::deserialize(IntoDeserializer::<D::Error>::into_deserializer(value))
        })
        .transpose()
}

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
