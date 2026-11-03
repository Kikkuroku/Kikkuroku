//! Compiled-in extensions: what they add to the server's registries, their routes under each
//! realm, and their configuration sections.

use std::error::Error;
use std::fmt;

use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::config::ServerConfig;

/// A compiled-in extension of the server.
pub trait Extension: Send + Sync {
    /// Names the extension and its configuration section: `[extensions.<name>]` in the file,
    /// `KC_EXTENSIONS__<NAME>__<KEY>` in the environment.
    fn name(&self) -> &str;

    /// `extensions` with what this extension provides, as its configuration section says.
    fn register(
        &self,
        extensions: Extensions,
        config: &ExtensionConfig,
    ) -> Result<Extensions, ExtensionError>;
}

/// An extension's configuration section; empty when the configuration has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionConfig(Value);

impl ExtensionConfig {
    /// The section read as `T`.
    pub fn parse<T: DeserializeOwned>(&self) -> Result<T, ExtensionError> {
        serde_json::from_value(self.0.clone()).map_err(ExtensionError::new)
    }
}

/// An extension could not be set up.
#[derive(Debug)]
pub struct ExtensionError {
    /// The extension, once known.
    extension: Option<String>,
    source: Box<dyn Error + Send + Sync>,
}

impl ExtensionError {
    pub fn new(source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self {
            extension: None,
            source: source.into(),
        }
    }

    fn of(self, extension: &str) -> Self {
        Self {
            extension: Some(extension.to_owned()),
            ..self
        }
    }
}

impl fmt::Display for ExtensionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.extension {
            Some(extension) => write!(f, "extension {extension}: {}", self.source),
            None => self.source.fmt(f),
        }
    }
}

impl Error for ExtensionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

mod registry;
#[cfg(test)]
mod tests;

pub use self::registry::Extensions;

/// What `extensions` add, each set up from its section of `config`; a section naming no
/// extension is refused, so that misspelt names do not go unnoticed, and so are two extensions
/// of one name.
pub fn configure(
    config: &ServerConfig,
    extensions: &[&dyn Extension],
) -> Result<Extensions, ExtensionError> {
    if let Some(repeated) = extensions
        .iter()
        .enumerate()
        .find_map(|(index, extension)| {
            extensions
                .iter()
                .skip(index.saturating_add(1))
                .any(|other| other.name() == extension.name())
                .then(|| extension.name())
        })
    {
        return Err(ExtensionError::new(format!(
            "two extensions are named {repeated}"
        )));
    }
    if let Some(unknown) = config
        .extensions
        .keys()
        .find(|name| !extensions.iter().any(|extension| extension.name() == *name))
    {
        return Err(ExtensionError::new(format!(
            "the configuration has a section for the unknown extension {unknown}"
        )));
    }
    extensions
        .iter()
        .try_fold(Extensions::default(), |configured, extension| {
            let section = config
                .extensions
                .get(extension.name())
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new()));
            extension
                .register(configured, &ExtensionConfig(section))
                .map_err(|err| err.of(extension.name()))
        })
}
